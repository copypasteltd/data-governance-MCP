import fs from 'node:fs/promises';
import { createReadStream } from 'node:fs';
import path from 'node:path';
import { parseInChild } from './parser-runner.js';
import { createHash, createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { Readable } from 'node:stream';
import type { FastifyRequest } from 'fastify';
import type { FileHandle } from 'node:fs/promises';
import type { Actor } from '@ekg/contracts';
import { accessRequestSchema, actions, exactLocatorSchema, knowledgeSchema, planSchema, reviewContextSchema, reviewSchema, searchSchema, uuid } from '@ekg/contracts';
import { z } from 'zod';
import type { Context, Queryable } from './types.js';
import { ApiError, fail, json, requireRole, requireTenant } from './types.js';
import { assertSpace, assertVersion, freshActor,checkPolicyConditions,checkTagAccess,policyAllows,assertJobSpace,assertJobVersion,buildAccessApprovalSnapshot } from './authz.js';
import {assertDeclassifiedKnowledge} from './declassification.js';
import{assertApprovedChannel}from'./channels.js';
import { canonical, idempotent, queueJob } from './db.js';
import { taskView } from './jobs.js';
import{noteAuthorizationEvidence}from'./audit-context.js';
import { supportedName } from './parser.js';
import type { ExtractedChunk, Locator } from './parser.js';
import {buildCitation,citationTarget,knowledgeSections} from './citation-target.js';
import {prepareLocalPurgePath,verifyLocalPurgePath} from './local-purge.js';

type Row = Record<string, any>;
const PART_WEB = 4 * 1024 * 1024, PART_PROGRAM = 256 * 1024, MAX_FILE = 200 * 1024 * 1024;
const pageSchema = z.object({ limit: z.coerce.number().int().min(1).max(50).default(20), offset: z.coerce.number().int().min(0).max(10000).default(0) });
const revisionSchema = z.object({ snapshot_revision: z.number().int().positive() }).strict();
const uploadSchema = z.object({ plan_id: uuid, item_id: z.string().min(1).max(100), part_size: z.union([z.literal(PART_WEB), z.literal(PART_PROGRAM)]).optional() }).strict();
const locatorSchema = exactLocatorSchema;
const excerptSchema = z.object({ file_id: uuid, version_id: uuid, chunk_ids: z.array(z.string().regex(/^chunk-[0-9]+$/)).min(1).max(6).optional(), locator: locatorSchema.optional(), max_chars: z.coerce.number().int().min(1).max(12000).default(6000), cursor: z.string().max(2048).optional() }).strict();
const statusSchema = z.object({ kind: z.enum(['access_request', 'task', 'ingest_submission']), id: uuid }).strict();
function hash(value: string | Buffer) { return createHash('sha256').update(value).digest('hex'); }
function key(request: FastifyRequest) { return request.headers['idempotency-key']; }
function ids(request: FastifyRequest, field = 'id') { return uuid.parse((request.params as Row)[field]); }
function ifMatch(request: FastifyRequest, revision: number) {
  const header = request.headers['if-match'];
  if (typeof header !== 'string' || header.replace(/^"|"$/g, '') !== String(revision)) fail(412, 'SNAPSHOT_CHANGED', '受审快照已改变，请刷新后重试');
}
function allowedError(error: unknown) { return error instanceof ApiError && [403, 404, 409].includes(error.status); }
function date(value: unknown) { return new Date(value as any).getTime(); }
function planDTO(row: Row) {
  return { id: row.id, space_id: row.space_id, revision: row.revision, snapshot_revision: row.revision, payload_digest: row.payload_digest, state: row.state, expires_at: row.expires_at, lease_expires_at: row.lease_expires_at, items: row.items.map((item: Row) => ({ ...item, id: item.client_item_id })) };
}
export function versionDTO(row: Row) {
  return { id: row.id, version_id: row.id, file_id: row.file_id, space_id: row.space_id, file_name: row.file_name, mime: row.mime, size_bytes: Number(row.size_bytes), sha256: row.sha256, state: row.state, security_state: row.security_state, processing_state: row.processing_state, storage_state: row.storage_state, scan_state: row.source?.scan_state || 'not_scanned', snapshot_revision: row.snapshot_revision, tag_ids: row.tag_ids || [], uploaded_by: row.uploaded_by, created_at: row.created_at };
}
function knowledgeDTO(row: Row) { return { id: row.parent_id || row.id, version_id: row.id, parent_id: row.parent_id, space_id: row.space_id, title: row.title, owner_id: row.owner_id, revision: row.revision, snapshot_revision: row.revision, state: row.state, created_at: row.created_at, updated_at: row.updated_at }; }
/** Never resolve client filenames. UUID components and symlink checks make all
 * file operations stay within the configured non-static data directory. */
export async function boundedPath(dataDir: string, ...parts: string[]) {
  const base = path.resolve(dataDir); await fs.mkdir(base, { recursive: true });
  const realBase = await fs.realpath(base); let current = realBase;
  for (const part of parts) {
    if (!/^[A-Za-z0-9_.-]+$/.test(part) || part === '.' || part === '..') fail(400, 'INVALID_PATH', '无效存储标识');
    current = path.join(current, part);
    try { const st = await fs.lstat(current); if (st.isSymbolicLink()) fail(409, 'UNSAFE_STORAGE_PATH', '存储路径不安全'); } catch (error: any) { if (error.code !== 'ENOENT') throw error; }
  }
  if (!current.startsWith(realBase + path.sep)) fail(400, 'INVALID_PATH', '无效存储路径');
  return current;
}
async function checkedPath(dataDir: string, stored: string) {
  const base = await fs.realpath(path.resolve(dataDir)), absolute = path.resolve(stored);
  if (!absolute.startsWith(base + path.sep)) fail(409, 'UNSAFE_STORAGE_PATH', '存储路径不安全');
  const parts = path.relative(base, absolute).split(path.sep);
  await boundedPath(base, ...parts);
  const real = await fs.realpath(absolute); if (real !== absolute || !real.startsWith(base + path.sep)) fail(409, 'UNSAFE_STORAGE_PATH', '存储路径不安全');
  return real;
}
async function writeAll(handle: FileHandle, value: Buffer) { let at = 0; while (at < value.length) { const result = await handle.write(value, at, value.length - at); if (!result.bytesWritten) throw new Error('SHORT_WRITE'); at += result.bytesWritten; } }
export async function hashFile(file: string) { const digest = createHash('sha256'); let size = 0; for await (const value of createReadStream(file, { highWaterMark: PART_PROGRAM })) { size += value.length; digest.update(value); } return { size, sha256: digest.digest('hex') }; }
export function parseRange(value: string | undefined, size: number) {
  if (!value) return { start: 0, end: size - 1, partial: false };
  const match = /^bytes=([0-9]*)-([0-9]*)$/.exec(value);
  if (!match || (!match[1] && !match[2])) fail(416, 'RANGE_NOT_SATISFIABLE', '仅支持单一有效字节区间');
  let start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]));
  const end = match[1] && match[2] ? Math.min(size - 1, Number(match[2])) : size - 1;
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start > end || start >= size) fail(416, 'RANGE_NOT_SATISFIABLE', '请求区间超出文件范围');
  return { start, end, partial: true };
}
function chunks(row: Row): ExtractedChunk[] {
  const stored = row.source?.extraction?.chunks;
  if (!Array.isArray(stored)) return [];
  return stored.map((entry: Row) => ({ id: entry.id, locator: entry.locator, start: entry.start, end: entry.end, text: row.text_content.slice(entry.start, entry.end) }));
}
function cursor(ctx: Context, actor: Actor, operation: string, input: unknown, next: number) {
  const payload = Buffer.from(JSON.stringify({ a: actor.id, t: actor.tenant_id, s:actor.session_id, k:actor.kind, o: operation, q: hash(canonical(input)), n: next, e: Date.now() + 600_000 })).toString('base64url');
  return payload + '.' + createHmac('sha256', ctx.config.sessionKey).update(payload).digest('base64url');
}
function cursorOffset(ctx: Context, actor: Actor, operation: string, input: unknown, value?: string) {
  if (!value) return 0;
  try {
    const [payload, signature] = value.split('.'); if (!payload || !signature) throw new Error();
    const expected = createHmac('sha256', ctx.config.sessionKey).update(payload).digest(), actual = Buffer.from(signature, 'base64url');
    if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) throw new Error();
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (parsed.a !== actor.id || parsed.t !== actor.tenant_id || parsed.s !== actor.session_id || parsed.k !== actor.kind || parsed.o !== operation || parsed.q !== hash(canonical(input)) || parsed.e < Date.now() || !Number.isSafeInteger(parsed.n) || parsed.n < 0) throw new Error();
    return parsed.n as number;
  } catch { fail(422, 'INVALID_CURSOR', '续读凭据无效或已过期'); }
}
function citation(ctx: Context, kind: 'file' | 'knowledge', resource: string, version: string, chunk?: { id: string; locator: Locator }) {
  return buildCitation(ctx.config.publicUrl,kind,resource,version,chunk);
}
async function syncSnapshot(db: Queryable, row: Row, save = false) {
  const context = await db.query(
    'SELECT s.id,s.revision,s.policy,(t.authz_epoch-t.publication_epoch)::int authz_epoch,(SELECT coalesce(jsonb_agg(jsonb_build_object(\'id\',x.id,\'revision\',x.revision,\'allow_groups\',x.allow_groups,\'deny_groups\',x.deny_groups,\'dimension_revision\',d.revision) ORDER BY x.id),\'[]\'::jsonb) FROM tags x JOIN tag_dimensions d ON d.tenant_id=x.tenant_id AND d.id=x.dimension_id WHERE x.tenant_id=s.tenant_id AND x.id=ANY($3::uuid[])) tags FROM spaces s JOIN tenants t ON t.id=s.tenant_id WHERE s.tenant_id=$1 AND s.id=$2',
    [row.tenant_id, row.space_id, row.tag_ids]);
  if (!context.rows[0]) fail(404, 'NOT_FOUND', '资源不存在或无权访问');
  const filePolicy=(await db.query('SELECT policy,directory_id,revision,owner_id FROM files WHERE tenant_id=$1 AND id=$2',[row.tenant_id,row.file_id])).rows[0];const directoryChain:Row[]=[];let directory=filePolicy?.directory_id;while(directory){if(directoryChain.some(d=>d.id===directory)||directoryChain.length>=30)fail(409,'DIRECTORY_CYCLE','目录继承不可用');const d=(await db.query('SELECT id,parent_id,revision,policy FROM directories WHERE tenant_id=$1 AND id=$2',[row.tenant_id,directory])).rows[0];if(!d)fail(409,'DIRECTORY_CHANGED','目录不可用');directoryChain.push(d);directory=d.parent_id;}
  const sourceGraphs=[];
  const publication=Number((await db.query('SELECT publication_epoch FROM tenants WHERE id=$1',[row.tenant_id])).rows[0]?.publication_epoch||0);
  for(const id of row.source?.source_version_ids||[]){const structure=await buildAccessApprovalSnapshot(db,{tenant_id:row.tenant_id} as Actor,id);sourceGraphs.push({...structure,authz_epoch:Number(structure.authz_epoch)-publication});}
  const fingerprint = hash(canonical({ source_version_ids:row.source?.source_version_ids||[],sourceGraphs, filePolicy,directoryChain,sha256: row.sha256, file_id: row.file_id, space_id: row.space_id, tag_ids: row.tag_ids, requested_owner_id:row.requested_owner_id, source: { external: row.source?.external, origin: row.source?.origin, url: row.source?.url, base_version_id: row.source?.base_version_id,extracted_from_version_id:row.source?.extracted_from_version_id,derived_source_fingerprint:row.source?.derived_source_fingerprint,derived_provider_revision:row.source?.derived_provider_revision,extraction:row.source?.extraction }, policy: context.rows[0] }));
  const old = row.source?.review_fingerprint;
  if (save && old !== fingerprint) {
    const next = row.snapshot_revision + (old ? 1 : 0);
    await db.query('UPDATE file_versions SET source=source||$3::jsonb,snapshot_revision=$4 WHERE tenant_id=$1 AND id=$2', [row.tenant_id, row.id, JSON.stringify({ review_fingerprint: fingerprint }), next]);
    row.source = { ...row.source, review_fingerprint: fingerprint }; row.snapshot_revision = next;
  }
  return fingerprint;
}
async function visible<T>(fn: () => Promise<T>): Promise<T | null> { try { return await fn(); } catch (error) { if (allowedError(error)) return null; throw error; } }

export async function registerContent(ctx: Context) {
  const{registerOperationContext}=await import('./operation-recovery.js');registerOperationContext(ctx);
  const { app } = ctx;
  async function run<T>(request: FastifyRequest, fn: (db: any, actor: Actor) => Promise<T>) {
    const actor = await ctx.authenticate(request); requireTenant(actor);
    return json(request, await ctx.tx(actor, async db => { await freshActor(db, actor); return fn(db, actor); }));
  }
  async function serviceMutation<T>(actor: Actor, operation: string, payload: unknown, idempotencyKey: string | undefined, params: Row, fn: (db: any, actor: Actor) => Promise<T>) {
    requireTenant(actor); return ctx.tx(actor, async db => {
      await freshActor(db, actor);
      // A cached result never substitutes for current ownership/target/PDP.
      // In particular a replay cannot recover old candidate titles after revoke.
      const input = payload as Row;
      if (operation === 'content.plan' || operation === 'content.knowledge.create') await assertSpace(db, actor, input.space_id, 'write');
      if (operation.startsWith('content.upload.start')) await plan(db, actor, input.plan_id);
      if (operation.startsWith('content.upload.part:') || operation.startsWith('content.upload.complete:')) { const current = await upload(db, actor, uuid.parse(params.id)); await writableTarget(db, actor, current.plan.space_id); }
      if (operation.startsWith('content.plan.commit:')) await plan(db, actor, uuid.parse(params.id));
      if (operation.startsWith('content.review:')) { requireRole(actor, actions.review); await assertVersion(db, actor, uuid.parse(params.id), 'review'); }
      if (operation.startsWith('content.file.')) { const row = (await db.query('SELECT space_id FROM files WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, uuid.parse(params.id)])).rows[0]; if (!row) fail(404, 'NOT_FOUND', '资源不存在或无权访问'); await assertSpace(db, actor, row.space_id, 'manage'); }
      if (operation.startsWith('content.knowledge.') && operation !== 'content.knowledge.create') { const row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, uuid.parse(params.id)])).rows[0]; if (!row) fail(404, 'NOT_FOUND', '条目不存在或无权访问'); const review = operation.includes('.review:'); if (review) requireRole(actor, actions.review); else if (row.owner_id !== actor.id) requireRole(actor, actions.review); await assertSpace(db, actor, row.space_id, review ? 'review' : 'write'); if(!review||input.decision==='release')for (const source of row.source_version_ids) await assertVersion(db, actor, source, 'read'); }
      if (operation === 'content.knowledge.create') for (const source of input.source_version_ids) await assertVersion(db, actor, source, actor.kind === 'web' ? 'read' : 'ai');
      if(operation.startsWith('content.access.decision:')){
        requireRole(actor,actions.review);const row=(await db.query('SELECT * FROM access_requests WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,uuid.parse(params.id)])).rows[0];
        if(!row)fail(404,'NOT_FOUND','申请不存在或无权访问');await assertVersion(db,actor,row.version_id,'review');assignedReviewer(actor,row);
        if(row.actor_id===actor.id)fail(403,'SELF_APPROVAL_DENIED','敏感取用不能由申请人自批');
        if(input.decision==='approve')await assertAccessApprovalCurrent(db,actor,row);
      }
      if (operation === 'content.download.create') { if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '原件必须通过Web取用'); await assertVersion(db, actor, input.version_id, 'download'); }
      if(operation.startsWith('content.task.')){const current=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,uuid.parse(params.id)])).rows[0];if(!current)fail(404,'NOT_FOUND','任务不存在');await assertTaskAuthority(db,actor,current);}
      if (operation === 'content.collection.create') for (const source of input.resource_ids) await assertVersion(db, actor, source, actor.kind === 'web' ? 'read' : 'ai');
      if(actor.kind==='bearer'&&(operation.startsWith('content.upload.')||operation.startsWith('content.plan.commit:'))){let planId=input.plan_id;if(operation.startsWith('content.plan.commit:'))planId=params.id;else if(operation.startsWith('content.upload.part:')||operation.startsWith('content.upload.complete:'))planId=(await db.query('SELECT plan_id FROM uploads WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,params.id])).rows[0]?.plan_id;const bound=planId?(await db.query('SELECT plan_id FROM mcp_contribution_plans WHERE tenant_id=$1 AND plan_id=$2',[actor.tenant_id,planId])).rows[0]:null;if(bound){const {assertContributionCurrent}=await import('./mcp-contribution.js');await assertContributionCurrent(db,actor,bound.plan_id);}}
      return idempotent(db, actor, operation, idempotencyKey, payload, () => fn(db, actor));
    });
  }
  async function mutation<T>(request: FastifyRequest, operation: string, payload: unknown, fn: (db: any, actor: Actor) => Promise<T>) {
    return json(request, await serviceMutation(await ctx.authenticate(request), operation, payload, key(request) as string | undefined, (request.params || {}) as Row, fn));
  }
  async function plan(db: Queryable, actor: Actor, id: string, lock = false) {
    const result = await db.query('SELECT * FROM ingest_plans WHERE tenant_id=$1 AND id=$2 AND actor_id=$3' + (lock ? ' FOR UPDATE' : ''), [requireTenant(actor), id, actor.id]);
    const row = result.rows[0]; if (!row) fail(404, 'NOT_FOUND', '计划不存在或无权访问');
    if (!['planned', 'uploading', 'committed'].includes(row.state)) fail(409, 'PLAN_CLOSED', '计划已取消或关闭');
    const expiry = row.lease_expires_at || row.expires_at;
    if (date(expiry) <= Date.now() && row.state !== 'committed') fail(409, 'PLAN_EXPIRED', '计划已过期，不能续期提交');
    await assertSpace(db, actor, row.space_id, 'write'); return row;
  }
  async function upload(db: Queryable, actor: Actor, id: string, lock = false) {
    const result = await db.query('SELECT * FROM uploads WHERE tenant_id=$1 AND id=$2 AND actor_id=$3' + (lock ? ' FOR UPDATE' : ''), [requireTenant(actor), id, actor.id]);
    const row = result.rows[0]; if (!row) fail(404, 'NOT_FOUND', '上传不存在或无权访问');
    if (date(row.expires_at) <= Date.now() || row.state === 'cancelled') fail(409, 'UPLOAD_EXPIRED', '上传租约已失效');
    const owner = await plan(db, actor, row.plan_id); return { row, plan: owner };
  }
  async function uploadDTO(db: Queryable, row: Row, owner: Row) {
    const parts = await db.query('SELECT part_number,size_bytes,sha256 FROM upload_parts WHERE tenant_id=$1 AND upload_id=$2 ORDER BY part_number', [row.tenant_id, row.id]);
    const submission = await db.query('SELECT id FROM ingest_submissions WHERE tenant_id=$1 AND plan_id=$2', [row.tenant_id, row.plan_id]);
    return { id: row.id, plan_id: row.plan_id, item_id: row.item_id, part_size: row.part_size, part_count: row.part_count, total_size: Number(row.total_size), state: row.state, expires_at: row.expires_at, candidate_id: row.candidate_id, parts: parts.rows, plan_revision: owner.revision, plan_digest: owner.payload_digest, submission_id: submission.rows[0]?.id || null };
  }
  async function writableTarget(db: Queryable, actor: Actor, spaceId: string) {
    await assertSpace(db, actor, spaceId, 'write');
    const binding = await db.query('SELECT b.mode,b.state,c.state connection_state FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.space_id=$2', [actor.tenant_id, spaceId]);
    const bound = binding.rows[0];
    if (bound && (bound.mode !== 'managed_readwrite' || bound.state !== 'active' || !['ready_readwrite', 'ready'].includes(bound.connection_state))) fail(409, 'TARGET_NOT_WRITABLE', '该空间当前不接受平台上传');
  }
  async function eligibleOwner(db: Queryable, actor: Actor, ownerId: string, spaceId: string) {
    const member = (await db.query("SELECT a.id,a.name,a.email,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$1 WHERE a.id=$2 AND NOT a.disabled AND m.state='active'", [actor.tenant_id, ownerId])).rows[0];
    if (!member) fail(422, 'INVALID_MAINTAINER', '维护人必须是当前企业活跃成员');
    const ownerActor: Actor = {...actor, id:member.id, name:member.name, email:member.email, roles:member.roles, group_ids:[], kind:'web'};
    try { await assertJobSpace(db, ownerActor, spaceId, 'write'); }
    catch (error) { if (allowedError(error) || error instanceof ApiError && error.status === 401) fail(422, 'MAINTAINER_SCOPE_REQUIRED', '维护人当前无目标空间维护权限'); throw error; }
    return {id:member.id,name:member.name};
  }
  async function validateItem(db: Queryable, actor: Actor, spaceId: string, item: Row) {
    await eligibleOwner(db, actor, item.owner_id || actor.id, spaceId);
    if (!supportedName(item.file_name) || /[\u0000-\u001f]/.test(item.file_name)) fail(415, 'TYPE_NOT_ALLOWED', '文件类型不在安全白名单');
    if (item.intent === 'update') {
      if (!item.file_id || !item.base_version_id) fail(422, 'BASE_VERSION_REQUIRED', '新版本必须指定文件和基础版本');
      const current = await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 AND space_id=$3 AND state=\'active\' FOR UPDATE', [actor.tenant_id, item.file_id, spaceId]);
      if (!current.rows[0] || current.rows[0].released_version_id !== item.base_version_id) fail(409, 'BASE_VERSION_CONFLICT', '基础版本已改变或文件不可用');
      await assertVersion(db, actor, item.base_version_id, 'read');
    } else if (item.file_id || item.base_version_id) fail(422, 'INVALID_CREATE_TARGET', '新文件不能复用已有文件标识');
    if (item.tag_ids.length) {
      const tags = await db.query('SELECT x.id,d.kind FROM tags x JOIN tag_dimensions d ON d.tenant_id=x.tenant_id AND d.id=x.dimension_id WHERE x.tenant_id=$1 AND x.id=ANY($2::uuid[])', [actor.tenant_id, item.tag_ids]);
      if (tags.rows.length !== new Set(item.tag_ids).size) fail(422, 'INVALID_TAGS', '标签不属于当前企业');
      if (tags.rows.some((tag: Row) => tag.kind !== 'classification')) requireRole(actor, actions.security);
    }
    // Source URLs are provenance only: never fetch them, and do not store URL credentials.
    if (item.source_url) { try { const u = new URL(item.source_url); if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw new Error(); } catch { fail(422, 'INVALID_SOURCE_URL', '来源网址必须为不含凭据的HTTP(S)地址'); } }
  }

  async function createPlan(actor: Actor, raw: unknown, idempotencyKey: string) {
    const parsed = planSchema.parse(raw);
    const input = {...parsed, items: parsed.items.map(item=>({...item,owner_id:item.owner_id||actor.id}))};
    return serviceMutation(actor, 'content.plan', input, idempotencyKey, {}, async (db, actor) => {
      await writableTarget(db, actor, input.space_id);
      if (new Set(input.items.map(item => item.client_item_id)).size !== input.items.length) fail(422, 'DUPLICATE_ITEM', '计划项标识必须唯一');
      const total = input.items.reduce((sum, item) => sum + item.size_bytes, 0);
      if (actor.kind === 'bearer' && (input.items.length > 10 || total > 100 * 1024 * 1024 || input.items.some(item => item.size_bytes > 100 * 1024 * 1024))) fail(413, 'EXTENSION_LIMIT', '程序提交每批最多10项及100MiB');
      await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['content-quota:' + actor.tenant_id]);
      const tenant = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0];
      const maximum = Number(tenant?.settings?.storage_quota_bytes ?? tenant?.settings?.quota_bytes ?? 2 * 1024 * 1024 * 1024);
      const usage = await db.query('SELECT (SELECT coalesce(sum(size_bytes),0) FROM file_versions WHERE tenant_id=$1 AND storage_state<>\'purged\')+(SELECT coalesce(sum(size_bytes),0) FROM upload_parts WHERE tenant_id=$1)+(SELECT coalesce(sum(greatest(0,2*(item->>\'size_bytes\')::bigint-coalesce((SELECT sum(part.size_bytes) FROM upload_parts part JOIN uploads up ON up.tenant_id=part.tenant_id AND up.id=part.upload_id WHERE up.tenant_id=p.tenant_id AND up.plan_id=p.id AND up.item_id=item->>\'client_item_id\'),0))),0) FROM ingest_plans p CROSS JOIN LATERAL jsonb_array_elements(p.items) item WHERE p.tenant_id=$1 AND p.state IN(\'planned\',\'uploading\') AND coalesce(p.lease_expires_at,p.expires_at)>now() AND NOT EXISTS(SELECT 1 FROM uploads u WHERE u.tenant_id=p.tenant_id AND u.plan_id=p.id AND u.item_id=item->>\'client_item_id\' AND u.candidate_id IS NOT NULL)) used', [actor.tenant_id]);
      if (!Number.isFinite(maximum) || maximum < 1 || Number(usage.rows[0].used) + total * 2 > maximum) fail(429, 'STORAGE_QUOTA_EXCEEDED', '企业存储预占额度不足', true);
      for (const item of input.items) await validateItem(db, actor, input.space_id, item);
      const id = randomUUID(), digest = hash(canonical(input));
      const result = await db.query('INSERT INTO ingest_plans(id,tenant_id,actor_id,space_id,payload_digest,items,expires_at)VALUES($1,$2,$3,$4,$5,$6,now()+interval \'30 minutes\')RETURNING *', [id, actor.tenant_id, actor.id, input.space_id, digest, JSON.stringify(input.items)]);
      await ctx.audit(db, actor, 'ingest.plan', id, { item_count: input.items.length, size_bytes: total, payload_digest: digest }); return planDTO(result.rows[0]);

    });
  }
  app.post('/api/v1/ingest-plans', async request => json(request, await createPlan(await ctx.authenticate(request), request.body, key(request) as string)));
  app.get('/api/v1/ingest-plans/:id', request => run(request, async (db, actor) => planDTO(await plan(db, actor, ids(request)))));
  async function startUpload(actor: Actor, raw: unknown, idempotencyKey: string) {
    const input = uploadSchema.parse(raw);
    return serviceMutation(actor, 'content.upload.start', input, idempotencyKey, {}, async (db, actor) => {
      const owner = await plan(db, actor, input.plan_id, true); if (owner.state === 'committed') fail(409, 'PLAN_COMMITTED', '计划已送审');
      const item = owner.items.find((entry: Row) => entry.client_item_id === input.item_id); if (!item) fail(404, 'NOT_FOUND', '计划项不存在');
      await writableTarget(db, actor, owner.space_id); await validateItem(db, actor, owner.space_id, item);
      const old = await db.query('SELECT * FROM uploads WHERE tenant_id=$1 AND plan_id=$2 AND item_id=$3', [actor.tenant_id, owner.id, input.item_id]);
      if (old.rows[0]) { if (input.part_size && old.rows[0].part_size !== input.part_size) fail(409, 'UPLOAD_PARAMETERS_CONFLICT', '分片参数不能改变'); return uploadDTO(db, old.rows[0], owner); }
      const partSize = input.part_size || (actor.kind === 'web' ? PART_WEB : PART_PROGRAM);
      if (actor.kind !== 'web' && partSize !== PART_PROGRAM) fail(422, 'INVALID_PART_SIZE', '程序上传使用256KiB分片');
      const pending = await db.query('SELECT count(*)::int count FROM uploads WHERE tenant_id=$1 AND actor_id=$2 AND state=\'uploading\' AND expires_at>now()', [actor.tenant_id, actor.id]);
      if (pending.rows[0].count >= 2) fail(429, 'UPLOAD_CONCURRENCY_LIMIT', '最多同时上传两项', true);
      if (!owner.lease_expires_at) {
        const next = await db.query('UPDATE ingest_plans SET state=\'uploading\',lease_expires_at=now()+interval \'24 hours\' WHERE tenant_id=$1 AND id=$2 RETURNING *', [actor.tenant_id, owner.id]); Object.assign(owner, next.rows[0]);
      }
      const id = randomUUID(); const result = await db.query('INSERT INTO uploads(id,tenant_id,plan_id,item_id,actor_id,part_size,part_count,total_size,sha256,expires_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)RETURNING *', [id, actor.tenant_id, owner.id, input.item_id, actor.id, partSize, Math.ceil(item.size_bytes / partSize), item.size_bytes, item.sha256, owner.lease_expires_at]);
      await ctx.audit(db, actor, 'upload.start', id, { plan_id: owner.id, item_id: input.item_id, size_bytes: item.size_bytes }); return uploadDTO(db, result.rows[0], owner);

    });
  }
  app.post('/api/v1/uploads', async request => json(request, await startUpload(await ctx.authenticate(request), request.body, key(request) as string)));
  app.get('/api/v1/uploads/:id', request => run(request, async (db, actor) => { const found = await upload(db, actor, ids(request)); return uploadDTO(db, found.row, found.plan); }));
  async function putUploadPart(actor: Actor, uploadId: string, partNumber: number, body: Buffer, idempotencyKey: string) {
    const id = uuid.parse(uploadId), number = z.number().int().min(1).max(800).parse(partNumber);
    if (!Buffer.isBuffer(body)) fail(415,'BINARY_BODY_REQUIRED','分片必须为字节');
    const digest = hash(body);
    return serviceMutation(actor, 'content.upload.part:' + id + ':' + number, { sha256: digest, size_bytes: body.length }, idempotencyKey, {id}, async (db, actor) => {
      const found = await upload(db, actor, id, true), row = found.row;
      if (row.state !== 'uploading' || number > row.part_count) fail(409, 'PART_NOT_ACCEPTED', '分片与当前上传状态不匹配');
      const expected = number === row.part_count ? Number(row.total_size) - row.part_size * (row.part_count - 1) : row.part_size;
      if (body.length !== expected) fail(422, 'PART_SIZE_MISMATCH', '分片字节数不符合计划');
      const old = await db.query('SELECT sha256,size_bytes FROM upload_parts WHERE tenant_id=$1 AND upload_id=$2 AND part_number=$3', [actor.tenant_id, id, number]);
      if (old.rows[0]) { if (old.rows[0].sha256 !== digest || old.rows[0].size_bytes !== body.length) fail(409, 'PART_CONFLICT', '同号分片已接收不同字节'); return { part_number: number, size_bytes: body.length, sha256: digest }; }
      const directory = await boundedPath(ctx.config.dataDir, 'staging', actor.tenant_id!, id); await fs.mkdir(directory, { recursive: true });
      const destination = await boundedPath(ctx.config.dataDir, 'staging', actor.tenant_id!, id, number + '.part');
      const temporary = await boundedPath(ctx.config.dataDir, 'staging', actor.tenant_id!, id, randomUUID() + '.tmp');
      const handle = await fs.open(temporary, 'wx', 0o600); try { await writeAll(handle, body); await handle.sync(); } finally { await handle.close(); }
      try { await fs.link(temporary, destination); } catch (error: any) { if (error.code !== 'EEXIST') throw error; const existing = await hashFile(destination); if (existing.sha256 !== digest || existing.size !== body.length) fail(409, 'PART_CONFLICT', '暂存分片与当前载荷冲突'); } finally { await fs.unlink(temporary).catch(() => {}); }
      await db.query('INSERT INTO upload_parts(tenant_id,upload_id,part_number,size_bytes,sha256,local_path)VALUES($1,$2,$3,$4,$5,$6)', [actor.tenant_id, id, number, body.length, digest, destination]);
      return { part_number: number, size_bytes: body.length, sha256: digest };

    });
  }
  app.put('/api/v1/uploads/:id/parts/:number', async request => json(request, await putUploadPart(await ctx.authenticate(request), ids(request), z.coerce.number().parse((request.params as Row).number), request.body as Buffer, key(request) as string)));

  async function completeUpload(actor: Actor, uploadId: string, idempotencyKey: string) {
    const id = uuid.parse(uploadId);
    return serviceMutation(actor, 'content.upload.complete:' + id, {}, idempotencyKey, {id}, async (db, actor) => {
    const found = await upload(db, actor, id, true), row = found.row, owner = found.plan;
    if (row.candidate_id) { const old = await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.candidate_id]); return { candidate_id: row.candidate_id, ...versionDTO(old.rows[0]) }; }
    if (row.state !== 'uploading') fail(409, 'UPLOAD_NOT_OPEN', '上传已结束');
    const item = owner.items.find((entry: Row) => entry.client_item_id === row.item_id);
    await writableTarget(db, actor, owner.space_id); await validateItem(db, actor, owner.space_id, item);
    const parts = await db.query('SELECT * FROM upload_parts WHERE tenant_id=$1 AND upload_id=$2 ORDER BY part_number', [actor.tenant_id, row.id]);
    if (parts.rows.length !== row.part_count || parts.rows.some((part: Row, index: number) => part.part_number !== index + 1)) fail(409, 'UPLOAD_INCOMPLETE', '分片尚未齐全');
    const versionId = randomUUID(), fileId = item.intent === 'update' ? item.file_id : randomUUID();
    const directory = await boundedPath(ctx.config.dataDir, 'blobs', actor.tenant_id!, fileId); await fs.mkdir(directory, { recursive: true });
    const temporary = await boundedPath(ctx.config.dataDir, 'blobs', actor.tenant_id!, fileId, versionId + '.tmp');
    const destination = await boundedPath(ctx.config.dataDir, 'blobs', actor.tenant_id!, fileId, versionId + '.blob');
    const handle = await fs.open(temporary, 'wx', 0o600), digest = createHash('sha256'); let size = 0;
    try {
      for (const part of parts.rows) {
        const partPath = await checkedPath(ctx.config.dataDir, part.local_path), partHash = createHash('sha256'); let partBytes = 0;
        for await (const value of createReadStream(partPath, { highWaterMark: PART_PROGRAM })) { partBytes += value.length; size += value.length; if (size > Number(row.total_size)) fail(422, 'UPLOAD_SIZE_MISMATCH', '上传总大小不匹配'); digest.update(value); partHash.update(value); await writeAll(handle, value); }
        if (partBytes !== part.size_bytes || partHash.digest('hex') !== part.sha256) fail(422, 'PART_INTEGRITY_MISMATCH', '已接收分片校验失败');
      }
      if (size !== Number(row.total_size) || digest.digest('hex') !== row.sha256) fail(422, 'UPLOAD_INTEGRITY_MISMATCH', '完整文件的大小或SHA-256不匹配');
      await handle.sync();
    } catch (error) { await handle.close(); await fs.unlink(temporary).catch(() => {}); throw error; }
    await handle.close(); await fs.rename(temporary, destination);
    if (item.intent !== 'update') await db.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [fileId, actor.tenant_id, owner.space_id, item.file_name, item.owner_id || actor.id]);
    const binding = await db.query('SELECT mode FROM storage_bindings WHERE tenant_id=$1 AND space_id=$2', [actor.tenant_id, owner.space_id]);
    const storageState = binding.rows[0]?.mode === 'managed_readwrite' ? 'writing' : 'local';
    const source = { origin: 'upload', plan_id: owner.id, item_id: item.client_item_id, base_version_id: item.base_version_id || null, url: item.source_url || null, scan_state: 'not_scanned' };
    const candidate = (await db.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,local_path,tag_ids,storage_state,source,requested_owner_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)RETURNING *', [versionId, actor.tenant_id, fileId, owner.space_id, actor.id, item.file_name, size, row.sha256, destination, item.tag_ids, storageState, JSON.stringify(source), item.owner_id || actor.id])).rows[0];
    await db.query('UPDATE uploads SET state=\'completed\',candidate_id=$3,local_path=$4 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id, versionId, destination]);
    const jobId = await queueJob(db, actor, 'content.parse', { version_id: versionId });
    await ctx.audit(db, actor, 'upload.complete', versionId, { plan_id: owner.id, file_id: fileId, sha256: row.sha256, size_bytes: size, job_id: jobId, state: 'staged' });
    return { candidate_id: versionId, ...versionDTO(candidate) };

    });
  }
  app.post('/api/v1/uploads/:id/complete', async request => json(request, await completeUpload(await ctx.authenticate(request), ids(request), key(request) as string)));
  async function commitPlan(actor: Actor, planId: string, raw: unknown, idempotencyKey: string) {
    const input = revisionSchema.parse(raw), id = uuid.parse(planId);
    return serviceMutation(actor, 'content.plan.commit:' + id, input, idempotencyKey, {id}, async (db, actor) => {
      const owner = await plan(db, actor, id, true);
      if (input.snapshot_revision !== owner.revision) fail(412, 'SNAPSHOT_CHANGED', '计划版本已改变');
      const old = await db.query('SELECT * FROM ingest_submissions WHERE tenant_id=$1 AND plan_id=$2', [actor.tenant_id, id]); if (old.rows[0]) return submissionDTO(db, old.rows[0]);
      const candidates = await db.query('SELECT v.* FROM uploads u JOIN file_versions v ON v.tenant_id=u.tenant_id AND v.id=u.candidate_id WHERE u.tenant_id=$1 AND u.plan_id=$2 ORDER BY u.created_at FOR UPDATE OF v', [actor.tenant_id, id]);
      if (candidates.rows.length !== owner.items.length) fail(409, 'UPLOAD_INCOMPLETE', '全部计划项完成后才可送审');
      for (const candidate of candidates.rows) { if (candidate.state !== 'staged') fail(409, 'CANDIDATE_STATE_CONFLICT', '候选状态已改变'); await syncSnapshot(db, candidate, true); }
      const candidateIds = candidates.rows.map((row: Row) => row.id), submissionId = randomUUID();
      const result = (await db.query('INSERT INTO ingest_submissions(id,tenant_id,plan_id,actor_id,candidate_ids)VALUES($1,$2,$3,$4,$5)RETURNING *', [submissionId, actor.tenant_id, id, actor.id, candidateIds])).rows[0];
      await db.query('UPDATE file_versions SET state=\'queued_review\' WHERE tenant_id=$1 AND id=ANY($2::uuid[])', [actor.tenant_id, candidateIds]);
      await db.query('UPDATE ingest_plans SET state=\'committed\' WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id]);
      await ctx.audit(db, actor, 'ingest.submit', submissionId, { plan_id: id, candidate_ids: candidateIds, effects: ['queue_review'] }); return submissionDTO(db, result);

    });
  }
  app.post('/api/v1/ingest-plans/:id/commit', async request => { const actor = await ctx.authenticate(request); const current = await ctx.tx(actor, db => plan(db,actor,ids(request))); ifMatch(request,current.revision); return json(request, await commitPlan(actor, ids(request), request.body, key(request) as string)); });
  async function submissionDTO(db: Queryable, row: Row) {
    const items = (await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY created_at,id', [row.tenant_id, row.candidate_ids])).rows;
    const states = new Set(items.map((item: Row) => item.state));
    const state = states.size === 1 && states.has('queued_review') ? 'queued_review' : states.has('queued_review') ? 'in_review' : states.size > 1 ? 'completed_mixed' : items[0]?.state || row.state;
    return { id: row.id, plan_id: row.plan_id, state, candidate_ids: row.candidate_ids, items: items.map(versionDTO), created_at: row.created_at };
  }
  app.get('/api/v1/ingest-submissions/:id', request => run(request, async (db, actor) => {
    const row = (await db.query('SELECT * FROM ingest_submissions WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '提交不存在或无权访问');
    if (row.actor_id !== actor.id) { requireRole(actor, actions.review); for (const id of row.candidate_ids) await assertVersion(db, actor, id, 'review'); }
    return submissionDTO(db, row);
  }));
  for (const kind of ['uploads', 'ingest-plans']) app.post('/api/v1/' + kind + '/:id/cancel', request => mutation(request, 'content.cancel:' + kind + ':' + ids(request), {}, async (db, actor) => {
    const owner = kind === 'uploads' ? (await upload(db, actor, ids(request), true)).plan : await plan(db, actor, ids(request), true);
    if (owner.state === 'committed') fail(409, 'ALREADY_SUBMITTED', '已送审内容不能通过取消上传删除');
    await db.query('UPDATE ingest_plans SET state=\'cancelled\' WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, owner.id]);
    await db.query('UPDATE uploads SET state=\'cancelled\' WHERE tenant_id=$1 AND plan_id=$2', [actor.tenant_id, owner.id]);
    await ctx.audit(db, actor, 'upload.cancel', owner.id, { cleanup_state: 'pending' });
    const jobId = await queueJob(db, actor, 'content.cleanup', { plan_id: owner.id }); return { id: owner.id, state: 'cancelled', cleanup_job_id: jobId };
  }));

  async function reviewContext(db: Queryable, row: Row, knowledge = false) {
    const space = (await db.query('SELECT s.id,s.name,s.kind,s.revision,s.policy,(t.authz_epoch-t.publication_epoch)::int authz_epoch FROM spaces s JOIN tenants t ON t.id=s.tenant_id WHERE s.tenant_id=$1 AND s.id=$2', [row.tenant_id,row.space_id])).rows[0];
    if (!space) fail(404,'NOT_FOUND','审核目标不存在');
    const file = knowledge ? null : (await db.query('SELECT owner_id,revision,policy FROM files WHERE tenant_id=$1 AND id=$2',[row.tenant_id,row.file_id])).rows[0];
    const tags = (await db.query('SELECT x.id,x.name,x.dimension_id,x.revision,d.name dimension_name,d.kind dimension_kind,d.revision dimension_revision FROM tags x JOIN tag_dimensions d ON d.tenant_id=x.tenant_id AND d.id=x.dimension_id WHERE x.tenant_id=$1 AND x.id=ANY($2::uuid[]) ORDER BY x.id',[row.tenant_id,row.tag_ids||[]])).rows;
    const policy = space.policy || {}, counts = {allow_user_count:policy.allow_users?.length||0,allow_group_count:policy.allow_groups?.length||0,deny_user_count:policy.deny_users?.length||0,deny_group_count:policy.deny_groups?.length||0};
    const audienceNames: Row = {};
    for (const field of ['allow_users','allow_groups','deny_users','deny_groups','review_users','review_groups']) {
      const referenced = Array.isArray(policy[field]) ? policy[field].slice(0,100) : [];
      audienceNames[field] = field.endsWith('_users')
        ? (await db.query('SELECT a.id,a.name FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$1 WHERE a.id=ANY($2::uuid[]) ORDER BY a.id',[row.tenant_id,referenced])).rows
        : (await db.query('SELECT id,name FROM groups WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id',[row.tenant_id,referenced])).rows;
    }
    const sources = knowledge ? row.source_version_ids||[] : row.source?.source_version_ids||[];
    const requested = knowledge ? row.owner_id : row.requested_owner_id || file?.owner_id;
    const current = knowledge ? row.owner_id : file?.owner_id;
    const people = (await db.query('SELECT id,name FROM accounts WHERE id=ANY($1::uuid[])',[[requested,current].filter(Boolean)])).rows;
    const person = (id: string) => people.find(p=>p.id===id);
    return reviewContextSchema.parse({snapshot_revision:knowledge?row.revision:row.snapshot_revision,content_hash:knowledge?hash(row.body):row.sha256,target:{id:space.id,name:space.name,kind:space.kind},
      policy_summary:{space_revision:space.revision,...(file?{file_revision:file.revision}:{}),authz_epoch:space.authz_epoch,policy_digest:hash(canonical({space:policy,file:file?.policy||{},entry:knowledge?row.policy||{}:{}})),...counts,actions:policy.actions||[],ai_allowed:policy.ai_allowed===true},
      audience_summary:{...audienceNames,...counts,review_user_count:policy.review_users?.length||0,review_group_count:policy.review_groups?.length||0},
      effects:{...(!knowledge&&row.source?.extraction?.machine_unverified?{extraction_review:{required:row.source.extraction.verification!=='human_verified',method:'ocr',precision:row.source.extraction.precision||'page',provider_revision:row.source.extraction.provider_revision}}:{}),security_tags:tags.filter(t=>t.dimension_kind==='security'),source_version_ids:sources,source_relation_count:knowledge&&row.source_refs?.length?row.source_refs.length:sources.length,...(person(requested)?{requested_owner:person(requested)}:{}),...(person(current)?{current_owner:person(current)}:{}),owner_confirmation_required:!knowledge&&Boolean(requested&&requested!==row.uploaded_by)}});
  }
  async function fileReviewDTO(db: Queryable, actor: Actor, id: string) {
    requireRole(actor,actions.review); const row=await assertVersion(db,actor,id,'review'); await syncSnapshot(db,row,true);
    return {...versionDTO(row),review_context:await reviewContext(db,row)};
  }
  async function reviewStatus(db: Queryable, actor: Actor, id: string, idempotencyKey: unknown, knowledge=false) {
    const dto = knowledge ? await (async()=>{const row=await assertKnowledge(db,actor,id,id,true,false);return {...knowledgeDTO(row),review_context:await reviewContext(db,row,true)};})() : await fileReviewDTO(db,actor,id);
    const keyValue = idempotencyKey === undefined ? null : z.string().regex(/^[A-Za-z0-9_-]{16,80}$/).parse(idempotencyKey);
    const operation = (knowledge?'content.knowledge.review:':'content.review:')+id;
    const cached = keyValue ? (await db.query('SELECT result FROM idempotency_keys WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND key=$4',[actor.tenant_id,actor.id,operation,keyValue])).rows[0] : null;
    return {...dto,kind:knowledge?'knowledge':'file',matched_decision:cached?.result||null};
  }
  app.get('/api/v1/reviews/:id',request=>run(request,(db,actor)=>fileReviewDTO(db,actor,ids(request))));
  app.get('/api/v1/reviews/:id/status',request=>run(request,(db,actor)=>reviewStatus(db,actor,ids(request),(request.query as Row).idempotency_key)));
  app.get('/api/v1/knowledge-entries/:id/review-status',request=>run(request,(db,actor)=>reviewStatus(db,actor,ids(request),(request.query as Row).idempotency_key,true)));
  app.get('/api/v1/review-queue', request => run(request, async (db, actor) => {
    await freshActor(db, actor); requireRole(actor, actions.review); const page = pageSchema.parse(request.query);
    const state = z.enum(['queued_review', 'released', 'returned', 'rejected', 'revoked']).default('queued_review').parse((request.query as Row).state);
    const selected = (await db.query("SELECT id,kind,created_at FROM (SELECT id,'file' kind,created_at FROM file_versions WHERE tenant_id=$1 AND state=$4 UNION ALL SELECT id,'knowledge' kind,created_at FROM knowledge_entries WHERE tenant_id=$1 AND state=$5) queue ORDER BY created_at,id,kind LIMIT $2 OFFSET $3",[actor.tenant_id,page.limit,page.offset,state,state==='revoked'?'withdrawn':state])).rows;
    const items:Row[]=[],knowledgeItems:Row[]=[];
    for(const entry of selected){
      if(entry.kind==='file'){const row=await visible(()=>assertVersion(db,actor,entry.id,'review'));if(!row)continue;await syncSnapshot(db,row,true);items.push({...versionDTO(row),review_context:await reviewContext(db,row)});}
      else{const row=await visible(()=>assertKnowledge(db,actor,entry.id,entry.id,true,false));if(row)knowledgeItems.push({...knowledgeDTO(row),review_context:await reviewContext(db,row,true)});}
    }
    return {items,knowledge_items:knowledgeItems,next_offset:selected.length===page.limit?page.offset+page.limit:null};
  }));
  app.post('/api/v1/reviews/:id/decisions', async request => {
    const input = reviewSchema.parse(request.body), id = ids(request);
    return mutation(request, 'content.review:' + id, input, async (db, actor) => {
      requireRole(actor, actions.review); await assertVersion(db, actor, id, 'review');
      const row = (await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id])).rows[0];
      await db.query('SELECT id FROM tenants WHERE id=$1 FOR UPDATE', [actor.tenant_id]);
      const fingerprint = await syncSnapshot(db, row);
      if (row.snapshot_revision !== input.snapshot_revision || (input.decision !== 'revoke' && row.source?.review_fingerprint !== fingerprint)) fail(412, 'SNAPSHOT_CHANGED', '受审内容或当前策略已改变，请刷新快照');
      if (request.headers['if-match']) ifMatch(request, row.snapshot_revision);
      const expected = input.decision === 'revoke' ? 'released' : 'queued_review';
      if (row.state !== expected) fail(409, 'REVIEW_STATE_CONFLICT', '候选当前不能执行此审核动作');
      if (input.decision === 'release') {
        const settings = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0]?.settings;
        if (settings?.require_scan === true && row.source?.scan_state !== 'passed') fail(409, 'MANDATORY_SCAN_REQUIRED', '当前企业强制扫描尚未通过');
        if (row.security_state !== 'passed' || row.processing_state === 'pending' || row.processing_state === 'failed' || !['local', 'ready'].includes(row.storage_state)) fail(409, 'CANDIDATE_NOT_READY', '安全检查、解析或持久存储未就绪');
        await assertVersion(db,actor,row.id,'review_content');
        if(row.source?.extracted_from_version_id){const origin=(await db.query('SELECT id,sha256,state,storage_state FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,row.source.extracted_from_version_id])).rows[0];if(!origin||origin.sha256!==row.sha256||['revoked','rejected'].includes(origin.state)||!['local','ready'].includes(origin.storage_state)||await sourceFingerprint(db,actor,origin.id)!==row.source.derived_source_fingerprint)fail(412,'SOURCE_SNAPSHOT_CHANGED','派生原件或权限快照已改变，需重新生成候选');}
        if(row.source?.extraction?.machine_unverified){const provider=(await db.query("SELECT revision,enabled FROM processing_providers WHERE tenant_id=$1 AND kind='ocr' FOR SHARE",[actor.tenant_id])).rows[0];if(!provider?.enabled||provider.revision!==row.source.extraction.provider_revision)fail(412,'PROCESSOR_CHANGED','OCR处理器配置改变，需重新提取与核验');if(input.confirm_extraction!==true)fail(422,'EXTRACTION_CONFIRMATION_REQUIRED','请明确确认已对照原件核验机器提取文字');await db.query("UPDATE file_versions SET source=jsonb_set(source,'{extraction,verification}','\"human_verified\"'::jsonb)||jsonb_build_object('extraction_reviewed_by',$3::text) WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,row.id,actor.id]);}
        const current = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, row.file_id])).rows[0];
        if (current.state !== 'active' || (row.source?.base_version_id && current.released_version_id !== row.source.base_version_id)) fail(409, 'BASE_VERSION_CONFLICT', '正式版本或文件状态已改变');
        const requestedOwner = row.requested_owner_id || current.owner_id;
        if (input.owner_id && input.owner_id !== requestedOwner) fail(412,'MAINTAINER_CHANGED','确认维护人与受审快照不一致');
        if (requestedOwner !== row.uploaded_by && (!input.confirm_owner || input.owner_id !== requestedOwner)) fail(422,'MAINTAINER_CONFIRMATION_REQUIRED','请明确确认候选维护人');
        await eligibleOwner(db,actor,requestedOwner,row.space_id);
        await db.query('UPDATE files SET released_version_id=$3,owner_id=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.file_id, id, requestedOwner]);
      }
      const nextState = ({ release: 'released', return: 'returned', reject: 'rejected', revoke: 'revoked' } as const)[input.decision];
      await db.query('UPDATE file_versions SET state=$3 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id, nextState]);
      if (input.decision === 'revoke') await db.query('UPDATE files SET released_version_id=NULL,revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND released_version_id=$3', [actor.tenant_id, row.file_id, id]);
      // A new source release requires derived entries to be reviewed; restoring a
      // source never silently republishes an entry invalidated by an old event.
      await db.query('UPDATE knowledge_entries SET state=\'needs_review\',updated_at=now() WHERE tenant_id=$1 AND state=\'released\' AND (source_version_ids&&$2::uuid[] OR source_version_ids&&ARRAY(SELECT id FROM file_versions WHERE tenant_id=$1 AND file_id=$3 AND id<>$4))', [actor.tenant_id, input.decision === 'release' ? [] : [id], row.file_id, id]);
      const decisionId = randomUUID();
      await db.query('INSERT INTO review_decisions(id,tenant_id,candidate_id,reviewer_id,decision,reason,snapshot_revision,snapshot)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [decisionId, actor.tenant_id, id, actor.id, input.decision, input.reason, row.snapshot_revision, JSON.stringify({ ...versionDTO(row), fingerprint, effects: [input.decision === 'release' ? 'file_available' : nextState] })]);
      await db.query("UPDATE tenants SET authz_epoch=authz_epoch+1,publication_epoch=publication_epoch+CASE WHEN $2='release' THEN 1 ELSE 0 END WHERE id=$1", [actor.tenant_id,input.decision]);
      await ctx.audit(db, actor, 'review.' + input.decision, id, { decision_id: decisionId, snapshot_revision: row.snapshot_revision, sha256: row.sha256, fingerprint, effects: ['file_' + nextState] }); return { id: decisionId, candidate_id: id, state: nextState, snapshot_revision: row.snapshot_revision, decision:input.decision, idempotency_key:key(request), reviewer_id:actor.id };
    });
  });

  async function preview(request: FastifyRequest, draft: boolean) {
    if (draft) { const actor = await ctx.authenticate(request); if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '待审预览只在Web受限区域开放'); }
    return run(request, async (db, actor) => {
      const versionId = ids(request, 'version');
      const row = draft ? await visible(() => assertVersion(db, actor, versionId, 'draft')) || await assertVersion(db, actor, versionId, 'review_content') : await assertVersion(db, actor, versionId, actor.kind === 'web' ? 'read' : 'ai');
      if(draft&&!['staged','queued_review','pending_review','returned'].includes(row.state))fail(404,'RESOURCE_UNAVAILABLE','该版本不属于待审预览范围');
      if(draft)for(const source of row.source?.source_version_ids||[])await assertVersion(db,actor,source,'read');
      const settings = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0]?.settings;
      if (settings?.require_scan === true && row.source?.scan_state !== 'passed') fail(409, 'MANDATORY_SCAN_REQUIRED', '当前企业强制扫描尚未通过');
      if (row.file_id !== ids(request) || row.security_state !== 'passed') fail(404, 'NOT_FOUND', '版本不存在或不可预览');
      if (!['complete', 'partial'].includes(row.processing_state)) fail(409, 'PREVIEW_UNAVAILABLE', '该格式尚无安全提取预览');
      const items = chunks(row).slice(0, 6), text = items.map(value => value.text).join('\n').slice(0, 12000);
      const ref = citation(ctx, 'file', row.file_id, row.id);
      await ctx.audit(db, actor, 'preview.start', row.id, { refs: [ref], channel: actor.kind, characters: text.length });
      await ctx.audit(db, actor, 'preview.end', row.id, { refs: [ref], characters: text.length, state: 'response_prepared', client_received: 'unknown' });
      return { version_id: row.id, ...(draft?{review_context:await reviewContext(db,row)}:{}), text, chunks: items, processing_state: row.processing_state, security_state: row.security_state, scan_state: row.source?.scan_state || 'not_scanned', truncated: chunks(row).length > items.length, citations: [ref] };
    });
  }
  app.get('/api/v1/files/:id/versions/:version/draft-preview', request => preview(request, true));
  app.get('/api/v1/files/:id/versions/:version/preview', request => preview(request, false));
  app.get('/api/v1/files', request => run(request, async (db, actor) => {
    const page = pageSchema.parse(request.query), query = request.query as Row; const space = query.space_id ? uuid.parse(query.space_id) : null;
    if (query.mine === 'true' && actor.kind !== 'web') fail(403, 'WEB_ONLY', '个人资料列表只在Web开放');
    const term = query.q == null ? null : '%' + z.string().max(1024).parse(query.q).replace(/[\\%_]/g, '\\$&') + '%';
    const rows = (await db.query('SELECT f.*,v.id version_id FROM files f LEFT JOIN file_versions v ON v.tenant_id=f.tenant_id AND v.id=f.released_version_id WHERE f.tenant_id=$1 AND f.state=\'active\' AND ($2::uuid IS NULL OR f.space_id=$2) AND (f.released_version_id IS NOT NULL OR f.owner_id=$3) AND ($6=false OR f.owner_id=$3) AND ($7::text IS NULL OR f.name ILIKE $7 ESCAPE \'\\\') ORDER BY f.created_at DESC,f.id LIMIT $4 OFFSET $5', [actor.tenant_id, space, actor.id, page.limit, page.offset, query.mine === 'true', term])).rows;
    const items = [];
    for (const row of rows) {
      const allowed = row.version_id ? await visible(() => assertVersion(db, actor, row.version_id, actor.kind === 'web' ? 'read' : 'ai')) : actor.kind === 'web' && row.owner_id === actor.id ? await visible(() => assertSpace(db, actor, row.space_id, 'write')) : null;
      if (allowed) items.push({ id: row.id, name: row.name, space_id: row.space_id, owner_id: row.owner_id, released_version_id: row.released_version_id, revision: row.revision, state: row.state, created_at: row.created_at });
    }
    await ctx.audit(db, actor, 'files.list', undefined, { resource_ids: items.map(row => row.id) }); return { items, next_offset: rows.length === page.limit ? page.offset + page.limit : null };
  }));
  app.get('/api/v1/files/:id', request => run(request, async (db, actor) => {
    const row = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 AND state=\'active\'', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '文件不存在或无权访问');
    if (row.released_version_id) await assertVersion(db, actor, row.released_version_id, actor.kind === 'web' ? 'read' : 'ai');
    else if (actor.kind === 'web' && row.owner_id === actor.id) await assertSpace(db, actor, row.space_id, 'write'); else fail(404, 'NOT_FOUND', '文件不存在或无权访问');
    return { id: row.id, name: row.name, space_id: row.space_id,directory_id:row.directory_id,...(actor.kind==='web'&&actor.roles.some(r=>['tenant_admin','space_manager'].includes(r))?{policy:row.policy}:{}), owner_id: row.owner_id, released_version_id: row.released_version_id, revision: row.revision, state: row.state };
  }));
  app.get('/api/v1/files/:id/versions', request => run(request, async (db, actor) => {
    const page = pageSchema.parse(request.query), result = (await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND file_id=$2 ORDER BY created_at DESC,id LIMIT $3 OFFSET $4', [actor.tenant_id, ids(request), page.limit, page.offset])).rows, items = [];
    for (const row of result) {
      const allowed = row.state === 'released' ? await visible(() => assertVersion(db, actor, row.id, actor.kind === 'web' ? 'read' : 'ai')) : actor.kind === 'web' ? await visible(() => assertVersion(db, actor, row.id, 'draft')) : null;
      if(allowed)items.push({...versionDTO(row),preview_available:row.security_state==='passed'&&['complete','partial'].includes(row.processing_state)});
      else if(actor.kind==='web'&&row.uploaded_by===actor.id&&!row.source?.external&&await visible(()=>assertSpace(db,actor,row.space_id,'write'))){
        items.push({id:row.id,version_id:row.id,file_id:row.file_id,state:row.state,security_state:row.security_state,processing_state:row.processing_state,storage_state:row.storage_state,created_at:row.created_at,preview_available:false,visibility:'own_submission_status_only'});
      }
    }
    return { items, next_offset: result.length === page.limit ? page.offset + page.limit : null };
  }));

  async function assertKnowledge(db: Queryable, actor: Actor, resource: string, version?: number | string, review = false, reviewContent = true, forceAi = false) {
    const canonicalId = uuid.parse(resource);
    const target = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [requireTenant(actor), canonicalId])).rows[0];
    if (!target) fail(404, 'NOT_FOUND', '条目不存在或无权访问');
    const root = target.parent_id || target.id;
    let row: Row;
    if (typeof version === 'string') row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 AND (id=$3 OR parent_id=$3)', [actor.tenant_id, uuid.parse(version), root])).rows[0];
    else if (version != null) row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND (id=$2 OR parent_id=$2) AND revision=$3', [actor.tenant_id, root, z.number().int().positive().parse(version)])).rows[0];
    else row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND (id=$2 OR parent_id=$2) AND state=\'released\' ORDER BY revision DESC LIMIT 1', [actor.tenant_id, root])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '条目不存在或无权访问');
    const action = review ? 'review' : forceAi || actor.kind !== 'web' ? 'ai' : 'read';
    const governingSpace = await assertSpace(db, actor, row.space_id, action === 'ai' ? 'read' : action);
    if(!await checkTagAccess(db,actor,row.tag_ids||[])||!await checkPolicyConditions(db,actor,governingSpace.policy||{},row.tag_ids||[]))fail(404,'NOT_FOUND','条目不存在或无权访问');if(Object.keys(row.policy||{}).length&&!policyAllows(row.policy,actor,action==='ai'?'read':action,await checkPolicyConditions(db,actor,row.policy,row.tag_ids||[])).allowed)fail(404,'NOT_FOUND','条目不存在或无权访问');
    if(action==='ai'){await assertApprovedChannel(db,actor);const {hardPolicyConstraints}=await import('./authz.js');await hardPolicyConstraints(db,actor,{policy:governingSpace.policy,tag_ids:row.tag_ids},'ai');if(Object.keys(row.policy||{}).length)await hardPolicyConstraints(db,actor,{policy:row.policy,tag_ids:row.tag_ids},'ai');}
    if (action === 'ai') { const tenant = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0]; if (tenant?.settings?.ai_enabled !== true || governingSpace.policy?.ai_allowed !== true) fail(403, 'AI_EGRESS_DENIED', '知识未获准通过外部AI渠道输出'); }
    if (!review && row.state !== 'released') fail(404, 'NOT_FOUND', '条目不存在或无权访问');
    if (review) requireRole(actor, actions.review);
    const decisionEvidence={resource_id:row.parent_id||row.id,version_id:row.id,knowledge_revision:row.revision,space_id:row.space_id,space_revision:governingSpace.revision,action,decision:'allowed' as const};
    if(row.declassification_id&&!review){const result=await assertDeclassifiedKnowledge(db,actor,row,action);noteAuthorizationEvidence(decisionEvidence);return result;}
    for (const source of review && !reviewContent ? [] : row.source_version_ids) {
      if(action==='ai')await assertVersion(db,actor,source,'read');
      const sourceRow = await assertVersion(db, actor, source, review ? 'read' : action);
      if (sourceRow.locator && ctx.storage?.isAvailable && !await ctx.storage.isAvailable(actor, sourceRow.locator)) fail(404, 'NOT_FOUND', '来源当前不可用');
      // References remain exact; a newer source triggers a separate review.
      if (!review && sourceRow.released_version_id && sourceRow.released_version_id !== source) fail(409, 'SOURCE_REVIEW_REQUIRED', '来源已更新，条目需复核');
    }
    noteAuthorizationEvidence(decisionEvidence);
    return row;
  }
  function locatorCovered(wanted: Locator, extracted: ExtractedChunk[]) {
    if (wanted.type === 'line' || wanted.type === 'paragraph') {
      const intervals = extracted.map(c=>c.locator).filter((loc): loc is Extract<Locator,{type:'line'|'paragraph'}>=>loc.type===wanted.type).sort((a,b)=>a.start-b.start);
      let next = wanted.start;
      for (const loc of intervals) { if (loc.end < next) continue; if (loc.start > next) return false; next = Math.max(next,loc.end+1); if(next>wanted.end)return true; }
      return false;
    }
    return extracted.some(c=>canonical(c.locator)===canonical(wanted));
  }
  async function validateSourceRefs(db: Queryable, actor: Actor, refs: Row[] = []) {
    for (const ref of refs) { const source = await assertVersion(db,actor,ref.version_id,actor.kind==='web'?'read':'ai');
      if (!locatorCovered(ref.locator,chunks(source))) fail(422,'LOCATOR_OUT_OF_BOUNDS','来源定位不属于该准确版本的提取范围');
    }
  }
  async function saveSourceRefs(db: Queryable, actor: Actor, knowledgeId: string, refs: Row[] = []) {
    for (const [ordinal,ref] of refs.entries()) await db.query('INSERT INTO source_edges(tenant_id,knowledge_version_id,ordinal,source_version_id,locator,verification)VALUES($1,$2,$3,$4,$5,$6)',[actor.tenant_id,knowledgeId,ordinal,ref.version_id,JSON.stringify(ref.locator),ref.verification]);
  }
  async function visibleSourceRefs(db: Queryable, actor: Actor, row: Row) {
    // Declassification deliberately replaces/clears its source ids. Never query
    // the stored edges again after that boundary or recover hidden provenance.
    const permitted = new Set(row.source_version_ids || []), output: Row[] = [];
    for(const ref of row.source_refs||[]) { if(!permitted.has(ref.version_id))continue;
      if(await visible(()=>assertVersion(db,actor,ref.version_id,actor.kind==='web'?'read':'ai')))output.push(ref);
    }
    return output;
  }
  async function knowledgeFingerprint(db: Queryable, row: Row) {
    const policy = (await db.query('SELECT s.revision,s.policy,(t.authz_epoch-t.publication_epoch)::int authz_epoch FROM spaces s JOIN tenants t ON t.id=s.tenant_id WHERE s.tenant_id=$1 AND s.id=$2', [row.tenant_id, row.space_id])).rows[0];
    const sources = (await db.query('SELECT id,sha256,snapshot_revision,state FROM file_versions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id', [row.tenant_id, row.source_version_ids])).rows;
    return hash(canonical({ title: row.title, body: row.body, space_id: row.space_id, source_version_ids: row.source_version_ids,source_refs:row.source_refs||[],entry_policy:row.policy,tag_ids:row.tag_ids,policy, sources }));
  }
  async function getKnowledge(actor: Actor, id: string, version?: number) {
    return ctx.tx(actor, async db => {
      const row = await assertKnowledge(db, actor, id, version), ref = citation(ctx, 'knowledge', row.parent_id || row.id, row.id);
      const sections = knowledgeSections(row.body);
      await ctx.audit(db, actor, 'knowledge.read.start', row.id, { refs: [ref], sections: sections.map(section => section.id), channel: actor.kind });
      return { ...knowledgeDTO(row), source_refs:await visibleSourceRefs(db,actor,row), sections, citations: [ref], validity: 'current', next_cursor: null, truncated: false };
    });
  }
  app.post('/api/v1/knowledge-entries', async request => {
    const input = knowledgeSchema.parse(request.body);
    return mutation(request, 'content.knowledge.create', input, async (db, actor) => {
      await assertSpace(db, actor, input.space_id, 'write');
      if(input.policy||input.tag_ids?.length)requireRole(actor,actions.security);
      for (const source of input.source_version_ids) await assertVersion(db, actor, source, actor.kind === 'web' ? 'read' : 'ai');
      await validateSourceRefs(db,actor,input.source_refs);
       const id = randomUUID(), row = (await db.query('INSERT INTO knowledge_entries(id,tenant_id,space_id,title,body,owner_id,source_version_ids,policy,tag_ids,source_refs)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)RETURNING *', [id, actor.tenant_id, input.space_id, input.title, input.body, actor.id, input.source_version_ids,input.policy||{},input.tag_ids||[],JSON.stringify(input.source_refs||[])])).rows[0];
       await saveSourceRefs(db,actor,id,input.source_refs);
      await ctx.audit(db, actor, 'knowledge.draft.create', id, { revision: 1, source_version_ids: input.source_version_ids }); return knowledgeDTO(row);
    });
  });
  app.put('/api/v1/knowledge-entries/:id', async request => {
    const input = knowledgeSchema.parse(request.body), id = ids(request);
    return mutation(request, 'content.knowledge.revise:' + id, input, async (db, actor) => {
      const previous = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id])).rows[0];
      if (!previous) fail(404, 'NOT_FOUND', '条目不存在或无权访问');
      if (previous.owner_id !== actor.id) requireRole(actor, actions.review);
      await assertSpace(db, actor, previous.space_id, 'write'); await assertSpace(db, actor, input.space_id, 'write'); ifMatch(request, previous.revision);
      if(input.policy||input.tag_ids!==undefined)requireRole(actor,actions.security);
      if(previous.declassification_id)fail(409,'DECLASSIFICATION_REAPPROVAL_REQUIRED','独立发布件修改必须重新提交脱敏审批');
      if (input.space_id !== previous.space_id) fail(409, 'KNOWLEDGE_TARGET_CHANGE_UNSUPPORTED', '移动条目需要独立的受众变更审批');
      for (const source of input.source_version_ids) await assertVersion(db, actor, source, actor.kind === 'web' ? 'read' : 'ai');
      await validateSourceRefs(db,actor,input.source_refs);
      const root = previous.parent_id || previous.id;
      await db.query('SELECT id FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, root]);
      const latest = (await db.query('SELECT max(revision)::int revision FROM knowledge_entries WHERE tenant_id=$1 AND (id=$2 OR parent_id=$2)', [actor.tenant_id, root])).rows[0].revision;
      if (previous.revision !== latest) fail(409, 'BASE_VERSION_CONFLICT', '知识条目已有更新修订');
      const revisionId = randomUUID(), row = (await db.query('INSERT INTO knowledge_entries(id,tenant_id,parent_id,space_id,title,body,owner_id,source_version_ids,revision,policy,tag_ids,source_refs)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)RETURNING *', [revisionId, actor.tenant_id, root, input.space_id, input.title, input.body, previous.owner_id, input.source_version_ids, latest + 1,input.policy===undefined?previous.policy:input.policy,input.tag_ids===undefined?previous.tag_ids:input.tag_ids,JSON.stringify(input.source_refs||[])])).rows[0];
      await saveSourceRefs(db,actor,revisionId,input.source_refs);
      await ctx.audit(db, actor, 'knowledge.draft.revise', revisionId, { root_id: root, previous_version_id: previous.id, revision: row.revision }); return knowledgeDTO(row);
    });
  });
  app.post('/api/v1/knowledge-entries/:id/submissions', async request => {
    const input = revisionSchema.parse(request.body), id = ids(request);
    return mutation(request, 'content.knowledge.submit:' + id, input, async (db, actor) => {
      const row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id])).rows[0];
      if (!row || row.owner_id !== actor.id) fail(404, 'NOT_FOUND', '条目不存在或不由本人维护');
      await assertSpace(db, actor, row.space_id, 'write'); ifMatch(request, row.revision);
      if (row.revision !== input.snapshot_revision || !['draft', 'returned', 'needs_review'].includes(row.state)) fail(409, 'KNOWLEDGE_STATE_CONFLICT', '条目快照或提交状态已改变');
      for (const source of row.source_version_ids) await assertVersion(db, actor, source, 'read');
      await db.query('UPDATE knowledge_entries SET state=\'queued_review\',updated_at=now() WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id]);
      await ctx.audit(db, actor, 'knowledge.submit', id, { revision: row.revision, body_sha256: hash(row.body), source_version_ids: row.source_version_ids, fingerprint: await knowledgeFingerprint(db, row) }); return { ...knowledgeDTO(row), state: 'queued_review' };
    });
  });
  app.post('/api/v1/knowledge-entries/:id/decisions', async request => {
    const input = reviewSchema.parse(request.body), id = ids(request);
    return mutation(request, 'content.knowledge.review:' + id, input, async (db, actor) => {
      requireRole(actor, actions.review); const row = await assertKnowledge(db, actor, id, id, true, input.decision==='release');
      await db.query('SELECT id FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id]);
      if (row.revision !== input.snapshot_revision) fail(412, 'SNAPSHOT_CHANGED', '知识修订已改变');
      if (input.decision === 'release') {
        await db.query('SELECT id FROM tenants WHERE id=$1 FOR UPDATE', [actor.tenant_id]);
        const submitted = (await db.query('SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action=\'knowledge.submit\' ORDER BY occurred_at DESC LIMIT 1', [actor.tenant_id, id])).rows[0];
        if (!submitted || submitted.detail?.fingerprint !== await knowledgeFingerprint(db, row)) fail(412, 'SNAPSHOT_CHANGED', '知识来源或受众策略已改变，请重新提交审核');
      }
      if (request.headers['if-match']) ifMatch(request, row.revision);
      if ((input.decision === 'revoke' && row.state !== 'released') || (input.decision !== 'revoke' && row.state !== 'queued_review')) fail(409, 'KNOWLEDGE_STATE_CONFLICT', '当前修订不接受此审核动作');
      const state = ({ release: 'released', return: 'returned', reject: 'rejected', revoke: 'withdrawn' } as const)[input.decision];
      if (input.decision === 'release') await db.query('UPDATE knowledge_entries SET state=\'superseded\',updated_at=now() WHERE tenant_id=$1 AND (id=$2 OR parent_id=$2) AND id<>$3 AND state=\'released\'', [actor.tenant_id, row.parent_id || id, id]);
      await db.query('UPDATE knowledge_entries SET state=$3,reviewer_id=$4,updated_at=now() WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id, state, actor.id]);
      await db.query("UPDATE tenants SET authz_epoch=authz_epoch+1,publication_epoch=publication_epoch+CASE WHEN $2='release' THEN 1 ELSE 0 END WHERE id=$1", [actor.tenant_id,input.decision]);
      await ctx.audit(db, actor, 'knowledge.' + input.decision, id, { revision: row.revision, reason: input.reason, body_sha256: hash(row.body), source_version_ids: row.source_version_ids, effects: ['knowledge_' + state] }); return { ...knowledgeDTO(row), state, decision:input.decision,idempotency_key:key(request),reviewer_id:actor.id };
    });
  });
  app.post('/api/v1/knowledge-entries/:id/withdraw', request => mutation(request, 'content.knowledge.withdraw:' + ids(request), {}, async (db, actor) => {
    const row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '条目不存在或无权访问');
    if (row.owner_id !== actor.id) requireRole(actor, actions.review); await assertSpace(db, actor, row.space_id, 'write');
    await db.query('UPDATE knowledge_entries SET state=\'withdrawn\',updated_at=now() WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id]); await ctx.audit(db, actor, 'knowledge.withdraw', row.id, { revision: row.revision }); return { ...knowledgeDTO(row), state: 'withdrawn' };
  }));
  app.get('/api/v1/knowledge-entries', request => run(request, async (db, actor) => {
    const page = pageSchema.parse(request.query), own = (request.query as Row).mine === 'true';
    if (own && actor.kind !== 'web') fail(403, 'WEB_ONLY', '个人草稿只在Web开放');
    const candidates = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND ((state=\'released\' AND $2=false) OR (owner_id=$3 AND $2=true)) ORDER BY updated_at DESC,id LIMIT $4 OFFSET $5', [actor.tenant_id, own, actor.id, page.limit, page.offset])).rows, items = [];
    for (const row of candidates) {
      const allowed = own ? await visible(() => assertSpace(db, actor, row.space_id, 'write')) : await visible(() => assertKnowledge(db, actor, row.id, row.id));
      if (allowed) items.push(knowledgeDTO(row));
    }
    return { items, next_offset: candidates.length === page.limit ? page.offset + page.limit : null };
  }));
  app.get('/api/v1/knowledge-entries/:id', async request => {
    const actor = await ctx.authenticate(request), query = request.query as Row, id = ids(request);
    if (query.review === 'true') {
      if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '审核预览只在Web开放');
      return json(request, await ctx.tx(actor, async db => {
        const row = await assertKnowledge(db, actor, id, id, true);
        await ctx.audit(db, actor, 'knowledge.review.preview.start', row.id, { revision: row.revision, characters: Math.min(12000, row.body.length) });
        return { ...knowledgeDTO(row), review_context:await reviewContext(db,row,true), source_refs:await visibleSourceRefs(db,actor,row), body: row.body.slice(0, 12000), truncated: row.body.length > 12000 };
      }));
    }
    if (query.draft === 'true') {
      if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '个人草稿只在Web开放');
      return json(request, await ctx.tx(actor, async db => {
        const row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id])).rows[0];
        if (!row || row.owner_id !== actor.id) fail(404, 'NOT_FOUND', '条目不存在或无权访问');
        await assertSpace(db, actor, row.space_id, 'write'); for (const source of row.source_version_ids) await assertVersion(db, actor, source, 'read');
        await ctx.audit(db, actor, 'knowledge.draft.preview', row.id, { revision: row.revision }); return { ...knowledgeDTO(row), review_context:await reviewContext(db,row,true), source_refs:await visibleSourceRefs(db,actor,row), body: row.body.slice(0, 12000), truncated: row.body.length > 12000 };
      }));
    }
    return json(request, await getKnowledge(actor, id, query.version ? z.coerce.number().int().positive().parse(query.version) : undefined));
  });
  async function excerpt(actor: Actor, raw: unknown) {
    const input = excerptSchema.parse(raw);
    return ctx.tx(actor, async db => {
      const binding=actor.kind==='bearer'?(await db.query('SELECT id,client_id,resource FROM grant_bindings WHERE id=$1 AND subject_id=$2 AND tenant_id=$3 AND revoked_at IS NULL',[actor.session_id,actor.id,actor.tenant_id])).rows[0]:null;
      if(actor.kind==='bearer'&&!binding)fail(401,'SESSION_EXPIRED','当前程序授权已失效');
      const identity={...input,cursor:undefined,...(binding?{grant:binding}:{})};
      const row = await assertVersion(db, actor, input.version_id, actor.kind === 'web' ? 'read' : 'ai');
      if (row.file_id !== input.file_id) fail(404, 'NOT_FOUND', '文件版本不存在或无权访问');
      if (row.locator && ctx.storage?.isAvailable && !await ctx.storage.isAvailable(actor, row.locator)) fail(404, 'NOT_FOUND', '来源当前不可用');
      const all = chunks(row); let selected = all;
      if (input.chunk_ids) { selected = all.filter(chunk => input.chunk_ids!.includes(chunk.id)); if (selected.length !== new Set(input.chunk_ids).size) fail(422, 'INVALID_CHUNKS', '片段标识不属于该准确版本'); }
      if (input.locator) selected = selected.filter(chunk => {
        const loc = input.locator!, actual = chunk.locator; if (actual.type !== loc.type) return false;
        if (loc.type === 'line' && actual.type === 'line' || loc.type === 'paragraph' && actual.type === 'paragraph') return actual.start >= loc.start && actual.end <= loc.end;
        return canonical(actual) === canonical(loc);
      });
      if (input.locator && !selected.length) fail(422, 'LOCATOR_OUT_OF_BOUNDS', '定位不属于该准确版本');
      // Cursor is an exact text offset over the selected immutable chunks. A
      // truncated single chunk resumes within it rather than dropping its tail.
      const at = cursorOffset(ctx, actor, 'excerpt', identity, input.cursor), total = selected.reduce((sum, chunk) => sum + chunk.text.length, 0), out = [];
      if (at > total) fail(422, 'INVALID_CURSOR', '续读位置超出版本范围');
      let consumed = 0, count = 0;
      for (const chunk of selected) {
        const end = consumed + chunk.text.length; if (end <= at) { consumed = end; continue; }
        if (out.length >= 6 || count >= input.max_chars) break;
        const low = Math.max(0, at - consumed), take = Math.min(chunk.text.length - low, input.max_chars - count);
        out.push({ ...chunk, text: chunk.text.slice(low, low + take), text_range: { start: low, end: low + take }, citation: citation(ctx, 'file', row.file_id, row.id, chunk) }); count += take; consumed = end;
      }
      const refs = out.map(chunk => chunk.citation), next = at + count;
      await ctx.audit(db, actor, 'excerpt.start', row.id, { refs, characters: count, channel: actor.kind });
      await ctx.audit(db, actor, 'excerpt.end', row.id, { refs, characters: count, state: 'response_prepared', client_received: 'unknown' });
      return { file_id: row.file_id, version_id: row.id, chunks: out, citations: refs, processing_state: row.processing_state, next_cursor: next < total ? cursor(ctx, actor, 'excerpt', identity, next) : null, truncated: next < total };
    });
  }
  app.get('/api/v1/files/:id/versions/:version/excerpt', async request => { const actor = await ctx.authenticate(request); return json(request, await excerpt(actor, { ...(request.query as Row), file_id: ids(request), version_id: ids(request, 'version') })); });
  async function search(actor: Actor, raw: unknown) {
    const parsed = searchSchema.parse(raw); if (parsed.mode !== 'keyword') { const processing=(ctx as Context&{processing?:import('./processing-services.js').ProcessingService}).processing; if(!processing)fail(409,'FEATURE_NOT_ENABLED','语义检索尚未启用'); return processing.search(actor,parsed); }
    const searchIdentity={...parsed,offset:0,cursor:undefined};const input={...parsed,offset:parsed.cursor?cursorOffset(ctx,actor,'search',searchIdentity,parsed.cursor):parsed.offset};
    return ctx.tx(actor, async db => {
      if(actor.kind==='bearer')await assertApprovedChannel(db,actor);
      if (input.space_id) await assertSpace(db, actor, input.space_id, 'read');
      const like = '%' + input.query.replace(/[\\%_]/g, '\\$&') + '%';
      const result = await db.query('SELECT * FROM (SELECT v.id,\'file\' resource_type,v.created_at sort_at FROM file_versions v JOIN files f ON f.tenant_id=v.tenant_id AND f.id=v.file_id AND f.released_version_id=v.id WHERE v.tenant_id=$1 AND v.state=\'released\' AND f.state=\'active\' AND ($2::uuid IS NULL OR v.space_id=$2) AND ($3::uuid[] IS NULL OR v.tag_ids @> $3::uuid[]) AND ($7::uuid IS NULL OR f.owner_id=$7) AND ($8::text IS NULL OR v.mime=$8) AND (v.file_name ILIKE $4 ESCAPE \'\\\' OR v.text_content ILIKE $4 ESCAPE \'\\\' OR similarity(v.text_content,$5)>0.18) UNION ALL SELECT k.id,\'knowledge_entry\' resource_type,k.updated_at sort_at FROM knowledge_entries k WHERE k.tenant_id=$1 AND k.state=\'released\' AND ($2::uuid IS NULL OR k.space_id=$2) AND ($3::uuid[] IS NULL OR k.tag_ids @> $3::uuid[]) AND ($7::uuid IS NULL OR k.owner_id=$7) AND $8::text IS NULL AND (k.title ILIKE $4 ESCAPE \'\\\' OR k.body ILIKE $4 ESCAPE \'\\\')) candidates ORDER BY sort_at DESC,id,resource_type LIMIT 500 OFFSET $6', [actor.tenant_id, input.space_id || null, input.tag_ids || null, like, input.query, input.offset,input.owner_id||null,input.mime||null]);
      const items: Row[] = []; let inspected = 0;
      for (const candidate of result.rows) {
        inspected++;
        if (candidate.resource_type === 'file') {
          const row = await visible(() => assertVersion(db, actor, candidate.id, actor.kind === 'web' ? 'read' : 'ai')); if (!row) continue;
          if (row.locator && ctx.storage?.isAvailable && !await ctx.storage.isAvailable(actor, row.locator)) continue;
          const extracted = chunks(row), match = extracted.find(chunk => chunk.text.toLocaleLowerCase().includes(input.query.toLocaleLowerCase())) || extracted[0];
          items.push({ resource_type: 'file', id: row.file_id, file_id: row.file_id, version_id: row.id, title: row.file_name, snippet: match?.text.slice(0, 240) || '', citation: citation(ctx, 'file', row.file_id, row.id, match) });
        } else {
          const row = await visible(() => assertKnowledge(db, actor, candidate.id, candidate.id)); if (!row) continue;
          const sections=knowledgeSections(row.body),match=sections.find(section=>section.text.toLocaleLowerCase().includes(input.query.toLocaleLowerCase()))||sections[0];
          items.push({ resource_type: 'knowledge_entry', id: row.parent_id || row.id, entry_id: row.parent_id || row.id, version_id: row.id, title: row.title, snippet: match?.text.slice(0,240)||'', citation: citation(ctx, 'knowledge', row.parent_id || row.id, row.id,match) });
        }
        if (items.length >= input.limit) break;
      }
      await ctx.audit(db, actor, 'search.start', undefined, { query_sha256: hash(input.query), refs: items.map(item => item.citation), returned_count: items.length, retrieval_mode: 'keyword' });
      const next = result.rows.length === 500 || inspected < result.rows.length ? input.offset + inspected : null;
      return { items, retrieval_mode: 'keyword', next_cursor: next === null ? null : cursor(ctx, actor, 'search', searchIdentity, next), next_offset: next, truncated: next !== null };
    });
  }
  app.post('/api/v1/search', async request => { const actor = await ctx.authenticate(request); return json(request, await search(actor, request.body)); });
  async function revalidateDisclosure(actor: Actor, refs: Row[]) {
    return ctx.tx(actor, async db => {
      requireTenant(actor);
      for (const ref of refs) {
        if (ref.resource_type === 'file') { const row = await assertVersion(db, actor, uuid.parse(ref.version_id), actor.kind === 'web' ? 'read' : 'ai'); if (row.file_id !== ref.resource_id) fail(404, 'NOT_FOUND', '引用当前不可用'); }
        else if (ref.resource_type === 'knowledge_entry' || ref.resource_type === 'knowledge') await assertKnowledge(db, actor, uuid.parse(ref.resource_id), uuid.parse(ref.version_id));
        else fail(422, 'INVALID_CITATION', '不支持的引用类型');
      }
      return true;
    });
  }
  app.post('/api/v1/citations/resolve', async request => {
    const input = z.object({ uri: z.string().url().max(4096), include_excerpt: z.boolean().optional() }).strict().parse(request.body), actor = await ctx.authenticate(request);
    const target=citationTarget(input.uri,ctx.config.publicUrl);
    const ref=await ctx.tx(actor,async db=>{
      let parts:Array<{id:string;text:string;locator:Locator}>;
      if(target.kind==='file'){const row=await assertVersion(db,actor,target.version,actor.kind==='web'?'read':'ai');if(row.file_id!==target.resource)fail(404,'NOT_FOUND','引用当前不可用');if(row.locator&&ctx.storage?.isAvailable&&!await ctx.storage.isAvailable(actor,row.locator))fail(404,'NOT_FOUND','来源当前不可用');parts=chunks(row);}
      else{const row=await assertKnowledge(db,actor,target.resource,target.version);parts=knowledgeSections(row.body);}
      const part=target.fragment?parts.find(value=>value.id===target.fragment):undefined;
      if(target.fragment&&!part)fail(422,'INVALID_CITATION','引用定位不属于该准确版本');
      const exact=citation(ctx,target.kind,target.resource,target.version,part);
      await ctx.audit(db,actor,'citation.resolve',target.resource,{refs:[exact]});
      if(input.include_excerpt){if(!part)fail(422,'INVALID_CITATION','请提供该准确版本中的片段定位');const text=part.text.slice(0,2000);await ctx.audit(db,actor,'citation.excerpt.start',target.resource,{refs:[exact],characters:text.length,channel:actor.kind});return{citation:exact,valid:true,excerpt:{text,locator:part.locator,truncated:text.length<part.text.length,characters:text.length}};}
      return{citation:exact,valid:true};
    });
    return json(request,ref);
  });

  const accessDTO = (row: Row) => ({ id: row.id, version_id: row.version_id, actor_id: row.actor_id, actions: row.actions, channel: row.channel, state: row.state, revision: row.revision, snapshot_revision:row.revision, assigned_reviewer_id:row.assigned_reviewer_id||null, requested_until: row.requested_until, created_at: row.created_at, decision_reason: row.decision_reason || null });
  async function requestAccess(actor: Actor, raw: unknown, idempotencyKey: string) {
    const input = accessRequestSchema.parse(raw);
    if ('invitation_id' in input) { if(!ctx.contentExtra?.requestAccessFromInvitation)fail(503,'CONTENT_EXTRA_UNAVAILABLE','邀请取用服务暂不可用'); return ctx.contentExtra.requestAccessFromInvitation(actor, input, idempotencyKey); }
    return ctx.tx(actor, async db => { await assertVersion(db, actor, input.version_id, 'request_access'); return idempotent(db, actor, 'content.access.request', idempotencyKey, input, async () => {
      // Only already-discoverable released resources can be requested. Guessing
      // a UUID does not reveal a hidden title or confirm resource existence.
      await assertVersion(db, actor, input.version_id, 'request_access');
      const requested = input.requested_until ? new Date(input.requested_until) : new Date(Date.now() + 24 * 3600_000);
      if (requested.getTime() <= Date.now() || requested.getTime() > Date.now() + 7 * 86400_000) fail(422, 'INVALID_ACCESS_EXPIRY', '申请期限必须在未来7天以内');
      const requestedActions=[...new Set(input.actions)].sort(),structure=await buildAccessApprovalSnapshot(db,actor,input.version_id);
      const approval={...structure,binding:{tenant_id:actor.tenant_id,actor_id:actor.id,version_id:input.version_id,actions:requestedActions,channel:input.channel,requested_until:requested.toISOString()}};
      const id = randomUUID(), result = (await db.query('INSERT INTO access_requests(id,tenant_id,actor_id,version_id,actions,channel,reason,requested_until,approval_snapshot)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)RETURNING *', [id, actor.tenant_id, actor.id, input.version_id, requestedActions, input.channel, input.reason, requested,approval])).rows[0];
      await ctx.audit(db, actor, 'access.request', id, { version_id: input.version_id, actions: input.actions, channel: input.channel, requested_until: requested.toISOString() }); return accessDTO(result);
    }); });
  }
  app.post('/api/v1/access-requests', async request => { const actor = await ctx.authenticate(request); return json(request, await requestAccess(actor, request.body, key(request) as string)); });
  app.get('/api/v1/access-requests', request => run(request, async (db, actor) => {
    const page = pageSchema.parse(request.query), all = (request.query as Row).review === 'true'; if (all) requireRole(actor, actions.review);
    const rows = (await db.query('SELECT * FROM access_requests WHERE tenant_id=$1 AND ($2=true OR actor_id=$3) ORDER BY created_at DESC,id LIMIT $4 OFFSET $5', [actor.tenant_id, all, actor.id, page.limit, page.offset])).rows, items = [];
    for (const row of rows) if (!all || await visible(() => assertVersion(db, actor, row.version_id, 'review'))) items.push(accessDTO(row));
    return { items, next_offset: rows.length === page.limit ? page.offset + page.limit : null };
  }));
  function assignedReviewer(actor: Actor, row: Row) {
    if(row.assigned_reviewer_id&&row.assigned_reviewer_id!==actor.id&&!actor.roles.includes('tenant_admin'))fail(403,'REVIEW_ASSIGNMENT_REQUIRED','该申请已有明确审核责任人');
  }
  async function assertAccessApprovalCurrent(db: Queryable, actor: Actor, row: Row) {
    const snapshot=row.approval_snapshot;
    if(!snapshot?.binding)fail(412,'SNAPSHOT_CHANGED','取用申请缺少有效批准快照，请重新申请');
    const binding={tenant_id:actor.tenant_id,actor_id:row.actor_id,version_id:row.version_id,actions:[...row.actions].sort(),channel:row.channel,requested_until:row.requested_until?new Date(row.requested_until).toISOString():null};
    const {binding:_binding,...structure}=snapshot;
    if(row.channel!=='web'||canonical(snapshot.binding)!==canonical(binding)||canonical(structure)!==canonical(await buildAccessApprovalSnapshot(db,actor,row.version_id)))fail(412,'SNAPSHOT_CHANGED','资料版本、渠道、动作或当前安全策略已改变，请重新申请');
    if(date(row.requested_until)<=Date.now())fail(412,'SNAPSHOT_CHANGED','申请有效期已经结束');
    const member=(await db.query("SELECT a.id,a.name,a.email,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$1 WHERE a.id=$2 AND NOT a.disabled AND m.state='active'",[actor.tenant_id,row.actor_id])).rows[0];
    if(!member)fail(403,'ACCESS_REVOKED','申请人当前非活跃成员');
    // Approval is an additional gate, never a parent/file/source ACL grant.
    const subject:Actor={...actor,id:member.id,name:member.name,email:member.email,roles:member.roles,group_ids:[],kind:'web'};
    await assertJobVersion(db,subject,row.version_id,'request_access');
  }
  const accessDecisionSchema = z.object({ decision: z.enum(['approve', 'reject']), reason: z.string().min(1).max(2000), snapshot_revision: z.number().int().positive(), expires_at: z.string().datetime().optional() }).strict();
  app.post('/api/v1/access-requests/:id/decisions', async request => {
    const input = accessDecisionSchema.parse(request.body), id = ids(request);
    return mutation(request, 'content.access.decision:' + id, input, async (db, actor) => {
      requireRole(actor, actions.review);
      const row = (await db.query('SELECT * FROM access_requests WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id])).rows[0];
      if (!row) fail(404, 'NOT_FOUND', '申请不存在或无权访问'); await assertVersion(db, actor, row.version_id, 'review');
      assignedReviewer(actor,row);
      if (actor.id === row.actor_id) fail(403, 'SELF_APPROVAL_DENIED', '敏感取用不能由申请人自批');
      if (row.state !== 'pending_review' || row.revision !== input.snapshot_revision) fail(412, 'SNAPSHOT_CHANGED', '申请已经处理或快照改变');
      if (request.headers['if-match']) ifMatch(request, row.revision);
      let grantId: string | null = null;
      if (input.decision === 'approve') {
        await assertAccessApprovalCurrent(db,actor,row);
        const version = await assertVersion(db, actor, row.version_id, 'review');
        if (version.state !== 'released' || version.security_state !== 'passed') fail(409, 'RESOURCE_NOT_RELEASED', '只能批准当前可用正式版本');
        const until = input.expires_at ? new Date(input.expires_at) : new Date(Math.min(date(row.requested_until), Date.now() + 24 * 3600_000));
        if (until.getTime() <= Date.now() || until.getTime() > date(row.requested_until) || until.getTime() > Date.now() + 7 * 86400_000) fail(422, 'INVALID_ACCESS_EXPIRY', '授权期限不能超过申请期限及7天');
        grantId = randomUUID(); await db.query('INSERT INTO access_grants(id,tenant_id,request_id,actor_id,version_id,actions,expires_at)VALUES($1,$2,$3,$4,$5,$6,$7)', [grantId, actor.tenant_id, id, row.actor_id, row.version_id, row.actions, until]);
      }
      const state = input.decision === 'approve' ? 'approved' : 'rejected';
      await db.query('UPDATE access_requests SET state=$3,decision_reason=$4,reviewer_id=$5,revision=revision+1 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id, state, input.reason, actor.id]);
      await ctx.audit(db, actor, 'access.' + input.decision, id, { version_id: row.version_id, grant_id: grantId, recipient_id: row.actor_id, actions: row.actions, channel: row.channel, reason: input.reason }); return { ...accessDTO(row), state, revision: row.revision + 1, grant_id: grantId };
    });
  });
  app.get('/api/v1/access-grants', request => run(request, async (db, actor) => {
    const page = pageSchema.parse(request.query); const rows = (await db.query('SELECT id,request_id,version_id,actions,expires_at,revoked_at,created_at FROM access_grants WHERE tenant_id=$1 AND actor_id=$2 ORDER BY created_at DESC,id LIMIT $3 OFFSET $4', [actor.tenant_id, actor.id, page.limit, page.offset])).rows;
    return { items: rows, next_offset: rows.length === page.limit ? page.offset + page.limit : null };
  }));
  app.post('/api/v1/access-grants/:id/revoke', request => mutation(request, 'content.access.revoke:' + ids(request), {}, async (db, actor) => {
    const row = (await db.query('SELECT * FROM access_grants WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '授权不存在或无权访问');
    if (row.actor_id !== actor.id) { requireRole(actor, actions.review); assignedReviewer(actor,row); await assertVersion(db, actor, row.version_id, 'review'); }
    await db.query('UPDATE access_grants SET revoked_at=now() WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id]);
    await ctx.audit(db, actor, 'access.revoke', row.id, { version_id: row.version_id }); return { id: row.id, state: 'revoked' };
  }));
  app.post('/api/v1/downloads', async request => {
    const input = z.object({ version_id: uuid }).strict().parse(request.body);
    return mutation(request, 'content.download.create', input, async (db, actor) => {
      if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '原件取用必须回到受控Web入口');
      await assertVersion(db, actor, input.version_id, 'download');
      const id = randomUUID(); await db.query('INSERT INTO downloads(id,tenant_id,actor_id,version_id)VALUES($1,$2,$3,$4)', [id, actor.tenant_id, actor.id, input.version_id]);
      await ctx.audit(db, actor, 'download.create', id, { version_id: input.version_id, actual_download: false }); return { id, version_id: input.version_id, state: 'created', uri: '/api/v1/downloads/' + id + '/content' };
    });
  });
  let downloadsActive = 0; const downloadingTenants = new Set<string>();
  app.get('/api/v1/downloads/:id/content', async (request, reply) => {
    const actor = await ctx.authenticate(request); const tenant = requireTenant(actor), id = ids(request);
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '原件取用必须回到受控Web入口');
    if (downloadsActive >= 2 || downloadingTenants.has(tenant)) fail(429, 'DOWNLOAD_BUSY', '受控下载正在使用，请稍后重试', true);
    downloadsActive++; downloadingTenants.add(tenant);
    let started = false, stream: Readable | undefined, bytes = 0, complete = false;
    let attemptId: string | undefined, attemptVersion: string | undefined;
    try {
      const info = await ctx.tx(actor, async db => {
        const record = (await db.query('SELECT * FROM downloads WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 FOR UPDATE', [tenant, id, actor.id])).rows[0];
        if (!record) fail(404, 'NOT_FOUND', '取件任务不存在或无权访问');
        const version = await assertVersion(db, actor, record.version_id, 'download');
        const range = parseRange(request.headers.range, Number(version.size_bytes));
        await db.query('UPDATE downloads SET state=\'started\' WHERE tenant_id=$1 AND id=$2', [tenant, id]);
        const attempt = randomUUID();
        await ctx.audit(db, actor, 'download.start', id, { attempt_id: attempt, version_id: version.id, range, sha256: version.sha256, channel: 'web' });
        return { version, range, attempt };
      }); // Start is durably committed BEFORE opening the HTTP body.
      started = true; attemptId = info.attempt; attemptVersion = info.version.id;
      const opened = ctx.storage?.readVersion ? await ctx.storage.readVersion(actor, info.version) : { path: info.version.local_path };
      if (opened.path) {
        const safe = await checkedPath(ctx.config.dataDir, opened.path), integrity = await hashFile(safe);
        if (integrity.size !== Number(info.version.size_bytes) || integrity.sha256 !== info.version.sha256) fail(409, 'INTEGRITY_MISMATCH', '固定版本完整性校验失败');
        stream = createReadStream(safe, { highWaterMark: PART_PROGRAM });
      } else if (opened.stream) stream = opened.stream as Readable; else fail(503, 'STORAGE_UNAVAILABLE', '固定原件当前不可用', true);
      const { start, end, partial } = info.range;
      reply.hijack(); reply.raw.statusCode = partial ? 206 : 200;
      reply.raw.setHeader('Content-Type', 'application/octet-stream'); reply.raw.setHeader('Cache-Control', 'no-store'); reply.raw.setHeader('X-Content-Type-Options', 'nosniff');
      reply.raw.setHeader('Accept-Ranges', 'bytes'); reply.raw.setHeader('Content-Length', end - start + 1);
      reply.raw.setHeader('Content-Disposition', "attachment; filename=\"download\"; filename*=UTF-8''" + encodeURIComponent(info.version.file_name));
      if (partial) reply.raw.setHeader('Content-Range', 'bytes ' + start + '-' + end + '/' + info.version.size_bytes);
      const recheck = () => ctx.tx(actor, async db => { await assertVersion(db, actor, info.version.id, 'download'); });
      let position = 0;
      for await (const value of stream!) {
        const buffer = Buffer.isBuffer(value) ? value : Buffer.from(value);
        for (let at = 0; at < buffer.length; at += PART_PROGRAM) {
          if (request.raw.aborted || reply.raw.destroyed) throw new Error('DOWNLOAD_ABORTED');
          await recheck(); const chunk = buffer.subarray(at, at + PART_PROGRAM), low = Math.max(0, start - position), high = Math.min(chunk.length, end - position + 1);
          if (high > low) {
            const output = chunk.subarray(low, high);
            await new Promise<void>((resolve, reject) => {
              let checking = false;
              const timer = setInterval(() => { if (!checking) { checking = true; recheck().then(() => { checking = false; }, error => { clearInterval(timer); reply.raw.destroy(); reject(error); }); } }, 1000);
              reply.raw.write(output, error => { clearInterval(timer); if (error) reject(error); else resolve(); });
            }); bytes += output.length;
          }
          position += chunk.length; if (position > end) break;
        }
        if (position > end) break;
      }
      if (bytes !== end - start + 1) throw new Error('DOWNLOAD_TRUNCATED');
      await recheck();
      await new Promise<void>((resolve, reject) => { reply.raw.once('error', reject); reply.raw.once('close', () => { if (!reply.raw.writableFinished) reject(new Error('DOWNLOAD_ABORTED')); }); reply.raw.end(() => resolve()); });
      complete = true;
      await ctx.tx(actor, async db => { await db.query('UPDATE downloads SET state=\'server_complete\' WHERE tenant_id=$1 AND id=$2', [tenant, id]); await ctx.audit(db, actor, 'download.end', id, { attempt_id: info.attempt, version_id: info.version.id, bytes_written: bytes, actual_bytes: bytes, outcome: 'server_complete', state: 'server_complete', client_saved: 'unknown' }); });
    } catch (error) {
      if (started) await ctx.tx(actor, async db => { await db.query('UPDATE downloads SET state=$3 WHERE tenant_id=$1 AND id=$2', [tenant, id, complete ? 'unknown' : 'interrupted']); await ctx.audit(db, actor, 'download.end', id, { attempt_id: attemptId, version_id: attemptVersion, bytes_written: bytes, actual_bytes: bytes, outcome: complete ? 'unknown' : 'interrupted', state: complete ? 'unknown' : 'interrupted', client_saved: 'unknown' }); }).catch(() => {});
      if (reply.raw.headersSent || reply.sent) { reply.raw.destroy(); return; } throw error;
    } finally { stream?.destroy(); downloadsActive--; downloadingTenants.delete(tenant); }
  });

  async function getStatus(actor: Actor, raw: unknown) {
    const input = statusSchema.parse(raw);
    return ctx.tx(actor, async db => {
      await freshActor(db, actor);
      if (input.kind === 'access_request') {
        const row = (await db.query('SELECT * FROM access_requests WHERE tenant_id=$1 AND id=$2', [requireTenant(actor), input.id])).rows[0];
        if (!row) fail(404, 'NOT_FOUND', '申请不存在或无权访问'); if (row.actor_id !== actor.id) { requireRole(actor, actions.review); assignedReviewer(actor,row); await assertVersion(db, actor, row.version_id, 'review'); }
        return { kind: input.kind, ...accessDTO(row) };
      }
      if (input.kind === 'ingest_submission') {
        const row = (await db.query('SELECT * FROM ingest_submissions WHERE tenant_id=$1 AND id=$2', [requireTenant(actor), input.id])).rows[0];
        if (!row) fail(404, 'NOT_FOUND', '提交不存在或无权访问'); if (row.actor_id !== actor.id) { requireRole(actor, actions.review); for (const id of row.candidate_ids) await assertVersion(db, actor, id, 'review'); }
        return { kind: input.kind, ...await submissionDTO(db, row) };
      }
      const row = (await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2', [requireTenant(actor), input.id])).rows[0];
      if (!row) fail(404,'NOT_FOUND','任务不存在或无权访问');
      return contentTaskDTO(db,actor,row);
    });
  }
  async function assertTaskAuthority(db: Queryable, actor: Actor, row: Row) {
    await freshActor(db,actor);
    const responsible = row.run_as_account_id || row.created_by;
    // Handoff changes responsibility; a review role alone never owns a job.
    if (responsible !== actor.id) fail(404,'NOT_FOUND','任务不存在或无权访问');
    if (!row.kind.startsWith('content.')) return false;
    const payload = row.payload || {};
    if(payload.version_id) {
      const v=(await db.query('SELECT space_id,state FROM file_versions WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,payload.version_id])).rows[0];
      if(!v)fail(404,'NOT_FOUND','任务目标不存在'); await assertSpace(db,actor,v.space_id,'write');
    } else if(payload.file_id) {
      const f=(await db.query('SELECT space_id FROM files WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,payload.file_id])).rows[0];
      if(!f)fail(404,'NOT_FOUND','任务目标不存在'); await assertSpace(db,actor,f.space_id,'manage');
    } else if(payload.plan_id) {
      const p=(await db.query('SELECT space_id,actor_id FROM ingest_plans WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,payload.plan_id])).rows[0];
      if(!p)fail(404,'NOT_FOUND','任务目标不存在'); await assertSpace(db,actor,p.space_id,'write');
    } else return false;
    return true;
  }
  async function contentTaskDTO(db: Queryable, actor: Actor, row: Row) {
    const canManage=await assertTaskAuthority(db,actor,row),dto=taskView(row);
    return {...dto,kind:'task',task_kind:row.kind,error_code:row.error_code||null,allowed_actions:canManage?dto.allowed_actions:[]};
  }
  app.get('/api/v1/tasks', request => run(request, async (db, actor) => {
    const page=pageSchema.parse(request.query), rows=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND coalesce(run_as_account_id,created_by)=$2 ORDER BY created_at DESC,id LIMIT $3 OFFSET $4',[actor.tenant_id,actor.id,page.limit,page.offset])).rows,items=[];
    for(const row of rows){const dto=await visible(()=>contentTaskDTO(db,actor,row));if(dto)items.push(dto);}
    return {items,next_offset:rows.length===page.limit?page.offset+page.limit:null};
  }));
  app.get('/api/v1/tasks/:id', async request => { const actor=await ctx.authenticate(request); return json(request,await getStatus(actor,{kind:'task',id:ids(request)})); });
  for(const action of ['cancel','retry'] as const)app.post('/api/v1/tasks/:id/'+action,request=>mutation(request,'content.task.'+action+':'+ids(request),{},async(db,actor)=>{
    const row=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,ids(request)])).rows[0];
    if(!row)fail(404,'NOT_FOUND','任务不存在或无权访问');const dto=await contentTaskDTO(db,actor,row);
    if(!row.kind.startsWith('content.'))fail(409,'TASK_OWNED_BY_STORAGE','请通过存储任务入口管理该任务');
    if(!dto.allowed_actions.includes(action))fail(409,action==='retry'?'TASK_NOT_RETRYABLE':'TASK_NOT_CANCELLABLE','任务当前不能执行此操作');
    if(action==='cancel')await db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,row.id]);
    else await db.query("UPDATE jobs SET state='queued',lease_token=lease_token+1,leased_until=NULL,attempts=0,error_code=NULL,run_after=now(),updated_at=now() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,row.id]);
    await ctx.audit(db,actor,'task.'+action,row.id,{previous_state:row.state,run_as_account_id:row.run_as_account_id||row.created_by,completed_assets_preserved:true});
    return contentTaskDTO(db,actor,{...row,state:action==='cancel'?'cancelled':'queued',...(action==='retry'?{attempts:0,error_code:null}:{})});
  }));
  async function getContext(actor: Actor) {
    return ctx.tx(actor, async db => {
      const rows = (await db.query('SELECT id,name,kind FROM spaces WHERE tenant_id=$1 AND state=\'active\' ORDER BY created_at,id LIMIT 50', [requireTenant(actor)])).rows, spaces = [];
      for (const row of rows) {
        const permitted: string[] = []; if (await visible(() => assertSpace(db, actor, row.id, 'read'))) permitted.push('read');
        if (await visible(() => assertSpace(db, actor, row.id, 'write'))) permitted.push('write');
        if (permitted.length) spaces.push({ ...row, actions: permitted });
      }
      return { tenant_id: actor.tenant_id, account_id: actor.id, channel: actor.kind === 'web' ? 'web' : 'external', spaces, capabilities: { keyword_search: true, semantic_search: (await (ctx as Context&{processing?:import('./processing-services.js').ProcessingService}).processing?.capabilities(actor))?.semantic_search===true, draft_preview: actor.kind === 'web', original_download: actor.kind === 'web' }, limits: { search: 50, excerpt_chars: 12000, chunks: 6 } };
    });
  }

  app.get('/api/v1/trash', request => run(request, async (db, actor) => {
    requireRole(actor, actions.manage); const page = pageSchema.parse(request.query);
    const rows = (await db.query('SELECT id,name,space_id,owner_id,state,revision FROM files WHERE tenant_id=$1 AND state=\'trashed\' ORDER BY created_at DESC,id LIMIT $2 OFFSET $3', [actor.tenant_id, page.limit, page.offset])).rows, items = [];
    for (const row of rows) if (await visible(() => assertSpace(db, actor, row.space_id, 'manage'))) items.push(row);
    return { items, next_offset: rows.length === page.limit ? page.offset + page.limit : null };
  }));
  app.post('/api/v1/files/:id/trash', request => mutation(request, 'content.file.trash:' + ids(request), {}, async (db, actor) => {
    const row = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '文件不存在或无权访问'); await assertSpace(db, actor, row.space_id, 'manage'); ifMatch(request, row.revision);
    await db.query('UPDATE files SET state=\'trashed\',revision=revision+1 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id]);
    await db.query('UPDATE knowledge_entries SET state=\'needs_review\',updated_at=now() WHERE tenant_id=$1 AND state=\'released\' AND source_version_ids&&ARRAY(SELECT id FROM file_versions WHERE tenant_id=$1 AND file_id=$2)', [actor.tenant_id, row.id]);
    await ctx.audit(db, actor, 'file.trash', row.id, { revision: row.revision }); return { id: row.id, state: 'trashed', revision: row.revision + 1 };
  }));
  app.post('/api/v1/files/:id/restore', request => mutation(request, 'content.file.restore:' + ids(request), {}, async (db, actor) => {
    const row = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '文件不存在或无权访问'); await assertSpace(db, actor, row.space_id, 'manage'); ifMatch(request, row.revision);
    if (row.state !== 'trashed') fail(409, 'RESTORE_NOT_ALLOWED', '文件不在回收站');
    await db.query('UPDATE files SET state=\'active\',revision=revision+1 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id]);
    await ctx.audit(db, actor, 'file.restore', row.id, { dependent_knowledge_republished: false }); return { id: row.id, state: 'active', revision: row.revision + 1 };
  }));
  app.post('/api/v1/files/:id/purge', request => mutation(request, 'content.file.purge:' + ids(request), {}, async (db, actor) => {
    const row = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, ids(request)])).rows[0];
    if (!row) fail(404, 'NOT_FOUND', '文件不存在或无权访问'); await assertSpace(db, actor, row.space_id, 'manage'); ifMatch(request, row.revision); requireRole(actor, actions.manage);
    if (row.state !== 'trashed') fail(409, 'PURGE_NOT_ALLOWED', '请先将文件移入回收站');
    await checkPurge(db, actor, row.id);
    const jobId = await queueJob(db, actor, 'content.cleanup', { file_id: row.id }); await db.query('UPDATE files SET state=\'purge_pending\',released_version_id=NULL WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id]);
    await ctx.audit(db, actor, 'file.purge.request', row.id, { cleanup_job_id: jobId }); return { id: row.id, state: 'purge_pending', cleanup_job_id: jobId };
  }));
  async function checkPurge(db: Queryable, actor: Actor, fileId: string) {
    const held = (await db.query('SELECT 1 FROM retention_holds WHERE tenant_id=$1 AND released_at IS NULL AND (resource_id=$2 OR resource_id IN(SELECT id FROM file_versions WHERE tenant_id=$1 AND file_id=$2)) LIMIT 1', [actor.tenant_id, fileId])).rowCount;
    if (held) fail(409, 'RETENTION_HOLD', '文件受保留锁定，不能物理清理');
    const referenced = (await db.query('SELECT 1 FROM knowledge_entries WHERE tenant_id=$1 AND state NOT IN(\'rejected\',\'withdrawn\') AND source_version_ids&&ARRAY(SELECT id FROM file_versions WHERE tenant_id=$1 AND file_id=$2) LIMIT 1', [actor.tenant_id, fileId])).rowCount;
    if (referenced) fail(409, 'RESOURCE_REFERENCED', '知识仍引用文件版本，不能物理清理');
    const derived=await db.query("SELECT 1 FROM file_versions target WHERE target.tenant_id=$1 AND target.source->'source_version_ids' ?| ARRAY(SELECT id::text FROM file_versions WHERE tenant_id=$1 AND file_id=$2) LIMIT 1",[actor.tenant_id,fileId]);if(derived.rowCount)fail(409,'RESOURCE_REFERENCED','派生文件仍依赖来源版本，不能物理清理');
    const retainedBatch=await db.query("SELECT 1 FROM download_batches WHERE tenant_id=$1 AND version_ids&&ARRAY(SELECT id FROM file_versions WHERE tenant_id=$1 AND file_id=$2) AND (state<>'cleaned' OR local_path IS NOT NULL) LIMIT 1",[actor.tenant_id,fileId]);
    if(retainedBatch.rowCount)fail(409,'DERIVATIVE_BATCH_RETAINED','已知批量下载副本尚未完成到期清理，当前不能物理清除来源');
    const stored = (await db.query('SELECT locator FROM file_versions WHERE tenant_id=$1 AND file_id=$2', [actor.tenant_id, fileId])).rows;
    if (stored.some(row => row.locator?.connection_id)) fail(409, 'OWNED_STORAGE_PURGE_REQUIRED', '云端版本必须通过存储自有对象清理流程处理');
    const retention = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0]?.settings?.retention_days ?? 30;
    const trashed = (await db.query('SELECT occurred_at FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action=\'file.trash\' ORDER BY occurred_at DESC LIMIT 1', [actor.tenant_id, fileId])).rows[0];
    if (!trashed || !Number.isFinite(Number(retention)) || date(trashed.occurred_at) + Number(retention) * 86400_000 > Date.now()) fail(409, 'RETENTION_PERIOD_ACTIVE', '保留期未结束，不能清理');
  }
  app.get('/api/v1/retention-holds', request => run(request, async (db, actor) => { requireRole(actor, actions.manage); const page = pageSchema.parse(request.query); return { items: (await db.query('SELECT id,resource_id,reason,created_by,released_at,created_at FROM retention_holds WHERE tenant_id=$1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3', [actor.tenant_id, page.limit, page.offset])).rows }; }));
  app.post('/api/v1/retention-holds', async request => {
    const input = z.object({ resource_id: uuid, reason: z.string().min(1).max(2000) }).strict().parse(request.body);
    return mutation(request, 'content.hold.create', input, async (db, actor) => {
      requireRole(actor, actions.manage); const file = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, input.resource_id])).rows[0];
      if (!file) fail(404, 'NOT_FOUND', '文件不存在或无权访问'); await assertSpace(db, actor, file.space_id, 'manage');
      if (['purging', 'purged'].includes(file.state)) fail(409, 'PURGE_ALREADY_STARTED', '物理清理已经开始，不能保证新增锁生效');
      const id = randomUUID(); await db.query('INSERT INTO retention_holds(id,tenant_id,resource_id,reason,created_by)VALUES($1,$2,$3,$4,$5)', [id, actor.tenant_id, input.resource_id, input.reason, actor.id]);
      await ctx.audit(db, actor, 'hold.create', id, { resource_id: input.resource_id, reason: input.reason }); return { id, resource_id: input.resource_id, state: 'active' };
    });
  });
  app.post('/api/v1/retention-holds/:id/release', request => mutation(request, 'content.hold.release:' + ids(request), {}, async (db, actor) => {
    requireRole(actor, actions.manage); const row = (await db.query('SELECT * FROM retention_holds WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, ids(request)])).rows[0]; if (!row) fail(404, 'NOT_FOUND', '锁定记录不存在');
    await db.query('UPDATE retention_holds SET released_at=now() WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id]); await ctx.audit(db, actor, 'hold.release', row.id, { resource_id: row.resource_id }); return { id: row.id, state: 'released' };
  }));
  const collectionSchema = z.object({ name: z.string().trim().min(1).max(120), resource_ids: z.array(uuid).max(100).default([]) }).strict();
  app.post('/api/v1/collections', async request => {
    const input = collectionSchema.parse(request.body);
    return mutation(request, 'content.collection.create', input, async (db, actor) => {
      for (const id of input.resource_ids) await assertVersion(db, actor, id, actor.kind === 'web' ? 'read' : 'ai');
      const id = randomUUID(); await db.query('INSERT INTO collections(id,tenant_id,actor_id,name,resource_ids)VALUES($1,$2,$3,$4,$5)', [id, actor.tenant_id, actor.id, input.name, input.resource_ids]);
      await ctx.audit(db, actor, 'collection.create', id, { resource_ids: input.resource_ids }); return { id, ...input };
    });
  });
  app.get('/api/v1/collections', request => run(request, async (db, actor) => {
    const page = pageSchema.parse(request.query), rows = (await db.query('SELECT * FROM collections WHERE tenant_id=$1 AND actor_id=$2 ORDER BY created_at DESC,id LIMIT $3 OFFSET $4', [actor.tenant_id, actor.id, page.limit, page.offset])).rows, items = [];
    for (const row of rows) { const resources = []; for (const id of row.resource_ids) { const version = await visible(() => assertVersion(db, actor, id, actor.kind === 'web' ? 'read' : 'ai')); if (version) resources.push({ version_id: id, file_id: version.file_id, title: version.file_name, citation: citation(ctx, 'file', version.file_id, id) }); } items.push({ id: row.id, name: row.name, resources, unavailable_count: row.resource_ids.length - resources.length }); }
    return { items, next_offset: rows.length === page.limit ? page.offset + page.limit : null };
  }));
  app.delete('/api/v1/collections/:id', request => mutation(request, 'content.collection.delete:' + ids(request), {}, async (db, actor) => {
    const result = await db.query('DELETE FROM collections WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 RETURNING id', [actor.tenant_id, ids(request), actor.id]); if (!result.rowCount) fail(404, 'NOT_FOUND', '收藏夹不存在或无权访问'); return { id: ids(request), state: 'deleted' };
  }));
  async function jobActor(db: Queryable, job: Row) {
    const result = await db.query('SELECT a.id,a.email,a.name,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$2 JOIN tenants t ON t.id=m.tenant_id WHERE a.id=$1 AND NOT a.disabled AND m.state=\'active\' AND t.state=\'active\'', [job.created_by, job.tenant_id]);
    const row = result.rows[0]; if (!row) fail(403, 'JOB_ACTOR_REVOKED', '任务责任主体已停用，需人工接管');
    return { id: row.id, email: row.email, name: row.name, tenant_id: job.tenant_id, roles: row.roles, group_ids: [], kind: 'web', platform_admin: false, session_id: job.id, scopes: [] } as Actor;
  }
  async function fenced<T>(job: Row, fn: (db: Queryable, actor: Actor) => Promise<T>) {
    const actor = { id: job.created_by, tenant_id: job.tenant_id } as Actor;
    return ctx.tx(actor, async db => {
      const lease = await db.query('SELECT 1 FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state=\'running\' AND leased_until>now() FOR UPDATE', [job.tenant_id, job.id, String(job.lease_token)]);
      if (!lease.rowCount) fail(409, 'JOB_LEASE_LOST', '任务租约已失效');
      return fn(db, await jobActor(db, job));
    });
  }
  /** OCR text is an immutable derived artifact, not another image parser input.
   * Validate the durable candidate plan and current origin/provider before any storage I/O,
   * then repeat under the lease at commit. This never upgrades machine verification. */
  async function retainedOcrExtraction(db:Queryable,actor:Actor,row:Row){
    if(row.source?.origin!=='ocr'&&row.source?.extraction?.method!=='ocr')return null;
    await assertJobVersion(db,actor,row.id,'write');
    const plan=(await db.query("SELECT * FROM processing_candidate_plans WHERE tenant_id=$1 AND candidate_id=$2 AND operation='ocr' AND stage='complete' FOR SHARE",[row.tenant_id,row.id])).rows[0];
    const stored=row.source?.extraction;
    if(!plan||!plan.extraction||plan.source_version_id!==row.source.extracted_from_version_id||plan.file_id!==row.file_id||plan.target_space_id!==row.space_id||plan.source_snapshot?.sha256!==row.sha256||plan.source_snapshot?.fingerprint!==row.source.derived_source_fingerprint||stored?.method!=='ocr'||stored?.precision!=='page'||stored?.machine_unverified!==true||!['unverified','human_verified'].includes(stored?.verification))fail(409,'OCR_EXTRACTION_PROVENANCE_CHANGED','机器提取候选的可信来源计划已改变，需重新提取审核');
    const provider=(await db.query("SELECT revision,enabled FROM processing_providers WHERE tenant_id=$1 AND kind='ocr' FOR SHARE",[row.tenant_id])).rows[0];
    if(!provider?.enabled||provider.revision!==plan.extraction.provider_revision||stored.provider_revision!==provider.revision||row.source.derived_provider_revision!==provider.revision)fail(409,'PROCESSOR_CHANGED','OCR处理器修订已改变，不能静默重新解析');
    if(await sourceFingerprint(db,actor,plan.source_version_id)!==plan.source_snapshot.fingerprint)fail(409,'SOURCE_SNAPSHOT_CHANGED','OCR原件快照已改变，需重新提取审核');
    const origin=(await db.query('SELECT sha256,source FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[row.tenant_id,plan.source_version_id])).rows[0];
    if(!origin||origin.sha256!==row.sha256||stored.source_sha256!==row.sha256||origin.source?.scan_state!=='passed'||row.source.scan_state!=='passed')fail(409,'OCR_SCAN_REQUIRED','OCR原件或候选的同字节扫描未通过');
    const lines=z.array(z.object({text:z.string().max(100000),locator:exactLocatorSchema}).passthrough()).max(6000).parse(plan.extraction.lines);let text='';const expected:Array<{id:string;start:number;end:number;locator:Locator}>=[];
    for(const line of lines){if(line.locator.type!=='page')fail(409,'OCR_EXTRACTION_PROVENANCE_CHANGED','OCR来源页级定位已改变');if(text.length)text+='\n';const start=text.length;text+=line.text;expected.push({id:'chunk-'+expected.length,start,end:text.length,locator:line.locator});if(text.length>100000)fail(413,'OCR_TEXT_LIMIT','OCR提取正文超限');}
    if(text!==row.text_content||canonical(expected)!==canonical(stored.chunks))fail(409,'OCR_EXTRACTION_PROVENANCE_CHANGED','机器正文或定位与可信计划不符，需重新提取审核');
    return {metadata:stored,extraction:{mime:row.mime,text,chunks:expected.map(chunk=>({...chunk,text:text.slice(chunk.start,chunk.end)})),warnings:[],security_state:'passed',processing_state:'complete',scan_state:'not_scanned'} as import('./parser.js').Extraction};
  }
  async function runJob(job: Row) {
    if (job.kind === 'content.cleanup') return cleanupJob(job);
    if (job.kind !== 'content.parse') fail(422, 'UNKNOWN_CONTENT_JOB', '不支持的内容任务');
    const id = uuid.parse(job.payload?.version_id);
    const info = await fenced(job, async (db, actor) => {
      const row = (await db.query('SELECT v.*,s.state space_state,t.settings FROM file_versions v JOIN spaces s ON s.tenant_id=v.tenant_id AND s.id=v.space_id JOIN tenants t ON t.id=v.tenant_id WHERE v.tenant_id=$1 AND v.id=$2', [job.tenant_id, id])).rows[0];
      if (!row || row.space_state !== 'active') fail(409, 'JOB_TARGET_UNAVAILABLE', '任务目标已关闭');
      if (['revoked', 'rejected'].includes(row.state)) fail(409, 'CANDIDATE_CLOSED', '候选已关闭');
      const retained=await retainedOcrExtraction(db,actor,row);await ctx.audit(db, actor, 'parse.start', id, { job_id: job.id, sha256: row.sha256,preserved_machine_extraction:!!retained }); return { row, actor,retained };
    });
    // File mutation/remote I/O is deliberately outside the metadata transaction.
    // Managed writes track their immutable target in storage's own transaction.
    if (!info.row.source?.external && ctx.storage?.persistCandidate) await ctx.storage.persistCandidate(info.actor, info.row, job);
    let file = info.row.local_path ? await checkedPath(ctx.config.dataDir, info.row.local_path) : null, temporary: string | undefined;
    try {
      if (!file) {
        if (!ctx.storage?.readVersion) fail(503, 'STORAGE_UNAVAILABLE', '来源固定版本不可读');
        const read = await ctx.storage.readVersion(info.actor, info.row);
        if (read.path) file = await checkedPath(ctx.config.dataDir, read.path);
        else {
          const directory = await boundedPath(ctx.config.dataDir, 'staging', job.tenant_id, job.id); await fs.mkdir(directory, { recursive: true });
          temporary = await boundedPath(ctx.config.dataDir, 'staging', job.tenant_id, job.id, randomUUID() + '.blob');
          const handle = await fs.open(temporary, 'wx', 0o600); let size = 0; const digest = createHash('sha256');
          try { for await (const value of read.stream as Readable) { const buffer = Buffer.from(value); size += buffer.length; if (size > Number(info.row.size_bytes) || size > MAX_FILE) fail(413, 'SOURCE_SIZE_LIMIT', '来源读取超出已批准大小'); digest.update(buffer); await writeAll(handle, buffer); } await handle.sync(); } finally { await handle.close(); }
          if (size !== Number(info.row.size_bytes) || digest.digest('hex') !== info.row.sha256) fail(409, 'INTEGRITY_MISMATCH', '来源固定字节校验失败'); file = temporary;
        }
      }
      const integrity = await hashFile(file!); if (integrity.size !== Number(info.row.size_bytes) || integrity.sha256 !== info.row.sha256) fail(409, 'INTEGRITY_MISMATCH', '候选固定字节已改变');
      const mandatory = Boolean(info.row.settings?.require_scan || info.row.settings?.mandatory_scan || info.row.settings?.malware_scan_required || info.row.settings?.security?.mandatory_scan);
      const processing=(ctx as Context&{processing?:import('./processing-services.js').ProcessingService}).processing;
      const scan=processing?await processing.inspectCandidate(info.actor,info.row,file!,job):{scan_state:'not_scanned',engine:undefined,error_code:mandatory?'MANDATORY_SCANNER_UNAVAILABLE':undefined};
      const blocked=scan.scan_state==='infected'||scan.scan_state==='error'||(mandatory||!!info.retained)&&scan.scan_state!=='passed';
      const extraction:import('./parser.js').Extraction=blocked?{mime:info.row.mime||'application/octet-stream',text:'',chunks:[],warnings:[],security_state:scan.scan_state==='infected'?'quarantined':'failed',processing_state:'failed',scan_state:'not_scanned',error_code:scan.scan_state==='infected'?'VIRUS_DETECTED':scan.error_code||'MANDATORY_SCANNER_UNAVAILABLE'}:info.retained?info.retained.extraction:await parseInChild(file!, info.row.file_name, {expectedSha256: info.row.sha256,...(ctx.config.enhancements?.parserIsolation?{isolation:{...ctx.config.enhancements.parserIsolation,dataDir:ctx.config.dataDir}}:{})});
      const after=await hashFile(file!);if(after.size!==Number(info.row.size_bytes)||after.sha256!==info.row.sha256)fail(409,'INTEGRITY_MISMATCH','扫描或解析过程中固定字节改变');
      await fenced(job, async (db, actor) => {
        if(info.retained){const live=(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[job.tenant_id,id])).rows[0];const retained=live?await retainedOcrExtraction(db,actor,live):null;if(!retained||canonical(retained.metadata)!==canonical(info.retained.metadata)||retained.extraction.text!==info.retained.extraction.text)fail(409,'OCR_EXTRACTION_PROVENANCE_CHANGED','处理过程中机器提取候选已改变');}
        // Fence in UPDATE too: it protects future refactors which move this
        // statement outside the transaction holding the current jobs row lock.
        const updated = await db.query('UPDATE file_versions v SET mime=$4,text_content=$5,security_state=$6,processing_state=$7,source=v.source||$8::jsonb WHERE v.tenant_id=$1 AND v.id=$2 AND EXISTS(SELECT 1 FROM jobs j WHERE j.tenant_id=v.tenant_id AND j.id=$3 AND j.lease_token=$9 AND j.state=\'running\' AND j.leased_until>now()) RETURNING id', [job.tenant_id, id, job.id, extraction.mime, extraction.text, extraction.security_state, extraction.processing_state, JSON.stringify({ scan_state: scan.scan_state, scan_engine: scan.engine || null, extraction: info.retained?info.retained.metadata:{ chunks: extraction.chunks.map(({ text, ...chunk }) => chunk), warnings: extraction.warnings, error_code: extraction.error_code || null, sha256: info.row.sha256 } }), String(job.lease_token)]);
        if (!updated.rowCount) fail(409, 'JOB_LEASE_LOST', '旧执行者不得提交阶段结果');
        await ctx.audit(db, actor, 'parse.end', id, { job_id: job.id, security_state: extraction.security_state, processing_state: extraction.processing_state, scan_state: scan.scan_state, error_code: extraction.error_code || null });
      });
      return { version_id: id, state: extraction.processing_state, security_state: extraction.security_state };
    } finally { if (temporary) await fs.unlink(temporary).catch(() => {}); }
  }
  async function cleanupJob(job: Row) {
    if(job.payload?.plan_id){
      return fenced(job,async(db,actor)=>{
        const owner=(await db.query('SELECT * FROM ingest_plans WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[job.tenant_id,uuid.parse(job.payload.plan_id)])).rows[0];
        if(!owner||['committed','committing'].includes(owner.state))fail(409,'CLEANUP_NOT_ALLOWED','不能清理已提交计划');
        if(owner.state!=='cancelled'&&date(owner.lease_expires_at||owner.expires_at)>Date.now())fail(409,'UPLOAD_ACTIVE','上传租约仍有效');
        const uploads=(await db.query('SELECT * FROM uploads WHERE tenant_id=$1 AND plan_id=$2 FOR UPDATE',[job.tenant_id,owner.id])).rows;
        const candidates=uploads.map(u=>u.candidate_id).filter(Boolean);
        const rows=(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) FOR UPDATE',[job.tenant_id,candidates])).rows;
        if(rows.some(v=>v.state!=='staged'||v.locator?.connection_id||!['local','ready'].includes(v.storage_state)))fail(409,'CLEANUP_MANUAL_REQUIRED','待审、已送审或远端资产须人工核对，不自动清理');
        const fileIds=[...new Set(rows.map(v=>v.file_id))];await db.query('SELECT id FROM files WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id FOR UPDATE',[job.tenant_id,fileIds]);
        const protectedRows=await db.query("SELECT 1 FROM retention_holds WHERE tenant_id=$1 AND released_at IS NULL AND resource_id=ANY($2::uuid[]) UNION ALL SELECT 1 FROM knowledge_entries WHERE tenant_id=$1 AND state NOT IN('withdrawn','rejected') AND source_version_ids&&$3::uuid[] UNION ALL SELECT 1 FROM file_versions WHERE tenant_id=$1 AND source->'source_version_ids' ?| $4::text[] UNION ALL SELECT 1 FROM ingest_submissions WHERE tenant_id=$1 AND candidate_ids&&$3::uuid[] LIMIT 1",[job.tenant_id,[...fileIds,...candidates],candidates,candidates]);
        if(protectedRows.rowCount)fail(409,'CLEANUP_PROTECTED','保留锁、来源引用或送审记录仍在保护候选');
        const managed=await db.query("SELECT 1 FROM managed_objects m JOIN file_versions v ON v.tenant_id=m.tenant_id AND v.locator->>'key'=m.key WHERE v.tenant_id=$1 AND v.id=ANY($2::uuid[]) LIMIT 1",[job.tenant_id,candidates]);
        if(managed.rowCount)fail(409,'CLEANUP_MANUAL_REQUIRED','托管对象不得作为本地临时资产删除');
        const parts=(await db.query('SELECT p.* FROM upload_parts p JOIN uploads u ON u.tenant_id=p.tenant_id AND u.id=p.upload_id WHERE p.tenant_id=$1 AND u.plan_id=$2',[job.tenant_id,owner.id])).rows;
        // Keep the plan/version/file locks until bounded local unlinks finish. New holds
        // serialize on the same file rows; a queued cleanup never trusts old enqueue checks.
        for(const row of[...parts,...rows])if(row.local_path){try{const safe=await checkedPath(ctx.config.dataDir,row.local_path);await fs.unlink(safe);}catch(e:any){if(e.code!=='ENOENT')throw e;}}
        await db.query('DELETE FROM upload_parts WHERE tenant_id=$1 AND upload_id=ANY($2::uuid[])',[job.tenant_id,uploads.map(u=>u.id)]);
        await db.query("UPDATE file_versions SET storage_state='purged',local_path=NULL,text_content='',state='rejected' WHERE tenant_id=$1 AND id=ANY($2::uuid[]) AND state='staged'",[job.tenant_id,candidates]);
        await db.query("UPDATE ingest_plans SET state='cleaned' WHERE tenant_id=$1 AND id=$2",[job.tenant_id,owner.id]);
        await ctx.audit(db,actor,'upload.cleanup.end',owner.id,{state:'cleaned',candidate_ids:candidates});return{state:'cleaned'};
      });
    }
    const id = uuid.parse(job.payload?.file_id);
    const wallLease=async(db:Queryable)=>{const r=await db.query("SELECT 1 FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>clock_timestamp()",[job.tenant_id,job.id,String(job.lease_token)]);if(!r.rowCount)fail(409,'JOB_LEASE_LOST','物理清理租约已失效');};
    const localFenced=async<T>(fn:(db:Queryable,actor:Actor)=>Promise<T>)=>ctx.tx({id:job.created_by,tenant_id:job.tenant_id} as Actor,async db=>{
      // Reference writers acquire this lock before their row writes; preserve that order.
      await db.query("SELECT pg_advisory_xact_lock(hashtextextended('storage-reference:'||$1,0))",[job.tenant_id]);
      const lease=await db.query("SELECT 1 FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>clock_timestamp() FOR UPDATE",[job.tenant_id,job.id,String(job.lease_token)]);if(!lease.rowCount)fail(409,'JOB_LEASE_LOST','物理清理租约已失效');
      return fn(db,await jobActor(db,job));
    });
    const purgeFile=async(db:Queryable,actor:Actor)=>{
      const file=(await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[job.tenant_id,id])).rows[0];
      if(!file||!['purge_pending','purging'].includes(file.state))fail(409,'CLEANUP_NOT_ALLOWED','文件不在清理状态');
      await db.query('SELECT a.id FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$2 JOIN tenants t ON t.id=m.tenant_id WHERE a.id=$1 FOR SHARE OF a,m,t',[actor.id,job.tenant_id]);
      await db.query('SELECT id FROM spaces WHERE tenant_id=$1 AND id=$2 FOR SHARE',[job.tenant_id,file.space_id]);
      const current=await jobActor(db,job);await assertJobSpace(db,current,file.space_id,'manage');requireRole(current,actions.manage);await wallLease(db);return file;
    };
    const admitted=await localFenced(async(db,actor)=>{
      await purgeFile(db,actor);await checkPurge(db,actor,id);
      const versions=(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND file_id=$2 ORDER BY id FOR UPDATE',[job.tenant_id,id])).rows;
      for(const row of versions){if(row.storage_state!=='purged'&&!row.local_path)fail(409,'CLEANUP_MANUAL_REQUIRED','本地清理缺少准确字节位置');if(row.locator?.connection_id||!['local','ready','purging','purged'].includes(row.storage_state))fail(409,'OWNED_STORAGE_PURGE_REQUIRED','非本地固定版本必须通过独立存储清理');if(row.storage_state==='purging'&&row.source?.local_purge_admitted!==true)fail(409,'CLEANUP_MANUAL_REQUIRED','清理中版本来源需人工核对');}
      const uploadParts=(await db.query('SELECT p.*,u.candidate_id FROM upload_parts p JOIN uploads u ON u.tenant_id=p.tenant_id AND u.id=p.upload_id WHERE p.tenant_id=$1 AND u.candidate_id=ANY($2::uuid[]) ORDER BY p.upload_id,p.part_number FOR UPDATE OF p,u',[job.tenant_id,versions.map(v=>v.id)])).rows;
      await db.query('UPDATE uploads SET local_path=NULL WHERE tenant_id=$1 AND candidate_id=ANY($2::uuid[]) AND local_path IS NOT NULL',[job.tenant_id,versions.map(v=>v.id)]);
      for(const row of versions)if(!['purging','purged'].includes(row.storage_state))await db.query("UPDATE file_versions SET storage_state='purging',source=$3 WHERE tenant_id=$1 AND id=$2",[job.tenant_id,row.id,{local_purge_admitted:true,prior_source_sha256:hash(canonical(row.source)),purged_sha256:row.sha256}]);
      await db.query("UPDATE files SET state='purging',released_version_id=NULL WHERE tenant_id=$1 AND id=$2",[job.tenant_id,id]);
      await ctx.audit(db,actor,'file.purge.start',id,{job_id:job.id,version_ids:versions.map(v=>v.id),local_only:true,upload_part_count:uploadParts.length});return{versions,parts:uploadParts};
    });
    const rows=admitted.versions;
    for(const part of admitted.parts){
      const prepared=await prepareLocalPurgePath(ctx.config.dataDir,part as any);
      await localFenced(async(db,actor)=>{
        await purgeFile(db,actor);await checkPurge(db,actor,id);
        const current=(await db.query('SELECT p.*,u.candidate_id FROM upload_parts p JOIN uploads u ON u.tenant_id=p.tenant_id AND u.id=p.upload_id WHERE p.tenant_id=$1 AND p.upload_id=$2 AND p.part_number=$3 FOR UPDATE OF p,u',[job.tenant_id,part.upload_id,part.part_number])).rows[0];
        if(!current)return;if(!rows.some(v=>v.id===current.candidate_id)||current.local_path!==part.local_path||current.sha256!==part.sha256||Number(current.size_bytes)!==Number(part.size_bytes))fail(409,'LOCAL_PURGE_TARGET_CHANGED','暂存分片身份已变化');
        const present=await verifyLocalPurgePath(ctx.config.dataDir,current as any,prepared);await wallLease(db);if(present){try{await fs.unlink(prepared.path);}catch(error:any){if(error.code!=='ENOENT')throw error;}}
        await db.query('DELETE FROM upload_parts WHERE tenant_id=$1 AND upload_id=$2 AND part_number=$3',[job.tenant_id,part.upload_id,part.part_number]);
        await ctx.audit(db,actor,'file.purge.part',id,{job_id:job.id,part_number:part.part_number,bytes:Number(part.size_bytes),local_effect:prepared.missing?'already_absent':'removed'});
      });
    }
    for(const row of rows){
      if(row.storage_state==='purged')continue;
      const prepared=row.local_path?await prepareLocalPurgePath(ctx.config.dataDir,row as any):null;
      await localFenced(async(db,actor)=>{
        await purgeFile(db,actor);await checkPurge(db,actor,id);
        const live=(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2 AND file_id=$3 FOR UPDATE',[job.tenant_id,row.id,id])).rows[0];
        if(!live||live.sha256!==row.sha256||Number(live.size_bytes)!==Number(row.size_bytes)||live.local_path!==row.local_path)fail(409,'LOCAL_PURGE_TARGET_CHANGED','清理的准确版本身份已改变');
        if(live.storage_state==='purged')return;if(live.storage_state!=='purging'||live.source?.local_purge_admitted!==true)fail(409,'CLEANUP_NOT_ALLOWED','准确版本未获本地清理准入');
        if(prepared){const present=await verifyLocalPurgePath(ctx.config.dataDir,live as any,prepared);await wallLease(db);if(present){try{await fs.unlink(prepared.path);}catch(error:any){if(error.code!=='ENOENT')throw error;}}}
        else await wallLease(db);
        const removedVectors=await db.query('DELETE FROM processing_embeddings WHERE tenant_id=$1 AND version_id=$2 RETURNING id',[job.tenant_id,row.id]);
        await ctx.audit(db,actor,'file.purge.index',id,{job_id:job.id,version_id:row.id,file_embedding_rows_deleted:removedVectors.rowCount||0,exact_version_count:1,history_retention_unchanged:true});
        await db.query("UPDATE file_versions SET storage_state='purged',local_path=NULL,text_content='',state='revoked' WHERE tenant_id=$1 AND id=$2",[job.tenant_id,row.id]);
        await ctx.audit(db,actor,'file.purge.version',id,{job_id:job.id,version_id:row.id,sha256:row.sha256,bytes:Number(row.size_bytes),local_effect:prepared?.missing?'already_absent':'removed'});
      });
    }
    return localFenced(async(db,actor)=>{
      await purgeFile(db,actor);await wallLease(db);
      const remaining=(await db.query("SELECT 1 FROM file_versions WHERE tenant_id=$1 AND file_id=$2 AND storage_state<>'purged' LIMIT 1",[job.tenant_id,id])).rowCount;if(remaining)fail(409,'CLEANUP_INCOMPLETE','本地清理尚未完成');
      await db.query("UPDATE files SET state='purged',released_version_id=NULL WHERE tenant_id=$1 AND id=$2",[job.tenant_id,id]);await ctx.audit(db,actor,'file.purge.end',id,{job_id:job.id,state:'purged',version_ids:rows.map(row=>row.id),local_only:true});return{state:'purged'};
    });
  }
  async function getPlan(actor:Actor,id:string){return ctx.tx(actor,async db=>{await freshActor(db,actor);return planDTO(await plan(db,actor,uuid.parse(id)));});}
  async function getUpload(actor:Actor,id:string){return ctx.tx(actor,async db=>{await freshActor(db,actor);const found=await upload(db,actor,uuid.parse(id));return uploadDTO(db,found.row,found.plan);});}
  async function prepareRollbackCandidate(actor:Actor,raw:unknown,idempotencyKey:string){
    if(actor.kind!=='web')fail(403,'WEB_ONLY','旧版回滚仅允许Web明确操作');
    const input=z.object({version_id:uuid,base_version_id:uuid,reason:z.string().trim().min(3).max(2000)}).strict().parse(raw);
    const source=await ctx.tx(actor,async db=>{const old=await assertVersion(db,actor,input.version_id,'read');await assertSpace(db,actor,old.space_id,'write');if(old.released_version_id!==input.base_version_id)fail(409,'BASE_VERSION_CONFLICT','基础版本已改变');return old;});
    const planned=await createPlan(actor,{space_id:source.space_id,items:[{client_item_id:'rollback',file_name:source.file_name,size_bytes:Number(source.size_bytes),sha256:source.sha256,intent:'update',file_id:source.file_id,base_version_id:input.base_version_id,tag_ids:source.tag_ids,owner_id:source.file_owner_id}]},'rb-plan-'+hash(idempotencyKey).slice(0,40));
    const up=await startUpload(actor,{plan_id:planned.id,item_id:'rollback',part_size:PART_PROGRAM},'rb-upload-'+hash(idempotencyKey).slice(0,40));
    if(!up.candidate_id){
      await ctx.tx(actor,db=>assertVersion(db,actor,input.version_id,'read'));
      const read=source.local_path?{path:await checkedPath(ctx.config.dataDir,source.local_path)}:await ctx.storage?.readVersion(actor,source);
      if(!read)fail(503,'STORAGE_UNAVAILABLE','旧版固定字节不可读');
      const stream=read.path?createReadStream(await checkedPath(ctx.config.dataDir,read.path),{highWaterMark:PART_PROGRAM}):read.stream as Readable;
      let pending=Buffer.alloc(0),size=0,part=1;const digest=createHash('sha256');
      for await(const chunk of stream){const bytes=Buffer.from(chunk);size+=bytes.length;if(size>Number(source.size_bytes)||size>MAX_FILE)fail(413,'SOURCE_SIZE_LIMIT','旧版字节超限');digest.update(bytes);pending=Buffer.concat([pending,bytes]);while(pending.length>=PART_PROGRAM){await ctx.tx(actor,db=>assertVersion(db,actor,input.version_id,'read'));await putUploadPart(actor,up.id,part,pending.subarray(0,PART_PROGRAM),'rb-part-'+hash(idempotencyKey+':'+part).slice(0,40));part++;pending=pending.subarray(PART_PROGRAM);}}
      if(pending.length)await putUploadPart(actor,up.id,part,pending,'rb-part-'+hash(idempotencyKey+':'+part).slice(0,40));
      if(size!==Number(source.size_bytes)||digest.digest('hex')!==source.sha256)fail(409,'INTEGRITY_MISMATCH','旧版固定字节校验失败');
    }
    const candidate=await completeUpload(actor,up.id,'rb-complete-'+hash(idempotencyKey).slice(0,40));
    await ctx.tx(actor,async db=>{await assertVersion(db,actor,input.version_id,'read');await assertSpace(db,actor,source.space_id,'write');await db.query('UPDATE file_versions SET source=source||$3::jsonb WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,candidate.candidate_id,{rollback_from_version:source.id,source_version_ids:[source.id],rollback_reason_sha256:hash(input.reason)}]);await ctx.audit(db,actor,'rollback.candidate',candidate.candidate_id,{source_version_id:source.id,base_version_id:input.base_version_id,plan_id:planned.id});});
    return {plan_id:planned.id,candidate_id:candidate.candidate_id,snapshot_revision:planned.snapshot_revision,snapshot_digest:planned.payload_digest,items:planned.items,state:'candidate_prepared'};
  }
  /** Trusted server service: pending OCR uses uploader read plus every AI hard gate, never reviewer privilege. */
  async function processingSource(db:Queryable,actor:Actor,id:string){
    const state=(await db.query('SELECT state FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,id])).rows[0];
    if(state?.state==='released'){await assertVersion(db,actor,id,'read');return assertVersion(db,actor,id,'ai');}
    const v=await assertVersion(db,actor,id,'draft');const settings=(await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0]?.settings;
    if(settings?.ai_enabled!==true||v.space_policy?.ai_allowed!==true)fail(403,'AI_EGRESS_DENIED','待审资料未获准AI处理');await assertApprovedChannel(db,actor);
    const {hardPolicyConstraints}=await import('./authz.js');for(const policy of [v.space_policy,v.file_policy])if(policy&&Object.keys(policy).length)await hardPolicyConstraints(db,actor,{policy,tag_ids:v.tag_ids},'ai');
    let directory=v.directory_id;const seen=new Set<string>();while(directory){if(seen.has(directory)||seen.size>=30)fail(409,'DIRECTORY_CONSTRAINT','目录关系无效');seen.add(directory);const d=(await db.query('SELECT * FROM directories WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,directory])).rows[0];if(!d||d.state!=='active'||d.space_id!==v.space_id)fail(404,'RESOURCE_UNAVAILABLE','目录不可用');if(Object.keys(d.policy||{}).length)await hardPolicyConstraints(db,actor,{policy:d.policy,tag_ids:v.tag_ids},'ai');directory=d.parent_id;}
    for(const source of v.source?.source_version_ids||[]){await assertVersion(db,actor,source,'read');await assertVersion(db,actor,source,'ai');}return v;
  }
  async function sourceFingerprint(db:Queryable,actor:Actor,id:string){const {authz_epoch:_epoch,...value}=await buildAccessApprovalSnapshot(db,actor,id);return hash(canonical(value));}
  async function candidateFence(db:Queryable,actor:Actor,job?:Row){
    if(!job){await freshActor(db,actor);return;}
    const current=(await db.query("SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now() FOR UPDATE",[actor.tenant_id,job.id||job.job_id,String(job.lease_token)])).rows[0];
    if(!current||current.kind!=='automation.archive'||(current.run_as_account_id||current.created_by)!==actor.id)fail(409,'JOB_LEASE_LOST','归档任务责任或租约失效');
    const schedule=(await db.query('SELECT * FROM automation_schedules WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,current.payload.schedule_id])).rows[0],occ=(await db.query('SELECT * FROM automation_occurrences WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,current.payload.occurrence_id])).rows[0];
    if(!schedule||!occ||occ.schedule_id!==schedule.id||occ.job_id!==current.id||schedule.actor_id!==actor.id||['paused','cancelled','blocked'].includes(schedule.state)||new Date(schedule.expires_at).getTime()<=Date.now()||!schedule.confirmed_at||!schedule.confirmed_session_id||schedule.rule_hash!==current.payload.rule_hash)fail(403,'ARCHIVE_AUTHORIZATION_EXPIRED','归档授权已失效');
    const {buildArchiveAuthorization}=await import('./automation.js');const actual=await buildArchiveAuthorization(db,actor,{target_space_id:schedule.target_space_id,references:schedule.refs,spec:schedule.spec},true);
    if(hash(canonical(actual))!==schedule.authorization_hash||canonical(actual)!==canonical(schedule.authorization_proof))fail(409,'ARCHIVE_AUTHORIZATION_CHANGED','归档有限授权快照已改变');
    return {current,schedule,occ};
  }
  async function prepareDerivedCandidate(actor:Actor,input:Row,keyValue:string,operation:'archive'|'ocr',job?:Row){
    z.string().regex(/^[A-Za-z0-9_-]{16,80}$/).parse(keyValue);const keyHash=hash(keyValue),digest=hash(canonical(input));
    async function validate(db:Queryable){
      const auth=await candidateFence(db,actor,job),version=operation==='ocr'?await processingSource(db,actor,input.version_id):await (job?assertJobVersion:assertVersion)(db,actor,input.version_id,'read');
      await db.query('SELECT id FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,version.id]);await db.query('SELECT id FROM files WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,version.file_id]);
      const target=await (job?assertJobSpace:assertSpace)(db,actor,input.target_space_id,'write');const fingerprint=await sourceFingerprint(db,actor,version.id);
      if(auth){const expected=auth.schedule.authorization_proof.references.find((r:Row)=>r.version_id===version.id);if(!expected||input.target_space_id!==auth.schedule.target_space_id||expected.sha256!==version.sha256||expected.snapshot_revision!==version.snapshot_revision||expected.source_fingerprint!==fingerprint)fail(409,'SOURCE_SNAPSHOT_CHANGED','归档来源超出已确认授权');}
      if(input.source_snapshot){const expected=input.source_snapshot;if(expected.sha256&&expected.sha256!==version.sha256||expected.snapshot_revision&&expected.snapshot_revision!==version.snapshot_revision||expected.source_fingerprint&&expected.source_fingerprint!==fingerprint)fail(409,'SOURCE_SNAPSHOT_CHANGED','来源快照已改变');}
      if(input.owner_id&&input.owner_id!==version.file_owner_id||input.tag_ids&&canonical([...input.tag_ids].sort())!==canonical([...(version.tag_ids||[])].sort()))fail(403,'SOURCE_CONSTRAINT','派生候选不能改变来源维护人与标签');
      const ownerId=version.file_owner_id;const owner=(await db.query("SELECT a.id,a.name,a.email,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$1 WHERE a.id=$2 AND NOT a.disabled AND m.state='active'",[actor.tenant_id,ownerId])).rows[0];if(!owner)fail(422,'INVALID_MAINTAINER','来源维护人已失效');await assertJobSpace(db,{...actor,...owner,group_ids:[]} as Actor,target.id,'write');
      const bound=(await db.query('SELECT b.mode,b.state,c.state connection_state FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.space_id=$2 FOR SHARE OF b,c',[actor.tenant_id,target.id])).rows[0];if(bound&&(bound.mode!=='managed_readwrite'||bound.state!=='active'||!['ready','ready_readwrite'].includes(bound.connection_state)))fail(409,'TARGET_NOT_WRITABLE','目标不接受新候选');
      if(operation==='ocr'){const provider=(await db.query("SELECT revision,enabled FROM processing_providers WHERE tenant_id=$1 AND kind='ocr' FOR SHARE",[actor.tenant_id])).rows[0];if(!provider?.enabled||provider.revision!==input.provider_revision)fail(409,'PROCESSOR_CHANGED','OCR处理器配置改变');if(version.source?.scan_state!=='passed')fail(409,'OCR_SCAN_REQUIRED','OCR同字节扫描未通过');}
      return {version,target,fingerprint,bound};
    }
    const prepared=await ctx.tx(actor,async db=>{const state=await validate(db);await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[actor.tenant_id+actor.id+operation+keyHash]);const old=(await db.query('SELECT * FROM processing_candidate_plans WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND key_hash=$4 FOR UPDATE',[actor.tenant_id,actor.id,operation,keyHash])).rows[0];if(old){if(old.payload_digest!==digest||old.source_snapshot.fingerprint!==state.fingerprint)fail(409,'SOURCE_SNAPSHOT_CHANGED','派生计划或来源已改变');return {row:old,...state};}
      const row=(await db.query('INSERT INTO processing_candidate_plans(id,tenant_id,actor_id,operation,key_hash,payload_digest,source_version_id,source_snapshot,target_space_id,candidate_id,file_id,plan_id,submission_id,extraction)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)RETURNING *',[randomUUID(),actor.tenant_id,actor.id,operation,keyHash,digest,state.version.id,{fingerprint:state.fingerprint,sha256:state.version.sha256,snapshot_revision:state.version.snapshot_revision},state.target.id,randomUUID(),operation==='ocr'?state.version.file_id:randomUUID(),randomUUID(),randomUUID(),input.lines?{lines:input.lines,provider_revision:input.provider_revision}:null])).rows[0];await ctx.audit(db,actor,'derived.prepare',row.id,{source_version_id:state.version.id,operation,candidate_id:row.candidate_id});return {row,...state};});
    const row=prepared.row;const destination=await boundedPath(ctx.config.dataDir,'blobs',actor.tenant_id!,row.file_id,row.candidate_id+'.blob');await fs.mkdir(path.dirname(destination),{recursive:true});
    if(row.stage!=='complete'){
      let existing=false;try{const identity=await hashFile(destination);existing=identity.sha256===prepared.version.sha256&&identity.size===Number(prepared.version.size_bytes);if(!existing)fail(409,'INTEGRITY_MISMATCH','派生固定字节冲突');}catch(e:any){if(e.code!=='ENOENT')throw e;}
      if(!existing){const read=prepared.version.local_path?{path:await checkedPath(ctx.config.dataDir,prepared.version.local_path)}:await ctx.storage?.readVersion(actor,prepared.version);if(!read)fail(503,'STORAGE_UNAVAILABLE','来源固定字节不可读');const stream=read.path?createReadStream(await checkedPath(ctx.config.dataDir,read.path),{highWaterMark:PART_PROGRAM}):read.stream as Readable;const temporary=destination+'.'+randomUUID()+'.tmp',fd=await fs.open(temporary,'wx',0o600),sha=createHash('sha256');let total=0;try{for await(const value of stream){const bytes=Buffer.from(value);total+=bytes.length;if(total>Number(prepared.version.size_bytes)||total>MAX_FILE)fail(413,'SOURCE_SIZE_LIMIT','派生来源超限');sha.update(bytes);await writeAll(fd,bytes);}if(total!==Number(prepared.version.size_bytes)||sha.digest('hex')!==prepared.version.sha256)fail(409,'INTEGRITY_MISMATCH','来源固定字节改变');await fd.sync();}finally{await fd.close();}try{await fs.link(temporary,destination);}catch(e:any){if(e.code!=='EEXIST')throw e;}finally{await fs.unlink(temporary).catch(()=>{});}}
    }
    return ctx.tx(actor,async db=>{const live=await validate(db);if(live.fingerprint!==row.source_snapshot.fingerprint)fail(409,'SOURCE_SNAPSHOT_CHANGED','写入前来源授权已改变');const owned=(await db.query('SELECT * FROM processing_candidate_plans WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,row.id])).rows[0];if(owned.stage==='complete')return {candidate_id:row.candidate_id,file_id:row.file_id,plan_id:row.plan_id,submission_id:row.submission_id,state:'queued_review',snapshot_digest:row.payload_digest};
      const identity=await hashFile(destination);if(identity.sha256!==live.version.sha256||identity.size!==Number(live.version.size_bytes))fail(409,'INTEGRITY_MISMATCH','候选字节校验失败');let text=live.version.text_content,extraction=live.version.source?.extraction||{};
      if(operation==='ocr'){text='';const chunks=[];for(const line of input.lines){const locator=exactLocatorSchema.parse(line.locator);if(locator.type!=='page'||typeof line.text!=='string')fail(422,'INVALID_OCR_OUTPUT','OCR必须提供真实页级定位');if(text.length)text+='\n';const start=text.length;text+=line.text;chunks.push({id:'chunk-'+chunks.length,start,end:text.length,locator});if(text.length>100000)fail(413,'OCR_TEXT_LIMIT','OCR正文超限');}extraction={chunks,method:'ocr',precision:'page',machine_unverified:true,verification:'unverified',provider_revision:input.provider_revision,source_sha256:live.version.sha256};}
      const sourceIds=[...new Set([...(live.version.source?.source_version_ids||[]),...(live.version.state==='released'?[live.version.id]:[])])];const source={...live.version.source,origin:operation,base_version_id:operation==='ocr'?live.version.released_version_id||null:null,source_version_ids:sourceIds,extracted_from_version_id:live.version.id,derived_source_fingerprint:live.fingerprint,derived_source_state:live.version.state,derived_provider_revision:input.provider_revision||null,scan_state:live.version.source?.scan_state||'not_scanned',extraction};delete source.review_fingerprint;
      if(operation==='archive')await db.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5,$6)',[row.file_id,actor.tenant_id,live.target.id,live.version.file_name,live.version.file_owner_id,live.version.file_policy||{}]);
      const candidate=(await db.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,local_path,tag_ids,storage_state,source,requested_owner_id,state,security_state,processing_state,text_content)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'queued_review',$15,$16,$17)RETURNING *",[row.candidate_id,actor.tenant_id,row.file_id,live.target.id,actor.id,live.version.file_name,live.version.mime,live.version.size_bytes,live.version.sha256,destination,live.version.tag_ids,live.bound?'writing':'local',source,live.version.file_owner_id,live.version.security_state,operation==='ocr'?'complete':live.version.processing_state,text])).rows[0];await syncSnapshot(db,candidate,true);
      await db.query("INSERT INTO ingest_plans(id,tenant_id,actor_id,space_id,payload_digest,items,state,expires_at)VALUES($1,$2,$3,$4,$5,$6,'committed',now()+interval '1 day')",[row.plan_id,actor.tenant_id,actor.id,live.target.id,row.payload_digest,JSON.stringify([{client_item_id:'derived',file_name:live.version.file_name,size_bytes:Number(live.version.size_bytes),sha256:live.version.sha256,tag_ids:live.version.tag_ids,owner_id:live.version.file_owner_id}])]);await db.query('INSERT INTO ingest_submissions(id,tenant_id,plan_id,actor_id,candidate_ids)VALUES($1,$2,$3,$4,$5)',[row.submission_id,actor.tenant_id,row.plan_id,actor.id,[row.candidate_id]]);await db.query("UPDATE processing_candidate_plans SET stage='complete' WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,row.id]);if(live.bound)await queueJob(db,actor,'content.parse',{version_id:row.candidate_id});await ctx.audit(db,actor,'derived.submit',row.candidate_id,{source_version_id:live.version.id,source_sha256:live.version.sha256,operation,submission_id:row.submission_id,verification:operation==='ocr'?'unverified_machine_extraction':'inherited',automatic_release:false});return {candidate_id:row.candidate_id,file_id:row.file_id,plan_id:row.plan_id,submission_id:row.submission_id,state:'queued_review',snapshot_digest:row.payload_digest};});
  }
  async function prepareArchiveCandidate(actor:Actor,raw:unknown,keyValue:string,job?:Row){const input=z.object({version_id:uuid,target_space_id:uuid,reason:z.string().trim().min(1).max(2000),source_snapshot:z.object({sha256:z.string().optional(),snapshot_revision:z.number().optional(),source_fingerprint:z.string().optional()}).optional(),owner_id:uuid.optional(),tag_ids:z.array(uuid).max(40).optional()}).strict().parse(raw);return prepareDerivedCandidate(actor,input,keyValue,'archive',job);}
  async function prepareExtractionCandidate(actor:Actor,input:{version_id:string;lines:Array<{text:string;locator:unknown}>;provider_revision:number},keyValue:string){const original=await ctx.tx(actor,db=>processingSource(db,actor,input.version_id));return prepareDerivedCandidate(actor,{...input,target_space_id:original.space_id,reason:'OCR machine extraction pending human verification'},keyValue,'ocr');}
  ctx.content = { createPlan,startUpload,putUploadPart,completeUpload,commitPlan,getPlan,getUpload,prepareRollbackCandidate,prepareArchiveCandidate,prepareExtractionCandidate,processingSource,sourceFingerprint,assertKnowledge,search, getKnowledge, excerpt, requestAccess, getStatus, getContext, revalidateDisclosure, runJob };
}

export { parseInChild } from './parser-runner.js';
