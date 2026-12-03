import fs from 'node:fs/promises';
import { createReadStream, createWriteStream } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import { uuid, type Actor } from '@ekg/contracts';
import type { Context, Queryable } from './types.js';
import { ApiError, fail, json, requireTenant, requireRole } from './types.js';
import { assertInvitedVersion, assertSpace, assertVersion, buildAccessApprovalSnapshot, checkTagAccess, freshActor } from './authz.js';
import { canonical, idempotent, queueJob } from './db.js';
import { reserveDisk, retainDisk, releaseDisk } from './storage/usage.js';
import { boundedPath, hashFile, parseRange, versionDTO } from './content.js';
import {withBatchArtifacts} from './batch-artifacts.js';

type Row = Record<string, any>;
const PAGE = z.object({ limit: z.coerce.number().int().min(1).max(50).default(20), offset: z.coerce.number().int().min(0).max(10000).default(0) });
const MAX_BATCH = 100 * 1024 * 1024, BLOCK = 256 * 1024;
const invitationSchema = z.object({ recipient_id: uuid, version_id: uuid, fields: z.array(z.enum(['file_name', 'size_bytes', 'mime'])).min(1).max(3), reason: z.string().trim().min(1).max(1000), expires_at: z.string().datetime() }).strict();
const fromInvitationSchema = z.object({ invitation_id: uuid, actions: z.array(z.enum(['read_content', 'download_original'])).min(1).max(2), reason: z.string().trim().min(3).max(1000), requested_until: z.string().datetime().optional(), channel: z.literal('web').default('web') }).strict();
const batchSchema = z.object({ version_ids: z.array(uuid).min(1).max(20) }).strict();
const organizationSchema = z.object({ action: z.enum(['move', 'copy']), target_space_id: uuid, reason: z.string().trim().min(1).max(2000) }).strict();
const commitSchema = z.object({ snapshot_digest: z.string().regex(/^[a-f0-9]{64}$/) }).strict();
const directorySchema = z.object({ space_id: uuid, parent_id: uuid.nullable().optional(), name: z.string().trim().min(1).max(120) }).strict();
function id(req: FastifyRequest) { return uuid.parse((req.params as Row).id); }
function digest(value: unknown) { return createHash('sha256').update(canonical(value)).digest('hex'); }
function matched(req: FastifyRequest, revision: number) { if (String(req.headers['if-match'] || '').replace(/^"|"$/g, '') !== String(revision)) fail(412, 'SNAPSHOT_CHANGED', '资源修订已改变，请刷新后确认'); }
function date(value: unknown) { return new Date(value as any).getTime(); }
function expiry(value: string, cap: number) { const time = date(value); if (!Number.isFinite(time) || time <= Date.now() || time > Date.now() + cap) fail(422, 'INVALID_EXPIRY', '期限必须在允许的未来范围内'); return new Date(time); }
async function writeAll(handle: FileHandle, buffer: Buffer) { let at = 0; while (at < buffer.length) { const result = await handle.write(buffer, at, buffer.length - at); if (!result.bytesWritten) throw new Error('SHORT_WRITE'); at += result.bytesWritten; } }
async function safeStored(ctx: Context, stored: string) {
  const root = await fs.realpath(ctx.config.dataDir), absolute = await fs.realpath(stored);
  if (!absolute.startsWith(root + (await import('node:path')).default.sep)) fail(409, 'UNSAFE_STORAGE_PATH', '受控存储路径无效');
  return absolute;
}
function batchDTO(row: Row) { return { id: row.id, version_ids: row.version_ids, state: row.state, sha256: row.sha256 || null, size_bytes: row.size_bytes == null ? null : Number(row.size_bytes), expires_at: row.expires_at, created_at: row.created_at, uri: row.state === 'ready' ? '/api/v1/downloads/batches/' + row.id + '/content' : null }; }
function organizationDTO(row: Row) { return { id: row.id, file_id: row.file_id, source_version_id: row.source_version_id, action: row.action, target_space_id: row.target_space_id, source_revision: row.source_revision, target_revision: row.target_revision, snapshot_digest: row.snapshot_digest, expires_at: row.expires_at, state: row.state, candidate_id: row.target_candidate_id || null, target_file_id: row.target_file_id || null, created_at: row.created_at }; }

async function currentInvitation(db: Queryable, actor: Actor, invitationId: string, lock = false) {
  const row = (await db.query('SELECT * FROM access_invitations WHERE tenant_id=$1 AND id=$2 AND recipient_id=$3' + (lock ? ' FOR UPDATE' : ''), [actor.tenant_id, invitationId, actor.id])).rows[0];
  if (!row || row.revoked_at || !Number.isFinite(date(row.expires_at)) || date(row.expires_at) <= Date.now()) fail(404, 'INVITATION_UNAVAILABLE', '邀请不存在或已失效');
  const version = await assertInvitedVersion(db, actor, row.version_id);
  return { row, version };
}

/** Shared Web-action application service for HTTP/MCP. It does not disclose text or
 * grant AI output, and rechecks invitation/current constraints before replay. */
export async function requestAccessFromInvitation(ctx: Context, actor: Actor, payload: unknown, idempotencyKey?: unknown) {
  const input = fromInvitationSchema.parse(payload); requireTenant(actor);
  return ctx.tx(actor, async db => {
    await freshActor(db, actor); await currentInvitation(db, actor, input.invitation_id);
    return idempotent(db, actor, 'content.extra.invite.request', idempotencyKey, input, async () => {
      const found = await currentInvitation(db, actor, input.invitation_id, true);
      const until = input.requested_until ? expiry(input.requested_until, 7 * 86400_000) : new Date(Math.min(date(found.row.expires_at), Date.now() + 86400_000));
      if (until.getTime() > date(found.row.expires_at)) fail(422, 'INVALID_EXPIRY', '申请不能超过受邀发现期限');
      const actions = [...new Set(input.actions)].sort(), snapshot = await buildAccessApprovalSnapshot(db, actor, found.version.id);
      const approval = { ...snapshot, binding: { tenant_id: actor.tenant_id, actor_id: actor.id, version_id: found.version.id, actions, channel: 'web', requested_until: until.toISOString() } };
      const row = (await db.query("INSERT INTO access_requests(id,tenant_id,actor_id,version_id,actions,channel,reason,requested_until,approval_snapshot)VALUES($1,$2,$3,$4,$5,'web',$6,$7,$8)RETURNING *", [randomUUID(), actor.tenant_id, actor.id, found.version.id, actions, input.reason, until, approval])).rows[0];
      await ctx.audit(db, actor, 'access.request.from_invitation', row.id, { invitation_id: found.row.id, version_id: row.version_id, actions: row.actions, channel: 'web' });
      return { id: row.id, version_id: row.version_id, actions: row.actions, channel: row.channel, state: row.state, revision: row.revision, requested_until: row.requested_until, created_at: row.created_at };
    });
  });
}

export async function registerContentExtra(ctx: Context) {
  ctx.contentExtra = { requestAccessFromInvitation: (actor: Actor, input: unknown, key?: unknown) => requestAccessFromInvitation(ctx, actor, input, key) };
  const { app } = ctx;
  async function principal(req: FastifyRequest) { const actor = await ctx.authenticate(req); requireTenant(actor); return actor; }
  async function run(req: FastifyRequest, fn: (db: Queryable, actor: Actor) => Promise<any>) {
    const actor = await principal(req); return json(req, await ctx.tx(actor, async db => { await freshActor(db, actor); return fn(db, actor); }));
  }
  async function write(req: FastifyRequest, operation: string, payload: unknown, preflight: (db: Queryable, actor: Actor) => Promise<void>, fn: (db: Queryable, actor: Actor) => Promise<any>) {
    return run(req, async (db, actor) => { await preflight(db, actor); return idempotent(db, actor, operation, req.headers['idempotency-key'], payload, () => fn(db, actor)); });
  }
  function web(actor: Actor) { if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '此治理操作只在Web开放'); }
  async function manageRead(db: Queryable, actor: Actor, version: string) {
    web(actor); const row = await assertVersion(db, actor, version, 'read'); await assertSpace(db, actor, row.space_id, 'manage');
    // Review is not a substitute for ordinary source read. A scoped space
    // manager uses manage, since assertVersion(review) has a different role gate.
    if (!actor.roles.includes('space_manager')) await assertVersion(db, actor, version, 'review');
    if (row.state !== 'released' || row.security_state !== 'passed' || !['ready', 'local'].includes(row.storage_state)) fail(404, 'RESOURCE_UNAVAILABLE', '来源当前不可用'); return row;
  }
  async function physical(db: Queryable, actor: Actor, version: string): Promise<Row> {
    return assertInvitedVersion(db, actor, version);
  }
  app.post('/api/v1/access-invitations', async req => {
    const input = invitationSchema.parse(req.body), until = expiry(input.expires_at, 7 * 86400_000);
    return write(req, 'content.extra.invite.create', input, async (db, actor) => { await manageRead(db, actor, input.version_id); }, async (db, actor) => {
      const member = await db.query('SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state=\'active\' AND NOT a.disabled', [actor.tenant_id, input.recipient_id]);
      if (!member.rowCount) fail(422, 'INVALID_RECIPIENT', '接收人不是当前企业有效成员');
      const invitationId = randomUUID(); await db.query('INSERT INTO access_invitations(id,tenant_id,recipient_id,version_id,fields,reason,expires_at,created_by)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [invitationId, actor.tenant_id, input.recipient_id, input.version_id, [...new Set(input.fields)], input.reason, until, actor.id]);
      await ctx.audit(db, actor, 'access.invitation.create', invitationId, { recipient_id: input.recipient_id, version_id: input.version_id, fields: input.fields, expires_at: until.toISOString() }); return { id: invitationId, recipient_id: input.recipient_id, version_id: input.version_id, fields: input.fields, expires_at: until.toISOString(), state: 'active' };
    });
  });
  app.get('/api/v1/access-invitations', req => run(req, async (db, actor) => {
    const page = PAGE.parse(req.query), rows = (await db.query('SELECT * FROM access_invitations WHERE tenant_id=$1 AND recipient_id=$2 AND revoked_at IS NULL AND expires_at>now() ORDER BY created_at DESC,id LIMIT $3 OFFSET $4', [actor.tenant_id, actor.id, page.limit, page.offset])).rows, items = [];
    for (const row of rows) {
      try { const version = await physical(db, actor, row.version_id), metadata: Row = {}; for (const field of row.fields) if (['file_name', 'size_bytes', 'mime'].includes(field)) metadata[field] = field === 'size_bytes' ? Number(version[field]) : version[field]; items.push({ id: row.id, version_id: row.version_id, fields: row.fields, metadata, expires_at: row.expires_at, created_at: row.created_at }); }
      catch (error) { if (!(error instanceof ApiError) || ![403, 404, 409, 503].includes(error.status)) throw error; }
    }
    await ctx.audit(db, actor, 'access.invitation.list', undefined, { invitation_ids: items.map(row => row.id) }); return { items, next_offset: rows.length === page.limit ? page.offset + page.limit : null };
  }));
  app.delete('/api/v1/access-invitations/:id', req => write(req, 'content.extra.invite.revoke:' + id(req), {}, async (db, actor) => {
    web(actor); const row = (await db.query('SELECT version_id FROM access_invitations WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id(req)])).rows[0]; if (!row) fail(404, 'INVITATION_UNAVAILABLE', '邀请不存在或不可管理'); await manageRead(db, actor, row.version_id);
  }, async (db, actor) => { await db.query('UPDATE access_invitations SET revoked_at=coalesce(revoked_at,now()) WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id(req)]); await ctx.audit(db, actor, 'access.invitation.revoke', id(req)); return { id: id(req), state: 'revoked' }; }));
  app.post('/api/v1/access-requests/from-invitation', async req => {
    const actor = await principal(req);
    return json(req, await requestAccessFromInvitation(ctx, actor, req.body, req.headers['idempotency-key']));
  });

  async function directoryParent(db: Queryable, actor: Actor, spaceId: string, parent: string | null, current?: string) {
    if (!parent) return;
    const seen = new Set(current ? [current] : []); let next: string | null = parent;
    for (let depth = 0; next && depth < 64; depth++) {
      if (seen.has(next)) fail(409, 'DIRECTORY_CYCLE', '目录不能形成循环'); seen.add(next);
      const row: Row = (await db.query('SELECT parent_id,state FROM directories WHERE tenant_id=$1 AND id=$2 AND space_id=$3', [actor.tenant_id, next, spaceId])).rows[0];
      if (!row||row.state==='closed') fail(422, 'INVALID_PARENT', '父目录必须属于同企业同空间且处于启用状态'); next = row.parent_id;
    }
    if (next) fail(409, 'DIRECTORY_DEPTH_LIMIT', '目录层级超出限制');
  }
  app.get('/api/v1/directories', req => run(req, async (db, actor) => {
    const input = PAGE.extend({ space_id: uuid }).parse(req.query); await assertSpace(db, actor, input.space_id, 'read');
    const rows = (await db.query('SELECT id,space_id,parent_id,name,revision,state,policy,created_at FROM directories WHERE tenant_id=$1 AND space_id=$2 ORDER BY created_at,id LIMIT $3 OFFSET $4', [actor.tenant_id, input.space_id, input.limit, input.offset])).rows;
    return { items: rows, next_offset: rows.length === input.limit ? input.offset + input.limit : null, permissions_scope: 'space_only' };
  }));
  app.post('/api/v1/directories', async req => {
    const input = directorySchema.parse(req.body);
    return write(req, 'content.extra.directory.create', input, async (db, actor) => { web(actor); await assertSpace(db, actor, input.space_id, 'manage'); }, async (db, actor) => {
      await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['directory:' + input.space_id]); await directoryParent(db, actor, input.space_id, input.parent_id || null);
      const directoryId = randomUUID(), row = (await db.query('INSERT INTO directories(id,tenant_id,space_id,parent_id,name)VALUES($1,$2,$3,$4,$5)RETURNING id,space_id,parent_id,name,revision,created_at', [directoryId, actor.tenant_id, input.space_id, input.parent_id || null, input.name])).rows[0];
      await ctx.audit(db, actor, 'directory.create', directoryId, { space_id: input.space_id, parent_id: input.parent_id || null }); return row;
    });
  });
  app.patch('/api/v1/directories/:id', async req => {
    const input = directorySchema.pick({ name: true, parent_id: true }).partial().strict().refine(value => Object.keys(value).length > 0).parse(req.body);
    return write(req, 'content.extra.directory.update:' + id(req), input, async (db, actor) => { web(actor); const row = (await db.query('SELECT space_id FROM directories WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id(req)])).rows[0]; if (!row) fail(404, 'NOT_FOUND', '目录不存在或不可管理'); await assertSpace(db, actor, row.space_id, 'manage'); }, async (db, actor) => {
      const row = (await db.query('SELECT * FROM directories WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id(req)])).rows[0]; await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['directory:' + row.space_id]); matched(req, row.revision);
      const parent = Object.hasOwn(input, 'parent_id') ? input.parent_id || null : row.parent_id; await directoryParent(db, actor, row.space_id, parent, row.id);
      const updated = (await db.query('UPDATE directories SET name=$3,parent_id=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id,space_id,parent_id,name,revision,created_at', [actor.tenant_id, row.id, input.name || row.name, parent])).rows[0];
      await ctx.audit(db, actor, 'directory.update', row.id, { parent_id: parent, revision: updated.revision }); return updated;
    });
  });

  let batchWork = 0; const batchTenants = new Set<string>();
  async function checkBatch(db: Queryable, actor: Actor, batchId: string, ready = false) {
    web(actor); const row = (await db.query('SELECT * FROM download_batches WHERE tenant_id=$1 AND id=$2 AND actor_id=$3', [actor.tenant_id, batchId, actor.id])).rows[0];
    if (!row || date(row.expires_at) <= Date.now()) fail(404, 'BATCH_UNAVAILABLE', '批量包不存在或已过期');
    if (ready && row.state !== 'ready') fail(409, 'BATCH_NOT_READY', '批量包尚未就绪或生成结果未知');
    for (const version of row.version_ids) await assertVersion(db, actor, version, 'download'); return row;
  }
  async function materializeVersion(actor: Actor, row: Row, destination: string, action: 'read' | 'download') {
    const handle = await fs.open(destination, 'wx', 0o600), hash = createHash('sha256'); let size = 0, stream: Readable | undefined;
    const timer = setTimeout(() => stream?.destroy(new ApiError(409, 'SOURCE_READ_TIMEOUT', '固定来源读取超时')), 60000);
    try {
      if (ctx.storage?.readVersion) { const opened = await ctx.storage.readVersion(actor, row); if (!opened.stream && !opened.path) fail(503, 'STORAGE_UNAVAILABLE', '固定来源当前不可用'); stream = opened.stream || createReadStream(await safeStored(ctx, opened.path)); }
      else stream = createReadStream(await safeStored(ctx, row.local_path), { highWaterMark: BLOCK });
      for await (const raw of stream!) {
        const buffer = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
        for (let at = 0; at < buffer.length; at += BLOCK) {
          await ctx.tx(actor, db => assertVersion(db, actor, row.id, action)); const part = buffer.subarray(at, at + BLOCK);
          size += part.length; if (size > Number(row.size_bytes) || size > 200 * 1024 * 1024) fail(413, 'SOURCE_SIZE_MISMATCH', '固定来源字节超出批准范围'); hash.update(part); await writeAll(handle, part);
        }
      }
      if (size !== Number(row.size_bytes) || hash.digest('hex') !== row.sha256) fail(409, 'INTEGRITY_MISMATCH', '固定来源字节校验失败');
      await handle.sync(); return { path: destination, size_bytes: size, sha256: row.sha256 };
    } finally { clearTimeout(timer); stream?.destroy(); await handle.close(); }
  }
  async function makeBatch(actor:Actor,row:Row){
    const result=await withBatchArtifacts(ctx,actor,row.id,'produce',async check=>{const live=await ctx.tx(actor,db=>checkBatch(db,actor,row.id));if(live.state!=='generating')fail(409,'BATCH_STATE_CHANGED','批量包不处于生成状态');return makeBatchFiles(actor,row,check);});
    if(!result.acquired)fail(409,'BATCH_BUSY','批量包正在处理');return result.value;
  }
  async function makeBatchFiles(actor: Actor, row: Row,checkWriter:()=>Promise<void>) {
    const directory = await boundedPath(ctx.config.dataDir, 'exports', actor.tenant_id!); await fs.mkdir(directory, { recursive: true });
    const temporary = await boundedPath(ctx.config.dataDir, 'exports', actor.tenant_id!, row.id + '.part'), final = await boundedPath(ctx.config.dataDir, 'exports', actor.tenant_id!, row.id + '.zip');
    const sourceBytes = await ctx.tx(actor, async db => { let total = 0; for (const id of row.version_ids) total += Number((await assertVersion(db, actor, id, 'download')).size_bytes); return total; });
    const tempReservation = await reserveDisk(ctx, actor, 'batch-sources:' + row.id, 'temporary', sourceBytes), outputReservation = await reserveDisk(ctx, actor, 'batch-output:' + row.id, 'temporary', sourceBytes + 1024 * 1024);
    const sourcePaths: string[] = [], sources: Array<{ path: string; id: string; file_id: string; sha256: string; size_bytes: number }> = []; let renamed = false;
    try {
      for (const versionId of row.version_ids) {
        const version = await ctx.tx(actor, db => assertVersion(db, actor, versionId, 'download'));
        await checkWriter();const target = await boundedPath(ctx.config.dataDir, 'exports', actor.tenant_id!, row.id + '.' + versionId + '.source');
        sourcePaths.push(target); sources.push({ ...await materializeVersion(actor, version, target, 'download'), id: version.id, file_id: version.file_id });
      }
      const module = await import('archiver'), archive = module.default('zip', { zlib: { level: 1 }, forceZip64: false });
      const output = createWriteStream(temporary, { flags: 'wx', mode: 0o600 }); let bytes = 0;
      const limiter = new Transform({ transform(chunk, _encoding, callback) { bytes += chunk.length; callback(bytes > MAX_BATCH + 1024 * 1024 ? new ApiError(413, 'BATCH_SIZE_LIMIT', '批量包超出有界大小') : null, chunk); } });
      const finished = pipeline(archive, limiter, output, { signal: AbortSignal.timeout(60000) }); finished.catch(() => {});
      for (const source of sources) archive.file(source.path, { name: source.id + '.bin', date: new Date(0) });
      archive.append(JSON.stringify({ contract_version: '1.0', items: sources.map(source => ({ resource_type: 'file', resource_id: source.file_id, version_id: source.id, sha256: source.sha256, size_bytes: source.size_bytes, archive_entry: source.id + '.bin' })) }), { name: 'manifest.json', date: new Date(0) });
      await Promise.all([archive.finalize(), finished]);
      const handle = await fs.open(temporary, 'r+'); try { await handle.sync(); } finally { await handle.close(); }
      const integrity = await hashFile(temporary);
      await ctx.tx(actor, async db => { await checkBatch(db, actor, row.id); await ctx.audit(db, actor, 'download.batch.generation.verified', row.id, { version_ids: row.version_ids, sha256: integrity.sha256, size_bytes: integrity.size }); });
      await checkWriter();await fs.rename(temporary, final); renamed = true; await retainDisk(ctx, actor, outputReservation, integrity.size);
      return await ctx.tx(actor, async db => {
        await checkBatch(db, actor, row.id);
        const current = (await db.query('UPDATE download_batches SET state=\'ready\',local_path=$4,sha256=$5,size_bytes=$6 WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND state=\'generating\' RETURNING *', [actor.tenant_id, row.id, actor.id, final, integrity.sha256, integrity.size])).rows[0];
        if (!current) fail(409, 'BATCH_STATE_CHANGED', '批量包状态已改变');
        await ctx.audit(db, actor, 'download.batch.generation.end', row.id, { state: 'ready', version_ids: row.version_ids, sha256: integrity.sha256, size_bytes: integrity.size }); return batchDTO(current);
      });
    } catch (error) {
      await ctx.tx(actor, async db => { await db.query('UPDATE download_batches SET state=$4 WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND state=\'generating\'', [actor.tenant_id, row.id, actor.id, renamed ? 'unknown' : 'failed']); await ctx.audit(db, actor, 'download.batch.generation.end', row.id, { state: renamed ? 'unknown' : 'failed', error_code: error instanceof ApiError ? error.code : 'BATCH_GENERATION_FAILED' }); }).catch(() => {});
      throw error;
    } finally { let removed = true; for (const source of sourcePaths) try { await fs.unlink(source); } catch (error: any) { if (error.code !== 'ENOENT') removed = false; } if (removed) await releaseDisk(ctx, actor, tempReservation); if (!renamed) { try { await fs.unlink(temporary); } catch (error: any) { if (error.code !== 'ENOENT') removed = false; } if (removed) await releaseDisk(ctx, actor, outputReservation); } }
  }
  app.post('/api/v1/downloads/batches', async req => {
    const input = batchSchema.parse(req.body), actor = await principal(req); web(actor);
    if (new Set(input.version_ids).size !== input.version_ids.length) fail(422, 'DUPLICATE_VERSION', '批量包版本不能重复');
    if (batchWork >= 2 || batchTenants.has(actor.tenant_id!)) fail(429, 'BATCH_BUSY', '批量包处理容量繁忙', true);
    batchWork++; batchTenants.add(actor.tenant_id!); let created = false;
    try {
      const row = await ctx.tx(actor, async db => {
        await freshActor(db, actor); let total = 0;
        for (const versionId of input.version_ids) { const version = await assertVersion(db, actor, versionId, 'download'); total += Number(version.size_bytes); }
        if (total > MAX_BATCH) fail(413, 'BATCH_SIZE_LIMIT', '批量包最多20项及总100MiB原件');
        const cached = await idempotent(db, actor, 'content.extra.batch.create', req.headers['idempotency-key'], input, async () => {
          const batchId = randomUUID(), target = await boundedPath(ctx.config.dataDir, 'exports', actor.tenant_id!, batchId + '.zip');
          const inserted = (await db.query('INSERT INTO download_batches(id,tenant_id,actor_id,version_ids,local_path,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval \'1 hour\')RETURNING *', [batchId, actor.tenant_id, actor.id, input.version_ids, target])).rows[0]; created = true;
          await ctx.audit(db, actor, 'download.batch.generation.start', batchId, { version_ids: input.version_ids, source_size_bytes: total, state: 'generating' }); return { id: inserted.id };
        });
        return (await db.query('SELECT * FROM download_batches WHERE tenant_id=$1 AND id=$2 AND actor_id=$3', [actor.tenant_id, cached.id, actor.id])).rows[0];
      });
      if (!row || date(row.expires_at) <= Date.now()) fail(404, 'BATCH_UNAVAILABLE', '原批量包已过期');
      return json(req, created ? await makeBatch(actor, row) : batchDTO(row));
    } finally { batchWork--; batchTenants.delete(actor.tenant_id!); }
  });
  for (const suffix of ['', '/status']) app.get('/api/v1/downloads/batches/:id' + suffix, req => run(req, async (db, actor) => batchDTO(await checkBatch(db, actor, id(req)))));
  let batchStreams = 0; const batchStreamTenants = new Set<string>();
  app.get('/api/v1/downloads/batches/:id/content', async (req, reply) => {
    const actor = await principal(req); web(actor); const tenant = actor.tenant_id!, batchId = id(req);
    if (batchStreams >= 2 || batchStreamTenants.has(tenant)) fail(429, 'BATCH_DOWNLOAD_BUSY', '批量包取用容量繁忙', true);
    batchStreams++; batchStreamTenants.add(tenant); const attemptId = randomUUID(); let bytes = 0, started = false, complete = false, stream: Readable | undefined;
    try {
      const info = await ctx.tx(actor, async db => { await freshActor(db, actor); const row = await checkBatch(db, actor, batchId, true), range = parseRange(req.headers.range, Number(row.size_bytes)); await ctx.audit(db, actor, 'download.batch.start', batchId, { attempt_id: attemptId, version_ids: row.version_ids, range }); return { row, range }; }); started = true;
      const safe = await safeStored(ctx, info.row.local_path), integrity = await hashFile(safe);
      if (integrity.sha256 !== info.row.sha256 || integrity.size !== Number(info.row.size_bytes)) fail(409, 'INTEGRITY_MISMATCH', '批量包固定字节校验失败');
      const recheck = () => ctx.tx(actor, async db => { await freshActor(db, actor); await checkBatch(db, actor, batchId, true); }); await recheck();
      reply.hijack(); reply.raw.statusCode = info.range.partial ? 206 : 200;
      reply.raw.setHeader('Content-Type', 'application/zip'); reply.raw.setHeader('Content-Disposition', 'attachment; filename="documents.zip"'); reply.raw.setHeader('Cache-Control', 'no-store'); reply.raw.setHeader('X-Content-Type-Options', 'nosniff'); reply.raw.setHeader('Accept-Ranges', 'bytes'); reply.raw.setHeader('Content-Length', info.range.end - info.range.start + 1);
      if (info.range.partial) reply.raw.setHeader('Content-Range', 'bytes ' + info.range.start + '-' + info.range.end + '/' + info.row.size_bytes);
      stream = createReadStream(safe, { start: info.range.start, end: info.range.end, highWaterMark: BLOCK });
      for await (const buffer of stream) {
        if (req.raw.aborted || reply.raw.destroyed) throw new Error('BATCH_ABORTED'); await recheck();
        await new Promise<void>((resolve, reject) => { let busy = false; const timer = setInterval(() => { if (!busy) { busy = true; recheck().then(() => { busy = false; }, error => { clearInterval(timer); reply.raw.destroy(); reject(error); }); } }, 1000); reply.raw.write(buffer, error => { clearInterval(timer); if (error) reject(error); else resolve(); }); }); bytes += buffer.length;
      }
      await recheck(); if (bytes !== info.range.end - info.range.start + 1) throw new Error('BATCH_TRUNCATED');
      await new Promise<void>((resolve, reject) => { reply.raw.once('error', reject); reply.raw.end(() => resolve()); }); complete = true;
      await ctx.tx(actor, db => ctx.audit(db, actor, 'download.batch.end', batchId, { attempt_id: attemptId, state: 'server_complete', bytes_written: bytes, version_ids: info.row.version_ids, client_saved: 'unknown' }));
    } catch (error) {
      if (started) await ctx.tx(actor, db => ctx.audit(db, actor, 'download.batch.end', batchId, { attempt_id: attemptId, state: complete ? 'unknown' : 'interrupted', bytes_written: bytes, client_saved: 'unknown' })).catch(() => {});
      if (reply.raw.headersSent || reply.sent) { reply.raw.destroy(); return; } throw error;
    } finally { stream?.destroy(); batchStreams--; batchStreamTenants.delete(tenant); }
  });

  async function targetWritable(db: Queryable, actor: Actor, spaceId: string) {
    const target = await assertSpace(db, actor, spaceId, 'write');
    const binding = (await db.query('SELECT b.mode,b.state,c.state connection_state FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.space_id=$2', [actor.tenant_id, spaceId])).rows[0];
    if (binding && (binding.mode !== 'managed_readwrite' || binding.state !== 'active' || !['ready_readwrite', 'ready'].includes(binding.connection_state))) fail(409, 'TARGET_NOT_WRITABLE', '目标空间不接受平台候选'); return target;
  }
  async function organizationSnapshot(db: Queryable, actor: Actor, fileId: string, targetSpace: string, action: string, sourceVersion?: string) {
    web(actor); const sourceFile = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, fileId])).rows[0];
    if (!sourceFile || sourceFile.state !== 'active' || !sourceFile.released_version_id) fail(404, 'RESOURCE_UNAVAILABLE', '源文件不存在或无正式版本');
    if (sourceVersion && sourceFile.released_version_id !== sourceVersion) fail(412, 'SOURCE_VERSION_CHANGED', '源正式版本已改变');
    if (sourceFile.space_id === targetSpace) fail(409, 'SAME_SPACE_ORGANIZATION', '源与目标空间必须不同');
    const source = await manageRead(db, actor, sourceFile.released_version_id), before = await assertSpace(db, actor, source.space_id, 'manage'), target = await targetWritable(db, actor, targetSpace);
    const tags = (await db.query('SELECT x.id,x.revision,d.revision dimension_revision FROM tags x JOIN tag_dimensions d ON d.tenant_id=x.tenant_id AND d.id=x.dimension_id WHERE x.tenant_id=$1 AND x.id=ANY($2::uuid[]) ORDER BY x.id', [actor.tenant_id, source.tag_ids])).rows;
    const epoch = (await db.query('SELECT authz_epoch FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0]?.authz_epoch;
    const snapshot = { action, file_id: sourceFile.id, source_version_id: source.id, source_revision: sourceFile.revision, sha256: source.sha256, source_snapshot_revision: source.snapshot_revision, source_state: source.state, source_tags: tags, before: { id: before.id, revision: before.revision, policy: before.policy }, after: { id: target.id, revision: target.revision, policy: target.policy }, epoch };
    return { sourceFile, source, target, snapshot, digest: digest(snapshot) };
  }
  async function organization(db: Queryable, actor: Actor, planId: string, lock = false) {
    const row = (await db.query('SELECT * FROM organization_plans WHERE tenant_id=$1 AND id=$2 AND actor_id=$3' + (lock ? ' FOR UPDATE' : ''), [actor.tenant_id, planId, actor.id])).rows[0];
    if (!row) fail(404, 'ORGANIZATION_PLAN_UNAVAILABLE', '整理计划不存在或无权访问');
    if (row.state === 'planned' && date(row.expires_at) <= Date.now()) fail(409, 'PLAN_EXPIRED', '整理计划已过期');
    return row;
  }
  app.post('/api/v1/files/:id/organization-plans', async req => {
    const input = organizationSchema.parse(req.body), sourceFile = id(req);
    return write(req, 'content.extra.organization.plan:' + sourceFile, input, async (db, actor) => { await organizationSnapshot(db, actor, sourceFile, input.target_space_id, input.action); }, async (db, actor) => {
      const current = await organizationSnapshot(db, actor, sourceFile, input.target_space_id, input.action), planId = randomUUID();
      const row = (await db.query('INSERT INTO organization_plans(id,tenant_id,actor_id,file_id,source_version_id,action,target_space_id,source_revision,target_revision,snapshot_digest,expires_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,now()+interval \'30 minutes\')RETURNING *', [planId, actor.tenant_id, actor.id, sourceFile, current.source.id, input.action, input.target_space_id, current.sourceFile.revision, current.target.revision, current.digest])).rows[0];
      await ctx.audit(db, actor, 'organization.plan', planId, { action: input.action, file_id: sourceFile, source_version_id: current.source.id, target_space_id: input.target_space_id, snapshot_digest: current.digest, reason: input.reason, snapshot: current.snapshot });
      return { ...organizationDTO(row), before: current.snapshot.before, after: current.snapshot.after, effects: ['create_target_candidate', 'queue_review', ...(input.action === 'move' ? ['explicit_finalize_required'] : [])], source_constraints_retained: true };
    });
  });
  app.get('/api/v1/organization-plans/:id', req => run(req, async (db, actor) => {
    const row = await organization(db, actor, id(req));
    if (row.state === 'finalized') { const target = await assertVersion(db, actor, row.target_candidate_id, 'read'); await assertSpace(db, actor, target.space_id, 'manage'); const source = (await db.query('SELECT space_id FROM files WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.file_id])).rows[0]; if (!source) fail(404, 'RESOURCE_UNAVAILABLE', '来源当前不可用'); await assertSpace(db, actor, source.space_id, 'manage'); }
    else { await manageRead(db, actor, row.source_version_id); await targetWritable(db, actor, row.target_space_id); }
    return { ...organizationDTO(row), source_constraints_retained: true, moved: row.state === 'finalized' };
  }));
  let organizations = 0; const organizationTenants = new Set<string>();
  app.post('/api/v1/organization-plans/:id/commit', async req => {
    const input = commitSchema.parse(req.body), actor = await principal(req), planId = id(req); web(actor);
    if (typeof req.headers['idempotency-key'] !== 'string' || !/^[A-Za-z0-9_-]{16,80}$/.test(req.headers['idempotency-key'])) fail(422, 'IDEMPOTENCY_KEY_REQUIRED', '整理提交需要16—80字符幂等键');
    if (organizations >= 2 || organizationTenants.has(actor.tenant_id!)) fail(429, 'ORGANIZATION_BUSY', '文件整理容量繁忙', true);
    organizations++; organizationTenants.add(actor.tenant_id!); let prepared: Row | undefined, temporary: string | undefined;
    try {
      prepared = await ctx.tx(actor, async db => {
        await freshActor(db, actor); const plan = await organization(db, actor, planId, true);
        if (plan.snapshot_digest !== input.snapshot_digest) fail(412, 'SNAPSHOT_CHANGED', '整理确认摘要不匹配'); matched(req, plan.source_revision);
        if (plan.state === 'finalized') { const target = await assertVersion(db, actor, plan.target_candidate_id, 'read'); await assertSpace(db, actor, target.space_id, 'manage'); return { plan, reused: true }; }
        if (plan.state === 'pending_review' || plan.state === 'copied') { await manageRead(db, actor, plan.source_version_id); await targetWritable(db, actor, plan.target_space_id); return { plan, reused: true }; }
        if (plan.state !== 'planned') fail(409, 'ORGANIZATION_STATE_UNKNOWN', '整理已开始，请查询原计划结果，不要重复复制');
        const current = await organizationSnapshot(db, actor, plan.file_id, plan.target_space_id, plan.action, plan.source_version_id);
        if (current.digest !== input.snapshot_digest || current.sourceFile.revision !== plan.source_revision || current.target.revision !== plan.target_revision) fail(412, 'SNAPSHOT_CHANGED', '源内容、标签或目标受众已经改变');
        const result = await idempotent(db, actor, 'content.extra.organization.commit:' + planId, req.headers['idempotency-key'], input, async () => {
          await db.query('UPDATE organization_plans SET state=\'preparing\' WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, planId]);
          await ctx.audit(db, actor, 'organization.commit.start', planId, { source_version_id: current.source.id, target_space_id: plan.target_space_id, snapshot_digest: current.digest }); return { plan_id: planId };
        });
        return { plan, current, reused: false, result };
      });
      if (prepared.reused) return json(req, { ...organizationDTO(prepared.plan), source_constraints_retained: true, moved: prepared.plan.state === 'finalized' });
      const source = prepared.current.source, fileId = randomUUID(), candidateId = randomUUID();
      const diskReservation = await reserveDisk(ctx, actor, 'organization:' + planId, 'snapshot', Number(source.size_bytes));
      const directory = await boundedPath(ctx.config.dataDir, 'blobs', actor.tenant_id!, fileId); await fs.mkdir(directory, { recursive: true });
      temporary = await boundedPath(ctx.config.dataDir, 'blobs', actor.tenant_id!, fileId, candidateId + '.part');
      const final = await boundedPath(ctx.config.dataDir, 'blobs', actor.tenant_id!, fileId, candidateId + '.blob');
      await materializeVersion(actor, source, temporary, 'read'); await fs.rename(temporary, final); temporary = undefined; await retainDisk(ctx, actor, diskReservation, Number(source.size_bytes));
      const result = await ctx.tx(actor, async db => {
        const plan = await organization(db, actor, planId, true), current = await organizationSnapshot(db, actor, plan.file_id, plan.target_space_id, plan.action, plan.source_version_id);
        if (plan.state !== 'preparing' || current.digest !== input.snapshot_digest) fail(412, 'SNAPSHOT_CHANGED', '复制过程中源或目标策略改变');
        const bindings = (await db.query('SELECT mode FROM storage_bindings WHERE tenant_id=$1 AND space_id=$2', [actor.tenant_id, plan.target_space_id])).rows;
        await db.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [fileId, actor.tenant_id, plan.target_space_id, source.file_name, actor.id]);
        const sourceInfo = { origin: 'organization', organization_plan_id: plan.id, source_version_ids: [source.id], original_uploaded_by: source.uploaded_by, scan_state: 'not_scanned', organization_action: plan.action };
        const candidate = (await db.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,local_path,tag_ids,storage_state,source,state)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,\'queued_review\')RETURNING *', [candidateId, actor.tenant_id, fileId, plan.target_space_id, actor.id, source.file_name, source.mime, source.size_bytes, source.sha256, final, source.tag_ids, bindings[0]?.mode === 'managed_readwrite' ? 'writing' : 'local', JSON.stringify(sourceInfo)])).rows[0];
        const submissionId = randomUUID(); await db.query('INSERT INTO ingest_submissions(id,tenant_id,actor_id,candidate_ids)VALUES($1,$2,$3,$4)', [submissionId, actor.tenant_id, actor.id, [candidateId]]);
        const job = await queueJob(db, actor, 'content.parse', { version_id: candidateId });
        const updated = (await db.query('UPDATE organization_plans SET state=\'pending_review\',target_candidate_id=$4,target_file_id=$5 WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 RETURNING *', [actor.tenant_id, planId, actor.id, candidateId, fileId])).rows[0];
        await ctx.audit(db, actor, 'organization.commit.end', planId, { state: 'pending_review', target_file_id: fileId, target_candidate_id: candidateId, submission_id: submissionId, parse_job_id: job, source_version_id: source.id, sha256: source.sha256, source_constraints_retained: true });
        return { ...organizationDTO(updated), candidate: versionDTO(candidate), submission_id: submissionId, moved: false, source_constraints_retained: true };
      });
      return json(req, result);
    } catch (error) {
      if (prepared && !prepared.reused) await ctx.tx(actor, async db => { await db.query('UPDATE organization_plans SET state=\'needs_attention\' WHERE tenant_id=$1 AND id=$2 AND state=\'preparing\'', [actor.tenant_id, planId]); await ctx.audit(db, actor, 'organization.commit.end', planId, { state: 'needs_attention', error_code: error instanceof ApiError ? error.code : 'ORGANIZATION_FAILED' }); }).catch(() => {});
      throw error;
    } finally { if (temporary) await fs.unlink(temporary).catch(() => {}); organizations--; organizationTenants.delete(actor.tenant_id!); }
  });
  app.post('/api/v1/organization-plans/:id/finalize', async req => {
    const input = commitSchema.parse(req.body), planId = id(req);
    return write(req, 'content.extra.organization.finalize:' + planId, input, async (db, actor) => {
      const plan = await organization(db, actor, planId); web(actor);
      if (plan.state === 'finalized') { const target = await assertVersion(db, actor, plan.target_candidate_id, 'read'); await assertSpace(db, actor, target.space_id, 'manage'); const source = (await db.query('SELECT space_id FROM files WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, plan.file_id])).rows[0]; if (!source) fail(404, 'RESOURCE_UNAVAILABLE', '来源当前不可用'); await assertSpace(db, actor, source.space_id, 'manage'); }
      else { await manageRead(db, actor, plan.source_version_id); await targetWritable(db, actor, plan.target_space_id); }
    }, async (db, actor) => {
      const plan = await organization(db, actor, planId, true); if (plan.action !== 'move') fail(409, 'NOT_A_MOVE_PLAN', '复制计划没有源归属收尾动作');
      if (plan.snapshot_digest !== input.snapshot_digest) fail(412, 'SNAPSHOT_CHANGED', '整理摘要不匹配'); matched(req, plan.source_revision);
      if (plan.state === 'finalized') return { ...organizationDTO(plan), moved: true, source_constraints_retained: true };
      if (plan.state !== 'pending_review') fail(409, 'TARGET_PENDING_REVIEW', '目标候选尚未准备');
      await db.query('SELECT id FROM files WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id FOR UPDATE', [actor.tenant_id, [plan.file_id, plan.target_file_id]]);
      const current = await organizationSnapshot(db, actor, plan.file_id, plan.target_space_id, plan.action, plan.source_version_id);
      if (current.sourceFile.revision !== plan.source_revision || current.target.revision !== plan.target_revision) fail(412, 'SNAPSHOT_CHANGED', '源文件或目标空间修订已改变');
      const original = (await db.query('SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action=\'organization.plan\' ORDER BY occurred_at DESC LIMIT 1', [actor.tenant_id, plan.id])).rows[0]?.detail?.snapshot;
      if (!original || digest({ ...original, epoch: 0 }) !== digest({ ...current.snapshot, epoch: 0 })) fail(412, 'SNAPSHOT_CHANGED', '源安全约束或目标受众已改变，请重新生成整理计划');
      if (!plan.target_candidate_id || !plan.target_file_id) fail(409, 'TARGET_PENDING_REVIEW', '目标候选尚未创建或放行');
      const target = await assertVersion(db, actor, plan.target_candidate_id, 'read'); await assertSpace(db, actor, target.space_id, 'manage');
      if (target.file_id !== plan.target_file_id || target.space_id !== plan.target_space_id || target.state !== 'released' || target.released_version_id !== target.id || target.sha256 !== current.source.sha256 || target.source?.organization_plan_id !== plan.id || canonical(target.source?.source_version_ids) !== canonical([plan.source_version_id]) || canonical([...target.tag_ids].sort()) !== canonical([...current.source.tag_ids].sort())) fail(409, 'TARGET_MANIFEST_MISMATCH', '正式目标与原整理清单不一致');
      // Relocated hides ordinary source discovery, not its immutable bytes or
      // authority. The PDP accepts this state ONLY during internal source walks.
      await db.query('UPDATE files SET state=\'relocated\',revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND revision=$3', [actor.tenant_id, plan.file_id, plan.source_revision]);
      const updated = (await db.query('UPDATE organization_plans SET state=\'finalized\' WHERE tenant_id=$1 AND id=$2 RETURNING *', [actor.tenant_id, plan.id])).rows[0];
      await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]);
      await ctx.audit(db, actor, 'organization.finalize', plan.id, { source_file_id: plan.file_id, source_version_id: plan.source_version_id, target_file_id: plan.target_file_id, target_candidate_id: target.id, source_state: 'relocated', source_constraints_retained: true, original_bytes_deleted: false });
      return { ...organizationDTO(updated), moved: true, source_constraints_retained: true };
    });
  });
}
