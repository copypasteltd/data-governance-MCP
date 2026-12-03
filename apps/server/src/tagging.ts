import fs from 'node:fs/promises';
import path from 'node:path';
import { createReadStream } from 'node:fs';
import type { FileHandle } from 'node:fs/promises';
import { createHash, randomUUID } from 'node:crypto';
import type { Readable } from 'node:stream';
import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import { uuid, type Actor } from '@ekg/contracts';
import type { Context, Queryable } from './types.js';
import { ApiError, fail, json, requireRole, requireTenant } from './types.js';
import { assertSpace, assertVersion, checkTagAccess, freshActor } from './authz.js';
import { canonical, idempotent, queueJob } from './db.js';
import { boundedPath, versionDTO } from './content.js';
import { reserveDisk, retainDisk, releaseDisk } from './storage/usage.js';
import {requireRecentAuthentication} from './auth.js';

type Row = Record<string, any>;
const MAX_BYTES = 200 * 1024 * 1024, BLOCK = 256 * 1024;
const planSchema = z.object({ tag_ids: z.array(uuid).max(40), reason: z.string().trim().min(1).max(2000) }).strict();
const commitSchema = z.object({ snapshot_digest: z.string().regex(/^[a-f0-9]{64}$/) }).strict();
const batchSchema = z.object({ items: z.array(planSchema.extend({ file_id: uuid }).strict()).min(1).max(20) }).strict();
function hash(value: unknown) { return createHash('sha256').update(canonical(value)).digest('hex'); }
function planId(req: FastifyRequest) { return uuid.parse((req.params as Row).id); }
function idempotencyKey(value: unknown) { if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{16,80}$/.test(value)) fail(422, 'IDEMPOTENCY_KEY_REQUIRED', '请提供16—80字符幂等键'); return value; }
function revision(req: FastifyRequest, expected: number) { if (String(req.headers['if-match'] || '').replace(/^"|"$/g, '') !== String(expected)) fail(412, 'SNAPSHOT_CHANGED', '文件基础修订已经改变'); }
function dto(row: Row) { return { id: row.id, file_id: row.file_id, source_version_id: row.source_version_id, file_revision: row.file_revision, source_revision: row.file_revision, tag_ids: row.tag_ids, snapshot_digest: row.snapshot_digest, state: row.state, candidate_id: row.candidate_id || null, expires_at: row.expires_at, created_at: row.created_at }; }
async function writeAll(handle: FileHandle, buffer: Buffer) { let at = 0; while (at < buffer.length) { const written = await handle.write(buffer, at, buffer.length - at); if (!written.bytesWritten) throw new Error('SHORT_WRITE'); at += written.bytesWritten; } }
async function localPath(ctx: Context, value: string) {
  const root = await fs.realpath(ctx.config.dataDir), absolute = path.resolve(value), relative = path.relative(root, absolute);
  if (!relative || relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) fail(409, 'UNSAFE_STORAGE_PATH', '来源路径超出受控目录');
  await boundedPath(root, ...relative.split(path.sep)); const actual = await fs.realpath(absolute);
  if (actual !== absolute || !(await fs.lstat(actual)).isFile()) fail(409, 'UNSAFE_STORAGE_PATH', '来源不是受控普通文件'); return actual;
}

export async function registerTagging(ctx: Context) {
  async function actor(req: FastifyRequest) { const current = await ctx.authenticate(req); requireTenant(current); if (current.kind !== 'web') fail(403, 'WEB_SECURITY_ADMIN_REQUIRED', '重分类只允许企业安全管理员在Web发起'); return current; }
  async function administrator(db: Queryable, current: Actor) { await freshActor(db, current); if (current.kind !== 'web') fail(403, 'WEB_SECURITY_ADMIN_REQUIRED', '重分类只允许企业安全管理员在Web发起'); requireRole(current, ['tenant_admin']); }
  async function targetWritable(db: Queryable, current: Actor, spaceId: string) {
    await assertSpace(db, current, spaceId, 'manage'); const space = await assertSpace(db, current, spaceId, 'write');
    const binding = (await db.query('SELECT b.id,b.revision,b.mode,b.state,c.state connection_state,c.config_revision FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.space_id=$2 FOR SHARE OF b,c', [current.tenant_id, spaceId])).rows[0];
    if (binding && (binding.mode !== 'managed_readwrite' || binding.state !== 'active' || !['ready_readwrite', 'ready'].includes(binding.connection_state))) fail(409, 'TARGET_NOT_WRITABLE', '当前绑定不接受平台新版本候选');
    return { space, binding: binding || null };
  }
  /** Bind every source authority, including ancestor directory conditions and
   * every referenced tag/dimension revision. An ordinary retag never removes a
   * prior source gate; the old exact version remains in candidate lineage. */
  async function snapshot(db: Queryable, current: Actor, fileId: string, tagIds: string[]) {
    await administrator(db, current);
    const file = (await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR SHARE', [current.tenant_id, fileId])).rows[0];
    if (!file || file.state !== 'active' || !file.released_version_id) fail(404, 'RESOURCE_UNAVAILABLE', '文件不存在或当前没有可用正式版本');
    const source = await assertVersion(db, current, file.released_version_id, 'read'), target = await targetWritable(db, current, file.space_id);
    if (Number(source.size_bytes) < 1 || Number(source.size_bytes) > MAX_BYTES) fail(413, 'FILE_SIZE_LIMIT', '重分类单项最多200MiB');
    const nodes: Row[] = [], visited = new Set<string>();
    async function walk(version: string, ancestry = new Set<string>()) {
      if (ancestry.has(version) || ancestry.size >= 30 || nodes.length >= 30) fail(409, 'SOURCE_GRAPH_LIMIT', '来源关系过深或存在循环');
      if (visited.has(version)) return; visited.add(version); const next = new Set(ancestry); next.add(version);
      const node = (await db.query('SELECT v.id,v.file_id,v.space_id,v.file_name,v.mime,v.sha256,v.size_bytes,v.snapshot_revision,v.tag_ids,v.state,v.security_state,v.storage_state,v.source,v.locator,f.state file_state,f.revision file_revision,f.released_version_id,f.directory_id,f.policy file_policy,s.revision space_revision,s.policy space_policy,s.state space_state FROM file_versions v JOIN files f ON f.tenant_id=v.tenant_id AND f.id=v.file_id JOIN spaces s ON s.tenant_id=v.tenant_id AND s.id=v.space_id WHERE v.tenant_id=$1 AND v.id=$2 FOR SHARE OF v,f,s', [current.tenant_id, version])).rows[0];
      if (!node || node.state !== 'released' || node.security_state !== 'passed' || !['local', 'ready'].includes(node.storage_state)) fail(409, 'SOURCE_UNAVAILABLE', '来源版本不再可用');
      const directories: Row[] = []; let directory = node.directory_id;
      while (directory) { if (directories.some(row => row.id === directory) || directories.length >= 30) fail(409, 'DIRECTORY_CHANGED', '目录继承不可用'); const row = (await db.query('SELECT id,parent_id,revision,policy,space_id FROM directories WHERE tenant_id=$1 AND id=$2 FOR SHARE', [current.tenant_id, directory])).rows[0]; if (!row || row.space_id !== node.space_id) fail(409, 'DIRECTORY_CHANGED', '目录不属于当前空间'); directories.push(row); directory = row.parent_id; }
      const conditionIds = [node.space_policy, node.file_policy, ...directories.map(row => row.policy)].flatMap(policy => (policy?.tag_conditions || []).flatMap((condition: Row) => condition.value_ids || []));
      const allIds = [...new Set([...(node.tag_ids || []), ...conditionIds, ...(version === source.id ? tagIds : [])])].sort();
      const tags = allIds.length ? (await db.query('SELECT t.id,t.dimension_id,t.name,t.allow_groups,t.deny_groups,t.revision,d.kind,d.operator,d.revision dimension_revision FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id WHERE t.tenant_id=$1 AND t.id=ANY($2::uuid[]) ORDER BY t.id FOR SHARE OF t,d', [current.tenant_id, allIds])).rows : [];
      if (tags.length !== allIds.length || tags.some(row => !['classification', 'security'].includes(row.kind))) fail(422, 'INVALID_TAGS', '标签必须为当前企业有效分类或安全标签');
      const children = node.source?.source_version_ids || []; if (!Array.isArray(children) || children.length > 30) fail(409, 'SOURCE_GRAPH_LIMIT', '来源关系无效');
      nodes.push({ ...node, directories, tags, children });
      for (const child of children) await walk(uuid.parse(child), next);
    }
    await walk(source.id);
    if (!await checkTagAccess(db, current, tagIds)) fail(403, 'TAG_REVIEW_SCOPE_REQUIRED', '新安全标签不允许当前主体审核，不能提交不可处理的候选');
    const tenant = (await db.query('SELECT authz_epoch,settings FROM tenants WHERE id=$1', [current.tenant_id])).rows[0];
    const value = { tenant_id: current.tenant_id, actor_id: current.id, file_id: file.id, file_revision: file.revision, source_version_id: source.id, new_tag_ids: tagIds, source_nodes: nodes.sort((a, b) => a.id.localeCompare(b.id)), target_binding: target.binding, epoch: tenant.authz_epoch, require_scan: !!(tenant.settings?.require_scan || tenant.settings?.mandatory_scan || tenant.settings?.malware_scan_required || tenant.settings?.security?.mandatory_scan) };
    return { file, source, value, digest: hash(value) };
  }
  async function load(db: Queryable, current: Actor, id: string, lock = false) {
    const row = (await db.query('SELECT * FROM tagging_plans WHERE tenant_id=$1 AND id=$2 AND actor_id=$3' + (lock ? ' FOR UPDATE' : ''), [current.tenant_id, id, current.id])).rows[0];
    if (!row) fail(404, 'TAGGING_PLAN_UNAVAILABLE', '重分类计划不存在或无权访问');
    if (row.state === 'planned' && new Date(row.expires_at).getTime() <= Date.now()) fail(409, 'PLAN_EXPIRED', '重分类计划已过期'); return row;
  }
  async function createPlan(current: Actor, fileId: string, input: z.infer<typeof planSchema>, key: string, operation: string) {
    const tags = [...input.tag_ids].sort(); if (new Set(tags).size !== tags.length) fail(422, 'DUPLICATE_TAGS', '标签列表不能重复');
    return ctx.tx(current, async db => {
      const currentSnapshot = await snapshot(db, current, fileId, tags);
      if (canonical([...currentSnapshot.source.tag_ids].sort()) === canonical(tags)) fail(409, 'NO_TAG_CHANGE', '标签集合没有改变');
      return idempotent(db, current, operation, key, { file_id: fileId, ...input, tag_ids: tags }, async () => {
        const id = randomUUID(), row = (await db.query('INSERT INTO tagging_plans(id,tenant_id,actor_id,file_id,source_version_id,file_revision,tag_ids,reason,snapshot,snapshot_digest,state,expires_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,\'planned\',now()+interval \'30 minutes\')RETURNING *', [id, current.tenant_id, current.id, fileId, currentSnapshot.source.id, currentSnapshot.file.revision, tags, input.reason, JSON.stringify(currentSnapshot.value), currentSnapshot.digest])).rows[0];
        const oldSecurity = currentSnapshot.value.source_nodes.find(row => row.id === currentSnapshot.source.id)?.tags.filter((tag: Row) => tag.kind === 'security' && currentSnapshot.source.tag_ids.includes(tag.id)).map((tag: Row) => tag.id) || [];
        const effects = { before_tag_ids: currentSnapshot.source.tag_ids, after_tag_ids: tags, added_tag_ids: tags.filter(id => !currentSnapshot.source.tag_ids.includes(id)), removed_tag_ids: currentSnapshot.source.tag_ids.filter((id: string) => !tags.includes(id)), retained_source_security_tag_ids: oldSecurity, ordinary_source_intersection_retained: true, independent_declassification: false, automatic_release: false };
        await ctx.audit(db, current, 'tagging.plan', id, { file_id: fileId, source_version_id: currentSnapshot.source.id, reason: input.reason, snapshot_digest: currentSnapshot.digest, ...effects });
        return { ...dto(row), ...effects };
      });
    });
  }
  ctx.app.post('/api/v1/files/:id/tagging-plans', async req => { const current = await actor(req), input = planSchema.parse(req.body); return json(req, await createPlan(current, planId(req), input, idempotencyKey(req.headers['idempotency-key']), 'tagging.plan:' + planId(req))); });
  ctx.app.get('/api/v1/tagging-plans/:id', async req => {
    const current = await actor(req); return json(req, await ctx.tx(current, async db => { await administrator(db, current); const row = await load(db, current, planId(req)); await assertVersion(db, current, row.source_version_id, 'read'); await assertSpace(db, current, (await db.query('SELECT space_id FROM files WHERE tenant_id=$1 AND id=$2', [current.tenant_id, row.file_id])).rows[0].space_id, 'manage'); return dto(row); }));
  });
  ctx.app.post('/api/v1/tagging-plans/batches', async req => {
    const current = await actor(req), input = batchSchema.parse(req.body), parentKey = idempotencyKey(req.headers['idempotency-key']);
    await ctx.tx(current, db => administrator(db, current)); const results = [];
    for (let index = 0; index < input.items.length; index++) { const item = input.items[index]!; try { const data = await createPlan(current, item.file_id, { tag_ids: item.tag_ids, reason: item.reason }, hash({ key: parentKey, index }), 'tagging.batch.plan:' + index); results.push({ index, file_id: item.file_id, success: true, data }); } catch (error) { if (!(error instanceof ApiError)) throw error; results.push({ index, file_id: item.file_id, success: false, error: { code: error.code, message: error.message, retryable: error.retryable } }); } }
    return json(req, { state: results.every(row => row.success) ? 'planned' : 'completed_mixed', items: results });
  });

  async function copySource(current: Actor, source: Row, destination: string) {
    const handle = await fs.open(destination, 'wx', 0o600), checksum = createHash('sha256'); let bytes = 0, stream: Readable | undefined;
    const timer = setTimeout(() => stream?.destroy(new ApiError(409, 'TAGGING_COPY_TIMEOUT', '重分类固定字节复制超时')), 60000);
    try {
      if (ctx.storage?.readVersion) { const opened = await ctx.storage.readVersion(current, source); if (opened.stream) stream = opened.stream; else if (opened.path) stream = createReadStream(await localPath(ctx, opened.path), { highWaterMark: BLOCK }); else fail(503, 'STORAGE_UNAVAILABLE', '固定来源当前不可读'); }
      else stream = createReadStream(await localPath(ctx, source.local_path), { highWaterMark: BLOCK });
      for await (const raw of stream!) { const buffer = Buffer.isBuffer(raw) ? raw : Buffer.from(raw); for (let at = 0; at < buffer.length; at += BLOCK) { await ctx.tx(current, db => assertVersion(db, current, source.id, 'read')); const part = buffer.subarray(at, at + BLOCK); bytes += part.length; if (bytes > Number(source.size_bytes) || bytes > MAX_BYTES) fail(413, 'SOURCE_SIZE_MISMATCH', '来源超出批准的字节范围'); checksum.update(part); await writeAll(handle, part); } }
      if (bytes !== Number(source.size_bytes) || checksum.digest('hex') !== source.sha256) fail(409, 'INTEGRITY_MISMATCH', '来源固定字节校验失败'); await handle.sync();
    } finally { clearTimeout(timer); stream?.destroy(); await handle.close(); }
  }
  let active = 0; const activeTenants = new Set<string>();
  ctx.app.post('/api/v1/tagging-plans/:id/commit', async req => {
    const current = await requireRecentAuthentication(ctx,req), input = commitSchema.parse(req.body), id = planId(req), key = idempotencyKey(req.headers['idempotency-key']);
    if (active >= 2 || activeTenants.has(current.tenant_id!)) fail(429, 'TAGGING_BUSY', '重分类复制容量繁忙', true); active++; activeTenants.add(current.tenant_id!);
    let preparation: Row | undefined, temporary: string | undefined, final: string | undefined, disk: string | undefined, renamed = false;
    try {
      preparation = await ctx.tx(current, async db => {
        await administrator(db, current); const row = await load(db, current, id, true); revision(req, row.file_revision);
        if (row.snapshot_digest !== input.snapshot_digest) fail(412, 'SNAPSHOT_CHANGED', '重分类确认摘要不匹配');
        if (row.candidate_id) { if (!await checkTagAccess(db, current, row.tag_ids)) fail(404, 'TAGGING_PLAN_UNAVAILABLE', '当前安全标签约束不允许访问此回执'); await assertVersion(db, current, row.source_version_id, 'read'); await assertSpace(db, current, (await db.query('SELECT space_id FROM files WHERE tenant_id=$1 AND id=$2', [current.tenant_id, row.file_id])).rows[0].space_id, 'manage'); return { row, reused: true }; }
        if (row.state !== 'planned') fail(409, 'TAGGING_STATE_UNKNOWN', '重分类已开始，请查询原计划结果，不要重复复制');
        const now = await snapshot(db, current, row.file_id, row.tag_ids);
        if (now.source.id !== row.source_version_id || now.file.revision !== row.file_revision || now.digest !== row.snapshot_digest) fail(412, 'SNAPSHOT_CHANGED', '源版本、当前策略、目录或标签已经变化');
        await idempotent(db, current, 'tagging.commit:' + id, key, input, async () => { await db.query('UPDATE tagging_plans SET state=\'preparing\' WHERE tenant_id=$1 AND id=$2', [current.tenant_id, id]); await ctx.audit(db, current, 'tagging.commit.start', id, { file_id: row.file_id, source_version_id: row.source_version_id, new_tag_ids: row.tag_ids, snapshot_digest: row.snapshot_digest, effects: ['new_candidate', 'queue_review'], automatic_release: false }); return { id }; });
        return { row, now, reused: false };
      });
      if (preparation.reused) return json(req, await ctx.tx(current, async db => { const candidate = (await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2', [current.tenant_id, preparation!.row.candidate_id])).rows[0]; return { ...dto(preparation!.row), candidate: versionDTO(candidate), source_intersection_retained: true, automatic_release: false }; }));
      const row = preparation.row, source = preparation.now.source, candidate = randomUUID();
      disk = await reserveDisk(ctx, current, 'tagging:' + id, 'snapshot', Number(source.size_bytes));
      const directory = await boundedPath(ctx.config.dataDir, 'staging', current.tenant_id!); await fs.mkdir(directory, { recursive: true }); temporary = await boundedPath(ctx.config.dataDir, 'staging', current.tenant_id!, candidate + '.part'); final = await boundedPath(ctx.config.dataDir, 'staging', current.tenant_id!, candidate + '.blob');
      await copySource(current, source, temporary); await fs.rename(temporary, final); renamed = true; temporary = undefined; await retainDisk(ctx, current, disk!, Number(source.size_bytes));
      const result = await ctx.tx(current, async db => {
        await administrator(db, current); const plan = await load(db, current, id, true), now = await snapshot(db, current, plan.file_id, plan.tag_ids);
        if (plan.state !== 'preparing' || now.digest !== plan.snapshot_digest || now.source.id !== plan.source_version_id || now.file.revision !== plan.file_revision) fail(412, 'SNAPSHOT_CHANGED', '复制过程中源内容或策略已改变');
        const bound = now.value.target_binding;
        const provenance = { origin: 'tagging', tagging_plan_id: id, base_version_id: source.id, source_version_ids: [source.id], scan_state: 'not_scanned', source_sha256: source.sha256, previous_tag_ids: source.tag_ids, security_tags_released: false };
        const created = (await db.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,local_path,state,security_state,processing_state,storage_state,tag_ids,source)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,\'queued_review\',\'pending\',\'pending\',$11,$12,$13)RETURNING *', [candidate, current.tenant_id, source.file_id, source.space_id, current.id, source.file_name, source.mime, source.size_bytes, source.sha256, final, bound ? 'writing' : 'local', plan.tag_ids, JSON.stringify(provenance)])).rows[0];
        const submission = randomUUID(); await db.query('INSERT INTO ingest_submissions(id,tenant_id,actor_id,candidate_ids)VALUES($1,$2,$3,$4)', [submission, current.tenant_id, current.id, [candidate]]); const job = await queueJob(db, current, 'content.parse', { version_id: candidate });
        const updated = (await db.query('UPDATE tagging_plans SET state=\'queued_review\',candidate_id=$3 WHERE tenant_id=$1 AND id=$2 AND state=\'preparing\' RETURNING *', [current.tenant_id, id, candidate])).rows[0]; if (!updated) fail(409, 'TAGGING_STATE_CHANGED', '重分类状态已改变');
        await ctx.audit(db, current, 'tagging.commit.end', id, { state: 'queued_review', candidate_id: candidate, file_id: source.file_id, source_version_id: source.id, sha256: source.sha256, before_tag_ids: source.tag_ids, after_tag_ids: plan.tag_ids, submission_id: submission, parse_job_id: job, original_bytes_mutated: false, source_intersection_retained: true, automatic_release: false });
        return { ...dto(updated), candidate: versionDTO(created), submission_id: submission, source_intersection_retained: true, automatic_release: false };
      }); return json(req, result);
    } catch (error) {
      if (preparation && !preparation.reused) await ctx.tx(current, async db => { await db.query('UPDATE tagging_plans SET state=\'needs_attention\' WHERE tenant_id=$1 AND id=$2 AND state=\'preparing\'', [current.tenant_id, id]); await ctx.audit(db, current, 'tagging.commit.end', id, { state: 'needs_attention', error_code: error instanceof ApiError ? error.code : 'TAGGING_COPY_FAILED', capacity_released: false, outcome: 'unknown_until_reconciled' }); }).catch(() => {});
      throw error;
    } finally {
      if (temporary) { let removed = false; try { await fs.unlink(temporary); removed = true; } catch (error: any) { removed = error.code === 'ENOENT'; } if (removed && disk && !renamed) await releaseDisk(ctx, current, disk); }
      // A renamed orphan is retained and counted until a manifest-based
      // reconciliation; no uncertain filesystem effect is labelled rolled back.
      active--; activeTenants.delete(current.tenant_id!);
    }
  });
}
