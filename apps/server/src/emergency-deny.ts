import { createHash, randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import { freshActor, assertSpace } from './authz.js';
import { requireRecentAuthentication } from './auth.js';
import { canonical } from './db.js';
import { fail, json, requireRole, requireTenant, type Context, type Queryable } from './types.js';

type Row = Record<string, any>;
export type EmergencyTarget = { space_id?: string; file_id?: string; version_id?: string; directory_id?: string | null };
const uuid = z.string().uuid();
const targetSchema = z.object({ target_type: z.enum(['space', 'file', 'version', 'directory']), target_id: uuid, reason: z.string().trim().min(3).max(2000) }).strict();
const revokeSchema = z.object({ reason: z.string().trim().min(3).max(2000) }).strict();
const pageSchema = z.object({ limit: z.coerce.number().int().min(1).max(50).default(20), offset: z.coerce.number().int().min(0).max(100000).default(0) }).strict();
const empty = z.object({}).strict();
const hash = (value: string) => createHash('sha256').update(value).digest('hex');

/** Deny only: absence of a pause never grants access; caller must still run the PDP. */
export async function assertEmergencyAccess(db: Queryable, actor: Actor, target: EmergencyTarget): Promise<void> {
 const tenant = requireTenant(actor);
 const blocked = await db.query(
  "SELECT id FROM emergency_denials WHERE tenant_id=$1 AND revoked_at IS NULL AND ((target_type='space' AND space_id=$2) OR (target_type='file' AND file_id=$3) OR (target_type='version' AND version_id=$4) OR (target_type='directory' AND directory_id=$5)) LIMIT 1",
  [tenant, target.space_id || null, target.file_id || null, target.version_id || null, target.directory_id || null]);
 if (blocked.rowCount) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
}
/** Hard-policy hook for audience-waived sources. Metadata review is not a text permit. */
export async function assertEmergencyHardPolicyGate(db: Queryable, actor: Actor, target: EmergencyTarget): Promise<void> {
 await assertEmergencyAccess(db, actor, target);
 let id = target.directory_id; const seen = new Set<string>();
 while (id) {
  if (seen.has(id) || seen.size >= 30) fail(403, 'DIRECTORY_CONSTRAINT', '目录继承不可用');
  seen.add(id);
  const row = (await db.query('SELECT id,parent_id,space_id FROM directories WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id])).rows[0];
  if (!row || target.space_id && row.space_id !== target.space_id) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
  await assertEmergencyAccess(db, actor, { directory_id: row.id }); id = row.parent_id;
 }
}
async function administrator(db: Queryable, actor: Actor): Promise<void> {
 if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '紧急收紧治理只允许Web会话');
 requireTenant(actor); await freshActor(db, actor); requireRole(actor, ['tenant_admin']);
 const selected = await db.query('SELECT 1 FROM sessions WHERE id=$1 AND account_id=$2 AND tenant_id=$3 AND NOT platform AND revoked_at IS NULL AND expires_at>now()', [actor.session_id, actor.id, actor.tenant_id]);
 if (!selected.rowCount) fail(401, 'SESSION_EXPIRED', '当前企业会话已失效');
}
async function authorizeTarget(db: Queryable, actor: Actor, type: string, id: string): Promise<EmergencyTarget> {
 let refs: EmergencyTarget;
 if (type === 'space') {
  const row = (await db.query('SELECT id FROM spaces WHERE tenant_id=$1 AND id=$2 FOR SHARE', [actor.tenant_id, id])).rows[0];
  if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用'); refs = { space_id: row.id };
 } else if (type === 'file') {
  const row = (await db.query('SELECT id,space_id FROM files WHERE tenant_id=$1 AND id=$2 FOR SHARE', [actor.tenant_id, id])).rows[0];
  if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用'); refs = { space_id: row.space_id, file_id: row.id };
 } else if (type === 'version') {
  const row = (await db.query('SELECT v.id,v.file_id,v.space_id FROM file_versions v JOIN files f ON f.tenant_id=v.tenant_id AND f.id=v.file_id AND f.space_id=v.space_id WHERE v.tenant_id=$1 AND v.id=$2 FOR SHARE OF v,f', [actor.tenant_id, id])).rows[0];
  if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用'); refs = { space_id: row.space_id, file_id: row.file_id, version_id: row.id };
 } else {
  const row = (await db.query('SELECT id,space_id FROM directories WHERE tenant_id=$1 AND id=$2 FOR SHARE', [actor.tenant_id, id])).rows[0];
  if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用'); refs = { space_id: row.space_id, directory_id: row.id };
 }
 await assertSpace(db, actor, refs.space_id!, 'manage'); return refs;
}
function targetId(row: Row): string { return row.target_type === 'space' ? row.space_id : row.target_type === 'file' ? row.file_id : row.target_type === 'version' ? row.version_id : row.directory_id; }
function dto(row: Row) {
 return { id: row.id, target_type: row.target_type, target_id: targetId(row), space_id: row.space_id, file_id: row.file_id, version_id: row.version_id, directory_id: row.directory_id,
  reason: row.reason, created_by: row.created_by, created_at: row.created_at, audit_pending: row.audit_pending, audit_id: row.audit_id,
  state: row.revoked_at ? 'revoked' : row.audit_pending ? 'blocked_audit_pending' : 'blocked', revoked_at: row.revoked_at, revoked_by: row.revoked_by,
  revoke_reason: row.revoke_reason, revoke_audit_id: row.revoke_audit_id };
}
function auditDetail(row: Row) {
 return { target_type: row.target_type, target_id: targetId(row), space_id: row.space_id, file_id: row.file_id, version_id: row.version_id, directory_id: row.directory_id,
  reason: row.reason, created_by: row.created_by, created_at: row.created_at, payload_hash: row.payload_hash };
}
async function locked(db: Queryable, actor: Actor, id: string): Promise<Row> {
 const row = (await db.query('SELECT * FROM emergency_denials WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id])).rows[0];
 if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
 await authorizeTarget(db, actor, row.target_type, targetId(row)); return row;
}
async function recordCreation(ctx: Context, db: Queryable, actor: Actor, row: Row): Promise<Row> {
 if (!row.audit_pending) return row;
 const auditId = await ctx.audit(db, actor, 'emergency_denial.blocked', row.id, auditDetail(row));
 return (await db.query('UPDATE emergency_denials SET audit_pending=false,audit_id=$3 WHERE tenant_id=$1 AND id=$2 AND audit_pending RETURNING *', [actor.tenant_id, row.id, auditId])).rows[0];
}
function id(request: FastifyRequest) { return uuid.parse((request.params as Row).id); }

export async function registerEmergencyDenials(ctx: Context): Promise<void> {
 ctx.app.post('/api/v1/emergency-denials', async request => {
  const actor = await requireRecentAuthentication(ctx, request), input = targetSchema.parse(request.body); empty.parse(request.query);
  const key = request.headers['idempotency-key'];
  if (typeof key !== 'string' || !/^[A-Za-z0-9_-]{16,80}$/.test(key)) fail(422, 'IDEMPOTENCY_KEY_REQUIRED', '请提供16—80字符幂等键');
  const keyHash = hash(key), payloadHash = hash(canonical(input));
  // COMMIT denial + epoch first. Audit availability is not a prerequisite for a
  // narrowing operation. Never put this transaction inside the audit try block.
  const committed = await ctx.tx(actor, async db => {
   await administrator(db, actor);
   const refs = await authorizeTarget(db, actor, input.target_type, input.target_id);
   await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['emergency-denial:' + actor.tenant_id + ':' + actor.id + ':' + keyHash]);
   const old = (await db.query('SELECT * FROM emergency_denials WHERE tenant_id=$1 AND created_by=$2 AND key_hash=$3', [actor.tenant_id, actor.id, keyHash])).rows[0];
   if (old) { if (old.payload_hash !== payloadHash) fail(409, 'IDEMPOTENCY_CONFLICT', '同一幂等键不能提交不同内容'); return old; }
   const row = (await db.query(
    'INSERT INTO emergency_denials(tenant_id,id,target_type,space_id,file_id,version_id,directory_id,reason,created_by,key_hash,payload_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *',
    [actor.tenant_id, randomUUID(), input.target_type, refs.space_id, refs.file_id || null, refs.version_id || null, refs.directory_id || null, input.reason, actor.id, keyHash, payloadHash])).rows[0];
   await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]); return row;
  });
  if (!committed.audit_pending || committed.revoked_at) return json(request, dto(committed));
  try {
   const audited = await ctx.tx(actor, async db => { await administrator(db, actor); return recordCreation(ctx, db, actor, await locked(db, actor, committed.id)); });
   return json(request, dto(audited));
  } catch {
   // Durable block remains active. Do not claim the independent audit committed.
   return json(request, dto(committed));
  }
 });
 ctx.app.get('/api/v1/emergency-denials', async request => {
  const actor = await ctx.authenticate(request), page = pageSchema.parse(request.query);
  return json(request, await ctx.tx(actor, async db => {
   await administrator(db, actor);
   const rows = await db.query('SELECT * FROM emergency_denials WHERE tenant_id=$1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3', [actor.tenant_id, page.limit + 1, page.offset]);
   return { items: rows.rows.slice(0, page.limit).map(dto), has_more: rows.rows.length > page.limit, limit: page.limit, offset: page.offset };
  }));
 });
 ctx.app.get('/api/v1/emergency-denials/by-operation/:key',async request=>{
  const actor=await ctx.authenticate(request),key=z.string().regex(/^[A-Za-z0-9_-]{16,80}$/).parse((request.params as Row).key);empty.parse(request.query);
  return json(request,await ctx.tx(actor,async db=>{await administrator(db,actor);const row=(await db.query('SELECT * FROM emergency_denials WHERE tenant_id=$1 AND created_by=$2 AND key_hash=$3',[actor.tenant_id,actor.id,hash(key)])).rows[0];if(!row)fail(404,'OPERATION_NOT_FOUND','当前身份没有该操作记录');return dto(row);}));
 });
 ctx.app.get('/api/v1/emergency-denials/:id', async request => {
  const actor = await ctx.authenticate(request), rowId = id(request); empty.parse(request.query);
  return json(request, await ctx.tx(actor, async db => { await administrator(db, actor);
   const row = (await db.query('SELECT * FROM emergency_denials WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, rowId])).rows[0];
   if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用'); return dto(row);
  }));
 });
 ctx.app.post('/api/v1/emergency-denials/:id/reconcile-audit', async request => {
  const actor = await requireRecentAuthentication(ctx, request), rowId = id(request); empty.parse(request.body ?? {}); empty.parse(request.query);
  return json(request, await ctx.tx(actor, async db => { await administrator(db, actor); return dto(await recordCreation(ctx, db, actor, await locked(db, actor, rowId))); }));
 });
 ctx.app.post('/api/v1/emergency-denials/:id/revoke', async request => {
  const actor = await requireRecentAuthentication(ctx, request), rowId = id(request), input = revokeSchema.parse(request.body); empty.parse(request.query);
  return json(request, await ctx.tx(actor, async db => {
   await administrator(db, actor); let row = await locked(db, actor, rowId);
   if (row.revoked_at) return dto(row);
   // Both audits commit WITH recovery. An exception rolls back recovery, not deny.
   row = await recordCreation(ctx, db, actor, row);
   const auditId = await ctx.audit(db, actor, 'emergency_denial.revoked', row.id, { ...auditDetail(row), revoke_reason: input.reason });
   row = (await db.query('UPDATE emergency_denials SET revoked_at=now(),revoked_by=$3,revoke_reason=$4,revoke_audit_id=$5 WHERE tenant_id=$1 AND id=$2 AND revoked_at IS NULL RETURNING *', [actor.tenant_id, rowId, actor.id, input.reason, auditId])).rows[0];
   await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]); return dto(row);
  }));
 });
}
