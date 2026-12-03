import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { Context, Queryable } from './types.js';
import { fail, json, requireRole, requireTenant } from './types.js';

export const AUDIT_GENESIS_HASH = '0'.repeat(64);
export const AUDIT_PAGE_LIMIT = 500;
export const AUDIT_HTTP_ROW_LIMIT = 10000;
export const AUDIT_HTTP_PAGE_LIMIT = 500;
const hashPattern = /^[a-f0-9]{64}$/;
const cursorKey = randomBytes(32); // Ephemeral: restart invalidates cursors, never weakens validation.
const limitation = 'Hash chaining detects inconsistent records, not malicious recomputation by the database owner. Export this head and keep an independent external checkpoint; this is not a blockchain or an external notarization service.';
type Row = Record<string, any>;
export type AuditHead = { tenant_key: string; sequence: string; head_hash: string };
type Issue = { code: string; sequence?: string };
type Cursor = { v: 1; tenant: string; seq: string; hash: string; head: string; head_hash: string; expires: number };
export type AuditVerification = {
  status: 'valid' | 'invalid' | 'unknown'; valid: boolean | null; full_chain_verified: boolean;
  coverage: 'full' | 'page'; checked: number; legacy_unsealed: number;
  head: AuditHead; next_cursor: string | null; issues: Issue[];
  external_checkpoint: AuditHead & { algorithm: 'sha256'; independent_storage_required: true; limitation: string };
};
function canonical(value: any): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
}
function sequence(value: unknown): bigint {
  const text = String(value);
  if (!/^(0|[1-9][0-9]{0,18})$/.test(text)) throw new Error('Invalid audit sequence');
  const result = BigInt(text);
  if (result > 9223372036854775807n) throw new Error('Invalid audit sequence');
  return result;
}
function tenantKey(actor: Actor) { return actor.tenant_id?.toLowerCase() || 'platform'; }
export function sanitizeAuditDetail(detail: Record<string, unknown> = {}): Record<string, unknown> {
  const safe=JSON.parse(JSON.stringify(detail,(key,value)=>/password|secret|token|cookie|authorization|local_path/i.test(key)?'[redacted]':value));
  const context=detail._context;
  if(context&&typeof context==='object'&&!Array.isArray(context)){
    const input=context as Record<string,unknown>,projection:Record<string,unknown>={};
    for(const key of['request_id','method','route','client_id','grant_id','job_id','operation']as const){const value=input[key];if(typeof value==='string'&&value.length<=200&&!/[\u0000-\u001f\u007f]/.test(value))projection[key]=value;}
    if(['web','bearer','mcp','job'].includes(String(input.channel)))projection.channel=input.channel;
    if(typeof input.logical_operation_id==='string'&&/^(?:[a-f0-9]{64}|[a-f0-9-]{36})$/i.test(input.logical_operation_id))projection.logical_operation_id=input.logical_operation_id;
    if(Array.isArray(input.authorization))projection.authorization=input.authorization.slice(0,64).map(value=>{
      if(!value||typeof value!=='object'||Array.isArray(value))return null;const source=value as Record<string,unknown>,entry:Record<string,unknown>={};
      for(const key of['resource_id','version_id','space_id','action','reason'])if(typeof source[key]==='string'&&String(source[key]).length<=200&&!/[\u0000-\u001f\u007f]/.test(String(source[key])))entry[key]=source[key];
      for(const key of['space_revision','file_revision','knowledge_revision','authz_epoch'])if(Number.isSafeInteger(source[key])&&Number(source[key])>=0)entry[key]=source[key];
      if(source.decision==='allowed'||source.decision==='denied')entry.decision=source.decision;
      return entry;
    }).filter(Boolean);
    if(Number.isSafeInteger(input.authorization_omitted)&&Number(input.authorization_omitted)>=0)projection.authorization_omitted=input.authorization_omitted;
    safe._context=projection;
  }
  return safe;
}
/** sha256-v1: sorted JSON keys, decimal-string sequence (lossless PG bigint), ISO UTC timestamp. */
export function auditEventHash(row: Row): string {
  const occurred = row.occurred_at instanceof Date ? row.occurred_at : new Date(row.occurred_at);
  const payload = { seq: sequence(row.chain_seq).toString(), prev: row.previous_hash, id: row.id,
    tenant: row.tenant_id, actor: row.actor_id, action: row.action, resource: row.resource_id,
    occurred_at: occurred.toISOString(), detail: row.detail };
  return createHash('sha256').update(canonical(payload), 'utf8').digest('hex');
}
async function serial(db: Queryable, key: string) {
  await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['audit-chain-v1:' + key]);
}
/** MUST run on the caller's transaction client, never a Pool/autocommit connection.
 * Returns a pending UUID, not commit evidence. Do not release a response or notice
 * until the outer transaction's COMMIT succeeds. Never retry an unknown commit.
 * Notification dispatch belongs to db.audit AFTER this call; no recursive audit. */
export async function recordAudit(db: Queryable, actor: Actor, action: string, resource?: string | null, detail: Record<string, unknown> = {}): Promise<string> {
  const key = tenantKey(actor), safe = sanitizeAuditDetail(detail);
  await serial(db, key);
  await db.query('INSERT INTO audit_chain_heads(tenant_key) VALUES($1) ON CONFLICT(tenant_key) DO NOTHING', [key]);
  const head = (await db.query('SELECT sequence,head_hash FROM audit_chain_heads WHERE tenant_key=$1 FOR UPDATE', [key])).rows[0];
  if (!head || !hashPattern.test(head.head_hash)) fail(503, 'AUDIT_CHAIN_UNAVAILABLE', '审计链头不可用');
  let seq: bigint;
  try { seq = sequence(head.sequence) + 1n; sequence(seq); }
  catch { fail(503, 'AUDIT_CHAIN_UNAVAILABLE', '审计链序号不可用'); }
  if (seq === 1n && head.head_hash !== AUDIT_GENESIS_HASH) fail(503, 'AUDIT_CHAIN_UNAVAILABLE', '审计链起点不可用');
  const row = { id: randomUUID(), tenant_id: actor.tenant_id?.toLowerCase() || null, actor_id: actor.id.toLowerCase(), action,
    resource_id: resource || null, detail: safe, occurred_at: new Date().toISOString(), chain_seq: seq.toString(), previous_hash: head.head_hash };
  const digest = auditEventHash(row);
  await db.query('INSERT INTO audit_events(id,tenant_id,actor_id,action,resource_id,detail,occurred_at,chain_seq,previous_hash,event_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
    [row.id, row.tenant_id, row.actor_id, row.action, row.resource_id, safe, row.occurred_at, row.chain_seq, row.previous_hash, digest]);
  const updated = await db.query('UPDATE audit_chain_heads SET sequence=$2,head_hash=$3,updated_at=now() WHERE tenant_key=$1 AND sequence=$4 AND head_hash=$5 RETURNING tenant_key', [key, row.chain_seq, digest, head.sequence, head.head_hash]);
  if (updated.rowCount !== 1) fail(503, 'AUDIT_CHAIN_UNAVAILABLE', '审计链头更新未确认');
  return row.id;
}
function encodeCursor(value: Cursor) {
  const body = Buffer.from(JSON.stringify(value)).toString('base64url');
  return body + '.' + createHmac('sha256', cursorKey).update(body).digest('base64url');
}
function decodeCursor(input: string, tenant: string): Cursor {
  try {
    if (input.length > 2048) throw new Error();
    const [body, signature, extra] = input.split('.');
    if (!body || !signature || extra !== undefined) throw new Error();
    const actual = Buffer.from(signature, 'base64url'), expected = createHmac('sha256', cursorKey).update(body).digest();
    if (actual.length !== expected.length || !timingSafeEqual(actual, expected)) throw new Error();
    const value = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as Cursor;
    if (value.v !== 1 || value.tenant !== tenant || value.expires < Date.now() || !hashPattern.test(value.hash) || !hashPattern.test(value.head_hash)) throw new Error();
    if (sequence(value.seq) > sequence(value.head)) throw new Error();
    return value;
  } catch { fail(422, 'AUDIT_CURSOR_INVALID', '审计游标无效或过期，请从首段重新验证'); }
}
function outcome(head: AuditHead, checked: number, legacy: number, issues: Issue[], next: string | null, fromStart: boolean, complete: boolean): AuditVerification {
  const invalid = issues.length > 0, full = fromStart && complete && !invalid && legacy === 0;
  const status = invalid ? 'invalid' : legacy ? 'unknown' : 'valid';
  return { status, valid: invalid ? false : legacy ? null : true, full_chain_verified: full, coverage: fromStart && complete ? 'full' : 'page', checked,
    legacy_unsealed: legacy, head, next_cursor: next, issues,
    external_checkpoint: { ...head, algorithm: 'sha256', independent_storage_required: true, limitation } };
}
/** Bounded metadata-only verification. Reads audit detail to hash it, never content
 * tables or file bodies, and never returns audit detail/actor/resource payloads.
 * Cursor is signed and tenant/head-bound; a later page cannot claim earlier rows
 * were rechecked. Only a start-to-head scan in this transaction can be full. */
export async function verifyAuditChain(db: Queryable, actor: Actor, options: { limit?: number; cursor?: string } = {}): Promise<AuditVerification> {
  const limit = options.limit ?? AUDIT_PAGE_LIMIT;
  if (!Number.isInteger(limit) || limit < 1 || limit > AUDIT_PAGE_LIMIT) fail(422, 'AUDIT_LIMIT_INVALID', '每页只允许1—500条');
  const key = tenantKey(actor), cursor = options.cursor ? decodeCursor(options.cursor, key) : null;
  await serial(db, key); // Also makes a <=10k full HTTP scan stable against ordinary appends.
  const stored = (await db.query('SELECT sequence,head_hash FROM audit_chain_heads WHERE tenant_key=$1', [key])).rows[0];
  const head: AuditHead = { tenant_key: key, sequence: String(stored?.sequence ?? '0'), head_hash: stored?.head_hash ?? AUDIT_GENESIS_HASH };
  const count = (await db.query('SELECT count(*)::text legacy_unsealed FROM audit_events WHERE tenant_id IS NOT DISTINCT FROM $1::uuid AND chain_seq IS NULL', [actor.tenant_id])).rows[0];
  const legacy = Number(count?.legacy_unsealed ?? 0), issues: Issue[] = [];
  let headSeq: bigint;
  try { headSeq = sequence(head.sequence); if (!hashPattern.test(head.head_hash) || headSeq === 0n && head.head_hash !== AUDIT_GENESIS_HASH) throw new Error(); }
  catch { return outcome(head, 0, legacy, [{ code: 'HEAD_INVALID' }], null, !cursor, false); }
  if (cursor && (cursor.head !== head.sequence || cursor.head_hash !== head.head_hash)) {
    const result = outcome(head, 0, legacy, [], null, false, false);
    return { ...result, status: 'unknown', valid: null, issues: [{ code: 'HEAD_CHANGED_RESTART' }] };
  }
  let last = cursor ? sequence(cursor.seq) : 0n, previous = cursor?.hash ?? AUDIT_GENESIS_HASH;
  if (cursor) {
    const boundary = (await db.query('SELECT chain_seq,event_hash FROM audit_events WHERE tenant_id IS NOT DISTINCT FROM $1::uuid AND chain_seq=$2', [actor.tenant_id, cursor.seq])).rows;
    if (boundary.length !== 1 || boundary[0]!.event_hash !== previous) return outcome(head, 0, legacy, [{ code: 'CURSOR_BOUNDARY_MISMATCH', sequence: cursor.seq }], null, false, false);
  }
  const rows = (await db.query("SELECT id,tenant_id,actor_id,action,resource_id,detail,occurred_at,chain_seq,previous_hash,event_hash,occurred_at=date_trunc('milliseconds',occurred_at) timestamp_precision_valid FROM audit_events WHERE tenant_id IS NOT DISTINCT FROM $1::uuid AND (chain_seq>$2 OR chain_seq<=0) ORDER BY chain_seq,id LIMIT $3", [actor.tenant_id, last.toString(), limit])).rows;
  // At most one diagnostic per row; no untrusted text is copied into errors.
  for (const row of rows) {
    let seq: bigint;
    try { seq = sequence(row.chain_seq); } catch { issues.push({ code: 'SEQUENCE_INVALID' }); continue; }
    const seqText = seq.toString();
    if (row.tenant_id !== (actor.tenant_id?.toLowerCase() || null)) issues.push({ code: 'TENANT_MISMATCH', sequence: seqText });
    else if (seq !== last + 1n) issues.push({ code: 'SEQUENCE_GAP', sequence: seqText });
    else if (seq > headSeq) issues.push({ code: 'HEAD_BEHIND', sequence: seqText });
    else if (row.previous_hash !== previous) issues.push({ code: 'PREVIOUS_HASH_MISMATCH', sequence: seqText });
    else if (row.timestamp_precision_valid === false) issues.push({ code: 'TIMESTAMP_PRECISION_MISMATCH', sequence: seqText });
    else {
      try { if (!hashPattern.test(row.event_hash) || auditEventHash(row) !== row.event_hash) issues.push({ code: 'EVENT_HASH_MISMATCH', sequence: seqText }); }
      catch { issues.push({ code: 'EVENT_ENCODING_INVALID', sequence: seqText }); }
    }
    last = seq; previous = row.event_hash;
  }
  const complete = last >= headSeq || rows.length < limit;
  if (complete && (last !== headSeq || previous !== head.head_hash)) issues.push({ code: 'HEAD_MISMATCH', sequence: last.toString() });
  let next: string | null = null;
  if (!complete && !issues.length) next = encodeCursor({ v: 1, tenant: key, seq: last.toString(), hash: previous, head: head.sequence, head_hash: head.head_hash, expires: cursor?.expires ?? Date.now() + 15 * 60 * 1000 });
  return outcome(head, rows.length, legacy, issues, next, !cursor, complete);
}

const querySchema = z.object({ limit: z.coerce.number().int().min(1).max(AUDIT_PAGE_LIMIT).optional(), cursor: z.string().min(1).max(2048).optional(), full: z.enum(['true', 'false']).optional() }).strict();
const retentionSchema = z.object({ retention_days: z.number().int().min(30).max(36500), legal_hold: z.boolean(), reason: z.string().trim().min(3).max(2000), confirm: z.literal(true) }).strict();
async function authorize(db: Queryable, actor: Actor, write: boolean) {
  if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '审计治理仅允许Web会话');
  const tenant = requireTenant(actor);
  const result = await db.query(
    `SELECT m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id
     JOIN sessions s ON s.account_id=m.account_id AND s.tenant_id=m.tenant_id
     WHERE m.tenant_id=$1 AND m.account_id=$2 AND s.id=$3 AND NOT s.platform
       AND m.state='active' AND t.state='active' AND NOT a.disabled AND s.revoked_at IS NULL AND s.expires_at>now()`, [tenant, actor.id, actor.session_id]);
  if (!result.rowCount) fail(403, 'ACCESS_REVOKED', '当前审计会话不可用');
  actor.roles = result.rows[0]!.roles;
  requireRole(actor, write ? ['tenant_admin'] : ['tenant_admin', 'auditor']);
}
function retentionDTO(actor: Actor, row?: Row) {
  return { tenant_id: actor.tenant_id, retention_days: Number(row?.retention_days ?? 365), legal_hold: row?.legal_hold === true,
    reason: row?.reason ?? '', revision: Number(row?.revision ?? 0), updated_at: row?.updated_at ?? null,
    automatic_deletion: false, independent_from_content_retention: true };
}
export function registerAuditIntegrity(ctx: Context) {
  const run = async (request: FastifyRequest, write: boolean, fn: (db: Queryable, actor: Actor) => Promise<unknown>) => {
    const actor = await ctx.authenticate(request);
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '审计治理仅允许Web会话');
    requireTenant(actor);
    // Await tx including COMMIT before exposing integrity results or settings.
    return json(request, await ctx.tx(actor, async db => { await authorize(db, actor, write); return fn(db, actor); }));
  };
  ctx.app.get('/api/v1/audit-integrity', request => run(request, false, async (db, actor) => {
    const input = querySchema.parse(request.query);
    if (input.full === 'true' && input.cursor) fail(422, 'AUDIT_FULL_FROM_START', '全量验证必须从首段开始');
    let result = await verifyAuditChain(db, actor, input), checked = result.checked, pages = 1;
    if (input.full === 'true') {
      while (result.next_cursor && result.status !== 'invalid' && checked < AUDIT_HTTP_ROW_LIMIT && pages < AUDIT_HTTP_PAGE_LIMIT) {
        result = await verifyAuditChain(db, actor, { limit: Math.min(input.limit ?? AUDIT_PAGE_LIMIT, AUDIT_HTTP_ROW_LIMIT - checked), cursor: result.next_cursor });
        checked += result.checked; pages++;
      }
      const complete = result.next_cursor === null && result.status !== 'unknown' && result.status !== 'invalid';
      result = { ...result, checked, coverage: complete ? 'full' : 'page', full_chain_verified: complete && result.legacy_unsealed === 0 };
      if (result.next_cursor) result = { ...result, status: 'unknown', valid: null, issues: [...result.issues, { code: checked >= AUDIT_HTTP_ROW_LIMIT ? 'HTTP_ROW_BUDGET_REACHED' : 'HTTP_PAGE_BUDGET_REACHED' }] };
    }
    return result;
  }));
  ctx.app.get('/api/v1/audit-retention', (request, reply) => run(request, false, async (db, actor) => {
    z.object({}).strict().parse(request.query);
    const row = (await db.query('SELECT retention_days,legal_hold,reason,revision,updated_at FROM audit_retention WHERE tenant_id=$1', [actor.tenant_id])).rows[0];
    const dto = retentionDTO(actor, row); reply.header('etag', '"' + dto.revision + '"'); return dto;
  }));
  ctx.app.patch('/api/v1/audit-retention', (request, reply) => run(request, true, async (db, actor) => {
    z.object({}).strict().parse(request.query);
    const input = retentionSchema.parse(request.body), match = request.headers['if-match'];
    if (typeof match !== 'string') fail(428, 'REVISION_REQUIRED', '请提供If-Match修订号');
    await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', ['audit-retention-v1:' + actor.tenant_id]);
    const old = (await db.query('SELECT retention_days,legal_hold,reason,revision,updated_at FROM audit_retention WHERE tenant_id=$1 FOR UPDATE', [actor.tenant_id])).rows[0];
    const before = retentionDTO(actor, old);
    if (match !== String(before.revision) && match !== '"' + before.revision + '"') fail(412, 'REVISION_MISMATCH', '审计保留策略已变化，请重新确认');
    const saved = (await db.query('INSERT INTO audit_retention(tenant_id,retention_days,legal_hold,reason,revision,updated_at) VALUES($1,$2,$3,$4,1,now()) ON CONFLICT(tenant_id) DO UPDATE SET retention_days=$2,legal_hold=$3,reason=$4,revision=audit_retention.revision+1,updated_at=now() RETURNING retention_days,legal_hold,reason,revision,updated_at', [actor.tenant_id, input.retention_days, input.legal_hold, input.reason])).rows[0];
    if (!saved) fail(503, 'AUDIT_RETENTION_UNKNOWN', '审计保留策略未确认');
    const after = retentionDTO(actor, saved);
    await ctx.audit(db, actor, 'audit.retention.changed', actor.tenant_id, { before, after, reason: input.reason, confirmed: true, automatic_deletion: false });
    reply.header('etag', '"' + after.revision + '"'); return after;
  }));
}
