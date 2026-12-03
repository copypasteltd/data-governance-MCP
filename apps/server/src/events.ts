import { createHmac, randomUUID, createHash } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context, Queryable } from './types.js';
import { ApiError, fail } from './types.js';
import { freshActor, assertSpace, assertVersion } from './authz.js';

type Row = Record<string, any>;
type Window = { start: number; count: number };
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const NOTICE_ACTIONS = new Set(['review.release', 'review.return', 'review.reject', 'review.revoke', 'knowledge.release', 'knowledge.return', 'knowledge.reject', 'knowledge.revoke', 'knowledge.withdraw', 'access.approve', 'access.reject', 'access.revoke', 'task.failed', 'handoff.created', 'handoff.accepted', 'alerts.triggered']);
const WINDOW_MS = 15 * 60 * 1000;

/** Bounded per-process abuse control. A full table refuses new identities rather
 * than evicting a live window and permitting a burst through the eviction path. */
export function demoLimiter(key: string, options: { maxEntries?: number; now?: () => number } = {}) {
  const entries = new Map<string, Window>(), maximum = options.maxEntries ?? 10000, now = options.now ?? Date.now;
  return { size: () => entries.size, allow(ip: string) {
    const time = now(); for (const [id, value] of entries) if (time - value.start >= WINDOW_MS) entries.delete(id);
    const id = createHmac('sha256', key).update('demo-rate-v1\0' + ip).digest('hex');
    let window = entries.get(id);
    if (!window) { if (entries.size >= maximum) return false; window = { start: time, count: 0 }; entries.set(id, window); }
    if (window.count >= 5) return false; window.count++; return true;
  } };
}
function route(request: FastifyRequest) { return typeof request.routeOptions?.url === 'string' ? request.routeOptions.url.slice(0, 200) : '[unmatched]'; }
function monitored(value: string) { return value === '[unmatched]' || ['/api/', '/auth/', '/platform-api/', '/public-api/', '/oidc/'].some(prefix => value.startsWith(prefix)) || value === '/mcp'; }
function codeFor(request: FastifyRequest, status: number) {
  const value = route(request), success = status >= 200 && status < 400;
  const auth: Record<string, string> = { '/auth/login': 'identity.login', '/auth/tenant': 'identity.tenant_switched', '/auth/logout': 'identity.logout', '/auth/password': 'identity.password_changed' };
  return auth[value] ? auth[value] + (success ? '.succeeded' : '.failed') : status >= 400 && status < 500 ? 'http.denied' : status >= 500 ? 'http.failed' : 'http.completed';
}
function safeActor(actor: Actor | undefined): Actor | undefined {
  if (!actor || !UUID.test(actor.id) || actor.tenant_id !== null && !UUID.test(actor.tenant_id)) return undefined;
  return { ...actor, roles: [...actor.roles], group_ids: [...actor.group_ids] };
}
function cookieValues(value: string | number | string[] | undefined) {
  const result: { name: string; raw: string; platform: boolean }[] = [];
  for (const item of Array.isArray(value) ? value : typeof value === 'string' ? [value] : []) {
    const match = /^(ekg_session|ekg_platform)=([^;]+)/.exec(item);
    if (match?.[2] && match[2].length <= 4096) result.push({ name: match[1]!, raw: match[2], platform: match[1] === 'ekg_platform' });
  }
  return result;
}
async function sessionActor(ctx: Context, raw: string, platform: boolean): Promise<Actor | undefined> {
  if (!raw || raw.length > 4096) return undefined;
  const row = (await ctx.pool.query('SELECT s.id,s.account_id,s.tenant_id,s.platform,a.email,a.name,a.platform_admin FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=$1 AND s.platform=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND NOT a.disabled', [createHash('sha256').update(raw).digest('hex'), platform])).rows[0];
  if (!row || platform && !row.platform_admin) return undefined;
  return safeActor({ id: row.account_id, tenant_id: row.tenant_id, session_id: row.id, kind: 'web', scopes: [], roles: [], group_ids: [], name: row.name, email: row.email, platform_admin: platform && row.platform_admin === true });
}
async function cookieActor(ctx: Context, request: FastifyRequest, reply?: FastifyReply) {
  const issued = reply ? cookieValues(reply.getHeader('set-cookie')) : [];
  // Login/tenant selection set a new server-issued cookie. It is the trusted
  // post-state; never derive a principal from submitted email or tenant_id.
  const selected = issued.filter(c => c.platform === route(request).startsWith('/platform-api/'));
  if (selected.length === 1) return sessionActor(ctx, selected[0]!.raw, selected[0]!.platform);
  if (issued.length === 1) return sessionActor(ctx, issued[0]!.raw, issued[0]!.platform);
  if (request.headers.authorization) return undefined; // ambiguous/invalid bearer must not fall back to a cookie
  const cookies = request.cookies as Record<string, string | undefined>;
  const platform = route(request).startsWith('/platform-api/') || route(request) === '/auth/logout' && (request.body as Row | undefined)?.platform === true;
  return sessionActor(ctx, cookies?.[platform ? 'ekg_platform' : 'ekg_session'] || '', platform);
}
/** End evidence supplements, never replaces, a committed business disclosure start. */
export function registerEvents(ctx: Context) {
  const limiter = demoLimiter(ctx.config.sessionKey), before = new WeakMap<object, Actor>();
  const failures = new WeakSet<object>();
  ctx.app.addHook('onRequest', async (request, reply) => {
    const value = route(request);
    if (value === '/public-api/v1/demo-requests' && request.method === 'POST' && !limiter.allow(request.ip)) {
      reply.header('retry-after', String(WINDOW_MS / 1000)); fail(429, 'DEMO_RATE_LIMIT', '申请过于频繁，请稍后重试', true);
    }
    if (monitored(value) && !request.headers.authorization) {
      try { const actor = await cookieActor(ctx, request); if (actor) before.set(request, actor); }
      catch { failures.add(request); ctx.app.log.warn({ request_id: request.id, code: 'REQUEST_IDENTITY_EVIDENCE_UNKNOWN' }, 'request event identity could not be verified'); }
    }
  });
  ctx.app.addHook('onError', async request => { failures.add(request); });
  ctx.app.addHook('onResponse', async (request, reply) => {
    if (!monitored(route(request))) return;
    try {
      const status = reply.statusCode, eventCode = codeFor(request, status);
      const issued = cookieValues(reply.getHeader('set-cookie'));
      let actor = issued.length ? await cookieActor(ctx, request, reply) : safeActor(request.actor) || before.get(request) || await cookieActor(ctx, request);
      if (!actor && request.headers.authorization && !request.headers.cookie && ctx.identity) {
        const match = /^Bearer ([A-Za-z0-9._~-]+)$/i.exec(request.headers.authorization);
        if (match) { try { actor = safeActor(await ctx.identity.verifyAccessToken(match[1], ctx.config.publicUrl + (route(request) === '/mcp' ? '/mcp' : '/api'))); } catch { /* Invalid/unavailable identity remains unattributed. */ } }
      }
      if (actor && !actor.tenant_id && actor.platform_admin) {
        const verified = before.get(request);
        const session = issued.length ? await cookieActor(ctx, request, reply) : verified;
        if (!session?.platform_admin || session.id !== actor.id || session.session_id !== actor.session_id) actor = { ...actor, platform_admin: false };
      }
      const detail = { method: request.method.slice(0, 12), route: route(request), status, request_id: request.id,
        outcome: status >= 400 && status < 500 ? 'denied' : status >= 500 || failures.has(request) ? 'failed' : 'server_response_complete',
        client_received: 'unknown', identity_source: actor ? 'verified_session_or_request_actor' : 'unattributed' };
      if (actor?.tenant_id || actor?.platform_admin && !actor.tenant_id) await ctx.tx(actor, db => ctx.audit(db, actor, eventCode, null, detail));
      else await ctx.pool.query('INSERT INTO security_events(id,event_code,ip_hash,request_id,account_id,tenant_id,detail) VALUES($1,$2,$3,$4,$5,$6,$7)', [randomUUID(), eventCode, createHmac('sha256', ctx.config.sessionKey).update('request-ip-v1\0' + request.ip).digest('hex'), request.id, actor?.id ?? null, null, detail]);
    } catch { ctx.app.log.error({ request_id: request.id, code: 'RESPONSE_AUDIT_UNKNOWN' }, 'response already completed; end audit persistence is unknown'); }
  });
}

/** Called by db.audit in the same PG transaction after its event insert. Never
 * audit from here (would recurse), and never copy detail/body/title into a notice. */
export async function notifyForEvent(db: Queryable, actor: Actor, action: string, resource?: string | null, _detail: Record<string, unknown> = {}) {
  if (!actor.tenant_id || !resource || !UUID.test(resource) || !NOTICE_ACTIONS.has(action) || action==='alerts.triggered') return; // Alert service persists bounded recipient notices atomically itself.
  let rows: Row[] = [];
  if (action.startsWith('review.')) rows = (await db.query('SELECT uploaded_by account_id FROM file_versions WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, resource])).rows;
  else if (action.startsWith('knowledge.')) rows = (await db.query('SELECT owner_id account_id FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, resource])).rows;
  else if (action.startsWith('access.')) rows = (await db.query('SELECT actor_id account_id FROM access_requests WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, resource])).rows;
  else if (action === 'task.failed') rows = (await db.query('SELECT coalesce(run_as_account_id,created_by) account_id FROM jobs WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, resource])).rows;
  else if (action.startsWith('handoff.')) rows = (await db.query('SELECT to_account_id account_id FROM handoffs WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, resource])).rows;
  for (const recipient of new Set(rows.map(row => row.account_id).filter(id => typeof id === 'string' && UUID.test(id)))) {
    const active = await db.query("SELECT 1 FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND NOT a.disabled", [actor.tenant_id, recipient]);
    if (!active.rowCount) continue;
    // The state is a finite server-owned code, never an untrusted error/reason.
    const state = action.slice(action.lastIndexOf('.') + 1);
    await db.query('INSERT INTO notifications(id,tenant_id,account_id,title,body) VALUES($1,$2,$3,$4,$5)', [randomUUID(), actor.tenant_id, recipient, action, JSON.stringify({ event_code: action, resource_id: resource, state })]);
  }
}

/** Current-PDP read projection. Legacy free-text notifications are not trusted
 * to contain safe text. Hidden resources disappear rather than leaking titles. */
export async function filterNotification(db: Queryable, actor: Actor, row: Row): Promise<Row | null> {
  if (row.tenant_id !== actor.tenant_id || row.account_id !== actor.id) return null;
  let meta: Row; try { meta = JSON.parse(row.body); } catch { return null; }
  if (!meta || !NOTICE_ACTIONS.has(meta.event_code) || !UUID.test(meta.resource_id) || meta.state !== meta.event_code.slice(meta.event_code.lastIndexOf('.') + 1)) return null;
  await freshActor(db, actor);
  try {
    if(meta.event_code==='alerts.triggered'){const {canReadAlert}=await import('./alerts.js');if(!await canReadAlert(db,actor,meta.resource_id))return null;} else if (meta.event_code.startsWith('review.')) {
      const version = (await db.query('SELECT id,uploaded_by,state FROM file_versions WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, meta.resource_id])).rows[0];
      if (!version) return null;
      if (version.state === 'released') await assertVersion(db, actor, version.id, actor.kind === 'web' ? 'read' : 'ai');
      else if (version.uploaded_by !== actor.id || actor.kind !== 'web') return null;
    } else if (meta.event_code.startsWith('knowledge.')) {
      const entry = (await db.query('SELECT owner_id,space_id,source_version_ids FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, meta.resource_id])).rows[0];
      if (!entry || entry.owner_id !== actor.id) return null;
      await assertSpace(db, actor, entry.space_id, 'write'); for (const id of entry.source_version_ids || []) await assertVersion(db, actor, id, 'read');
    } else if (meta.event_code.startsWith('access.')) {
      if (!(await db.query('SELECT 1 FROM access_requests WHERE tenant_id=$1 AND id=$2 AND actor_id=$3', [actor.tenant_id, meta.resource_id, actor.id])).rowCount) return null;
    } else if (meta.event_code === 'task.failed') {
      if (!(await db.query('SELECT 1 FROM jobs WHERE tenant_id=$1 AND id=$2 AND coalesce(run_as_account_id,created_by)=$3', [actor.tenant_id, meta.resource_id, actor.id])).rowCount) return null;
    } else if (!(await db.query('SELECT 1 FROM handoffs WHERE tenant_id=$1 AND id=$2 AND to_account_id=$3', [actor.tenant_id, meta.resource_id, actor.id])).rowCount) return null;
  } catch (error) { if (error instanceof ApiError && [403, 404, 409, 503].includes(error.status)) return null; throw error; }
  return { id: row.id, title: meta.event_code, event_code: meta.event_code, resource_id: meta.resource_id, state: meta.state, body: '', read_at: row.read_at, created_at: row.created_at };
}
