import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { demoLimiter, registerEvents, notifyForEvent, filterNotification } from '../src/events.js';

type Row = Record<string, any>;
const actor = (tenant: string | null = randomUUID()): Actor => ({ id: randomUUID(), tenant_id: tenant, email: '', name: '', roles: ['employee'], group_ids: [], kind: 'web', platform_admin: false, session_id: randomUUID(), scopes: [] });
function result(rows: Row[] = []) { return { rows, rowCount: rows.length }; }
async function fixture() {
  const app = Fastify({ logger: false }), audits: Row[] = [], security: Row[] = [], logs: Row[] = [], sessions = new Map<string, Row>();
  let failAudit = false;
  await app.register(cookie);
  const pool: any = { query: async (sql: string, values: any[] = []) => {
    if (sql.startsWith('SELECT s.id,s.account_id')) { const row = sessions.get(values[0]); return result(row && row.platform === values[1] && !row.revoked ? [row] : []); }
    if (sql.startsWith('INSERT INTO security_events')) { security.push({ id: values[0], event_code: values[1], ip_hash: values[2], request_id: values[3], account_id: values[4], tenant_id: values[5], detail: values[6] }); return result(); }
    throw new Error('Unexpected fake SQL: ' + sql);
  } };
  const ctx: Context = { app, pool, config: { sessionKey: 'synthetic-event-key', publicUrl: 'http://127.0.0.1' } as any,
    tx: async (a, fn) => { logs.push({ tenant: a.tenant_id, platform: a.platform_admin && !a.tenant_id }); return fn(pool); },
    audit: async (_db, a, action, resource, detail) => { if (failAudit) throw new Error('synthetic audit unavailable'); const id = randomUUID(); audits.push({ id, actor: a, action, resource, detail }); return id; },
    authenticate: async () => { throw new ApiError(401, 'AUTH_REQUIRED', 'No synthetic session'); } };
  // Capture only safe log shapes; no raw exception, body, IP or credentials.
  app.log.error = (value: any) => { logs.push(value); };
  app.log.warn = (value: any) => { logs.push(value); };
  app.setErrorHandler((error: any, _request, reply) => reply.code(error instanceof ApiError ? error.status : 500).send({ error: { code: error.code || 'INTERNAL_ERROR' } }));
  registerEvents(ctx);
  const addSession = (raw: string, a: Actor, platform = false) => sessions.set(createHash('sha256').update(raw).digest('hex'), { id: a.session_id, account_id: a.id, tenant_id: a.tenant_id, platform, platform_admin: a.platform_admin, email: '', name: '' });
  const inject = async (options: any) => { const response = await app.inject(options); await new Promise<void>(resolve => setImmediate(resolve)); return response; };
  return { app, ctx, audits, security, logs, sessions, addSession, inject, failAudit: () => { failAudit = true; } };
}

test('demo limiter allows five per keyed IP window and refuses sixth', () => {
  const limiter = demoLimiter('synthetic'); for (let i = 0; i < 5; i++) assert.equal(limiter.allow('192.0.2.1'), true); assert.equal(limiter.allow('192.0.2.1'), false); assert.equal(limiter.allow('192.0.2.2'), true);
});
test('demo limiter stays bounded without evicting live identities and expires old windows', () => {
  let now = 0; const limiter = demoLimiter('synthetic', { maxEntries: 2, now: () => now });
  assert.ok(limiter.allow('a')); assert.ok(limiter.allow('b')); assert.equal(limiter.allow('c'), false); assert.equal(limiter.size(), 2); now = 900001; assert.ok(limiter.allow('c')); assert.equal(limiter.size(), 1);
});
test('anonymous login rejection does not attribute a submitted email/account and contains no secrets', async () => {
  const f = await fixture(); try {
    f.app.post('/auth/login', async () => { throw new ApiError(401, 'INVALID_LOGIN', 'No'); });
    await f.inject({ method: 'POST', url: '/auth/login?access_token=never-log-query', payload: { email: 'sensitive@test.invalid', password: 'never-log-password', account_id: randomUUID() } });
    assert.equal(f.security[0]!.account_id, null); assert.equal(f.security[0]!.event_code, 'identity.login.failed'); assert.match(f.security[0]!.ip_hash, /^[a-f0-9]{64}$/);
    assert.doesNotMatch(JSON.stringify([...f.security, ...f.logs]), /sensitive@test|never-log|127.0.0.1/); assert.equal(f.audits.length, 0);
  } finally { await f.app.close(); }
});
test('successful login is attributed from the issued cookie session, not response/body supplied identity', async () => {
  const f = await fixture(), a = actor(); try {
    f.addSession('issued-login', a);
    f.app.post('/auth/login', async (_request, reply) => { reply.setCookie('ekg_session', 'issued-login', { path: '/' }); return { account_id: randomUUID() }; });
    await f.inject({ method: 'POST', url: '/auth/login', payload: { email: 'not-trusted@test.invalid' } });
    assert.equal(f.audits[0]!.actor.id, a.id); assert.equal(f.audits[0]!.actor.tenant_id, a.tenant_id); assert.equal(f.audits[0]!.action, 'identity.login.succeeded');
  } finally { await f.app.close(); }
});
test('tenant rotation event uses newly issued verified tenant rather than pre-switch actor', async () => {
  const f = await fixture(), old = actor(), next = { ...old, tenant_id: randomUUID() }; try {
    f.addSession('old-session', old); f.addSession('new-session', next);
    f.app.post('/auth/tenant', async (request, reply) => { request.actor = old; reply.setCookie('ekg_session', 'new-session'); return {}; });
    await f.inject({ method: 'POST', url: '/auth/tenant', headers: { cookie: 'ekg_session=old-session' }, payload: { tenant_id: randomUUID() } });
    assert.equal(f.audits[0]!.actor.tenant_id, next.tenant_id); assert.equal(f.audits[0]!.action, 'identity.tenant_switched.succeeded');
  } finally { await f.app.close(); }
});
test('logout end event retains verified pre-revocation session identity', async () => {
  const f = await fixture(), a = actor(); try {
    f.addSession('logout-session', a);
    f.app.post('/auth/logout', async request => { request.actor = a; f.sessions.get(createHash('sha256').update('logout-session').digest('hex'))!.revoked = true; return {}; });
    await f.inject({ method: 'POST', url: '/auth/logout', headers: { cookie: 'ekg_session=logout-session' }, payload: {} });
    assert.equal(f.audits[0]!.actor.id, a.id); assert.equal(f.audits[0]!.action, 'identity.logout.succeeded');
  } finally { await f.app.close(); }
});
test('current trusted request actor denial is independently audited with route template only', async () => {
  const f = await fixture(), a = actor(); try {
    f.app.get('/api/v1/files/:id', async request => { request.actor = a; throw new ApiError(404, 'RESOURCE_UNAVAILABLE', 'No'); });
    await f.inject({ url: '/api/v1/files/secret-file-name?token=never' });
    assert.equal(f.audits[0]!.action, 'http.denied'); assert.equal(f.audits[0]!.detail.outcome, 'denied'); assert.equal(f.audits[0]!.detail.route, '/api/v1/files/:id'); assert.doesNotMatch(JSON.stringify(f.audits), /secret-file-name|never/);
  } finally { await f.app.close(); }
});
test('platform-null audit requires actually verified platform session, normal null tenant uses internal security log', async () => {
  const f = await fixture(), platform = { ...actor(null), platform_admin: true }, normal = actor(null); try {
    f.addSession('platform-session', platform, true); f.addSession('normal-null', normal);
    f.app.get('/platform-api/v1/me', async () => ({})); f.app.get('/api/v1/me', async () => ({}));
    await f.inject({ url: '/platform-api/v1/me', headers: { cookie: 'ekg_platform=platform-session' } });
    await f.inject({ url: '/api/v1/me', headers: { cookie: 'ekg_session=normal-null' } });
    assert.equal(f.audits.length, 1); assert.equal(f.audits[0]!.actor.id, platform.id); assert.equal(f.security[0]!.account_id, normal.id); assert.equal(f.security[0]!.tenant_id, null);
  } finally { await f.app.close(); }
});
test('ordinary tenantless request actor cannot set platform audit scope by platform_admin alone', async () => {
  const f = await fixture(), a = { ...actor(null), platform_admin: true }; try {
    f.app.get('/api/v1/me', async request => { request.actor = a; return {}; });
    await f.inject({ url: '/api/v1/me' }); assert.equal(f.audits.length, 0); assert.equal(f.security[0]!.account_id, a.id); assert.equal(f.security[0]!.tenant_id, null);
  } finally { await f.app.close(); }
});
test('valid bearer rejected before req.actor assignment is attributed only after verification', async () => {
  const f = await fixture(), a = { ...actor(), kind: 'bearer' as const, platform_admin: false }; try {
    f.ctx.identity = { verifyAccessToken: async (token: string, resource: string) => { assert.equal(token, 'synthetic.bearer'); assert.equal(resource, 'http://127.0.0.1/api'); return a; } };
    f.app.post('/api/v1/tasks/:id/retry', async () => { throw new ApiError(403, 'WEB_ONLY', 'No'); });
    await f.inject({ method: 'POST', url: '/api/v1/tasks/never-path/retry', headers: { authorization: 'Bearer synthetic.bearer' } });
    assert.equal(f.audits[0]!.actor.id, a.id); assert.equal(f.audits[0]!.action, 'http.denied'); assert.doesNotMatch(JSON.stringify(f.audits), /synthetic.bearer|never-path/);
  } finally { await f.app.close(); }
});
test('end-audit failure is recorded unknown without changing an already completed response', async () => {
  const f = await fixture(), a = actor(); try {
    f.failAudit(); f.app.post('/auth/password', async request => { request.actor = a; return { changed: true }; });
    const response = await f.inject({ method: 'POST', url: '/auth/password', payload: { current_password: 'never-log' } });
    assert.equal(response.statusCode, 200); assert.ok(f.logs.some(l => l.code === 'RESPONSE_AUDIT_UNKNOWN')); assert.doesNotMatch(JSON.stringify(f.logs), /never-log/);
  } finally { await f.app.close(); }
});
test('public demo rate limit runs before the handler and shares no plaintext IP data', async () => {
  const f = await fixture(); let saved = 0; try {
    f.app.post('/public-api/v1/demo-requests', async () => ({ saved: ++saved }));
    for (let i = 0; i < 5; i++) assert.equal((await f.inject({ method: 'POST', url: '/public-api/v1/demo-requests', payload: {} })).statusCode, 200);
    assert.equal((await f.inject({ method: 'POST', url: '/public-api/v1/demo-requests', payload: {} })).statusCode, 429); assert.equal(saved, 5); assert.equal(f.security.at(-1)!.detail.outcome, 'denied');
  } finally { await f.app.close(); }
});
test('notification producers resolve recipients in tenant and never copy supplied secret/title/body', async () => {
  const a = actor(), owner = randomUUID(), resource = randomUUID(), calls: { sql: string; values: any[] }[] = [], notices: any[][] = [];
  const db: any = { query: async (sql: string, values: any[] = []) => { calls.push({ sql, values }); if (sql.startsWith('SELECT uploaded_by')) return result([{ account_id: owner }]); if (sql.startsWith('SELECT 1 FROM memberships')) return result([{ ok: 1 }]); if (sql.startsWith('INSERT INTO notifications')) { notices.push(values); return result(); } throw new Error('Unexpected SQL'); } };
  await notifyForEvent(db, a, 'review.release', resource, { secret_access_key: 'never-secret', file_name: 'never-title', body: 'never-body', recipient_id: randomUUID() });
  assert.equal(notices.length, 1); assert.equal(notices[0]![2], owner); assert.equal(notices[0]![3], 'review.release'); assert.deepEqual(JSON.parse(notices[0]![4]), { event_code: 'review.release', resource_id: resource, state: 'release' }); assert.doesNotMatch(JSON.stringify(calls), /never-secret|never-title|never-body/);
});
test('notification ignores unrecognized events, disabled recipients and tenantless audit', async () => {
  const a = actor(); let inserts = 0;
  const db: any = { query: async (sql: string) => { if (sql.startsWith('SELECT to_account_id')) return result([{ account_id: randomUUID() }]); if (sql.startsWith('SELECT 1 FROM memberships')) return result(); if (sql.startsWith('INSERT')) inserts++; return result(); } };
  await notifyForEvent(db, a, 'unknown.user.text', randomUUID()); await notifyForEvent(db, { ...a, tenant_id: null }, 'handoff.created', randomUUID()); await notifyForEvent(db, a, 'handoff.created', randomUUID()); assert.equal(inserts, 0);
});
test('notification filter refuses cross-owner and legacy text before reading resources', async () => {
  const a = actor(); const db: any = { query: async () => { throw new Error('must not query'); } };
  assert.equal(await filterNotification(db, a, { tenant_id: randomUUID(), account_id: a.id, body: '{}' }), null);
  assert.equal(await filterNotification(db, a, { tenant_id: a.tenant_id, account_id: a.id, body: 'legacy secret free text' }), null);
});
