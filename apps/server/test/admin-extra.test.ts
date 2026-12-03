import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { authentication } from '../src/auth.js';
import { validateIdentityProvenance } from '../src/enterprise-identity.js';
import { audit, transaction } from '../src/db.js';
import { sha256 } from '../src/security.js';
import { auditCsvCell, registerAdminExtra } from '../src/admin-extra.js';

type Row = Record<string, any>;
type State = Record<'accounts' | 'tenants' | 'memberships' | 'sessions' | 'grants' | 'providers' | 'identityPolicies' | 'breakglass' | 'groups' | 'groupMembers' | 'audits' | 'keys' | 'demos' | 'chains', Row[]>;
const result = (rows: Row[] = []) => ({ rows: structuredClone(rows), rowCount: rows.length });

/** Parameter-aware fake PG, not canned-success SQL: ownership/tenant/type predicates
 * and transaction commit/rollback are exercised using the production auth/tx/audit. */
class FakePool {
    state: State = { accounts: [], tenants: [], memberships: [], sessions: [], grants: [], providers: [], identityPolicies: [], breakglass: [], groups: [], groupMembers: [], audits: [], keys: [], demos: [],chains:[] };
    calls: { sql: string; values: any[] }[] = [];
    failStartAudit = false;
    failReadyCommit = false;
    failEventRead = false;
    beforeStartCommit?: () => Promise<void>;
    async connect() { return new FakeConnection(this); }
    async query(sql: string, values: any[] = []) { return new FakeConnection(this).query(sql, values); }
}
class FakeConnection {
    private working?: State;
    private tenant = '';
    private account = '';
    constructor(private pool: FakePool) {}
    release() {}
    async query(raw: string, values: any[] = []): Promise<ReturnType<typeof result>> {
        const sql = raw.replace(/\s+/g, ' ').trim();
        this.pool.calls.push({ sql, values: structuredClone(values) });
        if (sql === 'BEGIN') { this.working = structuredClone(this.pool.state); return result(); }
        if (sql === 'ROLLBACK') { this.working = undefined; return result(); }
        if (sql === 'COMMIT') {
            if (this.working?.audits.some(a => a.action === 'audit.export.started') && !this.pool.state.audits.some(a => a.action === 'audit.export.started')) await this.pool.beforeStartCommit?.();
            if (this.pool.failReadyCommit && this.working?.audits.some(a => a.action === 'audit.export.ready')) throw new Error('synthetic COMMIT acknowledgement failure');
            if (this.working) this.pool.state = this.working;
            this.working = undefined; return result();
        }
        const state = this.working ?? this.pool.state;
        if (sql.includes("set_config('ekg.tenant_id'")) { this.tenant = values[0] ?? ''; this.account = values[1] ?? ''; return result(); }
        if (sql.includes("set_config('ekg.account_id'")) { this.account = values[0]; return result(); }
        if (sql === 'SELECT * FROM ekg_my_memberships($1)') {
            assert.equal(values[0], this.account);
            return result(state.memberships.filter(m => m.account_id === values[0]).map(m => ({ ...m, tenant_name: 'Synthetic', tenant_slug: 'synthetic' })));
        }
        if (sql.startsWith('SELECT s.*,a.email')) {
            return result(state.sessions.filter(s => {
                const account = state.accounts.find(a => a.id === s.account_id);
                return account && s.token_hash === values[0] && s.platform === values[1] && !s.revoked_at && Date.parse(s.expires_at) > Date.now() && s.credential_version === account.credential_version;
            }).map(s => {
                const account = state.accounts.find(a => a.id === s.account_id)!;
                return { ...s, email: account.email, name: account.name, platform_admin: account.platform_admin, disabled: account.disabled, account_mfa_enabled: account.mfa_enabled, account_mfa_version: account.mfa_version };
            }));
        }
        if (sql.startsWith('SELECT c.*,a.mfa_version AS current_mfa_version')) {
            const isSession = sql.includes('FROM sessions c JOIN accounts a ON a.id=c.account_id');
            const isGrant = sql.includes('FROM grant_bindings c JOIN accounts a ON a.id=c.subject_id');
            assert.ok(isSession !== isGrant, 'identity join must select exactly one supported credential table');
            const subject = isSession ? 'account_id' : 'subject_id';
            assert.ok(sql.endsWith('WHERE c.id=$1 AND c.' + subject + '=$2 AND c.revoked_at IS NULL'));
            const rows = (isSession ? state.sessions : state.grants).filter(c => c.id === values[0] && c[subject] === values[1] && !c.revoked_at);
            return result(rows.flatMap(c => {
                const account = state.accounts.find(a => a.id === c[subject]);
                return account ? [{ ...c, current_mfa_version: account.mfa_version, mfa_enabled: account.mfa_enabled, current_credential_version: account.credential_version, disabled: account.disabled }] : [];
            }));
        }
        if (sql === 'SELECT sso_required FROM tenant_identity_policies WHERE tenant_id=$1') {
            assert.equal(values[0], this.tenant);
            return result(state.identityPolicies.filter(p => p.tenant_id === this.tenant));
        }
        if (sql === 'SELECT id FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2 AND enabled AND revision=$3') {
            assert.equal(values[0], this.tenant);
            return result(state.providers.filter(p => p.tenant_id === this.tenant && p.id === values[1] && p.enabled && p.revision === values[2]).map(p => ({ id: p.id })));
        }
        if (sql.startsWith('SELECT id FROM identity_breakglass_requests WHERE tenant_id=$1')) {
            assert.equal(values[0], this.tenant);
            assert.ok(sql.includes('id=$2 AND account_id=$3'));
            return result(state.breakglass.filter(b => b.tenant_id === this.tenant && b.id === values[1] && b.account_id === values[2] && b.approved_by && b.approved_by !== b.requested_by && !b.revoked_at && Date.parse(b.expires_at) > Date.now()).map(b => ({ id: b.id })));
        }
        if (sql.startsWith('SELECT 1 FROM grant_bindings WHERE id=')) {
            return result(state.grants.filter(g => g.id === values[0] && g.subject_id === values[1] && g.tenant_id === values[2] && !g.revoked_at).map(() => ({ '?column?': 1 })));
        }
        if (sql === 'SELECT state FROM tenants WHERE id=$1') return result(state.tenants.filter(t => t.id === values[0]));
        if (sql.startsWith('SELECT a.disabled,t.state tenant_state')) {
            assert.equal(values[1], this.tenant);
            const a = state.accounts.find(a => a.id === values[0]);
            const m = state.memberships.find(m => m.account_id === values[0] && m.tenant_id === values[1]);
            const t = state.tenants.find(t => t.id === values[1]);
            return result(a && m && t ? [{ disabled: a.disabled, tenant_state: t.state, member_state: m.state, roles: m.roles }] : []);
        }
        if (sql.startsWith('SELECT 1 FROM sessions WHERE id=')) return result(state.sessions.filter(s => s.id === values[0] && s.account_id === values[1] && s.tenant_id === values[2] && !s.revoked_at && Date.parse(s.expires_at) > Date.now()).map(() => ({ '?column?': 1 })));
        if (sql.startsWith('SELECT group_id FROM group_members')) return result(state.groupMembers.filter(m => m.tenant_id === values[0] && m.account_id === values[1]));
        if (sql.startsWith('SELECT s.id FROM sessions s JOIN accounts')) {
            return result(state.sessions.filter(s => {
                const account = state.accounts.find(a => a.id === s.account_id);
                return s.id === values[0] && s.account_id === values[1] && s.platform === values[2] && !s.revoked_at && Date.parse(s.expires_at) > Date.now() && account && !account.disabled && (!values[2] || account.platform_admin);
            }).map(s => ({ id: s.id })));
        }
        if (sql.startsWith('SELECT s.id,s.tenant_id,s.created_at')) {
            assert.match(sql, /s.account_id=\$1 AND s.platform=\$2/);
            return result(state.sessions.filter(s => s.account_id === values[0] && s.platform === values[1] && !s.revoked_at && Date.parse(s.expires_at) > Date.now() && (values[1] || !s.tenant_id || state.memberships.some(m => m.tenant_id === s.tenant_id && m.account_id === values[0] && m.state === 'active' && state.tenants.some(t => t.id === s.tenant_id && t.state === 'active')))).sort((a, b) => b.created_at.localeCompare(a.created_at) || a.id.localeCompare(b.id)).slice(values[3], values[3] + values[2]).map(s => ({ id: s.id, tenant_id: s.tenant_id, created_at: s.created_at, expires_at: s.expires_at })));
        }
        if (sql.startsWith('UPDATE sessions SET revoked_at=now() WHERE id=')) {
            assert.match(sql, /account_id=\$2 AND platform=\$3/);
            const rows = state.sessions.filter(s => s.id === values[0] && s.account_id === values[1] && s.platform === values[2] && !s.revoked_at && Date.parse(s.expires_at) > Date.now());
            rows.forEach(s => { s.revoked_at = new Date().toISOString(); });
            return result(rows.map(s => ({ id: s.id })));
        }
        if (sql.startsWith('SELECT id FROM groups')) {
            assert.equal(values[1], this.tenant);
            return result(state.groups.filter(g => g.id === values[0] && g.tenant_id === values[1]));
        }
        if (sql.startsWith('SELECT gm.account_id')) {
            assert.equal(values[0], this.tenant);
            return result(state.groupMembers.filter(m => m.tenant_id === values[0] && m.group_id === values[1]).map(gm => {
                const a = state.accounts.find(a => a.id === gm.account_id), m = state.memberships.find(m => m.account_id === gm.account_id && m.tenant_id === gm.tenant_id);
                return a && m ? { account_id: a.id, name: a.name, email: a.email, roles: m.roles, state: m.state } : null;
            }).filter(Boolean).sort((a: any, b: any) => a.name.localeCompare(b.name) || a.account_id.localeCompare(b.account_id)).slice(values[3], values[3] + values[2]) as Row[]);
        }
        if(sql.startsWith('INSERT INTO audit_chain_heads')){if(!state.chains.some(x=>x.tenant_key===values[0]))state.chains.push({tenant_key:values[0],sequence:'0',head_hash:'0'.repeat(64)});return result();}
        if(sql.startsWith('SELECT sequence,head_hash FROM audit_chain_heads'))return result(state.chains.filter(x=>x.tenant_key===values[0]));
        if(sql.startsWith('UPDATE audit_chain_heads SET sequence=')){const head=state.chains.find(x=>x.tenant_key===values[0]&&x.sequence===values[3]&&x.head_hash===values[4]);if(!head)return result();head.sequence=values[1];head.head_hash=values[2];return result([{tenant_key:head.tenant_key}]);}
        if (sql.startsWith('INSERT INTO audit_events')) {
            if (this.pool.failStartAudit && values[3] === 'audit.export.started') throw new Error('synthetic audit unavailable');
            const [id, tenant_id, actor_id, action, resource_id, detail] = values;
            state.audits.push({ id, tenant_id, actor_id, action, resource_id, detail, occurred_at: new Date().toISOString() });
            return result();
        }
        if (sql.startsWith('SELECT pg_advisory_xact_lock')) return result();
        if (sql.startsWith('SELECT payload_digest,result FROM idempotency_keys')) {
            assert.equal(values[0], this.tenant);
            return result(state.keys.filter(k => k.tenant_id === values[0] && k.actor_id === values[1] && k.operation === values[2] && k.key === values[3]));
        }
        if (sql.startsWith('INSERT INTO idempotency_keys')) {
            const [tenant_id, actor_id, operation, key, payload_digest] = values;
            state.keys.push({ tenant_id, actor_id, operation, key, payload_digest, result: null, created_at: new Date().toISOString() }); return result();
        }
        if (sql.startsWith('UPDATE idempotency_keys SET result=')) {
            const rows = state.keys.filter(k => k.tenant_id === values[0] && k.actor_id === values[1] && k.operation === values[2] && k.key === values[3] && (values.length < 6 || k.result?.export_id === values[5]));
            rows.forEach(k => { k.result = JSON.parse(values[4]); }); return result(rows.map(k => ({ key: k.key })));
        }
        if (sql.startsWith('SELECT result FROM idempotency_keys')) {
            assert.equal(values[0], this.tenant);
            return result(state.keys.filter(k => k.tenant_id === values[0] && k.operation === 'audit.export' && k.result?.export_id === values[1]).slice(0, 1));
        }
        if (sql.startsWith('SELECT id,occurred_at::text')) {
            assert.equal(values[0], this.tenant); assert.ok(values[7] <= 50);
            assert.ok(this.pool.state.audits.some(a => a.action === 'audit.export.started'), 'start must be durably committed before event reads');
            if (this.pool.failEventRead) throw new Error('synthetic PG read unavailable');
            const date = (v: string) => Date.parse(v);
            const rows = state.audits.filter(e => e.tenant_id === values[0] && (!values[1] || date(e.occurred_at) >= date(values[1])) && (!values[2] || date(e.occurred_at) <= date(values[2])) && (!values[3] || e.action === values[3]) && date(e.occurred_at) <= date(values[4]) && (!values[5] || e.occurred_at > values[5] || e.occurred_at === values[5] && e.id > values[6])).sort((a, b) => a.occurred_at.localeCompare(b.occurred_at) || a.id.localeCompare(b.id)).slice(0, values[7]);
            return result(rows.map(({ id, occurred_at, actor_id, action, resource_id }) => ({ id, occurred_at, actor_id, action, resource_id })));
        }
        if (sql.startsWith('UPDATE demo_requests SET state=')) {
            const rows = state.demos.filter(d => d.id === values[0]);
            rows.forEach(d => { d.state = values[1]; });
            return result(rows.map(({ id, state, created_at }) => ({ id, state, created_at })));
        }
        throw new Error('Unimplemented fake PG query: ' + sql);
    }
}

async function fixture() {
    const app = Fastify({ logger: false }), pool = new FakePool();
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-admin-extra-'));
    await app.register(cookie);
    app.setErrorHandler((error: any, request, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: request.id, error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'REQUEST_FAILED' } }));
    const tenant = randomUUID(), otherTenant = randomUUID(), owner = randomUUID(), other = randomUUID(), group = randomUUID();
    const session = randomUUID(), second = randomUUID(), platformSession = randomUUID(), otherSession = randomUUID(), crossTenantSession = randomUUID();
    const future = new Date(Date.now() + 3_600_000).toISOString(), now = new Date().toISOString();
    pool.state.accounts.push({ id: owner, name: 'Owner', email: 'owner@test.invalid', disabled: false, platform_admin: true, credential_version: 1, mfa_version: 1, mfa_enabled: false }, { id: other, name: 'Other', email: 'other@test.invalid', disabled: false, platform_admin: false, credential_version: 1, mfa_version: 1, mfa_enabled: false });
    pool.state.tenants.push({ id: tenant, state: 'active' }, { id: otherTenant, state: 'active' });
    pool.state.memberships.push({ tenant_id: tenant, account_id: owner, roles: ['tenant_admin'], state: 'active' }, { tenant_id: otherTenant, account_id: owner, roles: ['employee'], state: 'active' }, { tenant_id: tenant, account_id: other, roles: ['employee'], state: 'active' });
    for (const [id, account_id, tenant_id, platform, token] of [[session, owner, tenant, false, 'web-current'], [second, owner, tenant, false, 'web-second'], [platformSession, owner, null, true, 'platform-current'], [otherSession, other, tenant, false, 'other-current'], [crossTenantSession, owner, otherTenant, false, 'cross-tenant']] as const) {
        pool.state.sessions.push({ id, account_id, tenant_id, platform, token_hash: sha256(token), csrf_token: 'synthetic-csrf', created_at: now, expires_at: future, revoked_at: null, credential_version: 1, mfa_version: 1, assurance: 'password', auth_methods: ['pwd'], source_provider_id: null, source_provider_revision: null, source_tenant_id: null, breakglass_id: null });
    }
    pool.state.groups.push({ id: group, tenant_id: tenant });
    pool.state.groupMembers.push({ group_id: group, account_id: owner, tenant_id: tenant }, { group_id: group, account_id: other, tenant_id: tenant });
    pool.state.demos.push({ id: randomUUID(), state: 'received', created_at: now });
    const ctx = { app, pool: pool as any, config: { dataDir: dir, publicUrl: 'http://127.0.0.1:3000', production: false, allowedOrigins: ['http://127.0.0.1:3000'] }, tx: transaction(pool as any), audit } as unknown as Context;
    ctx.identity = { verifyAccessToken: async () => ({ id: owner, email: 'owner@test.invalid', name: 'Owner', platform_admin: false, tenant_id: tenant, roles: ['tenant_admin'], group_ids: [], kind: 'bearer', session_id: 'synthetic-grant', scopes: ['files:write'] } as Actor) };
    ctx.authenticate = authentication(ctx);
    await registerAdminExtra(ctx); await app.ready();
    async function call(method: string, url: string, payload?: Record<string, unknown>, opts: { platform?: boolean; bearer?: boolean; csrf?: boolean; key?: string; origin?: string } = {}) {
        const headers: Record<string, string> = opts.bearer ? { authorization: 'Bearer synthetic' } : { cookie: opts.platform ? 'ekg_platform=platform-current' : 'ekg_session=web-current' };
        if (opts.csrf !== false) headers['x-csrf-token'] = 'synthetic-csrf';
        if (opts.key) headers['idempotency-key'] = opts.key;
        if (opts.origin) headers.origin = opts.origin;
        return app.inject({ method: method as any, url, payload, headers });
    }
    const cleanup = async () => { await app.close(); await fs.rm(dir, { recursive: true, force: true }); };
    return { app, ctx, pool, dir, tenant, otherTenant, owner, other, group, session, second, platformSession, otherSession, crossTenantSession, call, cleanup };
}
const key = () => randomUUID();

test('CSV quotes delimiter/newline and neutralizes every formula prefix without returning detail JSON', () => {
    for (const value of ['=1+1', '+SUM(A1:A2)', '-10', '@SUM(1)', ' \t=cmd', '\r=cmd', '\n@cmd', '\uFEFF=cmd', '\u200B=cmd', '\u0000=cmd']) assert.ok(auditCsvCell(value).startsWith('"\''), value);
    assert.equal(auditCsvCell('a,"b"\nc'), '"a,""b""\nc"');
    assert.equal(auditCsvCell(null), '""');
    assert.ok(auditCsvCell('x'.repeat(2000)).length <= 514);
});

test('group members require current Web role and tenant; strict page <=50', async t => {
    const f = await fixture(); t.after(f.cleanup);
    const response = await f.call('GET', '/api/v1/groups/' + f.group + '/members?limit=1');
    assert.equal(response.statusCode, 200, response.body);
    assert.equal(response.json().data.items.length, 1); assert.equal(response.json().data.next_offset, 1);
    assert.deepEqual(Object.keys(response.json().data.items[0]).sort(), ['account_id', 'email', 'name', 'roles', 'state']);
    assert.equal((await f.call('GET', '/api/v1/groups/' + f.group + '/members?limit=51')).statusCode, 422);
    assert.equal((await f.call('GET', '/api/v1/groups/' + f.group + '/members?tenant_id=' + f.otherTenant)).statusCode, 422);
    assert.equal((await f.call('GET', '/api/v1/groups/' + randomUUID() + '/members')).statusCode, 404);
    assert.equal((await f.call('GET', '/api/v1/groups/' + f.group + '/members', undefined, { bearer: true })).statusCode, 403);
    for (const role of ['operator', 'auditor', 'space_manager']) {
        f.pool.state.memberships[0]!.roles = [role];
        assert.equal((await f.call('GET', '/api/v1/groups/' + f.group + '/members')).statusCode, 200);
    }
    f.pool.state.memberships[0]!.roles = ['employee'];
    assert.equal((await f.call('GET', '/api/v1/groups/' + f.group + '/members')).statusCode, 403);
});

test('tenant sessions are all own valid Web sessions, never platform, foreign, tokens or CSRF', async t => {
    const f = await fixture(); t.after(f.cleanup);
    f.pool.state.sessions.push({ ...f.pool.state.sessions[0], id: randomUUID(), expires_at: '2000-01-01T00:00:00Z' }, { ...f.pool.state.sessions[0], id: randomUUID(), revoked_at: '2020-01-01' });
    const response = await f.call('GET', '/api/v1/me/sessions');
    assert.equal(response.statusCode, 200, response.body);
    const items = response.json().data.items;
    assert.deepEqual(new Set(items.map((s: any) => s.id)), new Set([f.session, f.second, f.crossTenantSession]));
    assert.equal(items.find((s: any) => s.id === f.session).current, true);
    assert.ok(items.every((s: any) => Object.keys(s).sort().join(',') === 'created_at,current,expires_at,id,kind,tenant_id'));
    assert.doesNotMatch(response.body, /token_hash|csrf_token|synthetic-csrf|platform-current/);
    assert.equal((await f.call('GET', '/api/v1/me/sessions', undefined, { bearer: true })).json().error.code, 'WEB_ONLY');
});

test('session deletion uses authenticated stable ownership, CSRF and type, clears only current tenant cookie', async t => {
    const f = await fixture(); t.after(f.cleanup);
    assert.equal((await f.call('DELETE', '/api/v1/me/sessions/' + f.second, undefined, { csrf: false })).json().error.code, 'CSRF_FAILED');
    assert.equal((await f.call('DELETE', '/api/v1/me/sessions/' + f.second, undefined, { origin: 'https://evil.invalid' })).json().error.code, 'ORIGIN_DENIED');
    assert.equal((await f.call('DELETE', '/api/v1/me/sessions/' + f.otherSession)).statusCode, 404);
    assert.equal((await f.call('DELETE', '/api/v1/me/sessions/' + f.platformSession)).statusCode, 404);
    assert.equal((await f.call('DELETE', '/api/v1/me/sessions/' + f.second, undefined, { bearer: true })).json().error.code, 'WEB_ONLY');
    const second = await f.call('POST', '/api/v1/me/sessions/' + f.second + '/revoke');
    assert.equal(second.statusCode, 200, second.body); assert.equal(second.json().data.current, false); assert.equal(second.headers['set-cookie'], undefined);
    const current = await f.call('DELETE', '/api/v1/me/sessions/' + f.session);
    assert.equal(current.statusCode, 200, current.body); assert.equal(current.json().data.current, true);
    assert.match(String(current.headers['set-cookie']), /^ekg_session=/); assert.doesNotMatch(String(current.headers['set-cookie']), /ekg_platform/);
    assert.equal((await f.call('GET', '/api/v1/me/sessions')).statusCode, 401);
    assert.ok(!f.pool.state.sessions.find(s => s.id === f.otherSession)!.revoked_at);
});

test('platform sessions use independent cookie and cannot delete tenant sessions', async t => {
    const f = await fixture(); t.after(f.cleanup);
    assert.equal((await f.call('GET', '/platform-api/v1/me/sessions')).statusCode, 401);
    const list = await f.call('GET', '/platform-api/v1/me/sessions', undefined, { platform: true });
    assert.equal(list.statusCode, 200, list.body); assert.deepEqual(list.json().data.items.map((s: any) => s.id), [f.platformSession]);
    assert.equal((await f.call('DELETE', '/platform-api/v1/me/sessions/' + f.session, undefined, { platform: true })).statusCode, 404);
    const current = await f.call('DELETE', '/platform-api/v1/me/sessions/' + f.platformSession, undefined, { platform: true });
    assert.equal(current.statusCode, 200, current.body); assert.equal(current.json().data.current, true);
    assert.match(String(current.headers['set-cookie']), /^ekg_platform=/); assert.doesNotMatch(String(current.headers['set-cookie']), /ekg_session/);
    assert.equal((await f.call('GET', '/api/v1/me/sessions')).statusCode, 200);
});

test('demo PATCH performs PG state update with platform-only transaction audit', async t => {
    const f = await fixture(); t.after(f.cleanup); const demo = f.pool.state.demos[0]!.id;
    assert.equal((await f.call('PATCH', '/platform-api/v1/demo-requests/' + demo, { state: 'closed' })).statusCode, 401);
    assert.equal((await f.call('PATCH', '/platform-api/v1/demo-requests/' + demo, { state: 'forged' }, { platform: true })).statusCode, 422);
    assert.equal((await f.call('PATCH', '/platform-api/v1/demo-requests/' + demo, { state: 'contacted', tenant_id: f.tenant }, { platform: true })).statusCode, 422);
    const updated = await f.call('PATCH', '/platform-api/v1/demo-requests/' + demo, { state: 'contacted' }, { platform: true });
    assert.equal(updated.statusCode, 200, updated.body); assert.equal(f.pool.state.demos[0]!.state, 'contacted');
    const event = f.pool.state.audits.find(a => a.action === 'platform.demo_request_changed')!;
    assert.ok(event); assert.equal(event.tenant_id, null); assert.equal(event.actor_id, f.owner);
    assert.equal((await f.call('PATCH', '/platform-api/v1/demo-requests/' + randomUUID(), { state: 'closed' }, { platform: true })).statusCode, 404);
});

test('audit export rejects bearer, non-auditor, missing key and injected/ambiguous filters', async t => {
    const f = await fixture(); t.after(f.cleanup);
    assert.equal((await f.call('POST', '/api/v1/audit-exports', {}, { bearer: true, key: key() })).json().error.code, 'WEB_ONLY');
    assert.equal((await f.call('POST', '/api/v1/audit-exports', {})).json().error.code, 'IDEMPOTENCY_KEY_REQUIRED');
    for (const payload of [{ tenant_id: f.otherTenant }, { filters: { tenant_id: f.otherTenant } }, { filters: {}, action: 'x' }, { limit: 99999 }, { from: '2025-01-01' }, { from: '2026-01-02T00:00:00Z', until: '2026-01-01T00:00:00Z' }]) {
        assert.equal((await f.call('POST', '/api/v1/audit-exports', payload, { key: key() })).statusCode, 422);
    }
    assert.equal((await f.call('POST', '/api/v1/audit-exports?tenant_id=' + f.otherTenant, {}, { key: key() })).statusCode, 422);
    f.pool.state.memberships[0]!.roles = ['operator'];
    assert.equal((await f.call('POST', '/api/v1/audit-exports', {}, { key: key() })).statusCode, 403);
    assert.equal(f.pool.state.keys.length, 0); assert.equal(f.pool.state.audits.length, 0);
    assert.deepEqual(await fs.readdir(f.dir), []);
});

test('audit export commits start first, creates safe CSV atomically, persists and replays same id', async t => {
    const f = await fixture(); t.after(f.cleanup);
    f.pool.state.audits.push({ id: randomUUID(), tenant_id: f.tenant, actor_id: f.owner, action: 'file.read', resource_id: '=cmd,"danger"', detail: { secret: 'DO_NOT_EXPORT_SECRET', body: 'DO_NOT_EXPORT_BODY' }, occurred_at: '2026-01-01T00:00:00.000001Z' }, { id: randomUUID(), tenant_id: f.otherTenant, actor_id: f.owner, action: 'file.read', resource_id: 'FOREIGN_RESOURCE', occurred_at: '2026-01-01T00:00:00.000001Z' });
    f.pool.beforeStartCommit = async () => assert.deepEqual(await fs.readdir(f.dir), [], 'no filesystem writes before PG start COMMIT');
    const idemKey = key();
    const created = await f.call('POST', '/api/v1/audit-exports', { action: 'file.read' }, { key: idemKey });
    assert.equal(created.statusCode, 200, created.body); const data = created.json().data;
    assert.equal(data.state, 'ready'); assert.equal(data.event_count, 1);
    assert.match(data.export_id, /^[a-f0-9-]{36}$/); assert.equal(data.download_url, '/api/v1/audit-exports/' + data.export_id + '/content');
    assert.doesNotMatch(created.body, /local_path|[A-Z]:\\|exports\\/);
    const directory = path.join(f.dir, 'exports', f.tenant), csv = await fs.readFile(path.join(directory, data.export_id + '.csv'), 'utf8');
    assert.ok(csv.startsWith('\uFEFF')); assert.match(csv, /'=cmd,""danger""/);
    assert.doesNotMatch(csv, /DO_NOT_EXPORT|FOREIGN_RESOURCE|detail/);
    assert.deepEqual(await fs.readdir(directory), [data.export_id + '.csv']);
    const replay = await f.call('POST', '/api/v1/audit-exports', { filters: { action: 'file.read' } }, { key: idemKey });
    assert.equal(replay.statusCode, 200, replay.body); assert.equal(replay.json().data.export_id, data.export_id);
    assert.equal(f.pool.state.audits.filter(a => a.action === 'audit.export.started').length, 1);
    const conflict = await f.call('POST', '/api/v1/audit-exports', { action: 'file.changed' }, { key: idemKey });
    assert.equal(conflict.statusCode, 409); assert.equal(conflict.json().error.code, 'IDEMPOTENCY_CONFLICT');
    const meta = await f.call('GET', '/api/v1/audit-exports/' + data.export_id);
    assert.equal(meta.statusCode, 200, meta.body); assert.equal(meta.json().data.download_url, data.download_url);
    const content = await f.call('GET', data.download_url);
    assert.equal(content.statusCode, 200, content.body); assert.equal(content.body, csv);
    assert.match(String(content.headers['content-type']), /text\/csv/); assert.equal(content.headers['cache-control'], 'no-store');
    assert.ok(f.pool.state.audits.some(a => a.action === 'audit.export.content_started'));
    const end = f.pool.state.audits.find(a => a.action === 'audit.export.content_finished')!;
    assert.equal(end.detail.outcome, 'server_stream_complete'); assert.equal(end.detail.client_received, 'unknown');
});

test('audit output authorization rechecks current role/membership and tenant, not old export ownership', async t => {
    const f = await fixture(); t.after(f.cleanup);
    const created = await f.call('POST', '/api/v1/audit-exports', {}, { key: key() });
    assert.equal(created.statusCode, 200, created.body); const data = created.json().data;
    f.pool.state.memberships[0]!.roles = ['employee'];
    assert.equal((await f.call('GET', '/api/v1/audit-exports/' + data.id)).statusCode, 403);
    assert.equal((await f.call('GET', data.download_url)).statusCode, 403);
    f.pool.state.memberships[0]!.roles = ['auditor'];
    assert.equal((await f.call('GET', data.download_url)).statusCode, 200);
    f.pool.state.sessions.find(s => s.id === f.session)!.tenant_id = f.otherTenant;
    f.pool.state.memberships[1]!.roles = ['auditor'];
    assert.equal((await f.call('GET', '/api/v1/audit-exports/' + data.id)).statusCode, 404);
    assert.equal((await f.call('GET', data.download_url)).statusCode, 404);
    f.pool.state.sessions.find(s => s.id === f.session)!.tenant_id = f.tenant;
    f.pool.state.memberships[0]!.state = 'disabled';
    assert.equal((await f.call('GET', data.download_url)).statusCode, 403);
});

test('audit start failure never creates files or idempotency success', async t => {
    const f = await fixture(); t.after(f.cleanup); f.pool.failStartAudit = true;
    const response = await f.call('POST', '/api/v1/audit-exports', {}, { key: key() });
    assert.equal(response.statusCode, 500); assert.deepEqual(await fs.readdir(f.dir), []);
    assert.equal(f.pool.state.keys.length, 0); assert.equal(f.pool.state.audits.length, 0);
});

test('read failure preserves durable unknown, blocks downloads and does not regenerate on retry', async t => {
    const f = await fixture(); t.after(f.cleanup); f.pool.failEventRead = true;
    const idemKey = key(), response = await f.call('POST', '/api/v1/audit-exports', {}, { key: idemKey });
    assert.equal(response.statusCode, 503, response.body);
    const record = f.pool.state.keys[0]!.result; assert.equal(record.state, 'unknown');
    assert.deepEqual(await fs.readdir(path.join(f.dir, 'exports', f.tenant)), []);
    const meta = await f.call('GET', '/api/v1/audit-exports/' + record.export_id);
    assert.equal(meta.json().data.state, 'unknown'); assert.ok(!meta.json().data.download_url);
    assert.equal((await f.call('GET', '/api/v1/audit-exports/' + record.export_id + '/content')).statusCode, 409);
    f.pool.failEventRead = false;
    const replay = await f.call('POST', '/api/v1/audit-exports', {}, { key: idemKey });
    assert.equal(replay.statusCode, 202); assert.equal(replay.json().data.export_id, record.export_id);
    assert.equal(f.pool.state.audits.filter(a => a.action === 'audit.export.started').length, 1);
});

test('final PG commit uncertainty never advertises a successful export/file URL', async t => {
    const f = await fixture(); t.after(f.cleanup); f.pool.failReadyCommit = true;
    const response = await f.call('POST', '/api/v1/audit-exports', {}, { key: key() });
    assert.equal(response.statusCode, 503, response.body); const record = f.pool.state.keys[0]!.result;
    assert.equal(record.state, 'unknown');
    assert.deepEqual(await fs.readdir(path.join(f.dir, 'exports', f.tenant)), [record.export_id + '.csv']);
    assert.equal((await f.call('GET', '/api/v1/audit-exports/' + record.export_id + '/content')).statusCode, 409);
    assert.ok(!f.pool.state.audits.some(a => a.action === 'audit.export.ready'));
});

test('CSV hard cap 10000 events with keyset batches <=50 and explicit truncation', async t => {
    const f = await fixture(); t.after(f.cleanup);
    for (let n = 0; n < 10003; n++) f.pool.state.audits.push({ id: '00000000-0000-4000-8000-' + n.toString(16).padStart(12, '0'), tenant_id: f.tenant, actor_id: f.owner, action: 'batch.test', resource_id: 'r-' + n, occurred_at: '2026-01-01T00:00:00.000001Z' });
    const response = await f.call('POST', '/api/v1/audit-exports', { action: 'batch.test' }, { key: key() });
    assert.equal(response.statusCode, 200, response.body); const data = response.json().data;
    assert.equal(data.event_count, 10000); assert.equal(data.truncated, true);
    const reads = f.pool.calls.filter(c => c.sql.startsWith('SELECT id,occurred_at::text'));
    assert.equal(reads.length, 201); assert.ok(reads.every(c => c.values[7] <= 50));
    assert.equal(reads[1]!.values[5], '2026-01-01T00:00:00.000001Z', 'preserve PG microseconds in cursor');
    const csv = await fs.readFile(path.join(f.dir, 'exports', f.tenant, data.id + '.csv'), 'utf8');
    assert.equal(csv.split('\r\n').length - 2, 10000);
});

test('download refuses modified content and export directory symlink/junction escape', async t => {
    const f = await fixture(); t.after(f.cleanup);
    const response = await f.call('POST', '/api/v1/audit-exports', {}, { key: key() });
    assert.equal(response.statusCode, 200, response.body); const data = response.json().data;
    await fs.writeFile(path.join(f.dir, 'exports', f.tenant, data.id + '.csv'), 'tampered');
    const bad = await f.call('GET', data.download_url);
    assert.equal(bad.statusCode, 409); assert.equal(bad.json().error.code, 'EXPORT_INTEGRITY_FAILED');
    assert.ok(!f.pool.state.audits.some(a => a.action === 'audit.export.content_started'));
    await fs.rm(path.join(f.dir, 'exports'), { recursive: true });
    const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-admin-extra-outside-')); t.after(() => fs.rm(outside, { recursive: true, force: true }));
    await fs.symlink(outside, path.join(f.dir, 'exports'), process.platform === 'win32' ? 'junction' : 'dir');
    const escaped = await f.call('POST', '/api/v1/audit-exports', {}, { key: key() });
    assert.equal(escaped.statusCode, 409, escaped.body); assert.equal(escaped.json().error.code, 'UNSAFE_STORAGE_PATH');
    assert.deepEqual(await fs.readdir(outside), []);
});

test('admin fixture identity projection enforces current session credential, MFA and IdP provenance instead of canned success', async t => {
    const f = await fixture(); t.after(f.cleanup);
    const actor: Actor = { id: f.owner, email: 'owner@test.invalid', name: 'Owner', tenant_id: f.tenant, roles: ['tenant_admin'], group_ids: [], platform_admin: false, session_id: f.session, kind: 'web', scopes: [] };
    const verify = () => f.ctx.tx(actor, db => validateIdentityProvenance(db, actor));
    const account = () => f.pool.state.accounts.find(a => a.id === f.owner)!;
    const session = () => f.pool.state.sessions.find(s => s.id === f.session)!;
    const rejected = (code: string) => assert.rejects(verify, (error: unknown) => error instanceof ApiError && error.code === code);
    await verify();
    account().credential_version++; await rejected('IDENTITY_REVOKED'); account().credential_version--;
    account().mfa_version++; await rejected('IDENTITY_REVOKED'); account().mfa_version--;
    account().mfa_enabled = true; await rejected('IDENTITY_REVOKED'); account().mfa_enabled = false;
    session().revoked_at = new Date().toISOString(); await rejected('IDENTITY_REVOKED'); session().revoked_at = null;
    const expires = session().expires_at; session().expires_at = '2000-01-01T00:00:00Z'; await rejected('IDENTITY_REVOKED'); session().expires_at = expires;
    const provider = { id: randomUUID(), tenant_id: f.tenant, enabled: true, revision: 4 };
    f.pool.state.providers.push(provider);
    const currentProvider = () => f.pool.state.providers.find(p => p.id === provider.id)!;
    Object.assign(session(), { source_provider_id: provider.id, source_provider_revision: 4, source_tenant_id: f.tenant, auth_methods: ['sso'] });
    await verify();
    currentProvider().enabled = false; await rejected('SSO_SOURCE_REVOKED'); currentProvider().enabled = true;
    currentProvider().revision++; await rejected('SSO_SOURCE_REVOKED'); currentProvider().revision--;
    currentProvider().tenant_id = f.otherTenant; await rejected('SSO_SOURCE_REVOKED'); currentProvider().tenant_id = f.tenant;
    session().source_tenant_id = f.otherTenant; await rejected('SSO_TENANT_BOUND'); session().source_tenant_id = f.tenant;
    session().source_provider_id = null; session().source_provider_revision = null; session().source_tenant_id = null;
    f.pool.state.identityPolicies.push({ tenant_id: f.tenant, sso_required: true });
    await rejected('SSO_REQUIRED');
    const emergency = { id: randomUUID(), tenant_id: f.tenant, account_id: f.owner, requested_by: f.other, approved_by: f.owner, revoked_at: null as string|null, expires_at: new Date(Date.now()+60_000).toISOString() };
    f.pool.state.breakglass.push(emergency);
    const currentEmergency = () => f.pool.state.breakglass.find(b => b.id === emergency.id)!; session().breakglass_id = emergency.id;
    await verify();
    currentEmergency().account_id = f.other; await rejected('SSO_REQUIRED'); currentEmergency().account_id = f.owner;
    currentEmergency().approved_by = currentEmergency().requested_by; await rejected('SSO_REQUIRED'); currentEmergency().approved_by = f.owner;
    currentEmergency().revoked_at = new Date().toISOString(); await rejected('SSO_REQUIRED'); currentEmergency().revoked_at = null;
    currentEmergency().expires_at = '2000-01-01T00:00:00Z'; await rejected('SSO_REQUIRED');
});

test('admin fixture grant identity joins bind subject and current account versions and revocation', async t => {
    const f = await fixture(); t.after(f.cleanup);
    const id = randomUUID();
    const actor: Actor = { id: f.owner, email: 'owner@test.invalid', name: 'Owner', tenant_id: f.tenant, roles: ['tenant_admin'], group_ids: [], platform_admin: false, session_id: id, kind: 'bearer', scopes: ['files:read'] };
    const grant = { id, subject_id: f.owner, tenant_id: f.tenant, revoked_at: null as string|null, credential_version: 1, mfa_version: 1, assurance: 'password', source_provider_id: null };
    f.pool.state.grants.push(grant);
    const currentGrant = () => f.pool.state.grants.find(g => g.id === id)!;
    const verify = () => f.ctx.tx(actor, db => validateIdentityProvenance(db, actor));
    const rejected = () => assert.rejects(verify, (error: unknown) => error instanceof ApiError && error.code === 'IDENTITY_REVOKED');
    await verify();
    currentGrant().subject_id = f.other; await rejected(); currentGrant().subject_id = f.owner;
    currentGrant().credential_version++; await rejected(); currentGrant().credential_version--;
    currentGrant().mfa_version++; await rejected(); currentGrant().mfa_version--;
    currentGrant().revoked_at = new Date().toISOString(); await rejected();
    assert.ok(f.pool.calls.some(call => call.sql.includes('FROM grant_bindings c JOIN accounts a ON a.id=c.subject_id')));
});
