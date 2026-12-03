import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Actor } from '@ekg/contracts';
import { authentication } from '../src/auth.js';
import { audit, transaction } from '../src/db.js';
import { sha256 } from '../src/security.js';
import type { Context, Queryable } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { assertApprovedChannel, registerChannels } from '../src/channels.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('channel gate never applies external AI admission to personal Web preview', async () => {
    let queried = false;
    await assertApprovedChannel({ query: async () => { queried = true; throw new Error('must not query'); } } as unknown as Queryable, { kind: 'web' } as Actor);
    assert.equal(queried, false);
});

test('native PG: per-tenant known OAuth client admission, grant binding and immediate withdrawal', { skip: !enabled, timeout: 60000 }, async t => {
    const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
    const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 5 });
    const app = Fastify({ logger: false }); await app.register(cookie);
    app.setErrorHandler((error: any, request, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: request.id, error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'REQUEST_FAILED' } }));
    const tenant = randomUUID(), foreignTenant = randomUUID(), account = randomUUID(), employee = randomUUID();
    const webId = randomUUID(), employeeSession = randomUUID();const adminCookie='synthetic-admin-'+randomUUID(),employeeCookie='synthetic-employee-'+randomUUID();
    const clientA = 'synthetic-channel-A-' + randomUUID(), clientB = 'synthetic-channel-B-' + randomUUID();
    const grantA = randomUUID(), grantB = randomUUID(), foreignGrant = randomUUID();
    const space = randomUUID(), file = randomUUID(), version = randomUUID();
    const actor: Actor = { id: account, tenant_id: tenant, email: account + '@test.invalid', name: 'Synthetic channel admin', kind: 'bearer', platform_admin: false, roles: ['tenant_admin'], group_ids: [], scopes: ['knowledge:search', 'files:read'], session_id: grantA };
    const ctx = { app, pool, config: { publicUrl: 'http://127.0.0.1:3000', allowedOrigins: ['http://127.0.0.1:3000'], production: false }, tx: transaction(pool), audit } as unknown as Context;
    ctx.identity = { verifyAccessToken: async () => ({ ...actor, client_id: clientA, grant_id: grantA }) }; ctx.authenticate = authentication(ctx);
    try {
        await seed.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4),($5,$6,$7,$8)', [tenant, 'Synthetic channels', 'channels-' + tenant, { ai_enabled: true, require_ai_client_approval: true, approved_ai_clients: [clientA] }, foreignTenant, 'Other channels', 'channels-' + foreignTenant, { ai_enabled: true, require_ai_client_approval: true, approved_ai_clients: [clientB] }]);
        for (const [id, name] of [[account, 'Admin'], [employee, 'Employee']]) await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-not-login']);
        await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4),($5,$2,$6,$7),($8,$9,$3,$4)', [randomUUID(), tenant, account, ['tenant_admin'], randomUUID(), employee, ['employee'], randomUUID(), foreignTenant]);
        await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'test-csrf',now()+interval '1 hour'),($5,$6,$7,$4,'test-csrf',now()+interval '1 hour')", [webId, sha256(adminCookie), account, tenant, employeeSession, sha256(employeeCookie), employee]);
        for (const id of [clientA, clientB]) await seed.query('INSERT INTO oauth_clients(client_id,metadata)VALUES($1,$2)', [id, { client_name: id, redirect_uris: ['http://127.0.0.1/callback'], grant_types: ['authorization_code'], response_types: ['code'], token_endpoint_auth_method: 'none', client_secret: 'DO_NOT_EXPOSE_CLIENT_SECRET' }]);
        for (const [id, client, currentTenant] of [[grantA, clientA, tenant], [grantB, clientB, tenant], [foreignGrant, clientB, foreignTenant]]) await seed.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes)VALUES($1,$2,$3,$4,$5,$6)', [id, account, client, currentTenant, 'http://127.0.0.1:3000/mcp', ['knowledge:search', 'files:read']]);
        await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant, 'Unchanged publication', account, { allow_users: [account], actions: ['read'], ai_allowed: true }]);
        await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [file, tenant, space, 'Unchanged original', account]);
        await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,storage_state)VALUES($1,$2,$3,$4,$5,'Synthetic.txt',1,$6,'released','passed','local')", [version, tenant, file, space, account, 'a'.repeat(64)]);
        await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, version]);
        const original = (await seed.query('SELECT f.policy,f.revision,f.released_version_id,v.state,v.security_state,v.storage_state,v.sha256 FROM files f JOIN file_versions v ON v.id=f.released_version_id WHERE f.id=$1', [file])).rows[0];
        const scopes = (await seed.query('SELECT id,scopes FROM grant_bindings WHERE id=ANY($1::text[]) ORDER BY id', [[grantA, grantB]])).rows;
        await registerChannels(ctx); await app.ready();
        async function gate(changes: Partial<Actor> & { client_id?: unknown; grant_id?: unknown } = {}) {
            const a = { ...actor, ...changes }; return ctx.tx(a, db => assertApprovedChannel(db, a));
        }
        async function call(method: 'GET' | 'PATCH', payload?: Record<string, unknown>, options: { employee?: boolean; csrf?: boolean; bearer?: boolean; key?: string; query?: string } = {}) {
            const headers: Record<string, string> = options.bearer ? { authorization: 'Bearer synthetic' } : { cookie: 'ekg_session=' + (options.employee ? employeeCookie : adminCookie) };
            if (options.csrf !== false) headers['x-csrf-token'] = 'test-csrf';
            headers['idempotency-key'] = options.key ?? randomUUID();
            return app.inject({ method, url: '/api/v1/channels' + (options.query ?? ''), payload, headers });
        }
        const patch = (clients: string[], required = true) => ({ require_ai_client_approval: required, approved_ai_clients: clients, purpose: 'Synthetic exact client channel review' });
        await t.test('A approved and B denied from same account; client spoof and foreign grant cannot substitute', async () => {
            await gate({ client_id: clientA, grant_id: grantA });
            await assert.rejects(gate({ session_id: grantB, client_id: clientB, grant_id: grantB }), (error: unknown) => error instanceof ApiError && error.code === 'AI_CLIENT_NOT_APPROVED');
            await assert.rejects(gate({ session_id: grantB, client_id: clientA, grant_id: grantB }), (error: unknown) => error instanceof ApiError && error.code === 'AI_CHANNEL_DENIED');
            await assert.rejects(gate({ grant_id: grantB }));
            await assert.rejects(gate({ session_id: foreignGrant }));
            await gate({ tenant_id: foreignTenant, session_id: foreignGrant, client_id: clientB, grant_id: foreignGrant });
        });
        await t.test('current Web tenant admin only, actual CSRF and no secret or token in GET', async () => {
            const response = await call('GET'); assert.equal(response.statusCode, 200, response.body);
            assert.equal(response.json().data.mode, 'approved_clients'); assert.deepEqual(response.json().data.approved_ai_clients, [clientA]);
            assert.doesNotMatch(response.body, /DO_NOT_EXPOSE|client_secret|token_hash|csrf_token/);
            assert.equal((await call('GET', undefined, { employee: true })).statusCode, 403);
            assert.equal((await call('GET', undefined, { bearer: true })).statusCode, 403);
            assert.equal((await call('PATCH', patch([clientA]), { csrf: false })).json().error.code, 'CSRF_FAILED');
        });
        await t.test('unknown, wildcard, duplicates and injected tenant/scopes are rejected atomically', async () => {
            const before = (await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch;
            for (const input of [patch(['unknown-' + randomUUID()]), patch([clientA + '*']), patch([clientA, clientA]), { ...patch([clientA]), tenant_id: foreignTenant }, { ...patch([clientA]), scopes: ['ingest:write'] }, { ...patch([clientA]), purpose: '' }]) {
                const response = await call('PATCH', input); assert.equal(response.statusCode, 422, response.body);
            }
            assert.equal((await call('GET', undefined, { query: '?tenant_id=' + foreignTenant })).statusCode, 422);
            assert.equal((await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch, before);
        });
        await t.test('PATCH approves B and immediate withdrawal blocks A without revoking grant or modifying publication', async () => {
            const before = (await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch;
            const idem = randomUUID(), input = patch([clientB]);
            const changed = await call('PATCH', input, { key: idem }); assert.equal(changed.statusCode, 200, changed.body);
            assert.equal(changed.json().data.authz_epoch, before + 1);
            await assert.rejects(gate({ client_id: clientA }));
            await gate({ session_id: grantB, client_id: clientB });
            const replay = await call('PATCH', input, { key: idem }); assert.equal(replay.statusCode, 200, replay.body);
            assert.equal(replay.json().data.authz_epoch, before + 1);
            const auditRows = (await seed.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND action='channels.configured'", [tenant])).rows;
            assert.equal(auditRows.length, 1); assert.deepEqual(auditRows[0]!.detail.after.approved_ai_clients, [clientB]);
            assert.equal(auditRows[0]!.detail.scopes_granted, false);
            assert.deepEqual((await seed.query('SELECT f.policy,f.revision,f.released_version_id,v.state,v.security_state,v.storage_state,v.sha256 FROM files f JOIN file_versions v ON v.id=f.released_version_id WHERE f.id=$1', [file])).rows[0], original);
            assert.deepEqual((await seed.query('SELECT id,scopes FROM grant_bindings WHERE id=ANY($1::text[]) ORDER BY id', [[grantA, grantB]])).rows, scopes);
            assert.equal((await seed.query('SELECT revoked_at FROM grant_bindings WHERE id=$1', [grantA])).rows[0].revoked_at, null);
            assert.deepEqual((await seed.query('SELECT settings FROM tenants WHERE id=$1', [foreignTenant])).rows[0].settings.approved_ai_clients, [clientB]);
            const withdrawn = await call('PATCH', patch([])); assert.equal(withdrawn.statusCode, 200); await assert.rejects(gate({ session_id: grantB, client_id: clientB }));
        });
        await t.test('legacy unset/false mode is labelled and keeps global AI switch, never source permission or grant spoof', async () => {
            await seed.query("UPDATE tenants SET settings=settings-'require_ai_client_approval'-'approved_ai_clients' WHERE id=$1", [tenant]);
            await gate({ client_id: clientA }); await gate({ session_id: grantB, client_id: clientB });
            const config = await call('GET'); assert.equal(config.json().data.mode, 'legacy_global_ai'); assert.equal(config.json().data.require_ai_client_approval, false); assert.ok(config.json().data.warning);
            await assert.rejects(gate({ client_id: 'spoofed' }));
            const explicit = await call('PATCH', patch([], false)); assert.equal(explicit.statusCode, 200, explicit.body); await gate({ client_id: clientA });
            await seed.query("UPDATE tenants SET settings=settings||'{\"ai_enabled\":false}'::jsonb WHERE id=$1", [tenant]);
            await assert.rejects(gate(), (error: unknown) => error instanceof ApiError && error.code === 'AI_EGRESS_DENIED');
            await seed.query("UPDATE tenants SET settings=settings||'{\"ai_enabled\":true}'::jsonb WHERE id=$1", [tenant]);
        });
        await t.test('grant revoke, stale grant, disabled tenant/account/membership block every external call', async () => {
            await seed.query('UPDATE grant_bindings SET revoked_at=now() WHERE id=$1', [grantA]); await assert.rejects(gate());
            await seed.query("UPDATE grant_bindings SET revoked_at=NULL,created_at=now()-interval '9 hours' WHERE id=$1", [grantA]); await assert.rejects(gate());
            await seed.query('UPDATE grant_bindings SET created_at=now() WHERE id=$1', [grantA]);
            await seed.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2", [tenant, account]); await assert.rejects(gate());
            await seed.query("UPDATE memberships SET state='active' WHERE tenant_id=$1 AND account_id=$2", [tenant, account]);
            await seed.query('UPDATE accounts SET disabled=true WHERE id=$1', [account]); await assert.rejects(gate());
            await seed.query('UPDATE accounts SET disabled=false WHERE id=$1', [account]);
            await seed.query("UPDATE tenants SET state='disabled' WHERE id=$1", [tenant]); await assert.rejects(gate());
            await seed.query("UPDATE tenants SET state='active' WHERE id=$1", [tenant]); await gate();
        });
    } finally { await app.close(); await pool.end(); await seed.end(); }
});
