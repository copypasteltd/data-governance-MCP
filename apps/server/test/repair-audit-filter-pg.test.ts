import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import { parse as csvParse } from 'csv-parse/sync';
import type { Actor } from '@ekg/contracts';
import { authentication } from '../src/auth.js';
import { audit as writeAudit, transaction } from '../src/db.js';
import { runWithAuditContext, noteAuthorizationEvidence } from '../src/audit-context.js';
import { recordAudit } from '../src/audit-integrity.js';
import { registerAdmin } from '../src/admin.js';
import { registerAdminExtra } from '../src/admin-extra.js';
import { auditProjectionSql, auditWhere, type AuditFilters } from '../src/audit-filter.js';
import { sha256 } from '../src/security.js';
import { ApiError, type Context } from '../src/types.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
// Native local PG, randomized synthetic records only. No cloud, Docker or WSL.
test('native PG F-AUD05: list/export exact filters, safe CSV, tenant isolation and durable unknown', { skip: !enabled, timeout: 90000 }, async t => {
    const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
    const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 4 });
    const app = Fastify({ logger: false }), directory = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-repair-audit-'));
    const tenant = randomUUID(), foreignTenant = randomUUID(), account = randomUUID(), foreignAccount = randomUUID();
    const session = randomUUID(), secondSession = randomUUID(), platformSession = randomUUID(), foreignSession = randomUUID();
    const expired = randomUUID(), alreadyRevoked = randomUUID(), token = randomUUID(), foreignToken = randomUUID(), platformToken = randomUUID();
    const resource = '=cmd,"danger"', version = randomUUID(), otherVersion = randomUUID(), foreignVersion = randomUUID();
    const request = '=request-exact', outcome = '@outcome-exact', operation = 'a'.repeat(64), action = 'repair.audit.filter';
    const from = '2001-01-01T00:00:00Z', until = '2001-01-02T00:00:00Z';
    const filters: AuditFilters = { from, until, action, actor_id: account, resource_id: resource, version_id: version, channel: 'mcp', request_id: request, outcome, operation_id: operation };
    const marker = 'MUST_NOT_EXPORT_PRIVATE_BODY_' + randomUUID(), errors: string[] = [];
    let eventReads = 0, startedCommits = 0, failStart = false, failRead = false, failReadyCommit = false;
    await app.register(cookie);
    app.setErrorHandler((error: any, req, reply) => { errors.push(String(error.message)); return reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: req.id, error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'REQUEST_FAILED' } }); });
    const observedPool = {
        async connect() {
            const client = await pool.connect(); let pendingStart: string | null = null, pendingReady = false;
            return { release: () => client.release(), async query(sql: string, values: any[] = []) {
                if (sql.startsWith('INSERT INTO audit_events') && values[3] === 'audit.export.started') {
                    if (failStart) throw new Error('Synthetic start failure');
                    pendingStart = values[4];
                }
                if (sql.startsWith('INSERT INTO audit_events') && values[3] === 'audit.export.ready') pendingReady = true;
                if (sql === 'COMMIT' && pendingStart) {
                    assert.equal((await seed.query("SELECT id FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='audit.export.started'", [tenant, pendingStart])).rowCount, 0, 'start not visible before COMMIT');
                    if (startedCommits === 0) assert.deepEqual(await fs.readdir(directory), [], 'no export filesystem writes before start COMMIT');
                    startedCommits++;
                }
                if (sql === 'COMMIT' && pendingReady && failReadyCommit) throw new Error('Synthetic completion COMMIT failure');
                if (sql.startsWith('SELECT id,occurred_at::text')) {
                    eventReads++; assert.ok(values[7] <= 50);
                    assert.ok((await seed.query("SELECT id FROM audit_events WHERE tenant_id=$1 AND action='audit.export.started' LIMIT 1", [tenant])).rowCount, 'event reads require committed start');
                    if (failRead) throw new Error('Synthetic event read failure');
                }
                return client.query(sql, values);
            } };
        }, query: (sql: string, values?: any[]) => pool.query(sql, values),
    } as unknown as pg.Pool;
    const ctx = { app, pool: observedPool, tx: transaction(observedPool), audit: recordAudit, config: { dataDir: directory, publicUrl: 'http://127.0.0.1:39888', allowedOrigins: ['http://127.0.0.1:39888'], production: false } } as unknown as Context;
    ctx.authenticate = authentication(ctx);
    const actor = (): Actor => ({ id: account, tenant_id: tenant, session_id: session, kind: 'web', platform_admin: true, roles: ['tenant_admin'], group_ids: [], scopes: [], name: 'Synthetic audit', email: account + '@test.invalid' });
    const call = (method: 'GET' | 'POST' | 'DELETE', url: string, payload?: Record<string, unknown>, key?: string, mode: 'web' | 'foreign' | 'platform' = 'web') => app.inject({ method, url, ...(payload === undefined ? {} : { payload }), headers: { cookie: mode === 'platform' ? 'ekg_platform=' + platformToken : 'ekg_session=' + (mode === 'foreign' ? foreignToken : token), 'x-csrf-token': 'synthetic-csrf', origin: ctx.config.publicUrl, ...(key ? { 'idempotency-key': key } : {}) } });
    const listed = (query: AuditFilters) => call('GET', '/api/v1/audit-events?' + new URLSearchParams({ ...query, limit: '50' } as Record<string, string>));
    const errorMessage = (body: string) => body + ' ' + (errors.at(-1) || '');
    async function add(detail: unknown, primary: string | null = resource, tenantId = tenant, who = account, eventAction = action, at = '2001-01-01T12:00:00.000001Z') {
        const id = randomUUID();
        await seed.query('INSERT INTO audit_events(id,tenant_id,actor_id,action,resource_id,detail,occurred_at)VALUES($1,$2,$3,$4,$5,$6,$7)', [id, tenantId, who, eventAction, primary, JSON.stringify(detail), at]); return id;
    }
    const context = { request_id: request, channel: 'mcp', logical_operation_id: operation };
    const oldDetail = { request_id: request, channel: 'mcp', outcome, operation_id: operation };
    let expected: string[] = [];
    try {
        const runtime = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
        assert.equal(runtime.rolsuper, false); assert.equal(runtime.rolbypassrls, false);
        for (const current of [tenant, foreignTenant]) await seed.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)', [current, 'Synthetic audit filter', 'audit-filter-' + current]);
        for (const [id, current] of [[account, tenant], [foreignAccount, foreignTenant]]) {
            await seed.query('INSERT INTO accounts(id,email,name,password_hash,platform_admin)VALUES($1,$2,$3,$4,true)', [id, id + '@test.invalid', 'Synthetic audit', 'synthetic-no-login']);
            await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), current, id, ['tenant_admin']]);
        }
        for (const [id, who, current, secret, platform, expiredAt, revokedAt] of [[session, account, tenant, token, false, false, false], [secondSession, account, tenant, randomUUID(), false, false, false], [platformSession, account, null, platformToken, true, false, false], [foreignSession, foreignAccount, foreignTenant, foreignToken, false, false, false], [expired, account, tenant, randomUUID(), false, true, false], [alreadyRevoked, account, tenant, randomUUID(), false, false, true]] as const) {
            await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,platform,expires_at,revoked_at)VALUES($1,$2,$3,$4,'synthetic-csrf',$5,$6,$7)", [id, sha256(secret), who, current, platform, new Date(Date.now() + (expiredAt ? -3600000 : 3600000)), revokedAt ? new Date() : null]);
        }
        for (const [id, current, who] of [[version, tenant, account], [foreignVersion, foreignTenant, foreignAccount]]) {
            const space = randomUUID(), file = randomUUID();
            await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id)VALUES($1,$2,$3,$4)', [space, current, 'Synthetic versions', who]);
            await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [file, current, space, 'Synthetic metadata', who]);
            await seed.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256)VALUES($1,$2,$3,$4,$5,$6,1,$7)', [id, current, file, space, who, 'Synthetic metadata', 'a'.repeat(64)]);
        }
        expected.push(await add({ ...oldDetail, version_id: version, channel: 'web', request_id: 'legacy-shadowed', operation_id: randomUUID(), _context: context, body: marker, locator: { key: marker } }));
        expected.push(await add({ ...oldDetail, refs: [{ resource_id: resource, version_id: version, locator: { key: marker } }] }, randomUUID()));
        expected.push(await add({ outcome, _context: { ...context, authorization: [{ resource_id: resource, version_id: version, space_revision: 4, file_revision: 2, authz_epoch: 5 }] } }, null));
        expected.push(await add({ outcome, _context: { ...context, refs: [{ resource_id: resource, version_id: version }] } }, null));
        expected.push(await add({ ...oldDetail, citations: [{ resource_id: resource, version_id: version }] }, null));
        await add({ ...oldDetail, refs: [{ resource_id: resource, version_id: otherVersion }, { resource_id: 'other', version_id: version }] }, null);
        await add({ ...oldDetail, version_id: otherVersion, refs: [{ resource_id: 'other', version_id: version }] });
        for (const malformed of ['not-an-array', { resource_id: resource, version_id: version }, 7, null]) await add({ ...oldDetail, version_id: otherVersion, refs: malformed, citations: malformed, _context: { ...context, authorization: malformed, refs: malformed } });
        await add({ ...oldDetail, version_id: version, _context: { ...context, request_id: 'canonical-does-not-match' } });
        await add({ ...oldDetail, version_id: version, _context: { ...context, channel: 'web' } });
        await add({ ...oldDetail, version_id: version, _context: { ...context, logical_operation_id: 'b'.repeat(64) } });
        await add({ ...oldDetail, version_id: version }, resource, tenant, foreignAccount);
        await add({ ...oldDetail, version_id: version }, resource, foreignTenant, foreignAccount);
        await add({ ...oldDetail, version_id: version }, resource, foreignTenant, account); // identical ten filters except tenant must never cross RLS
        await add({ ...oldDetail, version_id: version }, resource, tenant, account, action, '2000-01-01T12:00:00Z');
        await add(null, 'scalar-detail');
        await registerAdmin(ctx); await registerAdminExtra(ctx); await app.ready();

        await t.test('list and export use identical ten-dimensional exact same-object predicates', async () => {
            const response = await listed(filters); assert.equal(response.statusCode, 200, errorMessage(response.body));
            assert.deepEqual(response.json().data.items.map((row: any) => row.id).sort(), [...expected].sort());
            const primary = response.json().data.items.find((row: any) => row.id === expected[0]);
            assert.equal(primary.request_id, request); assert.equal(primary.channel, 'mcp'); assert.equal(primary.operation_id, operation); assert.equal(primary.version_id, version);
            const where = auditWhere(filters);
            const rows = await ctx.tx(actor(), db => db.query('SELECT e.id FROM audit_events e WHERE ' + where.sql, [tenant, ...where.values]));
            const count = await ctx.tx(actor(), db => db.query('SELECT count(*)::int AS count FROM audit_events e WHERE ' + where.sql, [tenant, ...where.values]));
            assert.deepEqual(rows.rows.map(row => row.id).sort(), [...expected].sort()); assert.equal(count.rows[0].count, expected.length);
            assert.equal((await ctx.tx(actor(), db => db.query('SELECT id FROM audit_events WHERE tenant_id=$1', [foreignTenant]))).rowCount, 0, 'runtime role enforces RLS independently of filter WHERE');
            const key = randomUUID(), created = await call('POST', '/api/v1/audit-exports', { filters }, key);
            assert.equal(created.statusCode, 200, errorMessage(created.body)); const data = created.json().data;
            assert.equal(data.state, 'ready'); assert.equal(data.event_count, expected.length); assert.deepEqual(data.filters, filters);
            assert.equal(data.download_url, '/api/v1/audit-exports/' + data.id + '/content');
            const bytes = await fs.readFile(path.join(directory, 'exports', tenant, data.id + '.csv'));
            assert.equal(data.size_bytes, bytes.length); assert.equal(data.sha256, createHash('sha256').update(bytes).digest('hex'));
            const csv = bytes.toString('utf8'), records = csvParse(csv, { bom: true, columns: true }) as Record<string, string>[];
            assert.deepEqual(Object.keys(records[0]!), ['id', 'occurred_at', 'actor_id', 'action', 'resource_id', 'version_id', 'channel', 'outcome', 'request_id', 'operation_id']);
            assert.deepEqual(records.map(row => row.id).sort(), [...expected].sort()); assert.ok(records.every(row => row.request_id === "'" + request && row.outcome === "'" + outcome));
            assert.equal(records.find(row => row.id === expected[0])!.resource_id, "'" + resource);
            assert.doesNotMatch(csv, /MUST_NOT_EXPORT|locator|detail|csrf|token/);
            const replay = await call('POST', '/api/v1/audit-exports', filters, key); assert.equal(replay.json().data.id, data.id);
            const content = await call('GET', data.download_url); assert.equal(content.statusCode, 200, content.body); assert.equal(content.body, csv);
            const foreign = await call('GET', '/api/v1/audit-exports/' + data.id, undefined, undefined, 'foreign'); assert.equal(foreign.statusCode, 404);
            const foreignContent = await call('GET', data.download_url, undefined, undefined, 'foreign'); assert.equal(foreignContent.statusCode, 404);
        });

        await t.test('unsupported filters are 422 and exact wildcards/injection cannot broaden matches', async () => {
            for (const extra of [{ tenant_id: foreignTenant }, { unsupported: 'x' }, { channel: 'platform' }, { version_id: 'bad' }, { outcome: 'x'.repeat(101) }]) {
                const list = await listed({ ...filters, ...extra } as AuditFilters); assert.equal(list.statusCode, 422, list.body);
                const exported = await call('POST', '/api/v1/audit-exports', { filters: { ...filters, ...extra } }, randomUUID()); assert.equal(exported.statusCode, 422, exported.body);
            }
            for (const value of ['%', '_', "x' OR 1=1 --", 'cmd']) {
                const r = await listed({ ...filters, resource_id: value }); assert.equal(r.statusCode, 200, errorMessage(r.body)); assert.equal(r.json().data.items.length, 0);
            }
            const foreignOnly = await listed({ action, actor_id: foreignAccount, resource_id: resource, version_id: version }); assert.equal(foreignOnly.statusCode, 200); assert.equal(foreignOnly.json().data.items.length, 1, 'same-tenant event by foreign principal is metadata, not foreign tenant event');
        });

        await t.test('legacy file-version resource IDs are inferred only against same-tenant metadata', async () => {
            const legacy = await add({ request_id: 'legacy-version' }, version, tenant, account, 'repair.audit.version');
            await add({}, foreignVersion, tenant, account, 'repair.audit.version'); await add({}, randomUUID(), tenant, account, 'repair.audit.version');
            const result = await listed({ action: 'repair.audit.version', version_id: version }); assert.equal(result.statusCode, 200, result.body); assert.deepEqual(result.json().data.items.map((row: any) => row.id), [legacy]);
            const foreign = await listed({ action: 'repair.audit.version', version_id: foreignVersion }); assert.equal(foreign.json().data.items.length, 0);
            const where = auditWhere({ action: 'repair.audit.version' });
            const metadata = await ctx.tx(actor(), db => db.query('SELECT e.id,' + auditProjectionSql + ' FROM audit_events e WHERE ' + where.sql, [tenant, ...where.values]));
            assert.equal(metadata.rows.filter(row => row.version_id !== null).length, 1);
        });

        await t.test('db.audit double sanitization preserves trusted authorization versions and policy revisions', async () => {
            const requestId = 'trusted-context-' + randomUUID();
            await runWithAuditContext({ request_id: requestId, channel: 'mcp', logical_operation_id: operation }, async () => {
                noteAuthorizationEvidence({ resource_id: resource, version_id: version, space_revision: 4, file_revision: 2, authz_epoch: 5, action: 'read', decision: 'allowed' });
                await ctx.tx(actor(), db => writeAudit(db, actor(), 'repair.audit.context', null, { outcome: 'allowed', _context: { request_id: 'untrusted-override', authorization: [{ version_id: foreignVersion }] } }));
            });
            const query = { action: 'repair.audit.context', request_id: requestId, resource_id: resource, version_id: version, channel: 'mcp' as const, operation_id: operation };
            const response = await listed(query); assert.equal(response.statusCode, 200, errorMessage(response.body)); assert.equal(response.json().data.items.length, 1);
            const stored = (await seed.query('SELECT detail FROM audit_events WHERE tenant_id=$1 AND id=$2', [tenant, response.json().data.items[0].id])).rows[0].detail;
            assert.equal(stored._context.request_id, requestId); assert.equal(stored._context.logical_operation_id, operation);
            assert.equal(stored._context.authorization[0].version_id, version); assert.equal(stored._context.authorization[0].authz_epoch, 5); assert.equal(stored._context.authorization[0].space_revision, 4); assert.equal(stored._context.authorization[0].file_revision, 2);
            assert.doesNotMatch(JSON.stringify(stored), /untrusted-override/);
        });

        await t.test('malformed metadata never serializes objects or body/locator JSON into CSV columns', async () => {
            const nested = { body: marker, locator: { key: marker } };
            await add({ request_id: nested, channel: nested, version_id: nested, outcome: nested, operation_id: nested, _context: { request_id: [nested], channel: [nested], logical_operation_id: [nested] } }, 'scalar-metadata', tenant, account, 'repair.audit.metadata');
            const created = await call('POST', '/api/v1/audit-exports', { filters: { action: 'repair.audit.metadata' } }, randomUUID()); assert.equal(created.statusCode, 200, errorMessage(created.body)); assert.equal(created.json().data.event_count, 1);
            const csv = await fs.readFile(path.join(directory, 'exports', tenant, created.json().data.id + '.csv'), 'utf8');
            assert.doesNotMatch(csv, /MUST_NOT_EXPORT|body|locator|\{|\[/);
            const record = (csvParse(csv, { bom: true, columns: true }) as Record<string, string>[])[0]!;
            for (const key of ['request_id', 'channel', 'version_id', 'outcome', 'operation_id']) assert.equal(record[key], '');
        });

        await t.test('failed start performs zero event reads; failed generation remains unknown and never silently retries', async () => {
            const before = eventReads, startKey = randomUUID(); failStart = true;
            const start = await call('POST', '/api/v1/audit-exports', { filters }, startKey); assert.equal(start.statusCode, 500, start.body); failStart = false;
            assert.equal(eventReads, before); assert.equal((await seed.query('SELECT key FROM idempotency_keys WHERE tenant_id=$1 AND key=$2', [tenant, startKey])).rowCount, 0);
            const key = randomUUID(); failRead = true;
            const failed = await call('POST', '/api/v1/audit-exports', { filters }, key); assert.equal(failed.statusCode, 503, failed.body); failRead = false;
            const record = (await seed.query('SELECT result FROM idempotency_keys WHERE tenant_id=$1 AND key=$2', [tenant, key])).rows[0].result;
            assert.equal(record.state, 'unknown'); const reads = eventReads;
            const meta = await call('GET', '/api/v1/audit-exports/' + record.export_id); assert.equal(meta.statusCode, 200); assert.equal(meta.json().data.state, 'unknown'); assert.ok(!meta.json().data.download_url);
            assert.equal((await call('GET', '/api/v1/audit-exports/' + record.export_id + '/content')).statusCode, 409);
            const replay = await call('POST', '/api/v1/audit-exports', { filters }, key); assert.equal(replay.statusCode, 202); assert.equal(replay.json().data.id, record.export_id); assert.equal(eventReads, reads);
            const commitKey = randomUUID(); failReadyCommit = true;
            const commit = await call('POST', '/api/v1/audit-exports', { filters }, commitKey); assert.equal(commit.statusCode, 503, commit.body); failReadyCommit = false;
            const uncertain = (await seed.query('SELECT result FROM idempotency_keys WHERE tenant_id=$1 AND key=$2', [tenant, commitKey])).rows[0].result;
            assert.equal(uncertain.state, 'unknown'); assert.equal((await call('GET', '/api/v1/audit-exports/' + uncertain.export_id + '/content')).statusCode, 409);
        });

        await t.test('old generated export records still parse and role revocation blocks metadata and content', async () => {
            const exportId = randomUUID(), bytes = Buffer.from('old,safe\r\n'), now = new Date().toISOString();
            const record = { export_id: exportId, state: 'ready', format: 'csv', filters: { action }, created_at: now, cutoff: now, event_count: 0, truncated: false, size_bytes: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') };
            await fs.writeFile(path.join(directory, 'exports', tenant, exportId + '.csv'), bytes);
            await seed.query('INSERT INTO idempotency_keys(tenant_id,actor_id,operation,key,payload_digest,result)VALUES($1,$2,$3,$4,$5,$6)', [tenant, account, 'audit.export', randomUUID(), 'a'.repeat(64), JSON.stringify(record)]);
            const url = '/api/v1/audit-exports/' + exportId; assert.equal((await call('GET', url)).statusCode, 200); assert.equal((await call('GET', url + '/content')).body, bytes.toString());
            await seed.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND account_id=$2', [tenant, account, ['employee']]);
            assert.equal((await listed(filters)).statusCode, 403); assert.equal((await call('POST', '/api/v1/audit-exports', { filters }, randomUUID())).statusCode, 403);
            assert.equal((await call('GET', url)).statusCode, 403); assert.equal((await call('GET', url + '/content')).statusCode, 403);
            await seed.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND account_id=$2', [tenant, account, ['auditor']]); assert.equal((await call('GET', url)).statusCode, 200);
            await seed.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND account_id=$2', [tenant, account, ['tenant_admin']]);
        });

        await t.test('session stable-ID reconcile returns only own same-kind state; revoke is idempotent without fake nonexistent success', async () => {
            const prefix = '/api/v1/me/sessions/';
            const active = await call('GET', prefix + secondSession); assert.equal(active.statusCode, 200, active.body); assert.equal(active.json().data.state, 'active');
            assert.deepEqual(Object.keys(active.json().data).sort(), ['created_at', 'current', 'expires_at', 'id', 'kind', 'state', 'tenant_id']);
            assert.equal((await call('GET', prefix + expired)).json().data.state, 'expired'); assert.equal((await call('GET', prefix + alreadyRevoked)).json().data.state, 'revoked');
            for (const target of [foreignSession, platformSession, randomUUID()]) { assert.equal((await call('GET', prefix + target)).statusCode, 404); assert.equal((await call('POST', prefix + target + '/revoke')).statusCode, 404); }
            for (let i = 0; i < 2; i++) { const revoked = await call('POST', prefix + secondSession + '/revoke'); assert.equal(revoked.statusCode, 200, revoked.body); assert.equal(revoked.json().data.state, 'revoked'); }
            assert.equal((await call('GET', prefix + secondSession)).json().data.state, 'revoked');
            assert.equal((await seed.query("SELECT id FROM audit_events WHERE tenant_id=$1 AND action='session.revoked' AND resource_id=$2", [tenant, secondSession])).rowCount, 1);
            assert.equal((await call('GET', '/platform-api/v1/me/sessions/' + secondSession, undefined, undefined, 'platform')).statusCode, 404);
            const platform = await call('GET', '/platform-api/v1/me/sessions/' + platformSession, undefined, undefined, 'platform'); assert.equal(platform.statusCode, 200, platform.body); assert.equal(platform.json().data.state, 'active');
            assert.doesNotMatch(active.body + platform.body, /token_hash|csrf_token|synthetic-csrf/);
        });
    } finally { await app.close(); await pool.end(); await seed.end(); await fs.rm(directory, { recursive: true, force: true }); }
});
