import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { audit, transaction } from '../src/db.js';
import { assertVersion } from '../src/authz.js';
import { assertDeclassifiedKnowledge, declassificationDigest, registerDeclassification } from '../src/declassification.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('declassification digest binds exact manual text, target and per-source waivers', () => {
    const source = randomUUID(), input = { target_space_id: randomUUID(), source_version_ids: [source], title: 'Sanitized', body: 'Manual text', source_approvals: [{ source_version_id: source, released_conditions: ['source_audience' as const] }] };
    assert.match(declassificationDigest(input), /^[a-f0-9]{64}$/);
    assert.notEqual(declassificationDigest(input), declassificationDigest({ ...input, body: 'different' }));
    assert.notEqual(declassificationDigest(input), declassificationDigest({ ...input, source_approvals: [{ source_version_id: source, released_conditions: [] }] }));
});

test('native PG AT25: independent exact review opens only sanitized artifact; source hard gates remain', { skip: !enabled, timeout: 60000 }, async t => {
    const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
    const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 5 });
    const app = Fastify({ logger: false }), tenant = randomUUID(), foreignTenant = randomUUID();
    const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-declassification-'));
    const actors: Record<string, Actor> = {};
    app.setErrorHandler((error: any, req, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'INTERNAL_ERROR' }, request_id: req.id }));
    const ctx = { app, pool, config: { dataDir: dir, publicUrl: 'http://127.0.0.1:3000', sessionKey: randomUUID() }, tx: transaction(pool), audit, authenticate: async (req: any) => { const a = actors[String(req.headers['x-test-actor'] ?? 'requester')]; if (!a) throw new ApiError(401, 'AUTH_REQUIRED', 'Synthetic login required'); return { ...a }; } } as unknown as Context;
    const sourceSpace = randomUUID(), targetSpace = randomUUID(), sourceFile = randomUUID(), sourceVersion = randomUUID();
    const dimension = randomUUID(), tag = randomUUID(), group = randomUUID();
    try {
        await seed.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4),($5,$6,$7,$4)', [tenant, 'Synthetic declass', 'declass-' + tenant, { ai_enabled: true }, foreignTenant, 'Other', 'declass-' + foreignTenant]);
        for (const [name, role, currentTenant] of [['requester', 'tenant_admin', tenant], ['reviewer', 'tenant_admin', tenant], ['reader', 'employee', tenant], ['foreign', 'tenant_admin', foreignTenant]] as const) {
            const account = randomUUID(), session = randomUUID();
            await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [account, account + '@test.invalid', name, 'synthetic-not-a-login']);
            await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), currentTenant, account, [role]]);
            await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour')", [session, randomUUID(), account, currentTenant]);
            actors[name] = { id: account, session_id: session, tenant_id: currentTenant, email: account + '@test.invalid', name, platform_admin: false, kind: 'web', scopes: [], roles: [role], group_ids: [] };
        }
        await seed.query('INSERT INTO groups(id,tenant_id,name)VALUES($1,$2,$3)', [group, tenant, 'Source entitled']);
        for (const name of ['requester', 'reviewer']) await seed.query('INSERT INTO group_members(tenant_id,group_id,account_id)VALUES($1,$2,$3)', [tenant, group, actors[name]!.id]);
        await seed.query('INSERT INTO tag_dimensions(id,tenant_id,name,kind,operator)VALUES($1,$2,$3,$4,$5)', [dimension, tenant, 'Classification security', 'security', 'ALL']);
        await seed.query('INSERT INTO tags(id,tenant_id,dimension_id,name,allow_groups)VALUES($1,$2,$3,$4,$5)', [tag, tenant, dimension, 'Restricted', [group]]);
        const sourcePolicy = { allow_users: [actors.requester!.id, actors.reviewer!.id], actions: ['read', 'write'], ai_allowed: true };
        const targetPolicy = { allow_users: [actors.requester!.id, actors.reviewer!.id, actors.reader!.id], actions: ['read', 'write'], ai_allowed: true };
        await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5),($6,$2,$7,$4,$8)', [sourceSpace, tenant, 'SOURCE TITLE MUST NOT LEAK', actors.requester!.id, sourcePolicy, targetSpace, 'Published sanitized', targetPolicy]);
        await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [sourceFile, tenant, sourceSpace, 'SECRET ORIGINAL NAME', actors.requester!.id]);
        await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,storage_state,tag_ids,source)VALUES($1,$2,$3,$4,$5,$6,10,$7,'released','passed','local',$8,$9)", [sourceVersion, tenant, sourceFile, sourceSpace, actors.requester!.id, 'SECRET ORIGINAL NAME', 'a'.repeat(64), [tag], { scan_state: 'passed' }]);
        await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [sourceFile, sourceVersion]);
        await registerDeclassification(ctx); await app.ready();
        async function call(method: string, url: string, payload?: Record<string, unknown>, who = 'requester', revision = 1) {
            return app.inject({ method: method as any, url, payload, headers: { 'x-test-actor': who, 'idempotency-key': randomUUID(), 'if-match': String(revision) } });
        }
        function createInput(waivers: ('source_audience' | 'source_tag_membership')[] = ['source_audience', 'source_tag_membership']) {
            const input = { target_space_id: targetSpace, source_version_ids: [sourceVersion], title: 'Sanitized policy summary', body: 'This is manually reviewed public-in-tenant wording only.', reason: 'Manual redaction approval request', source_approvals: [{ source_version_id: sourceVersion, released_conditions: waivers }] };
            return { ...input, content_digest: declassificationDigest(input) };
        }
        async function create(waivers?: ('source_audience' | 'source_tag_membership')[]) { const response = await call('POST', '/api/v1/declassifications', createInput(waivers)); assert.equal(response.statusCode, 200, response.body); return response.json().data; }
        async function release(id: string, who = 'reviewer') { return call('POST', '/api/v1/declassifications/' + id + '/decisions', { decision: 'release', reason: 'Exact manual sanitized wording verified', snapshot_revision: 1 }, who); }
        async function read(entry: string, who = 'reader') {
            const actor = { ...actors[who]! };
            return ctx.tx(actor, async db => { const row = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, entry])).rows[0]; if (!row) throw new ApiError(404, 'RESOURCE_UNAVAILABLE', 'Unavailable'); return assertDeclassifiedKnowledge(db, actor, row, 'read'); });
        }
        let published = '';
        actors.bearer = { ...actors.requester!, kind: 'bearer', session_id: 'synthetic-grant' };
        await t.test('create and review require Web source read and exact content digest', async () => {
            assert.equal((await call('POST', '/api/v1/declassifications', createInput(), 'bearer')).statusCode, 403);
            const denied = await call('POST', '/api/v1/declassifications', createInput(), 'reader'); assert.equal(denied.statusCode, 403);
            const forged = await call('POST', '/api/v1/declassifications', { ...createInput(), body: 'changed after hashing' }); assert.equal(forged.statusCode, 422);
            const foreign = await call('POST', '/api/v1/declassifications', createInput(), 'foreign'); assert.ok([403, 404].includes(foreign.statusCode));
            assert.equal((await call('POST', '/api/v1/declassifications', { ...createInput(), tenant_id: foreignTenant })).statusCode, 422);
        });
        await t.test('self approval and stale target/source snapshots refuse release', async () => {
            const row = await create(); assert.equal((await release(row.id, 'requester')).statusCode, 403);
            await seed.query('UPDATE spaces SET revision=revision+1 WHERE id=$1', [targetSpace]);
            assert.equal((await release(row.id)).statusCode, 412);
            const second = await create(); await seed.query('UPDATE file_versions SET snapshot_revision=snapshot_revision+1 WHERE id=$1', [sourceVersion]);
            assert.equal((await release(second.id)).statusCode, 412);
            const third = await create(); await seed.query('UPDATE tags SET revision=revision+1 WHERE id=$1', [tag]);
            assert.equal((await release(third.id)).statusCode, 412);
        });
        await t.test('AT25 positive: reader denied original reads only exact sanitized artifact, never source refs', async () => {
            await assert.rejects(ctx.tx({ ...actors.reader! }, db => assertVersion(db, { ...actors.reader! }, sourceVersion, 'read')));
            const row = await create(), idem = randomUUID(), payload = { decision: 'release', reason: 'Exact manual sanitized wording verified', snapshot_revision: 1 };
            const invoke = () => app.inject({ method: 'POST', url: '/api/v1/declassifications/' + row.id + '/decisions', payload, headers: { 'x-test-actor': 'reviewer', 'idempotency-key': idem, 'if-match': '1' } });
            const response = await invoke(); assert.equal(response.statusCode, 200, response.body); published = response.json().data.published_entry_id;
            const replay = await invoke(); assert.equal(replay.statusCode, 200, replay.body); assert.equal(replay.json().data.published_entry_id, published);
            const safe = await read(published); assert.equal(safe.body, createInput().body); assert.deepEqual(safe.source_version_ids, []);
            assert.deepEqual(safe.source_refs, [{ resource_type: 'knowledge_entry', resource_id: published, version_id: published }]);
            assert.ok(!JSON.stringify(safe).includes(sourceVersion)); assert.ok(!JSON.stringify(safe).includes('SECRET ORIGINAL'));
            const internal = (await seed.query('SELECT source_version_ids FROM knowledge_entries WHERE id=$1', [published])).rows[0]; assert.deepEqual(internal.source_version_ids, [sourceVersion]);
            await assert.rejects(read(published, 'foreign'));
        });
        await t.test('unreleased source-tag membership remains a hard negative', async () => {
            const row = await create(['source_audience']), response = await release(row.id); assert.equal(response.statusCode, 200, response.body);
            await assert.rejects(read(response.json().data.published_entry_id));
        });
        await t.test('file ACL deny/action survives declassification audience waiver and changed ACL needs review', async () => {
            await seed.query('UPDATE files SET policy=$2 WHERE id=$1', [sourceFile, { allow_users: [actors.requester!.id, actors.reviewer!.id], deny_users: [actors.reader!.id], actions: ['read', 'write'] }]);
            await assert.rejects(read(published), 'file policy changes invalidate prior approval');
            const row = await create(), released = await release(row.id); assert.equal(released.statusCode, 200, released.body);
            await assert.rejects(read(released.json().data.published_entry_id), 'file explicit deny cannot be released by source_audience');
            await seed.query('UPDATE files SET policy=$2 WHERE id=$1', [sourceFile, { allow_users: [actors.requester!.id, actors.reviewer!.id], actions: ['read', 'write'] }]);
            const allowed = await create(), allowedRelease = await release(allowed.id); assert.equal(allowedRelease.statusCode, 200, allowedRelease.body);
            assert.equal((await read(allowedRelease.json().data.published_entry_id)).body, createInput().body, 'allowlist only is explicitly waived');
            await seed.query("UPDATE files SET policy='{}' WHERE id=$1", [sourceFile]);
        });
        await t.test('explicit deny, target policy and source availability cannot be waived', async () => {
            await seed.query("UPDATE spaces SET policy=policy||$2::jsonb WHERE id=$1", [sourceSpace, { deny_users: [actors.reader!.id] }]); await assert.rejects(read(published));
            await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [sourceSpace, sourcePolicy]);
            await seed.query("UPDATE file_versions SET storage_state='unavailable' WHERE id=$1", [sourceVersion]); await assert.rejects(read(published));
            await seed.query("UPDATE file_versions SET storage_state='local' WHERE id=$1", [sourceVersion]);
            await seed.query("UPDATE spaces SET policy=policy||$2::jsonb WHERE id=$1", [targetSpace, { deny_users: [actors.reader!.id] }]); await assert.rejects(read(published));
            await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [targetSpace, targetPolicy]);
        });
        await t.test('source withdraw, version supersession, expiry and tenant disable stop sanitized output', async () => {
            await seed.query("UPDATE file_versions SET state='revoked' WHERE id=$1", [sourceVersion]); await assert.rejects(read(published));
            await seed.query("UPDATE file_versions SET state='released' WHERE id=$1", [sourceVersion]);
            await seed.query("UPDATE files SET state='deleted' WHERE id=$1", [sourceFile]); await assert.rejects(read(published));
            await seed.query("UPDATE files SET state='active' WHERE id=$1", [sourceFile]);
            await seed.query("UPDATE tenants SET state='disabled' WHERE id=$1", [tenant]); await assert.rejects(read(published));
            await seed.query("UPDATE tenants SET state='active' WHERE id=$1", [tenant]);
            const row = (await seed.query('SELECT declassification_id FROM knowledge_entries WHERE id=$1', [published])).rows[0];
            await seed.query("UPDATE declassifications SET expires_at=now()-interval '1 second' WHERE id=$1", [row.declassification_id]); await assert.rejects(read(published));
            await seed.query("UPDATE declassifications SET expires_at=now()+interval '1 hour' WHERE id=$1", [row.declassification_id]);
            assert.equal((await read(published)).body, createInput().body);
        });
        await t.test('recursive source graph has independent waivers and storage constraints remain live', async () => {
            const childFile = randomUUID(), childVersion = randomUUID();
            await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [childFile, tenant, sourceSpace, 'PRIVATE CHILD NAME', actors.requester!.id]);
            await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,storage_state,source)VALUES($1,$2,$3,$4,$5,'PRIVATE CHILD',5,$6,'released','passed','local',$7)", [childVersion, tenant, childFile, sourceSpace, actors.requester!.id, 'b'.repeat(64), { scan_state: 'passed' }]);
            await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [childFile, childVersion]);
            await seed.query("UPDATE file_versions SET source=source||$2::jsonb WHERE id=$1", [sourceVersion, { source_version_ids: [childVersion] }]);
            await assert.rejects(read(published), 'graph change invalidates existing approval');
            const incomplete = await create(), refused = await release(incomplete.id); assert.equal(refused.statusCode, 200, refused.body);
            await assert.rejects(read(refused.json().data.published_entry_id), 'root waiver does not waive child audience');
            const full = createInput(); full.source_approvals.push({ source_version_id: childVersion, released_conditions: ['source_audience'] }); full.content_digest = declassificationDigest(full);
            const created = await call('POST', '/api/v1/declassifications', full); assert.equal(created.statusCode, 200, created.body);
            const released = await release(created.json().data.id); assert.equal(released.statusCode, 200, released.body);
            const entry = released.json().data.published_entry_id; assert.equal((await read(entry)).body, full.body);
            await seed.query("UPDATE file_versions SET state='revoked' WHERE id=$1", [childVersion]); await assert.rejects(read(entry));
            await seed.query("UPDATE file_versions SET state='released' WHERE id=$1", [childVersion]);
            await seed.query("UPDATE file_versions SET source=source-'source_version_ids' WHERE id=$1", [sourceVersion]);
            const connection = randomUUID();
            await seed.query("INSERT INTO storage_connections(id,tenant_id,name,provider,bucket,prefix,mode,namespace_id,encrypted_credentials,state)VALUES($1,$2,'Synthetic source','s3','synthetic-bucket','','source_readonly',$3,'{}','ready_readonly')", [connection, tenant, randomUUID()]);
            await seed.query('UPDATE file_versions SET locator=$2 WHERE id=$1', [sourceVersion, { tenant_id: tenant, stability_mode: 'local', source_constraints: [{ tenant_id: tenant, connection_id: connection }] }]);
            const stored = await create(), storedRelease = await release(stored.id); assert.equal(storedRelease.statusCode, 200, storedRelease.body);
            assert.equal((await read(storedRelease.json().data.published_entry_id)).body, full.body);
            await seed.query("UPDATE storage_connections SET state='paused' WHERE id=$1", [connection]);
            await assert.rejects(read(storedRelease.json().data.published_entry_id), 'paused inherited source connection is not waivable');
            await seed.query('UPDATE file_versions SET locator=NULL WHERE id=$1', [sourceVersion]);
        });
        await t.test('approval revoke withdraws published artifact and preserves internal source graph', async () => {
            const row = (await seed.query('SELECT * FROM declassifications WHERE published_entry_id=$1', [published])).rows[0];
            const response = await call('POST', '/api/v1/declassifications/' + row.id + '/decisions', { decision: 'revoke', reason: 'Approval withdrawn for safety', snapshot_revision: row.revision }, 'reviewer', row.revision);
            assert.equal(response.statusCode, 200, response.body); await assert.rejects(read(published));
            const entry = (await seed.query('SELECT state,source_version_ids FROM knowledge_entries WHERE id=$1', [published])).rows[0]; assert.equal(entry.state, 'withdrawn'); assert.deepEqual(entry.source_version_ids, [sourceVersion]);
        });
    } finally { await app.close(); await pool.end(); await seed.end(); await fs.rm(dir, { recursive: true, force: true }); }
});
