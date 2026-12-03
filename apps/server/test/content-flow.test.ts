import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import Fastify from 'fastify';
import { Readable } from 'node:stream';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { audit, transaction } from '../src/db.js';
import { registerContent } from '../src/content.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PostgreSQL: immutable upload→staged→submit→parse→review→current-PDP disclosure', { skip: !enabled, timeout: 60000 }, async t => {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL }), pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 6 });
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-content-flow-')), app = Fastify({ logger: false });
  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: 8 * 1024 * 1024 }, (_request, value, done) => done(null, value));
  app.setErrorHandler((error: any, request, reply) => { reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: request.id, error: { code: error instanceof ApiError ? error.code : error.code || 'INTERNAL_ERROR', message: error instanceof ApiError ? error.message : error.message } }); });
  const tenant = randomUUID(), foreignTenant = randomUUID(), space = randomUUID();
  const actors: Record<string, Actor> = {};
  try {
    await admin.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4),($5,$6,$7,$4)', [tenant, 'Content test', 'content-' + tenant, JSON.stringify({ ai_enabled: true, storage_quota_bytes: 10 * 1024 * 1024, retention_days: 0 }), foreignTenant, 'Other tenant', 'other-' + foreignTenant]);
    for (const [name, roles, currentTenant] of [['owner', ['employee'], tenant], ['reviewer', ['operator'], tenant], ['reader', ['employee'], tenant], ['foreign', ['employee'], foreignTenant]] as const) {
      const id = randomUUID(), session = randomUUID();
      await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-test-no-login']);
      await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), currentTenant, id, [...roles]]);
      await admin.query('INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval \'1 hour\')', [session, randomUUID(), id, currentTenant, 'synthetic-csrf']);
      actors[name] = { id, email: id + '@test.invalid', name, platform_admin: false, tenant_id: currentTenant, roles: [...roles], group_ids: [], kind: 'web', session_id: session, scopes: [] };
    }
    const all = ['owner', 'reviewer', 'reader'].map(name => actors[name]!.id);
    await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant, 'Content test space', actors.owner!.id, JSON.stringify({ allow_users: all, actions: ['read', 'write', 'download'], ai_allowed: true })]);
    const grant = randomUUID(); await admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes)VALUES($1,$2,$3,$4,$5,$6)', [grant, actors.owner!.id, 'synthetic-client', tenant, 'http://127.0.0.1/mcp', ['knowledge:read', 'files:read']]);
    actors.bearer = { ...actors.owner!, kind: 'bearer', session_id: grant };
    const realTx = transaction(pool), inFlight = new Set<Promise<unknown>>();
    const trackedTx: Context['tx'] = (actor, fn) => { const result = realTx(actor, fn); inFlight.add(result); result.finally(() => inFlight.delete(result)).catch(() => {}); return result; };
    const ctx: Context = { app, pool, config: { dataDir: dir, publicUrl: 'http://127.0.0.1', sessionKey: randomUUID() } as any, tx: trackedTx, audit, authenticate: async request => { const actor = actors[String(request.headers['x-test-user'] || 'owner')]; if (!actor) throw new ApiError(401, 'LOGIN_REQUIRED', 'Synthetic login required'); return { ...actor }; } };
    await registerContent(ctx); await app.ready();
    async function call(method: string, url: string, payload?: any, user = 'owner', headers: Record<string, string> = {}) {
      const response = await app.inject({ method: method as any, url, payload, headers: { 'x-test-user': user, ...(method !== 'GET' ? { 'idempotency-key': randomUUID() } : {}), ...headers } });
      return { status: response.statusCode, body: response.headers['content-type']?.includes('json') ? response.json() : null, response };
    }
    const ok = (result: Awaited<ReturnType<typeof call>>, status = 200) => { assert.equal(result.status, status, JSON.stringify(result.body)); return result.body.data; };
    async function candidate(text: string, base?: { file_id: string; version_id: string }) {
      const bytes = Buffer.from(text), digest = createHash('sha256').update(bytes).digest('hex');
      const input = { space_id: space, items: [{ client_item_id: 'item-1', file_name: 'record.txt', size_bytes: bytes.length, sha256: digest, ...(base ? { intent: 'update', file_id: base.file_id, base_version_id: base.version_id } : {}) }] };
      const planned = ok(await call('POST', '/api/v1/ingest-plans', input)); assert.equal(planned.space_id, space);
      const upload = ok(await call('POST', '/api/v1/uploads', { plan_id: planned.id, item_id: planned.items[0].id, part_size: 4 * 1024 * 1024 }));
      ok(await call('PUT', '/api/v1/uploads/' + upload.id + '/parts/1', bytes, 'owner', { 'content-type': 'application/octet-stream' }));
      const completed = ok(await call('POST', '/api/v1/uploads/' + upload.id + '/complete', {})); assert.equal(completed.state, 'staged'); assert.equal(completed.security_state, 'pending');
      return { planned, upload, completed, bytes, digest };
    }
    const first = await candidate('release-search-key original\nsecond line');
    const version = first.completed.candidate_id, file = first.completed.file_id;
    await t.test('tenant/owner/upload-part binding and idempotent hashes are enforced', async () => {
      const foreign = await call('GET', '/api/v1/uploads/' + first.upload.id, undefined, 'foreign'); assert.equal(foreign.status, 404);
      const other = await call('GET', '/api/v1/uploads/' + first.upload.id, undefined, 'reader'); assert.equal(other.status, 404);
      const resumed = ok(await call('GET', '/api/v1/uploads/' + first.upload.id)); assert.equal(resumed.parts[0].part_number, 1); assert.equal(resumed.candidate_id, version); assert.equal(resumed.plan_revision, first.planned.revision);
      assert.ok(!JSON.stringify(resumed).includes('local_path'));
      const key = randomUUID(), input = { space_id: space, items: [{ client_item_id: 'same', file_name: 'a.txt', size_bytes: 1, sha256: 'a'.repeat(64) }] };
      const a = ok(await call('POST', '/api/v1/ingest-plans', input, 'owner', { 'idempotency-key': key })); const b = ok(await call('POST', '/api/v1/ingest-plans', input, 'owner', { 'idempotency-key': key })); assert.equal(a.id, b.id);
      const conflict = await call('POST', '/api/v1/ingest-plans', { ...input, items: [{ ...input.items[0], size_bytes: 2 }] }, 'owner', { 'idempotency-key': key }); assert.equal(conflict.status, 409);
    });
    const submitted = ok(await call('POST', '/api/v1/ingest-plans/' + first.planned.id + '/commit', { snapshot_revision: first.planned.revision }, 'owner', { 'if-match': String(first.planned.revision) })); assert.equal(submitted.state, 'queued_review');
    await t.test('staged/pending candidate cannot leak to formal search, other users or MCP', async () => {
      assert.deepEqual((await ctx.content.search(actors.bearer, { query: 'release-search-key' })).items, []);
      await assert.rejects(ctx.content.excerpt(actors.bearer, { file_id: file, version_id: version }));
      assert.notEqual((await call('GET', '/api/v1/files/' + file + '/versions/' + version + '/draft-preview')).status, 200);
      assert.equal((await call('POST', '/api/v1/reviews/' + version + '/decisions', { decision: 'release', reason: 'not ready', snapshot_revision: 1 }, 'reviewer')).status, 409);
    });
    const job = (await admin.query('UPDATE jobs SET state=\'running\',lease_token=lease_token+1,leased_until=now()+interval \'90 seconds\' WHERE tenant_id=$1 AND kind=\'content.parse\' AND payload->>\'version_id\'=$2 RETURNING *', [tenant, version])).rows[0];
    await ctx.content.runJob(job);
    await t.test('safe checks allow only owner/reviewer Web extracted draft, never original or bearer', async () => {
      const preview = ok(await call('GET', '/api/v1/files/' + file + '/versions/' + version + '/draft-preview')); assert.match(preview.text, /original/); assert.equal(preview.scan_state, 'not_scanned'); assert.ok(!JSON.stringify(preview).includes('local_path'));
      assert.equal((await call('GET', '/api/v1/files/' + file + '/versions/' + version + '/draft-preview', undefined, 'reader')).status, 403);
      assert.equal((await call('GET', '/api/v1/files/' + file + '/versions/' + version + '/draft-preview', undefined, 'bearer')).status, 403);
      ok(await call('GET', '/api/v1/files/' + file + '/versions/' + version + '/draft-preview', undefined, 'reviewer'));
      assert.equal((await call('POST', '/api/v1/downloads', { version_id: version })).status, 404);
    });
    const queue = ok(await call('GET', '/api/v1/review-queue', undefined, 'reviewer')), snapshot = queue.items.find((row: any) => row.id === version).snapshot_revision;
    ok(await call('POST', '/api/v1/reviews/' + version + '/decisions', { decision: 'release', reason: 'explicit file availability', snapshot_revision: snapshot }, 'reviewer'));
    await t.test('released search uses current PDP and exact bounded citations, excerpt resumes within a chunk', async () => {
      const search = await ctx.content.search(actors.bearer, { query: 'release-search-key' }); assert.equal(search.items.length, 1); assert.equal(search.retrieval_mode, 'keyword'); assert.equal(search.items[0].version_id, version);
      assert.ok(!JSON.stringify(search).includes('local_path')); assert.ok(!JSON.stringify(search).includes('locator":{"tenant_id'));
      const a = await ctx.content.excerpt(actors.bearer, { file_id: file, version_id: version, max_chars: 7 }); assert.equal(a.chunks[0].text, 'release'); assert.ok(a.next_cursor);
      const b = await ctx.content.excerpt(actors.bearer, { file_id: file, version_id: version, max_chars: 7, cursor: a.next_cursor }); assert.equal(b.chunks[0].text, '-search');
      await assert.rejects(ctx.content.excerpt(actors.bearer, { file_id: file, version_id: version, chunk_ids: ['chunk-999'] }));
      ok(await call('POST', '/api/v1/citations/resolve', { uri: search.items[0].citation.uri }));
    });
    await t.test('controlled original Range download records actual server bytes and is not a local-path link', async () => {
      const download = ok(await call('POST', '/api/v1/downloads', { version_id: version }));
      const range = await call('GET', download.uri, undefined, 'owner', { range: 'bytes=2-8' }); assert.equal(range.status, 206); assert.equal(range.response.rawPayload.toString(), first.bytes.subarray(2, 9).toString()); assert.match(range.response.headers['content-range'] as string, /^bytes 2-8\//);
      await new Promise<void>(resolve => setImmediate(resolve)); await Promise.all([...inFlight]);
      const event = (await admin.query('SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action=\'download.end\' ORDER BY occurred_at DESC LIMIT 1', [tenant, download.id])).rows[0].detail;
      assert.equal(event.bytes_written, 7); assert.equal(event.state, 'server_complete'); assert.equal(event.client_saved, 'unknown');
      assert.equal((await call('GET', download.uri, undefined, 'reader')).status, 404); assert.equal((await call('GET', download.uri, undefined, 'bearer')).status, 403);
    });
    const second = await candidate('release-search-key candidate V2', { file_id: file, version_id: version });
    ok(await call('POST', '/api/v1/ingest-plans/' + second.planned.id + '/commit', { snapshot_revision: 1 }, 'owner', { 'if-match': '1' }));
    await t.test('new unreviewed V2 never replaces released V1 pointer or formal/MCP content', async () => {
      const pointer = (await admin.query('SELECT released_version_id FROM files WHERE id=$1', [file])).rows[0].released_version_id; assert.equal(pointer, version);
      const search = await ctx.content.search(actors.bearer, { query: 'release-search-key' }); assert.equal(search.items.length, 1); assert.equal(search.items[0].version_id, version); assert.ok(!JSON.stringify(search).includes('candidate V2'));
    });
    await t.test('review policy/epoch changes invalidate a prior snapshot rather than approve stale audience', async () => {
      const job2 = (await admin.query('UPDATE jobs SET state=\'running\',lease_token=lease_token+1,leased_until=now()+interval \'90 seconds\' WHERE tenant_id=$1 AND kind=\'content.parse\' AND payload->>\'version_id\'=$2 RETURNING *', [tenant, second.completed.candidate_id])).rows[0]; await ctx.content.runJob(job2);
      const old = ok(await call('GET', '/api/v1/review-queue', undefined, 'reviewer')).items.find((row: any) => row.id === second.completed.candidate_id).snapshot_revision;
      await admin.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [tenant]);
      const stale = await call('POST', '/api/v1/reviews/' + second.completed.candidate_id + '/decisions', { decision: 'release', reason: 'stale snapshot', snapshot_revision: old }, 'reviewer'); assert.equal(stale.status, 412);
      const fresh = ok(await call('GET', '/api/v1/review-queue', undefined, 'reviewer')).items.find((row: any) => row.id === second.completed.candidate_id).snapshot_revision; assert.ok(fresh > old);
      ok(await call('POST', '/api/v1/reviews/' + second.completed.candidate_id + '/decisions', { decision: 'return', reason: 'correct classification', snapshot_revision: fresh }, 'reviewer'));
    });
    const knowledge = ok(await call('POST', '/api/v1/knowledge-entries', { title: 'Knowledge release-search-key', body: 'Derived safely from exact original version', space_id: space, source_version_ids: [version] }));
    ok(await call('POST', '/api/v1/knowledge-entries/' + knowledge.version_id + '/submissions', { snapshot_revision: 1 }, 'owner', { 'if-match': '1' }));
    ok(await call('POST', '/api/v1/knowledge-entries/' + knowledge.version_id + '/decisions', { decision: 'release', reason: 'explicit knowledge publish', snapshot_revision: 1 }, 'reviewer'));
    await t.test('knowledge published root and next draft coexist without mutating approved bytes', async () => {
      const draft = ok(await call('PUT', '/api/v1/knowledge-entries/' + knowledge.version_id, { title: 'Unpublished revision', body: 'must not appear to reader', space_id: space, source_version_ids: [version] }, 'owner', { 'if-match': '1' })); assert.equal(draft.id, knowledge.id); assert.equal(draft.revision, 2);
      const released = await ctx.content.getKnowledge(actors.bearer, knowledge.id); assert.equal(released.revision, 1); assert.match(released.sections[0].text, /Derived safely/); assert.ok(!JSON.stringify(released).includes('must not appear'));
      await assert.rejects(ctx.content.getKnowledge(actors.bearer, knowledge.id, 2));
    });
    await t.test('current source revocation invalidates knowledge and bookmarked/cached references immediately', async () => {
      const refs = [{ resource_type: 'knowledge_entry', resource_id: knowledge.id, version_id: knowledge.version_id }]; await ctx.content.revalidateDisclosure(actors.bearer, refs);
      await admin.query('UPDATE file_versions SET state=\'revoked\' WHERE tenant_id=$1 AND id=$2', [tenant, version]);
      await assert.rejects(ctx.content.getKnowledge(actors.bearer, knowledge.id)); await assert.rejects(ctx.content.revalidateDisclosure(actors.bearer, refs));
      assert.deepEqual((await ctx.content.search(actors.bearer, { query: 'release-search-key' })).items, []);
      await admin.query('UPDATE file_versions SET state=\'released\' WHERE tenant_id=$1 AND id=$2', [tenant, version]);
    });
    await t.test('lost lease cannot overwrite a newer parser result', async () => {
      await admin.query('UPDATE jobs SET lease_token=lease_token+1 WHERE id=$1', [job.id]); await assert.rejects(ctx.content.runJob(job), (e: any) => e.code === 'JOB_LEASE_LOST');
    });
    await t.test('security rules passed is distinct from required scanning: mandatory unavailable blocks preview/release', async () => {
      await admin.query('UPDATE tenants SET settings=settings||\'{"mandatory_scan":true}\'::jsonb WHERE id=$1', [tenant]); const mandatory = await candidate('mandatory scan candidate');
      const job3 = (await admin.query('UPDATE jobs SET state=\'running\',lease_token=lease_token+1,leased_until=now()+interval \'90 seconds\' WHERE tenant_id=$1 AND kind=\'content.parse\' AND payload->>\'version_id\'=$2 RETURNING *', [tenant, mandatory.completed.candidate_id])).rows[0]; await ctx.content.runJob(job3);
      const stored = (await admin.query('SELECT security_state,source FROM file_versions WHERE id=$1', [mandatory.completed.candidate_id])).rows[0]; assert.equal(stored.security_state, 'failed'); assert.equal(stored.source.scan_state, 'not_scanned'); assert.equal(stored.source.extraction.error_code, 'MANDATORY_SCANNER_UNAVAILABLE');
      assert.notEqual((await call('GET', '/api/v1/files/' + mandatory.completed.file_id + '/versions/' + mandatory.completed.candidate_id + '/draft-preview')).status, 200);
    });
    await admin.query("UPDATE tenants SET settings=settings-'mandatory_scan'-'require_scan' WHERE id=$1", [tenant]);
    await t.test('original stream stops the next ≤256KiB chunk after current release revocation', async () => {
      const big = Buffer.alloc(768 * 1024, 65), bigFile = randomUUID(), bigVersion = randomUUID(), download = randomUUID();
      await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [bigFile, tenant, space, 'stream.txt', actors.owner!.id]);
      await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,processing_state,storage_state)VALUES($1,$2,$3,$4,$5,$6,$7,$8,\'released\',\'passed\',\'complete\',\'ready\')', [bigVersion, tenant, bigFile, space, actors.owner!.id, 'stream.txt', big.length, createHash('sha256').update(big).digest('hex')]);
      await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [bigFile, bigVersion]); await admin.query('INSERT INTO downloads(id,tenant_id,actor_id,version_id)VALUES($1,$2,$3,$4)', [download, tenant, actors.owner!.id, bigVersion]);
      let unpause!: () => void; const gate = new Promise<void>(resolve => { unpause = resolve; });
      ctx.storage = { readVersion: async () => ({ stream: Readable.from((async function* () { yield big.subarray(0, 256 * 1024); await gate; yield big.subarray(256 * 1024); })(), { objectMode: false }) }) };
      const address = await app.listen({ host: '127.0.0.1', port: 0 });
      const response = await fetch(address + '/api/v1/downloads/' + download + '/content', { headers: { 'x-test-user': 'owner' } }); assert.equal(response.status, 200); const reader = response.body!.getReader(); const chunk = await reader.read(); assert.ok((chunk.value?.length || 0) > 0);
      await admin.query('UPDATE file_versions SET state=\'revoked\' WHERE id=$1', [bigVersion]); unpause();
      let received = chunk.value!.length, interrupted = false;
      try { for (;;) { const value = await reader.read(); if (value.done) break; received += value.value.length; } } catch { interrupted = true; }
      assert.equal(interrupted, true); assert.ok(received <= 256 * 1024); ctx.storage = undefined;
      await app.close();
      const state = (await admin.query('SELECT state FROM downloads WHERE id=$1', [download])).rows[0].state; assert.equal(state, 'interrupted');
    });
    const events = (await admin.query('SELECT action,detail FROM audit_events WHERE tenant_id=$1', [tenant])).rows; assert.ok(events.some(row => row.action === 'ingest.submit')); assert.ok(events.some(row => row.action === 'review.release')); assert.ok(events.some(row => row.action === 'parse.end')); assert.ok(!JSON.stringify(events).includes('password_hash'));
    await t.test('runtime role is not a superuser or BYPASSRLS and cross-tenant SQL is denied', async () => {
      const role = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0]; assert.equal(role.rolsuper, false); assert.equal(role.rolbypassrls, false);
      const cross = await ctx.tx(actors.foreign!, db => db.query('SELECT id FROM file_versions WHERE id=$1', [version])); assert.equal(cross.rowCount, 0);
    });
  } finally { await app.close(); await pool.end(); await admin.end(); await fs.rm(dir, { recursive: true, force: true }); }
});
