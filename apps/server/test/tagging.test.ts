import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import Fastify from 'fastify';
import pg from 'pg';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { transaction, audit } from '../src/db.js';
import { assertVersion } from '../src/authz.js';
import { registerContent } from '../src/content.js';
import { registerTagging } from '../src/tagging.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PostgreSQL tagging: security-admin plans create immutable reviewed candidates, never wash source restrictions', { skip: !enabled, timeout: 60000 }, async t => {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL }), pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 6 }), app = Fastify({ logger: false }), dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-tagging-'));
  const tenant = randomUUID(), other = randomUUID(), space = randomUUID(), parent = randomUUID(), child = randomUUID(), group = randomUUID(), securityDimension = randomUUID(), classificationDimension = randomUUID(), oldSecurity = randomUUID(), newClassification = randomUUID(), alternative = randomUUID();
  const actors: Record<string, Actor> = {};
  app.setErrorHandler((error: any, req, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: req.id, error: { code: error.code || 'INTERNAL', message: error.message } }));
  try {
    await admin.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4),($5,$2,$6,$4)', [tenant, 'Tagging synthetic', 'tagging-' + tenant, JSON.stringify({ ai_enabled: true }), other, 'tagging-' + other]);
    for (const [name, roles, tid] of [['admin', ['tenant_admin', 'operator'], tenant], ['reader', ['employee'], tenant], ['unprivileged', ['employee'], tenant], ['foreign', ['tenant_admin'], other]] as const) {
      const id = randomUUID(), session = randomUUID(); await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-no-login']); await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), tid, id, [...roles]]); await admin.query('INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval \'1 hour\')', [session, randomUUID(), id, tid, 'synthetic']);
      actors[name] = { id, name, email: id + '@test.invalid', roles: [...roles], tenant_id: tid, kind: 'web', session_id: session, group_ids: [], scopes: [], platform_admin: false };
    }
    const policy = { allow_users: [actors.admin!.id, actors.reader!.id, actors.unprivileged!.id], actions: ['read', 'write', 'download'], ai_allowed: true };
    await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant, 'Tagging space', actors.admin!.id, JSON.stringify(policy)]);
    await admin.query('INSERT INTO groups(id,tenant_id,name)VALUES($1,$2,$3)', [group, tenant, 'Security audience']); for (const name of ['admin', 'reader']) await admin.query('INSERT INTO group_members(tenant_id,group_id,account_id)VALUES($1,$2,$3)', [tenant, group, actors[name]!.id]);
    await admin.query('INSERT INTO tag_dimensions(id,tenant_id,name,kind)VALUES($1,$3,$4,\'security\'),($2,$3,$5,\'classification\')', [securityDimension, classificationDimension, tenant, 'Security', 'Category']);
    await admin.query('INSERT INTO tags(id,tenant_id,dimension_id,name,allow_groups)VALUES($1,$4,$5,$6,$7),($2,$4,$8,$9,\'{}\'),($3,$4,$8,$10,\'{}\')', [oldSecurity, newClassification, alternative, tenant, securityDimension, 'Restricted source', [group], classificationDimension, 'New category', 'Other category']);
    await admin.query('INSERT INTO directories(id,tenant_id,space_id,name,parent_id)VALUES($1,$3,$4,$5,NULL),($2,$3,$4,$6,$1)', [parent, child, tenant, space, 'Parent', 'Child']);
    const ctx: Context = { app, pool, config: { dataDir: dir, publicUrl: 'http://127.0.0.1', sessionKey: randomUUID() } as any, tx: transaction(pool), audit, authenticate: async req => { const actor = actors[String(req.headers['x-user'] || 'admin')]; if (!actor) throw new ApiError(401, 'LOGIN_REQUIRED', 'synthetic login required'); return { ...actor }; } };
    await registerContent(ctx); await registerTagging(ctx); await app.ready();
    async function call(method: string, url: string, payload?: any, user = 'admin', headers: Record<string, string> = {}) { const response = await app.inject({ method: method as any, url, payload, headers: { 'x-user': user, ...(method !== 'GET' ? { 'idempotency-key': randomUUID() } : {}), ...headers } }); return { response, status: response.statusCode, body: response.json() }; }
    const ok = (value: Awaited<ReturnType<typeof call>>) => { assert.equal(value.status, 200, JSON.stringify(value.body)); return value.body.data; };
    async function source(label: string) {
      const file = randomUUID(), version = randomUUID(), bytes = Buffer.from('immutable source ' + label), local = path.join(dir, version + '.blob'), sha256 = createHash('sha256').update(bytes).digest('hex'); await fs.writeFile(local, bytes);
      await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id)VALUES($1,$2,$3,$4,$5,$6)', [file, tenant, space, label + '.txt', actors.admin!.id, child]);
      await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,local_path,state,security_state,processing_state,storage_state,tag_ids)VALUES($1,$2,$3,$4,$5,$6,\'text/plain\',$7,$8,$9,\'released\',\'passed\',\'complete\',\'local\',$10)', [version, tenant, file, space, actors.admin!.id, label + '.txt', bytes.length, sha256, local, [oldSecurity]]); await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, version]); return { file, version, bytes, local, sha256 };
    }
    const first = await source('first');
    const input = { tag_ids: [newClassification], reason: 'explicit ordinary classification change, not declassification' }, key = randomUUID();
    const plan = ok(await call('POST', '/api/v1/files/' + first.file + '/tagging-plans', input, 'admin', { 'idempotency-key': key }));
    await t.test('only current Web security-admin with source read and management can plan; no ID possession authority', async () => {
      assert.equal((await call('POST', '/api/v1/files/' + first.file + '/tagging-plans', input, 'reader')).status, 403);
      assert.equal((await call('POST', '/api/v1/files/' + first.file + '/tagging-plans', input, 'foreign')).status, 404);
      assert.equal((await call('GET', '/api/v1/tagging-plans/' + plan.id, undefined, 'reader')).status, 403);
      const original = ctx.authenticate; ctx.authenticate = async () => ({ ...actors.admin!, kind: 'bearer' }); assert.equal((await call('POST', '/api/v1/files/' + first.file + '/tagging-plans', input)).status, 403); ctx.authenticate = original;
    });
    await t.test('same idempotency payload reuses plan while different tags conflict; removed old security is explicitly retained', async () => {
      const same = ok(await call('POST', '/api/v1/files/' + first.file + '/tagging-plans', input, 'admin', { 'idempotency-key': key })); assert.equal(same.id, plan.id);
      const conflict = await call('POST', '/api/v1/files/' + first.file + '/tagging-plans', { ...input, tag_ids: [alternative] }, 'admin', { 'idempotency-key': key }); assert.equal(conflict.status, 409);
      assert.deepEqual(plan.before_tag_ids, [oldSecurity]); assert.deepEqual(plan.after_tag_ids, [newClassification]); assert.deepEqual(plan.retained_source_security_tag_ids, [oldSecurity]); assert.equal(plan.independent_declassification, false); assert.equal(plan.automatic_release, false);
      assert.ok(!JSON.stringify(plan).includes('local_path')); assert.ok(!JSON.stringify(plan).includes(first.local));
    });
    async function freshPlan(file: string, tag = newClassification) { return ok(await call('POST', '/api/v1/files/' + file + '/tagging-plans', { tag_ids: [tag], reason: 'fresh explicit change' })); }
    const commit = (planned: any, headers: Record<string, string> = {}) => call('POST', '/api/v1/tagging-plans/' + planned.id + '/commit', { snapshot_digest: planned.snapshot_digest }, 'admin', { 'if-match': String(planned.file_revision), ...headers });
    await t.test('changed ancestor directory, tag semantics, file policy and current pointer each invalidate the exact snapshot', async () => {
      const directoryPlan = await freshPlan(first.file); await admin.query('UPDATE directories SET revision=revision+1 WHERE id=$1', [parent]); assert.equal((await commit(directoryPlan)).status, 412);
      const tagPlan = await freshPlan(first.file); await admin.query('UPDATE tags SET revision=revision+1 WHERE id=$1', [newClassification]); assert.equal((await commit(tagPlan)).status, 412);
      const policyPlan = await freshPlan(first.file); await admin.query('UPDATE files SET policy=$2,revision=revision+1 WHERE id=$1', [first.file, JSON.stringify(policy)]); assert.equal((await commit(policyPlan)).status, 412);
      const pointerPlan = await freshPlan(first.file), replacement = randomUUID(); await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,local_path,state,security_state,processing_state,storage_state,tag_ids)SELECT $2,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,local_path,\'released\',\'passed\',\'complete\',\'local\',tag_ids FROM file_versions WHERE id=$1', [first.version, replacement]); await admin.query('UPDATE files SET released_version_id=$2,revision=revision+1 WHERE id=$1', [first.file, replacement]); assert.equal((await commit(pointerPlan)).status, 412);
      await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [first.file, first.version]);
    });
    const finalPlan = await freshPlan(first.file), commitKey = randomUUID(), completed = ok(await commit(finalPlan, { 'idempotency-key': commitKey }));
    await t.test('commit copies independently, queues review and parse, preserves old pointer and returns same candidate on replay', async () => {
      assert.equal(completed.state, 'queued_review'); assert.equal(completed.automatic_release, false); const candidate = (await admin.query('SELECT * FROM file_versions WHERE id=$1', [completed.candidate_id])).rows[0];
      assert.notEqual(candidate.local_path, first.local); assert.deepEqual(await fs.readFile(candidate.local_path), first.bytes); assert.deepEqual(await fs.readFile(first.local), first.bytes); assert.equal(candidate.sha256, first.sha256); assert.deepEqual(candidate.tag_ids, [newClassification]); assert.deepEqual(candidate.source.source_version_ids, [first.version]); assert.equal(candidate.source.base_version_id, first.version); assert.equal(candidate.state, 'queued_review');
      assert.equal((await admin.query('SELECT released_version_id FROM files WHERE id=$1', [first.file])).rows[0].released_version_id, first.version);
      const replay = ok(await commit(finalPlan, { 'idempotency-key': commitKey })); assert.equal(replay.candidate_id, completed.candidate_id); assert.equal((await admin.query('SELECT count(*)::int count FROM file_versions WHERE tenant_id=$1 AND source->>\'tagging_plan_id\'=$2', [tenant, finalPlan.id])).rows[0].count, 1);
      await assert.rejects(ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, candidate.id, 'read')));
      assert.equal((await admin.query('SELECT count(*)::int count FROM ingest_submissions WHERE tenant_id=$1 AND $2::uuid=ANY(candidate_ids)', [tenant, candidate.id])).rows[0].count, 1);
    });
    await t.test('enterprise file release is still required and the old source security tag remains a current gate', async () => {
      const job = (await admin.query('UPDATE jobs SET state=\'running\',lease_token=lease_token+1,leased_until=now()+interval \'90 seconds\' WHERE tenant_id=$1 AND kind=\'content.parse\' AND payload->>\'version_id\'=$2 RETURNING *', [tenant, completed.candidate_id])).rows[0]; await ctx.content.runJob(job);
      const queue = ok(await call('GET', '/api/v1/review-queue')), candidate = queue.items.find((row: any) => row.id === completed.candidate_id); assert.ok(candidate); ok(await call('POST', '/api/v1/reviews/' + candidate.id + '/decisions', { decision: 'release', reason: 'explicit retagging release', snapshot_revision: candidate.snapshot_revision }));
      await ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, candidate.id, 'read'));
      await assert.rejects(ctx.tx(actors.unprivileged!, db => assertVersion(db, actors.unprivileged!, candidate.id, 'read')), 'new nonsensitive tag does not remove old source tag gate');
      await admin.query('UPDATE tags SET deny_groups=$2,revision=revision+1 WHERE id=$1', [oldSecurity, [group]]); await assert.rejects(ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, candidate.id, 'read'))); await admin.query('UPDATE tags SET deny_groups=\'{}\',revision=revision+1 WHERE id=$1', [oldSecurity]);
    });
    await t.test('batch planning is independently transactional, bounded and returns partial outcomes without pretending full success', async () => {
      const next = await source('batch'); const result = ok(await call('POST', '/api/v1/tagging-plans/batches', { items: [{ file_id: next.file, tag_ids: [alternative], reason: 'first valid' }, { file_id: randomUUID(), tag_ids: [newClassification], reason: 'hidden missing' }] })); assert.equal(result.state, 'completed_mixed'); assert.equal(result.items[0].success, true); assert.equal(result.items[1].success, false); assert.equal(result.items[1].error.code, 'RESOURCE_UNAVAILABLE');
      assert.equal((await call('POST', '/api/v1/tagging-plans/batches', { items: Array.from({ length: 21 }, () => ({ file_id: next.file, tag_ids: [alternative], reason: 'bounded' })) })).status, 422);
    });
    const auditRows = (await admin.query('SELECT action,detail FROM audit_events WHERE tenant_id=$1 AND action LIKE \'tagging.%\'', [tenant])).rows; assert.ok(auditRows.some(row => row.action === 'tagging.plan')); assert.ok(auditRows.some(row => row.action === 'tagging.commit.start')); assert.ok(auditRows.some(row => row.action === 'tagging.commit.end' && row.detail.source_intersection_retained));
  } finally { await app.close(); await pool.end(); await admin.end(); await fs.rm(dir, { recursive: true, force: true }); }
});
