import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import { policySchema, type Actor, type Policy, type Role } from '@ekg/contracts';
import { buildApp } from '../src/app.js';
import { assertSpace, assertVersion, policyAllows } from '../src/authz.js';
import { ApiError } from '../src/types.js';

// Native test only: no network, cloud adapter, browser, container, truncation or shared fixtures.
// node scripts/with-test-env.mjs --test-db --import tsx --test apps/server/test/authz-regression.test.ts
const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
type User = { actor: Actor; token: string; csrf: string };
test('native PG authorization regression: real production sessions/PDP/preview/task scope boundaries', { skip: !enabled, timeout: 60000 }, async t => {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
  const tenant = randomUUID(), directory = await mkdtemp(join(tmpdir(), 'ekg-authz-regression-'));
  const users: Record<string, User> = {};
  let built: Awaited<ReturnType<typeof buildApp>> | undefined;
  const priorLog = process.env.LOG_LEVEL;
  try {
    process.env.LOG_LEVEL = 'silent';
    built = await buildApp({ databaseUrl: process.env.TEST_DATABASE_URL!, dataDir: directory, publicUrl: 'http://127.0.0.1:39876', allowedOrigins: ['http://127.0.0.1:39876'], trustedProxy: [], production: false, sessionKey: randomBytes(32).toString('base64url'), storageKey: randomBytes(32), jobEnabled: false });
  } catch (error) { await admin.end(); await rm(directory, { recursive: true, force: true }); throw error; }
  finally { if (priorLog === undefined) delete process.env.LOG_LEVEL; else process.env.LOG_LEVEL = priorLog; }
  const { app, ctx } = built;
  const fresh = (user: User): Actor => ({ ...user.actor, roles: [...user.actor.roles], scopes: [...user.actor.scopes], group_ids: [] });
  const call = (method: 'GET' | 'POST', url: string, user: User, payload?: Record<string, unknown>) => app.inject({ method, url, ...(payload === undefined ? {} : { payload }), headers: { cookie: 'ekg_session=' + user.token, 'x-csrf-token': user.csrf, origin: ctx.config.publicUrl, 'idempotency-key': randomUUID() } });
  const denied = async (operation: () => Promise<unknown>, codes = [403, 404]) => assert.rejects(operation, error => error instanceof ApiError && codes.includes(error.status));
  const marker = 'AUTHZ_SYNTHETIC_PRIVATE_' + randomUUID();
  const groupA = randomUUID(), groupB = randomUUID(), dimension = randomUUID(), tagA = randomUUID(), tagB = randomUUID(), emptyTag = randomUUID();
  const actorIds: string[] = [];
  try {
    const role = (await ctx.pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
    assert.equal(role.rolsuper, false); assert.equal(role.rolbypassrls, false);
    await admin.query('INSERT INTO tenants(id,name,slug,settings) VALUES($1,$2,$3,$4)', [tenant, 'Synthetic authorization regression', 'authz-' + tenant, {}]);
    for (const [name, role] of [['owner', 'employee'], ['subject', 'employee'], ['operator', 'operator'], ['publisher', 'publisher']] as const) {
      const id = randomUUID(), session = randomUUID(), token = randomBytes(32).toString('base64url'), csrf = randomBytes(32).toString('base64url'); actorIds.push(id);
      await admin.query('INSERT INTO accounts(id,email,name,password_hash) VALUES($1,$2,$3,$4)', [id, 'authz-' + id + '@example.invalid', name, 'synthetic-not-a-password-login']);
      await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles) VALUES($1,$2,$3,$4)', [randomUUID(), tenant, id, [role]]);
      await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,platform) VALUES($1,$2,$3,$4,$5,now()+interval '1 hour',false)", [session, createHash('sha256').update(token).digest('hex'), id, tenant, csrf]);
      users[name] = { token, csrf, actor: { id, email: 'authz-' + id + '@example.invalid', name, tenant_id: tenant, session_id: session, roles: [role as Role], group_ids: [], platform_admin: false, kind: 'web', scopes: [] } };
    }
    const owner = users.owner!, subject = users.subject!, reviewers = [users.operator!, users.publisher!];
    const space = async (policy: Policy, kind = 'project', ownerId = owner.actor.id) => {
      const id = randomUUID();
      await admin.query('INSERT INTO spaces(id,tenant_id,name,kind,owner_id,policy) VALUES($1,$2,$3,$4,$5,$6)', [id, tenant, 'authz-space-' + id, kind, ownerId, JSON.stringify(policy)]); return id;
    };
    const version = async (spaceId: string, state = 'queued_review', uploadedBy = subject.actor.id, tags: string[] = [], locator: object | null = null) => {
      const file = randomUUID(), id = randomUUID(), source = { scan_state: 'not_scanned', extraction: { chunks: [{ id: 'chunk-0', start: 0, end: marker.length, locator: { type: 'line', start: 1, end: 1 } }] } };
      await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id) VALUES($1,$2,$3,$4,$5)', [file, tenant, spaceId, 'private.txt', uploadedBy]);
      await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,state,security_state,processing_state,storage_state,tag_ids,source,locator) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)', [id, tenant, file, spaceId, uploadedBy, 'private.txt', Buffer.byteLength(marker), createHash('sha256').update(marker).digest('hex'), marker, state, 'passed', 'complete', 'local', tags, JSON.stringify(source), locator === null ? null : JSON.stringify(locator)]);
      if (state === 'released') await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, id]);
      return { file, id, url: '/api/v1/files/' + file + '/versions/' + id + '/draft-preview' };
    };
    const requestDenied = async (target: Awaited<ReturnType<typeof version>>, user: User, expected: number[]) => {
      const response = await call('GET', target.url, user); assert.ok(expected.includes(response.statusCode), 'expected deny, got ' + response.statusCode + ': ' + response.body); assert.ok(!response.body.includes(marker));
      const disclosed = await admin.query("SELECT id FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='preview.start'", [tenant, target.id]); assert.equal(disclosed.rows.length, 0);
    };
    await admin.query('INSERT INTO groups(id,tenant_id,name) VALUES($1,$2,$3),($4,$2,$5)', [groupA, tenant, 'group-A', groupB, 'group-B']);
    await admin.query('INSERT INTO group_members(tenant_id,group_id,account_id) VALUES($1,$2,$3)', [tenant, groupA, subject.actor.id]);
    await admin.query('INSERT INTO tag_dimensions(id,tenant_id,name,kind,operator) VALUES($1,$2,$3,$4,$5)', [dimension, tenant, 'Synthetic security', 'security', 'ANY']);
    for (const [id, name, groups] of [[tagA, 'A', [groupA]], [tagB, 'B', [groupB]], [emptyTag, 'Empty mapping', []]] as [string, string, string[]][]) await admin.query('INSERT INTO tags(id,tenant_id,dimension_id,name,allow_groups) VALUES($1,$2,$3,$4,$5)', [id, tenant, dimension, name, groups]);
    const conditioned = (operator: 'ANY' | 'ALL', values = [tagA, tagB]): Policy => ({ allow_users: [subject.actor.id], actions: ['read', 'write', 'download'], tag_conditions: [{ dimension_id: dimension, operator, value_ids: values }] });
    await app.ready();

    await t.test('contracts accept nonempty ANY/ALL tag conditions; synchronous policyAllows never assumes them satisfied', () => {
      for (const operator of ['ANY', 'ALL'] as const) { const policy = policySchema.parse(conditioned(operator)); assert.equal(policy.tag_conditions![0]!.operator, operator); assert.deepEqual(policyAllows(policy, { id: subject.actor.id, group_ids: [groupA, groupB] }, 'read'), { allowed: false, reason: 'tag_conditions_require_evaluation' }); }
      assert.equal(policySchema.safeParse(conditioned('ANY', [])).success, false);
    });
    await t.test('ALL rejects a subject missing one mapped group at assertSpace, read and own draft', async () => {
      const id = await space(conditioned('ALL'));
      const released = await version(id, 'released', subject.actor.id, [tagA, tagB]); const pending = await version(id, 'queued_review', subject.actor.id, [tagA, tagB]);
      await denied(() => ctx.tx(fresh(subject), db => assertSpace(db, fresh(subject), id, 'read')));
      for (const [target, action] of [[released, 'read'], [pending, 'draft']] as const) await denied(() => ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), target.id, action)));
      await requestDenied(pending, subject, [403, 404]);
    });
    await t.test('ALL positive control requires both groups and both actual version tags; missing resource tag still denies', async () => {
      await admin.query('INSERT INTO group_members(tenant_id,group_id,account_id) VALUES($1,$2,$3)', [tenant, groupB, subject.actor.id]);
      try {
        const id = await space(conditioned('ALL')); const released = await version(id, 'released', subject.actor.id, [tagA, tagB]); const pending = await version(id, 'queued_review', subject.actor.id, [tagA, tagB]);
        await ctx.tx(fresh(subject), db => assertSpace(db, fresh(subject), id, 'read'));
        for (const [target, action] of [[released, 'read'], [pending, 'draft']] as const) await ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), target.id, action));
        const allowed = await call('GET', pending.url, subject); assert.equal(allowed.statusCode, 200, allowed.body); assert.equal(allowed.json().data.text, marker);
        const missingRead = await version(id, 'released', subject.actor.id, [tagA]), missingDraft = await version(id, 'queued_review', subject.actor.id, [tagA]);
        await denied(() => ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), missingRead.id, 'read'))); await denied(() => ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), missingDraft.id, 'draft'))); await requestDenied(missingDraft, subject, [403, 404]);
      } finally { await admin.query('DELETE FROM group_members WHERE tenant_id=$1 AND group_id=$2 AND account_id=$3', [tenant, groupB, subject.actor.id]); }
    });
    await t.test('ANY requires overlap of accessible mapped values and actual resource tags, not an unrelated accessible value', async () => {
      const id = await space(conditioned('ANY')); await ctx.tx(fresh(subject), db => assertSpace(db, fresh(subject), id, 'read'));
      const permittedRead = await version(id, 'released', subject.actor.id, [tagA]), permittedDraft = await version(id, 'queued_review', subject.actor.id, [tagA]);
      await ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), permittedRead.id, 'read')); assert.equal((await call('GET', permittedDraft.url, subject)).statusCode, 200);
      for (const tags of [[tagB], []]) { const unreadable = await version(id, 'released', subject.actor.id, tags), unpreviewable = await version(id, 'queued_review', subject.actor.id, tags); await denied(() => ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), unreadable.id, 'read'))); await denied(() => ctx.tx(fresh(subject), db => assertVersion(db, fresh(subject), unpreviewable.id, 'draft'))); await requestDenied(unpreviewable, subject, [403, 404]); }
    });
    await t.test('empty tag-to-group mapping and nonexistent tag values fail closed despite explicit user allow', async () => {
      for (const values of [[emptyTag], [randomUUID()]]) { const id = await space(conditioned('ANY', values)); const pending = await version(id, 'queued_review', subject.actor.id, values); await denied(() => ctx.tx(fresh(subject), db => assertSpace(db, fresh(subject), id, 'write'))); await requestDenied(pending, subject, [403, 404]); }
    });
    await t.test('operator/publisher cannot use draft-preview as released-content read', async () => {
      const id = await space({ allow_users: reviewers.map(user => user.actor.id), actions: ['read', 'write'] }); const released = await version(id, 'released', owner.actor.id);
      for (const reviewer of reviewers) await requestDenied(released, reviewer, [403, 404]);
    });
    await t.test('operator/publisher roles alone cannot preview somebody else personal workspace', async () => {
      const id = await space({ allow_users: [owner.actor.id, ...reviewers.map(user => user.actor.id)], actions: ['read', 'write'] }, 'personal'); const pending = await version(id, 'queued_review', owner.actor.id);
      for (const reviewer of reviewers) await requestDenied(pending, reviewer, [403, 404]);
    });
    await t.test('explicit deny overrides even named review_users for operator and publisher', async () => {
      const ids = reviewers.map(user => user.actor.id), id = await space({ allow_users: [owner.actor.id, ...ids], review_users: ids, deny_users: ids, actions: ['read', 'write'] }); const pending = await version(id, 'queued_review', owner.actor.id);
      for (const reviewer of reviewers) await requestDenied(pending, reviewer, [403, 404]);
    });
    await t.test('operator/publisher outside authorized review audience cannot read otherwise-safe pending content', async () => {
      const id = await space({ allow_users: [owner.actor.id], actions: ['read', 'write'] }); const pending = await version(id, 'queued_review', owner.actor.id);
      for (const reviewer of reviewers) await requestDenied(pending, reviewer, [403, 404]);
    });
    await t.test('named review_users can preview safe pending data, but connection pause/disconnect blocks before disclosure', async () => {
      const id = await space({ allow_users: [owner.actor.id], review_users: reviewers.map(user => user.actor.id), actions: ['read', 'write'] }, 'personal'); const pending = await version(id, 'queued_review', owner.actor.id);
      for (const reviewer of reviewers) { const response = await call('GET', pending.url, reviewer); assert.equal(response.statusCode, 200, response.body); assert.equal(response.json().data.text, marker); }
      const connection = randomUUID(), binding = randomUUID();
      await admin.query('INSERT INTO storage_connections(id,tenant_id,name,provider,bucket,mode,state,encrypted_credentials,namespace_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)', [connection, tenant, 'Synthetic disconnected connection', 's3', 'synthetic-no-network', 'source_readonly', 'paused', '{}', 'synthetic:' + connection]);
      await admin.query('INSERT INTO storage_bindings(id,tenant_id,space_id,connection_id,mode) VALUES($1,$2,$3,$4,$5)', [binding, tenant, id, connection, 'source_readonly']);
      for (const state of ['paused', 'disconnected']) { await admin.query('UPDATE storage_connections SET state=$2 WHERE id=$1', [connection, state]); const blocked = await version(id, 'queued_review', owner.actor.id, [], { connection_id: connection, binding_id: binding }); for (const reviewer of reviewers) await requestDenied(blocked, reviewer, [503]); }
    });
    await t.test('tasks:read bearer reaches production status route but cannot cancel/retry or mutate job row', async () => {
      const grant = 'synthetic-task-' + randomUUID(), client = 'synthetic-client-' + randomUUID(), queued = randomUUID(), failed = randomUUID();
      await admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes) VALUES($1,$2,$3,$4,$5,$6)', [grant, subject.actor.id, client, tenant, ctx.config.publicUrl + '/api', ['tasks:read']]);
      for (const [id, state] of [[queued, 'queued'], [failed, 'failed']]) await admin.query('INSERT INTO jobs(id,tenant_id,kind,payload,state,created_by,lease_token,attempts) VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [id, tenant, 'content.parse', '{}', state, subject.actor.id, 4, 2]);
      const originalIdentity = ctx.identity; const bearer: Actor = { ...fresh(subject), kind: 'bearer', session_id: grant, scopes: ['tasks:read'] };
      let verified = 0; ctx.identity = { ...originalIdentity, verifyAccessToken: async (token: string, resource: string) => { assert.equal(token, 'synthetic-tasks-only'); assert.equal(resource, ctx.config.publicUrl + '/api'); verified++; return { ...bearer, client_id: client, grant_id: grant }; } };
      try {
        const status = await app.inject({ method: 'GET', url: '/api/v1/tasks/' + queued, headers: { authorization: 'Bearer synthetic-tasks-only' } }); assert.equal(status.statusCode, 200, status.body);
        for (const [id, operation] of [[queued, 'cancel'], [failed, 'retry']]) { const response = await app.inject({ method: 'POST', url: '/api/v1/tasks/' + id + '/' + operation, payload: {}, headers: { authorization: 'Bearer synthetic-tasks-only', 'idempotency-key': randomUUID() } }); assert.equal(response.statusCode, 403, response.body); assert.equal(response.json().error.code, 'WEB_ONLY'); }
        assert.equal(verified, 5); // Three request checks plus verified identity attribution for both rejected writes.
        const rows = (await admin.query('SELECT id,state,lease_token,attempts FROM jobs WHERE tenant_id=$1 AND id=ANY($2::uuid[])', [tenant, [queued, failed]])).rows;
        assert.equal(rows.find(row => row.id === queued)!.state, 'queued'); assert.equal(rows.find(row => row.id === failed)!.state, 'failed'); for (const row of rows) { assert.equal(Number(row.lease_token), 4); assert.equal(row.attempts, 2); }
      } finally { ctx.identity = originalIdentity; }
    });
  } finally {
    await app.close();
    // Only this randomized tenant and its accounts are touched; order follows real FK dependencies.
    try {
      await admin.query('UPDATE files SET released_version_id=NULL WHERE tenant_id=$1', [tenant]);
      for (const table of ['idempotency_keys', 'audit_events', 'jobs', 'file_versions', 'files', 'storage_bindings', 'storage_connections', 'spaces', 'tags', 'tag_dimensions', 'group_members', 'groups', 'memberships']) await admin.query('DELETE FROM ' + table + ' WHERE tenant_id=$1', [tenant]);
      await admin.query('DELETE FROM grant_bindings WHERE tenant_id=$1', [tenant]); await admin.query('DELETE FROM sessions WHERE account_id=ANY($1::uuid[])', [actorIds]); await admin.query('DELETE FROM accounts WHERE id=ANY($1::uuid[])', [actorIds]); await admin.query('DELETE FROM tenants WHERE id=$1', [tenant]);
    } finally { await admin.end(); await rm(directory, { recursive: true, force: true }); }
  }
});
