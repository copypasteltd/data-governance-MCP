import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import pg from 'pg';
import { importJWK, SignJWT } from 'jose';
import type { Actor, Policy, Role } from '@ekg/contracts';
import { buildApp } from '../src/app.js';
import { assertJobVersion, assertSpace, assertVersion } from '../src/authz.js';
import { ApiError } from '../src/types.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
type User = { actor: Actor; token: string; csrf: string };
// Native PG + actual buildApp/production authentication/official MCP server. Never truncate or use a real cloud.
// node scripts/with-test-env.mjs --test-db --import tsx --test apps/server/test/permission-flow.test.ts
test('native PG permission flow: impact confirmation, current deny and space/directory/file intersection', { skip: !enabled, timeout: 60000 }, async t => {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
  const tenant = randomUUID(), foreignTenant = randomUUID(), foreignGroup = randomUUID(), actorIds: string[] = [];
  const dataDir = await mkdtemp(join(tmpdir(), 'ekg-permission-flow-'));
  const priorLog = process.env.LOG_LEVEL;
  let built: Awaited<ReturnType<typeof buildApp>>;
  try { process.env.LOG_LEVEL = 'silent'; built = await buildApp({ databaseUrl: process.env.TEST_DATABASE_URL!, dataDir, publicUrl: 'http://127.0.0.1:39877', allowedOrigins: ['http://127.0.0.1:39877'], trustedProxy: [], production: false, sessionKey: randomBytes(32).toString('base64url'), storageKey: randomBytes(32), jobEnabled: false }); }
  catch (error) { await admin.end(); await rm(dataDir, { recursive: true, force: true }); throw error; }
  finally { if (priorLog === undefined) delete process.env.LOG_LEVEL; else process.env.LOG_LEVEL = priorLog; }
  const { app, ctx } = built;
  const users: Record<string, User> = {};
  const fresh = (user: User): Actor => ({ ...user.actor, roles: [...user.actor.roles], group_ids: [], scopes: [...user.actor.scopes] });
  const call = (method: 'GET' | 'POST' | 'PATCH' | 'PUT', url: string, user: User, payload?: Record<string, unknown>, revision?: number) => app.inject({ method, url, ...(payload === undefined ? {} : { payload }), headers: { cookie: 'ekg_session=' + user.token, 'x-csrf-token': user.csrf, origin: ctx.config.publicUrl, 'idempotency-key': randomUUID(), ...(revision === undefined ? {} : { 'if-match': String(revision) }) } });
  const deny = (fn: () => Promise<unknown>) => assert.rejects(fn, error => error instanceof ApiError && [403, 404].includes(error.status));
  const marker = 'PERMISSION_PRIVATE_SYNTHETIC_' + randomUUID();
  try {
    const runtime = (await ctx.pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0]; assert.equal(runtime.rolsuper, false); assert.equal(runtime.rolbypassrls, false);
    for (const id of [tenant, foreignTenant]) await admin.query('INSERT INTO tenants(id,name,slug,settings) VALUES($1,$2,$3,$4)', [id, 'Synthetic permission flow', 'permission-' + id, { ai_enabled: true }]);
    for (const [name, role] of [['manager', 'space_manager'], ['reader', 'employee'], ['outsider', 'employee']] as const) {
      const id = randomUUID(), session = randomUUID(), token = randomBytes(32).toString('base64url'), csrf = randomBytes(32).toString('base64url'); actorIds.push(id);
      await admin.query('INSERT INTO accounts(id,email,name,password_hash) VALUES($1,$2,$3,$4)', [id, 'permission-' + id + '@example.invalid', name, 'synthetic-not-a-password-login']);
      await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles) VALUES($1,$2,$3,$4)', [randomUUID(), tenant, id, [role]]);
      await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '1 hour')", [session, createHash('sha256').update(token).digest('hex'), id, tenant, csrf]);
      users[name] = { token, csrf, actor: { id, email: 'permission-' + id + '@example.invalid', name, tenant_id: tenant, session_id: session, roles: [role as Role], group_ids: [], scopes: [], platform_admin: false, kind: 'web' } };
    }
    const manager = users.manager!, reader = users.reader!, outsider = users.outsider!;
    await admin.query('INSERT INTO groups(id,tenant_id,name) VALUES($1,$2,$3)', [foreignGroup, foreignTenant, 'Foreign permission group']);
    const allowReader: Policy = { allow_users: [reader.actor.id], actions: ['read', 'write', 'download'], ai_allowed: true };
    const space = async (policy: Policy = allowReader) => { const id = randomUUID(); await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy) VALUES($1,$2,$3,$4,$5)', [id, tenant, 'permission-space-' + id, manager.actor.id, JSON.stringify(policy)]); return id; };
    const directory = async (spaceId: string, policy: Policy = {}, parent: string | null = null) => { const id = randomUUID(); await admin.query('INSERT INTO directories(id,tenant_id,space_id,parent_id,name,policy) VALUES($1,$2,$3,$4,$5,$6)', [id, tenant, spaceId, parent, 'permission-directory-' + id, JSON.stringify(policy)]); return id; };
    const file = async (spaceId: string, dir: string | null = null, policy: Policy = {}) => {
      const id = randomUUID(), version = randomUUID();
      await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id,policy) VALUES($1,$2,$3,$4,$5,$6,$7)', [id, tenant, spaceId, 'permission.txt', reader.actor.id, dir, JSON.stringify(policy)]);
      await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,state,security_state,processing_state,storage_state,source) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)', [version, tenant, id, spaceId, reader.actor.id, 'permission.txt', Buffer.byteLength(marker), createHash('sha256').update(marker).digest('hex'), marker, 'released', 'passed', 'complete', 'local', JSON.stringify({ scan_state: 'passed', extraction: { chunks: [{ id: 'chunk-0', start: 0, end: marker.length, locator: { type: 'line', start: 1, end: 1 } }] } })]);
      await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [id, version]); return { id, version, spaceId };
    };
    const row = async (id: string) => (await admin.query('SELECT policy,directory_id,revision FROM files WHERE id=$1 AND tenant_id=$2', [id, tenant])).rows[0];
    const impact = async (id: string, policy: Policy) => { const response = await call('POST', '/api/v1/files/' + id + '/policy-impact', manager, { policy }); assert.equal(response.statusCode, 200, response.body); return response.json().data; };
    const patchPolicy = async (id: string, policy: Policy) => { const before = await impact(id, policy); const response = await call('PATCH', '/api/v1/files/' + id, manager, { policy, impact_digest: before.snapshot_digest }, before.revision); assert.equal(response.statusCode, 200, response.body); return response.json().data; };
    await app.ready();

    await t.test('manage permits exact impact metadata, not document read or preview', async () => {
      const id = await space(), target = await file(id); await ctx.tx(fresh(manager), db => assertSpace(db, fresh(manager), id, 'manage'));
      await deny(() => ctx.tx(fresh(manager), db => assertSpace(db, fresh(manager), id, 'read'))); await deny(() => ctx.tx(fresh(manager), db => assertVersion(db, fresh(manager), target.version, 'read')));
      const preview = await call('GET', '/api/v1/files/' + target.id + '/versions/' + target.version + '/preview', manager); assert.equal(preview.statusCode, 404); assert.ok(!preview.body.includes(marker));
      const before = await impact(target.id, allowReader); assert.equal(before.effective.rule, 'intersection'); assert.equal(before.requires_confirmation, true); assert.ok(!JSON.stringify(before).includes(marker));
      const unauthorized = await call('POST', '/api/v1/files/' + target.id + '/policy-impact', outsider, { policy: allowReader }); assert.equal(unauthorized.statusCode, 403);
    });
    await t.test('file policy change requires exact preview digest and If-Match, then records revision epoch and audit', async () => {
      const target = await file(await space()), before = await impact(target.id, allowReader), url = '/api/v1/files/' + target.id;
      for (const payload of [{ policy: allowReader }, { policy: allowReader, impact_digest: '0'.repeat(64) }]) { const response = await call('PATCH', url, manager, payload, before.revision); assert.equal(response.statusCode, 412, response.body); assert.equal(response.json().error.code, 'POLICY_IMPACT_CHANGED'); }
      const noRevision = await call('PATCH', url, manager, { policy: allowReader, impact_digest: before.snapshot_digest }); assert.equal(noRevision.statusCode, 412); assert.equal((await row(target.id)).revision, before.revision);
      const epochBefore = Number((await admin.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch);
      const success = await call('PATCH', url, manager, { policy: allowReader, impact_digest: before.snapshot_digest }, before.revision); assert.equal(success.statusCode, 200, success.body); assert.equal(success.json().data.revision, before.revision + 1);
      assert.equal(Number((await admin.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch), epochBefore + 1);
      const event = await admin.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='file.permissions.changed'", [tenant, target.id]); assert.equal(event.rowCount, 1); assert.equal(event.rows[0].detail.impact_digest, before.snapshot_digest);
    });
    await t.test('epoch change and changed policy invalidate preview digest with 412 and no mutation', async () => {
      const target = await file(await space()), before = await impact(target.id, allowReader);
      await admin.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [tenant]);
      const stale = await call('PATCH', '/api/v1/files/' + target.id, manager, { policy: allowReader, impact_digest: before.snapshot_digest }, before.revision); assert.equal(stale.statusCode, 412); assert.equal(stale.json().error.code, 'POLICY_IMPACT_CHANGED');
      const current = await impact(target.id, allowReader), altered = { ...allowReader, deny_users: [reader.actor.id] };
      const changed = await call('PATCH', '/api/v1/files/' + target.id, manager, { policy: altered, impact_digest: current.snapshot_digest }, current.revision); assert.equal(changed.statusCode, 412); assert.equal((await row(target.id)).revision, before.revision); assert.deepEqual((await row(target.id)).policy, {});
    });
    await t.test('PATCH directory obeys same-space parent chain and mandatory current If-Match', async () => {
      const s1 = await space(), s2 = await space(), same = await directory(s1), other = await directory(s2), target = await file(s1);
      const missing = await call('PATCH', '/api/v1/files/' + target.id, manager, { directory_id: same }); assert.equal(missing.statusCode, 412);
      const crossed = await call('PATCH', '/api/v1/files/' + target.id, manager, { directory_id: other }, 1); assert.equal(crossed.statusCode, 422); assert.equal(crossed.json().error.code, 'INVALID_DIRECTORY');
      const valid = await call('PATCH', '/api/v1/files/' + target.id, manager, { directory_id: same }, 1); assert.equal(valid.statusCode, 200, valid.body); assert.equal(valid.json().data.directory_id, same); assert.equal(valid.json().data.revision, 2);
      const stale = await call('PATCH', '/api/v1/files/' + target.id, manager, { directory_id: null }, 1); assert.equal(stale.statusCode, 412); assert.equal((await row(target.id)).directory_id, same);
      const parentMismatch = await directory(s1, {}, other); const invalidParent = await call('PATCH', '/api/v1/files/' + target.id, manager, { directory_id: parentMismatch }, 2); assert.equal(invalidParent.statusCode, 422); assert.equal((await row(target.id)).directory_id, same);
    });
    await t.test('directory policy If-Match is mandatory; inherited deny cannot be widened by file allow', async () => {
      const id = await space(), parent = await directory(id), child = await directory(id, allowReader, parent), target = await file(id, child);
      const blocked: Policy = { ...allowReader, deny_users: [reader.actor.id] };
      const absent = await call('PUT', '/api/v1/directories/' + parent + '/policy', manager, { policy: blocked }); assert.equal(absent.statusCode, 412);
      const unconfirmed=await call('PUT','/api/v1/directories/'+parent+'/policy',manager,{policy:blocked},1);assert.equal(unconfirmed.statusCode,412,'If-Match alone is not impact confirmation');
      const impactResponse=await call('POST','/api/v1/directories/'+parent+'/policy-impact',manager,{policy:blocked});assert.equal(impactResponse.statusCode,200,impactResponse.body);const directoryImpact=impactResponse.json().data;assert.ok(directoryImpact.impacts.versions.some((v:any)=>v.id===target.version));
      const update = await call('PUT', '/api/v1/directories/' + parent + '/policy', manager, { policy: blocked,impact_digest:directoryImpact.snapshot_digest }, 1); assert.equal(update.statusCode, 200, update.body); assert.equal(update.json().data.revision, 2);
      const stale = await call('PUT', '/api/v1/directories/' + parent + '/policy', manager, { policy: allowReader }, 1); assert.equal(stale.statusCode, 412);
      await patchPolicy(target.id, allowReader); await deny(() => ctx.tx(fresh(reader), db => assertVersion(db, fresh(reader), target.version, 'read')));
      const preview = await call('GET', '/api/v1/files/' + target.id + '/versions/' + target.version + '/preview', reader); assert.equal(preview.statusCode, 404); assert.ok(!preview.body.includes(marker));
    });
    await t.test('space audience remains an upper bound even after explicit file allow', async () => {
      const noRead: Policy = { allow_users: [outsider.actor.id], actions: ['read', 'write'], ai_allowed: true }; const target = await file(await space(noRead));
      await patchPolicy(target.id, allowReader); await deny(() => ctx.tx(fresh(reader), db => assertVersion(db, fresh(reader), target.version, 'read')));
      const response = await call('GET', '/api/v1/files/' + target.id + '/versions/' + target.version + '/preview', reader); assert.equal(response.statusCode, 404); assert.ok(!response.body.includes(marker));
    });
    await t.test('unknown policy keys and foreign-tenant groups return 422 on impact/directory policy without mutation', async () => {
      const id = await space(), dir = await directory(id), target = await file(id);
      for (const policy of [{ ...allowReader, injected_admin: true }, { allow_groups: [foreignGroup], actions: ['read'] }]) {
        const response = await call('POST', '/api/v1/files/' + target.id + '/policy-impact', manager, { policy }); assert.equal(response.statusCode, 422, response.body);
        const directoryResult = await call('PUT', '/api/v1/directories/' + dir + '/policy', manager, { policy }, 1); assert.equal(directoryResult.statusCode, 422, directoryResult.body);
      }
      assert.equal((await row(target.id)).revision, 1); assert.deepEqual((await row(target.id)).policy, {}); assert.equal((await admin.query('SELECT revision FROM directories WHERE id=$1', [dir])).rows[0].revision, 1);
    });
    await t.test('current file deny immediately blocks Web, authentic JWT MCP tool and sessionless internal job reads', async () => {
      const target = await file(await space()); const webUrl = '/api/v1/files/' + target.id + '/versions/' + target.version + '/preview';
      assert.equal((await call('GET', webUrl, reader)).statusCode, 200); await ctx.tx(fresh(reader), db => assertJobVersion(db, fresh(reader), target.version, 'read'));
      const grant = 'permission-mcp-' + randomUUID(), client = 'permission-client-' + randomUUID(), resource = ctx.config.publicUrl + '/mcp';
      await admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes) VALUES($1,$2,$3,$4,$5,$6)', [grant, reader.actor.id, client, tenant, resource, ['files:read']]);
      const jwks = JSON.parse(await readFile(join(dataDir, 'keys', 'oidc-jwks.json'), 'utf8')), jwk = jwks.keys[0], key = await importJWK(jwk, 'ES256'), now = Math.floor(Date.now() / 1000);
      const token = await new SignJWT({ sub: reader.actor.id, client_id: client, grant_id: grant, tenant_id: tenant, scope: 'files:read', iss: ctx.config.publicUrl + '/oidc', aud: resource, iat: now, exp: now + 300, jti: randomUUID() }).setProtectedHeader({ alg: 'ES256', kid: jwk.kid, typ: 'at+jwt' }).sign(key);
      const headers = (session?: string) => ({ authorization: 'Bearer ' + token, accept: 'application/json, text/event-stream', 'content-type': 'application/json', 'mcp-protocol-version': '2025-11-25', ...(session ? { 'mcp-session-id': session } : {}) });
      const rpc = (payload: Record<string, unknown>, session?: string) => app.inject({ method: 'POST', url: '/mcp', headers: headers(session), payload });
      const initialize = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'permission-flow', version: '1' } } }); assert.equal(initialize.statusCode, 200, initialize.body); const session = String(initialize.headers['mcp-session-id']); assert.ok(session); assert.equal((await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' }, session)).statusCode, 202);
      const request = { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'read_document_excerpt', arguments: { file_id: target.id, version_id: target.version, max_chars: 1000 } } };
      const allowed = await rpc(request, session); assert.equal(allowed.statusCode, 200, allowed.body); assert.equal(allowed.json().result.isError, false); assert.ok(allowed.body.includes(marker));
      await patchPolicy(target.id, { ...allowReader, deny_users: [reader.actor.id] });
      const webDenied = await call('GET', webUrl, reader); assert.equal(webDenied.statusCode, 404); assert.ok(!webDenied.body.includes(marker));
      const mcpDenied = await rpc({ ...request, id: 3 }, session); assert.equal(mcpDenied.statusCode, 200, mcpDenied.body); assert.equal(mcpDenied.json().result.isError, true); assert.ok(!mcpDenied.body.includes(marker));
      await deny(() => ctx.tx(fresh(reader), db => assertJobVersion(db, fresh(reader), target.version, 'read')));
      await deny(() => ctx.tx(fresh(reader), db => assertVersion(db, fresh(reader), target.version, 'read')));
    });
  } finally {
    await app.close();
    try {
      await admin.query('UPDATE files SET released_version_id=NULL WHERE tenant_id=$1', [tenant]);
      for (const table of ['idempotency_keys', 'audit_events', 'jobs', 'file_versions', 'files']) await admin.query('DELETE FROM ' + table + ' WHERE tenant_id=$1', [tenant]);
      await admin.query('UPDATE directories SET parent_id=NULL WHERE tenant_id=$1', [tenant]); await admin.query('DELETE FROM directories WHERE tenant_id=$1', [tenant]); await admin.query('DELETE FROM spaces WHERE tenant_id=$1', [tenant]); await admin.query('DELETE FROM groups WHERE tenant_id=$1', [foreignTenant]); await admin.query('DELETE FROM grant_bindings WHERE tenant_id=$1', [tenant]); await admin.query('DELETE FROM sessions WHERE account_id=ANY($1::uuid[])', [actorIds]); await admin.query('DELETE FROM memberships WHERE tenant_id=$1', [tenant]); await admin.query('DELETE FROM accounts WHERE id=ANY($1::uuid[])', [actorIds]); await admin.query('DELETE FROM tenants WHERE id=ANY($1::uuid[])', [[tenant, foreignTenant]]);
    } finally { await admin.end(); await rm(dataDir, { recursive: true, force: true }); }
  }
});
