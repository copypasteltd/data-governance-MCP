import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomUUID } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';
import Fastify from 'fastify';
import pg from 'pg';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { transaction, audit } from '../src/db.js';
import { assertVersion } from '../src/authz.js';
import { registerContent } from '../src/content.js';
import { registerContentExtra } from '../src/content-extra.js';

function zipContents(bytes: Buffer) {
  const result = new Map<string, Buffer>(); let end = bytes.length - 22;
  while (end >= 0 && bytes.readUInt32LE(end) !== 0x06054b50) end--;
  assert.ok(end >= 0); const count = bytes.readUInt16LE(end + 10); let at = bytes.readUInt32LE(end + 16);
  for (let n = 0; n < count; n++) {
    assert.equal(bytes.readUInt32LE(at), 0x02014b50); const method = bytes.readUInt16LE(at + 10), size = bytes.readUInt32LE(at + 20), nameLen = bytes.readUInt16LE(at + 28), extra = bytes.readUInt16LE(at + 30), comment = bytes.readUInt16LE(at + 32), local = bytes.readUInt32LE(at + 42), name = bytes.toString('utf8', at + 46, at + 46 + nameLen);
    const begin = local + 30 + bytes.readUInt16LE(local + 26) + bytes.readUInt16LE(local + 28), stored = bytes.subarray(begin, begin + size); result.set(name, method === 8 ? inflateRawSync(stored) : stored); at += 46 + nameLen + extra + comment;
  }
  return result;
}
const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PostgreSQL extras: recipient discovery, bounded batches, organization candidates and directory scopes', { skip: !enabled, timeout: 60000 }, async t => {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL }), pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 6 });
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-extra-')), app = Fastify({ logger: false }), tenant = randomUUID(), otherTenant = randomUUID(), sourceSpace = randomUUID(), targetSpace = randomUUID(); const actors: Record<string, Actor> = {};
  const realTx = transaction(pool), transactions = new Set<Promise<unknown>>();
  const tx: Context['tx'] = (actor, fn) => { const value = realTx(actor, fn); transactions.add(value); value.finally(() => transactions.delete(value)).catch(() => {}); return value; };
  app.setErrorHandler((error: any, request, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: request.id, error: { code: error.code || 'INTERNAL', message: error.message } }));
  try {
    await admin.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4),($5,$2,$6,$4)', [tenant, 'Extras synthetic tenant', 'extra-' + tenant, JSON.stringify({ ai_enabled: true }), otherTenant, 'extra-' + otherTenant]);
    for (const [name, roles, tid] of [['manager', ['tenant_admin', 'operator'], tenant], ['reader', ['employee'], tenant], ['recipient', ['employee'], tenant], ['stranger', ['employee'], tenant], ['foreign', ['tenant_admin'], otherTenant]] as const) {
      const account = randomUUID(), session = randomUUID(); await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [account, account + '@test.invalid', name, 'synthetic-unusable']);
      await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), tid, account, [...roles]]); await admin.query('INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval \'1 hour\')', [session, randomUUID(), account, tid, 'synthetic']);
      actors[name] = { id: account, name, email: account + '@test.invalid', roles: [...roles], tenant_id: tid, session_id: session, kind: 'web', group_ids: [], scopes: [], platform_admin: false };
    }
    const narrow = { allow_users: [actors.manager!.id, actors.reader!.id], actions: ['read', 'write', 'download'], ai_allowed: true }, broad = { ...narrow, allow_users: [...narrow.allow_users, actors.recipient!.id] };
    await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$3,$4,$5,$6),($2,$3,$7,$5,$8)', [sourceSpace, targetSpace, tenant, 'Narrow source', actors.manager!.id, JSON.stringify(narrow), 'Broad target', JSON.stringify(broad)]);
    const ctx: Context = { app, pool, config: { dataDir: dir, publicUrl: 'http://127.0.0.1', sessionKey: randomUUID() } as any, tx, audit, authenticate: async req => { const actor = actors[String(req.headers['x-user'] || 'manager')]; if (!actor) throw new ApiError(401, 'LOGIN_REQUIRED', 'synthetic identity required'); return { ...actor }; } };
    await registerContent(ctx); await registerContentExtra(ctx); await app.ready();
    async function call(method: string, url: string, payload?: any, user = 'manager', headers: Record<string, string> = {}) {
      const response = await app.inject({ method: method as any, url, payload, headers: { 'x-user': user, ...(method !== 'GET' ? { 'idempotency-key': randomUUID() } : {}), ...headers } });
      return { response, status: response.statusCode, body: response.headers['content-type']?.includes('json') ? response.json() : null };
    }
    const ok = (value: Awaited<ReturnType<typeof call>>) => { assert.equal(value.status, 200, JSON.stringify(value.body)); return value.body.data; };
    async function seed(text: string, name: string) {
      const file = randomUUID(), version = randomUUID(), bytes = Buffer.from(text), sha256 = createHash('sha256').update(bytes).digest('hex'), target = path.join(dir, version + '.blob'); await fs.writeFile(target, bytes);
      await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [file, tenant, sourceSpace, name, actors.manager!.id]);
      await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,local_path,state,security_state,processing_state,storage_state)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,\'released\',\'passed\',\'complete\',\'local\')', [version, tenant, file, sourceSpace, actors.manager!.id, name, 'text/plain', bytes.length, sha256, target]);
      await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, version]); return { file, version, bytes, sha256, local_path: target };
    }
    const first = await seed('first authoritative synthetic bytes', 'first.txt'), second = await seed('second exact synthetic bytes', 'second.txt'), unsafeName = await seed('filename is metadata only', '../../client-untrusted.txt');
    await t.test('invitations reveal only approved fields to exact recipient, never content or arbitrary internal fields', async () => {
      assert.notEqual((await call('GET', '/api/v1/files/' + first.file, undefined, 'recipient')).status, 200);
      const invite = ok(await call('POST', '/api/v1/access-invitations', { recipient_id: actors.recipient!.id, version_id: first.version, fields: ['size_bytes'], reason: 'limited discovery', expires_at: new Date(Date.now() + 3600000).toISOString() }));
      const listing = ok(await call('GET', '/api/v1/access-invitations', undefined, 'recipient')); assert.equal(listing.items.length, 1); assert.deepEqual(listing.items[0].metadata, { size_bytes: first.bytes.length }); assert.ok(!JSON.stringify(listing).includes('client-untrusted')); assert.ok(!JSON.stringify(listing).includes('local_path')); assert.ok(!JSON.stringify(listing).includes('authoritative'));
      assert.equal(ok(await call('GET', '/api/v1/access-invitations', undefined, 'stranger')).items.length, 0); assert.equal(ok(await call('GET', '/api/v1/access-invitations', undefined, 'foreign')).items.length, 0);
      const requestBody = { invitation_id: invite.id, actions: ['download_original'], reason: 'read exact original' }, key = randomUUID();
      const access = ok(await call('POST', '/api/v1/access-requests/from-invitation', requestBody, 'recipient', { 'idempotency-key': key })); assert.equal(access.version_id, first.version); assert.equal(access.state, 'pending_review');
      assert.equal(ok(await call('POST', '/api/v1/access-requests/from-invitation', requestBody, 'recipient', { 'idempotency-key': key })).id, access.id);
      assert.equal((await call('POST', '/api/v1/access-requests/from-invitation', requestBody, 'stranger')).status, 404); assert.equal((await call('POST', '/api/v1/access-requests/from-invitation', requestBody, 'foreign')).status, 404);
      const blockedApproval=await call('POST','/api/v1/access-requests/'+access.id+'/decisions',{decision:'approve',reason:'cannot override parent audience',snapshot_revision:1});assert.equal(blockedApproval.status,404,'recipient metadata invitation must not grant parent content authority');
      const grants=await admin.query('SELECT id FROM access_grants WHERE tenant_id=$1 AND request_id=$2',[tenant,access.id]);assert.equal(grants.rowCount,0,'rejected out-of-audience approval must create no grant');
      assert.notEqual((await call('POST', '/api/v1/downloads', { version_id: first.version }, 'recipient')).status, 200, 'grant must not cross parent audience');
      ok(await call('DELETE', '/api/v1/access-invitations/' + invite.id));
      assert.equal((await call('POST', '/api/v1/access-requests/from-invitation', requestBody, 'recipient', { 'idempotency-key': key })).status, 404, 'replay rechecks current invite');
      assert.equal(ok(await call('GET', '/api/v1/access-invitations', undefined, 'recipient')).items.length, 0);
      const invalid = await call('POST', '/api/v1/access-invitations', { recipient_id: actors.recipient!.id, version_id: first.version, fields: ['local_path'], reason: 'invalid', expires_at: new Date(Date.now() + 3600000).toISOString() }); assert.equal(invalid.status, 422);
    });
    await t.test('directory metadata is scoped, revisioned and cycle-free, not an implied file ACL', async () => {
      const parent = ok(await call('POST', '/api/v1/directories', { space_id: sourceSpace, name: 'Parent' })), child = ok(await call('POST', '/api/v1/directories', { space_id: sourceSpace, name: 'Child', parent_id: parent.id }));
      assert.equal((await call('PATCH', '/api/v1/directories/' + parent.id, { parent_id: child.id }, 'manager', { 'if-match': '1' })).status, 409);
      assert.equal((await call('POST', '/api/v1/directories', { space_id: targetSpace, name: 'Cross-space', parent_id: parent.id })).status, 422);
      assert.equal((await call('PATCH', '/api/v1/directories/' + child.id, { name: 'Changed' }, 'manager', { 'if-match': '9' })).status, 412);
      const changed = ok(await call('PATCH', '/api/v1/directories/' + child.id, { name: 'Changed' }, 'manager', { 'if-match': '1' })); assert.equal(changed.revision, 2);
      const list = ok(await call('GET', '/api/v1/directories?space_id=' + sourceSpace)); assert.equal(list.permissions_scope, 'space_only'); assert.equal(list.items.length, 2);
      assert.equal((await call('GET', '/api/v1/directories?space_id=' + sourceSpace, undefined, 'foreign')).status, 404);
      assert.equal((await call('GET', '/api/v1/directories?space_id=' + sourceSpace + '&limit=51')).status, 422);
    });
    let batchId: string;
    await t.test('batch ZIP is bounded and immutable, contains exact UUID manifest and no paths/credentials', async () => {
      const key = randomUUID(), input = { version_ids: [first.version, second.version, unsafeName.version] };
      const batch = ok(await call('POST', '/api/v1/downloads/batches', input, 'reader', { 'idempotency-key': key })); batchId = batch.id; assert.equal(batch.state, 'ready'); assert.ok(batch.size_bytes > 0);
      const same = ok(await call('POST', '/api/v1/downloads/batches', input, 'reader', { 'idempotency-key': key })); assert.equal(same.id, batch.id);
      const output = await call('GET', batch.uri, undefined, 'reader'); assert.equal(output.status, 200); const members = zipContents(output.response.rawPayload), manifest = JSON.parse(members.get('manifest.json')!.toString('utf8'));
      assert.equal(manifest.items.length, 3); assert.equal(manifest.items[0].version_id, first.version); assert.equal(manifest.items[0].sha256, first.sha256); assert.equal(members.get(first.version + '.bin')!.toString(), first.bytes.toString()); assert.ok(!JSON.stringify(manifest).includes('local_path')); assert.ok(!JSON.stringify(manifest).includes('client-untrusted'));
      await new Promise<void>(resolve => setImmediate(resolve)); await Promise.all([...transactions]);
      const range = await call('GET', batch.uri, undefined, 'reader', { range: 'bytes=0-15' }); assert.equal(range.status, 206); assert.deepEqual(range.response.rawPayload, output.response.rawPayload.subarray(0, 16));
      assert.equal((await call('GET', '/api/v1/downloads/batches/' + batch.id, undefined, 'manager')).status, 404);
      assert.equal((await call('POST', '/api/v1/downloads/batches', { version_ids: [first.version, first.version] }, 'reader')).status, 422);
      assert.equal((await call('POST', '/api/v1/downloads/batches', { version_ids: [first.version] }, 'recipient')).status, 404);
      await new Promise<void>(resolve => setImmediate(resolve)); await Promise.all([...transactions]);
      const events = (await admin.query('SELECT action,detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2', [tenant, batch.id])).rows; assert.ok(events.some(row => row.action === 'download.batch.start')); assert.ok(events.some(row => row.action === 'download.batch.end' && row.detail.state === 'server_complete'));
    });
    await t.test('ready batch becomes unusable immediately when a single constituent source is revoked or expired', async () => {
      await admin.query('UPDATE file_versions SET state=\'revoked\' WHERE id=$1', [second.version]); assert.notEqual((await call('GET', '/api/v1/downloads/batches/' + batchId! + '/content', undefined, 'reader')).status, 200); await admin.query('UPDATE file_versions SET state=\'released\' WHERE id=$1', [second.version]);
      await admin.query('UPDATE download_batches SET expires_at=now()-interval \'1 second\' WHERE id=$1', [batchId!]); assert.equal((await call('GET', '/api/v1/downloads/batches/' + batchId!, undefined, 'reader')).status, 404);
    });
    async function plan(source: typeof first, action: 'move' | 'copy') { return ok(await call('POST', '/api/v1/files/' + source.file + '/organization-plans', { action, target_space_id: targetSpace, reason: 'explicit bounded organization' })); }
    async function commit(planned: any) { return call('POST', '/api/v1/organization-plans/' + planned.id + '/commit', { snapshot_digest: planned.snapshot_digest }, 'manager', { 'if-match': String(planned.source_revision) }); }
    const copy = await plan(first, 'copy'); let copyResult: any;
    await t.test('organization preview binds audience and commit rejects policy changes, foreign owner and edited digest', async () => {
      assert.deepEqual(copy.before.policy.allow_users.sort(), narrow.allow_users.sort()); assert.ok(copy.after.policy.allow_users.includes(actors.recipient!.id)); assert.equal(copy.source_constraints_retained, true);
      assert.equal((await call('POST', '/api/v1/organization-plans/' + copy.id + '/commit', { snapshot_digest: 'f'.repeat(64) }, 'manager', { 'if-match': String(copy.source_revision) })).status, 412);
      assert.equal((await call('GET', '/api/v1/organization-plans/' + copy.id, undefined, 'reader')).status, 404);
      const stale = await plan(second, 'copy'); await admin.query('UPDATE spaces SET revision=revision+1 WHERE id=$1', [targetSpace]); assert.equal((await commit(stale)).status, 412);
    });
    const freshCopy = await plan(first, 'copy'); copyResult = ok(await commit(freshCopy));
    await t.test('copy creates a new pending candidate with exact lineage, never releases bytes into broader target', async () => {
      assert.equal(copyResult.state, 'pending_review'); assert.equal(copyResult.moved, false); assert.ok(copyResult.candidate_id !== first.version);
      const candidate = (await admin.query('SELECT * FROM file_versions WHERE id=$1', [copyResult.candidate_id])).rows[0]; assert.equal(candidate.state, 'queued_review'); assert.equal(candidate.sha256, first.sha256); assert.deepEqual(candidate.source.source_version_ids, [first.version]); assert.equal(candidate.space_id, targetSpace);
      const pointer = (await admin.query('SELECT released_version_id FROM files WHERE id=$1', [copyResult.target_file_id])).rows[0].released_version_id; assert.equal(pointer, null);
      assert.equal((await call('GET', '/api/v1/files/' + first.file)).status, 200); await assert.rejects(ctx.tx(actors.recipient!, db => assertVersion(db, actors.recipient!, candidate.id, 'read')));
      assert.equal((await call('POST', '/api/v1/organization-plans/' + freshCopy.id + '/finalize', { snapshot_digest: freshCopy.snapshot_digest }, 'manager', { 'if-match': String(freshCopy.source_revision) })).status, 409);
    });
    async function release(candidateId: string) {
      const job = (await admin.query('UPDATE jobs SET state=\'running\',lease_token=lease_token+1,leased_until=now()+interval \'90 seconds\' WHERE tenant_id=$1 AND kind=\'content.parse\' AND payload->>\'version_id\'=$2 RETURNING *', [tenant, candidateId])).rows[0]; await ctx.content.runJob(job);
      const queue = ok(await call('GET', '/api/v1/review-queue')); const version = queue.items.find((row: any) => row.id === candidateId); assert.ok(version); ok(await call('POST', '/api/v1/reviews/' + candidateId + '/decisions', { decision: 'release', reason: 'exact organization review', snapshot_revision: version.snapshot_revision }));
    }
    await release(copyResult.candidate_id);
    await t.test('released copy still enforces original current audience despite a broader target', async () => {
      await ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, copyResult.candidate_id, 'read')); await assert.rejects(ctx.tx(actors.recipient!, db => assertVersion(db, actors.recipient!, copyResult.candidate_id, 'read')));
      assert.equal((await admin.query('SELECT state FROM files WHERE id=$1', [first.file])).rows[0].state, 'active');
    });
    const move = await plan(second, 'move'), moved = ok(await commit(move));
    assert.notEqual((await call('POST', '/api/v1/organization-plans/' + move.id + '/finalize', { snapshot_digest: move.snapshot_digest }, 'manager', { 'if-match': String(move.source_revision) })).status, 200);
    await release(moved.candidate_id);
    await t.test('move finalize hides the original only after target release and retains internal source authorization', async () => {
      const final = ok(await call('POST', '/api/v1/organization-plans/' + move.id + '/finalize', { snapshot_digest: move.snapshot_digest }, 'manager', { 'if-match': String(move.source_revision) })); assert.equal(final.moved, true); assert.equal(final.state, 'finalized');
      assert.equal((await call('GET', '/api/v1/files/' + second.file)).status, 404);
      await ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, moved.candidate_id, 'read')); await assert.rejects(ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, second.version, 'read')));
      assert.equal((await fs.readFile(second.local_path)).toString(), second.bytes.toString());
      await admin.query('UPDATE spaces SET policy=policy||jsonb_build_object(\'deny_users\',jsonb_build_array($2::text)) WHERE id=$1', [sourceSpace, actors.reader!.id]);
      await assert.rejects(ctx.tx(actors.reader!, db => assertVersion(db, actors.reader!, moved.candidate_id, 'read')), 'relocation must not release original source deny');
    });
  } finally { await Promise.allSettled([...transactions]); await app.close(); await pool.end(); await admin.end(); await fs.rm(dir, { recursive: true, force: true }); }
});
