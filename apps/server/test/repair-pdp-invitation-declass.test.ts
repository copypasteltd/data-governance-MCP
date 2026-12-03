import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import { transaction, audit } from '../src/db.js';
import { ApiError, type Context } from '../src/types.js';
import { assertVersion } from '../src/authz.js';
import { registerContentExtra } from '../src/content-extra.js';
import { assertDeclassifiedKnowledge, declassificationDigest, registerDeclassification } from '../src/declassification.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PG invitations and PDP-F02 keep current hard constraints, not body permits', { skip: !enabled, timeout: 60000 }, async t => {
 const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 }), pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 4 });
 const tenant = randomUUID(), sourceSpace = randomUUID(), targetSpace = randomUUID(), file = randomUUID(), version = randomUUID(), directory = randomUUID();
 const app = Fastify({ logger: false }), actors: Record<string, Actor> = {};
 const ctx = { app, pool, config: { dataDir: '.', publicUrl: 'http://127.0.0.1', sessionKey: randomUUID() }, tx: transaction(pool), audit,
  authenticate: async (req: any) => ({ ...actors[String(req.headers['x-user'] || 'owner')]! }) } as unknown as Context;
 app.setErrorHandler((e: any, _req, reply) => reply.code(e instanceof ApiError ? e.status : e.name === 'ZodError' ? 422 : 500).send({ error: { code: e.code || 'INTERNAL' } }));
 const call = (method: 'GET' | 'POST', url: string, payload?: Record<string, unknown>, who = 'owner', key = randomUUID()) => app.inject({ method, url, payload, headers: { 'x-user': who, 'idempotency-key': key, 'if-match': '1' } });
 const data = (response: any) => { assert.equal(response.statusCode, 200, response.body); return response.json().data; };
 const denied = (fn: () => Promise<unknown>) => assert.rejects(fn, e => e instanceof ApiError);
 try {
  const role = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0]; assert.equal(role.rolsuper, false); assert.equal(role.rolbypassrls, false);
  await seed.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4)', [tenant, 'PDP invitation synthetic', 'pdp-invite-' + tenant, { ai_enabled: true }]);
  for (const [name, roles] of [['owner', ['tenant_admin']], ['reviewer', ['tenant_admin']], ['recipient', ['employee']]] as const) {
   const id = randomUUID(), session = randomUUID();
   await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-not-login']);
   await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), tenant, id, [...roles]]);
   await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour')", [session, randomUUID(), id, tenant]);
   actors[name] = { id, session_id: session, tenant_id: tenant, kind: 'web', roles: [...roles], scopes: [], group_ids: [], platform_admin: false, name, email: id + '@test.invalid' };
  }
  const sourcePolicy = { allow_users: [actors.owner!.id, actors.reviewer!.id], actions: ['read', 'write', 'download'], ai_allowed: true };
  const targetPolicy = { ...sourcePolicy, allow_users: [...sourcePolicy.allow_users, actors.recipient!.id] };
  await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5),($6,$2,$7,$4,$8)', [sourceSpace, tenant, 'Source', actors.owner!.id, sourcePolicy, targetSpace, 'Sanitized target', targetPolicy]);
  await seed.query('INSERT INTO directories(id,tenant_id,space_id,name)VALUES($1,$2,$3,$4)', [directory, tenant, sourceSpace, 'Hard constraints']);
  await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id)VALUES($1,$2,$3,$4,$5,$6)', [file, tenant, sourceSpace, 'Original', actors.owner!.id, directory]);
  await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,processing_state,storage_state,source)VALUES($1,$2,$3,$4,$5,'original.txt',10,$6,'released','passed','complete','local',$7)", [version, tenant, file, sourceSpace, actors.owner!.id, 'b'.repeat(64), { scan_state: 'passed' }]);
  await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, version]);
  await registerContentExtra(ctx); await registerDeclassification(ctx); await app.ready();
  const invitation = randomUUID();
  await seed.query("INSERT INTO access_invitations(id,tenant_id,recipient_id,version_id,fields,reason,expires_at,created_by)VALUES($1,$2,$3,$4,$5,'synthetic',now()+interval '1 hour',$6)", [invitation, tenant, actors.recipient!.id, version, ['size_bytes'], actors.owner!.id]);
  const list = async () => data(await call('GET', '/api/v1/access-invitations', undefined, 'recipient')).items;
  const input = { invitation_id: invitation, actions: ['read_content'], reason: 'controlled Web read', channel: 'web' };
  await t.test('exact metadata discovery and shared invitation application do not grant source read; replay rechecks', async () => {
   assert.deepEqual((await list())[0].metadata, { size_bytes: 10 });
   const actor = { ...actors.recipient! }, key = randomUUID();
   const access = await ctx.contentExtra!.requestAccessFromInvitation(actor, input, key);
   assert.equal(access.channel, 'web'); assert.equal(access.state, 'pending_review');
   assert.equal((await ctx.contentExtra!.requestAccessFromInvitation(actor, input, key)).id, access.id);
   await denied(() => ctx.tx(actor, db => assertVersion(db, actor, version, 'read')));
   await assert.rejects(() => ctx.contentExtra!.requestAccessFromInvitation(actor, { ...input, channel: 'mcp' }, randomUUID()), e => e instanceof Error && e.name === 'ZodError');
   await seed.query('UPDATE files SET policy=$2 WHERE id=$1', [file, { deny_users: [actor.id] }]);
   assert.equal((await list()).length, 0);
   await denied(() => ctx.contentExtra!.requestAccessFromInvitation(actor, input, key));
   await seed.query("UPDATE files SET policy='{}' WHERE id=$1", [file]);
  });
  await t.test('invitation metadata invalidates on directory state/window, file window and recursive locator constraints', async () => {
   const actor = { ...actors.recipient! };
   for (const change of [{ state: 'closed', policy: {} }, { state: 'active', policy: { expires_at: '2000-01-01T00:00:00Z' } }, { state: 'active', policy: { valid_from: '2999-01-01T00:00:00Z' } }]) {
    await seed.query('UPDATE directories SET state=$2,policy=$3 WHERE id=$1', [directory, change.state, change.policy]); assert.equal((await list()).length, 0);
    await denied(() => ctx.contentExtra!.requestAccessFromInvitation(actor, input, randomUUID()));
   }
   await seed.query("UPDATE directories SET state='active',policy='{}' WHERE id=$1", [directory]);
   await seed.query('UPDATE files SET policy=$2 WHERE id=$1', [file, { expires_at: '2000-01-01T00:00:00Z' }]); assert.equal((await list()).length, 0);
   await seed.query("UPDATE files SET policy='{}' WHERE id=$1", [file]);
   await seed.query('UPDATE file_versions SET locator=$2 WHERE id=$1', [version, { stability_mode: 'local', source_constraints: [{ connection_id: randomUUID(), tenant_id: tenant }] }]);
   assert.equal((await list()).length, 0); await denied(() => ctx.contentExtra!.requestAccessFromInvitation(actor, input, randomUUID()));
   await seed.query('UPDATE file_versions SET locator=NULL WHERE id=$1', [version]); assert.equal((await list()).length, 1);
  });
  await t.test('PDP-F02 audience/tag waivers never erase a directory AI deny, or an elapsed policy window', async () => {
   const realNow=Date.now;const future = new Date(realNow() + 10*60_000).toISOString();
   await seed.query('UPDATE directories SET policy=$2 WHERE id=$1', [directory, { ...sourcePolicy, ai_allowed: false, expires_at: future }]);
   const raw = { target_space_id: targetSpace, source_version_ids: [version], title: 'Sanitized artifact', body: 'Only manually approved sanitized wording.', reason: 'Independent governance', source_approvals: [{ source_version_id: version, released_conditions: ['source_audience', 'source_tag_membership'] as ('source_audience'|'source_tag_membership')[] }] };
   const created = data(await call('POST', '/api/v1/declassifications', { ...raw, content_digest: declassificationDigest(raw) }));
   const released = data(await call('POST', '/api/v1/declassifications/' + created.id + '/decisions', { decision: 'release', reason: 'Exact artifact reviewed', snapshot_revision: 1 }, 'reviewer'));
   const actor = { ...actors.recipient! };
   const read = (action: string) => ctx.tx(actor, async db => { const k = (await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2', [tenant, released.published_entry_id])).rows[0]; return assertDeclassifiedKnowledge(db, actor, k, action); });
   assert.equal((await read('read')).body, raw.body);
   await denied(() => read('ai'));
   // Advance only the evaluator clock; preserve the exact approved source snapshot.
   Date.now=()=>Date.parse(future)+20;try{await denied(() => read('read'));}finally{Date.now=realNow;}
  });
 } finally { await app.close(); await pool.end(); await seed.end(); }
});
