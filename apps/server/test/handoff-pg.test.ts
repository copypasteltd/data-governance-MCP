import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { audit, transaction } from '../src/db.js';
import { registerHandoff } from '../src/handoff.js';
import { registerContent } from '../src/content.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PG: disabled source handoff revalidates scope, preserves provenance and fences old tasks', { skip: !enabled, timeout: 60000 }, async t => {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL });
  const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 6 });
  const app = Fastify({ logger: false }), tenant = randomUUID(), foreignTenant = randomUUID();
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-handoff-'));
  const actors: Record<string, Actor> = {};
  app.setErrorHandler((error: any, request, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ error: { code: error.code || 'INTERNAL_ERROR', message: error.message }, request_id: request.id }));
  const ctx: Context = { app, pool, config: { dataDir: directory, publicUrl: 'http://127.0.0.1', sessionKey: randomUUID() } as any, tx: transaction(pool), audit,
    authenticate: async request => { const actor = actors[String(request.headers['x-test-user'] || 'admin')]; if (!actor) throw new ApiError(401, 'LOGIN_REQUIRED', 'Synthetic identity required'); return { ...actor, roles: [...actor.roles], group_ids: [] }; } };
  const call = async (method: string, url: string, payload?: any, user = 'admin') => app.inject({ method: method as any, url, payload, headers: { 'x-test-user': user, 'idempotency-key': randomUUID() } });
  const data = (response: Awaited<ReturnType<typeof call>>) => { assert.equal(response.statusCode, 200, response.body); return response.json().data; };
  try {
    await admin.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3),($4,$5,$6)', [tenant, 'Handoff synthetic', 'handoff-' + tenant, foreignTenant, 'Foreign handoff', 'handoff-' + foreignTenant]);
    for (const [name, role, currentTenant] of [['admin', 'tenant_admin', tenant], ['source', 'employee', tenant], ['recipient', 'employee', tenant], ['denied', 'employee', tenant], ['foreign', 'tenant_admin', foreignTenant]] as const) {
      const id = randomUUID(), session = randomUUID();
      await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-no-login']);
      await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles,state)VALUES($1,$2,$3,$4,$5)', [randomUUID(), currentTenant, id, [role], name === 'source' ? 'disabled' : 'active']);
      await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour')", [session, randomUUID(), id, currentTenant]);
      actors[name] = { id, session_id: session, tenant_id: currentTenant, roles: [role], group_ids: [], email: id + '@test.invalid', name, platform_admin: false, kind: 'web', scopes: [] };
    }
    const source = actors.source!, recipient = actors.recipient!, owner = actors.admin!;
    const space = randomUUID();
    await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant, 'Synthetic project', owner.id, { allow_users: [source.id, recipient.id], actions: ['read', 'write', 'download'] }]);
    const bytes = Buffer.from('handoff parse verified immutable text'), digest = createHash('sha256').update(bytes).digest('hex');
    const localPath = path.join(directory, 'handoff.txt'); await fs.writeFile(localPath, bytes);
    const file = randomUUID(), version = randomUUID(), task = randomUUID(), plan = randomUUID(), upload = randomUUID(), knowledge = randomUUID();
    await admin.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'handoff.txt',$4)", [file, tenant, space, source.id]);
    await admin.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,local_path,state)VALUES($1,$2,$3,$4,$5,'handoff.txt',$6,$7,$8,'queued_review')", [version, tenant, file, space, source.id, bytes.length, digest, localPath]);
    await admin.query("INSERT INTO jobs(id,tenant_id,kind,payload,created_by,state,lease_token,leased_until)VALUES($1,$2,'content.parse',$3,$4,'running',5,now()+interval '90 seconds')", [task, tenant, { version_id: version }, source.id]);
    await admin.query("INSERT INTO ingest_plans(id,tenant_id,actor_id,space_id,payload_digest,items,state,expires_at)VALUES($1,$2,$3,$4,'synthetic',$5,'uploading',now()+interval '1 hour')", [plan, tenant, source.id, space, JSON.stringify([{ client_item_id: 'new', file_name: 'new.txt', size_bytes: bytes.length, sha256: digest, tag_ids: [] }])]);
    await admin.query("INSERT INTO uploads(id,tenant_id,plan_id,item_id,actor_id,part_size,part_count,total_size,sha256,expires_at)VALUES($1,$2,$3,'new',$4,4194304,1,$5,$6,now()+interval '1 hour')", [upload, tenant, plan, source.id, bytes.length, digest]);
    await admin.query("INSERT INTO knowledge_entries(id,tenant_id,space_id,title,body,owner_id)VALUES($1,$2,$3,'Synthetic note','Not disclosed',$4)", [knowledge, tenant, space, source.id]);
    await registerHandoff(ctx); await registerContent(ctx); await app.ready();

    let handoff = '';
    await t.test('creation requires Web administrator and disabled source, does not eagerly mutate responsibility', async () => {
      const bad = await call('POST', '/api/v1/handoffs', { from_account_id: source.id, to_account_id: recipient.id, reason: 'authorized project handoff' }, 'recipient'); assert.equal(bad.statusCode, 403);
      const notDisabled = await call('POST', '/api/v1/handoffs', { from_account_id: recipient.id, to_account_id: source.id, reason: 'must disable first' }); assert.equal(notDisabled.statusCode, 409);
      const created = data(await call('POST', '/api/v1/handoffs', { from_account_id: source.id, to_account_id: recipient.id, reason: 'authorized project handoff' }));
      handoff = created.id; assert.equal(created.state, 'pending'); assert.equal(created.counts.blocked, 0); assert.equal(created.counts.eligible,5);assert.ok(created.items.some((item:any)=>item.kind==='credential_revocation'&&item.id===source.id),'handoff must explicitly enumerate credential revocation, never transfer identity');
      assert.equal((await admin.query('SELECT owner_id FROM files WHERE id=$1', [file])).rows[0].owner_id, source.id);
      assert.equal((await call('GET', '/api/v1/handoffs/' + handoff, undefined, 'foreign')).statusCode, 404);
      assert.equal((await call('POST', '/api/v1/handoffs/' + handoff + '/accept', { confirm: true })).statusCode, 403);
    });
    await t.test('recipient accepts only current authorized resources, old lease is fenced and historical actors stay unchanged', async () => {
      const accepted = data(await call('POST', '/api/v1/handoffs/' + handoff + '/accept', { confirm: true }, 'recipient'));
      assert.equal(accepted.state, 'completed'); assert.equal(accepted.counts.transferred,5);assert.ok(accepted.transferred.some((item:any)=>item.kind==='credential_revocation'));assert.ok((await admin.query('SELECT revoked_at FROM sessions WHERE id=$1',[source.session_id])).rows[0].revoked_at,'old source session is revoked, not assigned to recipient');
      assert.equal((await admin.query('SELECT owner_id FROM files WHERE id=$1', [file])).rows[0].owner_id, recipient.id);
      assert.equal((await admin.query('SELECT owner_id FROM knowledge_entries WHERE id=$1', [knowledge])).rows[0].owner_id, recipient.id);
      assert.equal((await admin.query('SELECT actor_id FROM ingest_plans WHERE id=$1', [plan])).rows[0].actor_id, recipient.id);
      assert.equal((await admin.query('SELECT actor_id FROM uploads WHERE id=$1', [upload])).rows[0].actor_id, recipient.id);
      const row = (await admin.query('SELECT * FROM jobs WHERE id=$1', [task])).rows[0];
      assert.equal(row.created_by, source.id); assert.equal(row.run_as_account_id, recipient.id); assert.equal(row.state, 'queued'); assert.equal(Number(row.lease_token), 6); assert.equal(row.leased_until, null);
      assert.equal((await admin.query('SELECT uploaded_by FROM file_versions WHERE id=$1', [version])).rows[0].uploaded_by, source.id);
      const stale = await ctx.tx(recipient, db => db.query("UPDATE jobs SET state='succeeded' WHERE tenant_id=$1 AND id=$2 AND lease_token=5 AND state='running' RETURNING id", [tenant, task])); assert.equal(stale.rowCount, 0);
      const audits = (await admin.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='handoff.accepted'", [tenant, handoff])).rows;
      assert.equal(audits.length, 1); assert.equal(audits[0].detail.historical_creators_preserved, true);
    });
    await t.test('worker runs a genuinely parsable handed-off task as mapped recipient without fabricating an old session', async () => {
      // Claim exactly this randomized-tenant task, then call the same memory dispatch mapping as runOne.
      const row = (await admin.query("UPDATE jobs SET state='running',lease_token=lease_token+1,leased_until=now()+interval '90 seconds' WHERE id=$1 RETURNING *", [task])).rows[0];
      await ctx.content.runJob({ ...row, original_created_by: row.created_by, created_by: row.run_as_account_id || row.created_by });
      const parsed = (await admin.query('SELECT security_state,processing_state,text_content FROM file_versions WHERE id=$1', [version])).rows[0];
      assert.equal(parsed.security_state, 'passed'); assert.equal(parsed.processing_state, 'complete'); assert.match(parsed.text_content, /handoff parse verified/);
    });
    await t.test('accept checks current scope again and bearer cannot confirm a Web handoff', async () => {
      const extra = randomUUID();
      await admin.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'current-scope.txt',$4)", [extra, tenant, space, source.id]);
      const pending = data(await call('POST', '/api/v1/handoffs', { from_account_id: source.id, to_account_id: recipient.id, reason: 'scope may change before confirmation' }));
      assert.ok(pending.counts.eligible);
      await admin.query('UPDATE spaces SET policy=$2 WHERE id=$1', [space, { allow_users: [source.id], actions: ['read', 'write'] }]);
      const refused = data(await call('POST', '/api/v1/handoffs/' + pending.id + '/accept', { confirm: true }, 'recipient'));
      assert.equal(refused.state, 'needs_attention'); assert.equal(refused.counts.transferred, 0);
      assert.equal((await admin.query('SELECT owner_id FROM files WHERE id=$1', [extra])).rows[0].owner_id, source.id);
      actors.bearer = { ...recipient, kind: 'bearer' };
      assert.equal((await call('POST', '/api/v1/handoffs/' + pending.id + '/accept', { confirm: true }, 'bearer')).statusCode, 403);
      await admin.query('UPDATE spaces SET policy=$2 WHERE id=$1', [space, { allow_users: [source.id, recipient.id], actions: ['read', 'write', 'download'] }]);
      const resumed = data(await call('POST', '/api/v1/handoffs/' + pending.id + '/accept', { confirm: true, confirm_on_behalf: true }));
      assert.equal(resumed.state, 'completed'); assert.equal(resumed.counts.transferred, 1);
    });
    await t.test('ungranted recipient and unselected personal assets remain blocked without policy escalation', async () => {
      const deniedFile = randomUUID(), personal = randomUUID(), personalFile = randomUUID();
      await admin.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'denied.txt',$4)", [deniedFile, tenant, space, source.id]);
      await admin.query("INSERT INTO spaces(id,tenant_id,name,kind,owner_id,policy)VALUES($1,$2,'Personal work','personal',$3,$4)", [personal, tenant, source.id, { allow_users: [source.id], actions: ['read', 'write'] }]);
      await admin.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'personal.txt',$4)", [personalFile, tenant, personal, source.id]);
      const created = data(await call('POST', '/api/v1/handoffs', { from_account_id: source.id, to_account_id: actors.denied!.id, reason: 'do not grant new rights' }));
      assert.equal(created.counts.eligible, 0); assert.ok(created.counts.blocked >= 3);
      const preview = data(await call('GET', '/api/v1/handoffs/' + created.id, undefined, 'denied')); assert.ok(preview.items.every((i: any) => i.id === null));
      const accepted = data(await call('POST', '/api/v1/handoffs/' + created.id + '/accept', { confirm: true }, 'denied')); assert.equal(accepted.state, 'needs_attention'); assert.equal(accepted.counts.transferred, 0);
      assert.equal((await admin.query('SELECT owner_id FROM files WHERE id=$1', [deniedFile])).rows[0].owner_id, source.id);
      assert.equal((await admin.query('SELECT owner_id FROM spaces WHERE id=$1', [personal])).rows[0].owner_id, source.id);
      assert.deepEqual((await admin.query('SELECT policy FROM spaces WHERE id=$1', [personal])).rows[0].policy.allow_users, [source.id]);
      const granted = data(await call('POST', '/api/v1/handoffs', { from_account_id: source.id, to_account_id: recipient.id, reason: 'partial ordinary work only' }));
      const partial = data(await call('POST', '/api/v1/handoffs/' + granted.id + '/accept', { confirm: true }, 'recipient')); assert.equal(partial.state, 'partial'); assert.ok(partial.blocked.length); assert.equal((await admin.query('SELECT owner_id FROM files WHERE id=$1', [personalFile])).rows[0].owner_id, source.id);
    });
  } finally { await app.close(); await pool.end(); await admin.end(); await fs.rm(directory, { recursive: true, force: true }); }
});
