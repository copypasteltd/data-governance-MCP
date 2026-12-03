import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import type { Actor } from '@ekg/contracts';
import { transaction } from '../src/db.js';
import { ApiError } from '../src/types.js';
import { assertVersion, buildAccessApprovalSnapshot } from '../src/authz.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PG PDP-F01 and approval: review metadata is never a body permit', { skip: !enabled, timeout: 60000 }, async t => {
  const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
  const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 4 }), tx = transaction(pool);
  const tenant = randomUUID(), space = randomUUID(), directory = randomUUID(), file = randomUUID(), version = randomUUID();
  const actors: Record<string, Actor> = {};
  try {
    const role = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
    assert.equal(role.rolsuper, false); assert.equal(role.rolbypassrls, false);
    await seed.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4)', [tenant, 'PDP repair synthetic', 'repair-pdp-' + tenant, { ai_enabled: true }]);
    for (const [name, roles] of [['owner', ['tenant_admin']], ['reviewer', ['operator']], ['reader', ['employee']]] as const) {
      const id = randomUUID(), session = randomUUID();
      await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-not-login']);
      await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), tenant, id, [...roles]]);
      await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour')", [session, randomUUID(), id, tenant]);
      actors[name] = { id, session_id: session, tenant_id: tenant, kind: 'web', roles: [...roles], group_ids: [], scopes: [], name, email: id + '@test.invalid', platform_admin: false };
    }
    const policy = { allow_users: [actors.owner!.id, actors.reader!.id], review_users: [actors.reviewer!.id], actions: ['read', 'write', 'download'], ai_allowed: true };
    await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant, 'Source', actors.owner!.id, policy]);
    await seed.query('INSERT INTO directories(id,tenant_id,space_id,name)VALUES($1,$2,$3,$4)', [directory, tenant, space, 'Current constraints']);
    await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id)VALUES($1,$2,$3,$4,$5,$6)', [file, tenant, space, 'Synthetic file', actors.owner!.id, directory]);
    await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,processing_state,storage_state,source)VALUES($1,$2,$3,$4,$5,'synthetic.txt',10,$6,'queued_review','passed','complete','local',$7)", [version, tenant, file, space, actors.owner!.id, 'a'.repeat(64), { scan_state: 'passed' }]);
    const check = (action: string, who = 'reviewer') => { const actor = { ...actors[who]! }; return tx(actor, db => assertVersion(db, actor, version, action)); };
    const deny = (fn: () => Promise<unknown>, code?: string) => assert.rejects(fn, e => e instanceof ApiError && (!code || e.code === code));
    await t.test('independent review audience permits safe pending content, not employee or ordinary read', async () => {
      await check('review'); await check('review_content');
      await deny(() => check('review_content', 'reader')); await deny(() => check('read'));
    });
    await t.test('review content rechecks directory deny/closed and file windows', async () => {
      for (const change of [{ state: 'active', policy: { deny_users: [actors.reviewer!.id] } }, { state: 'closed', policy: {} }, { state: 'active', policy: { expires_at: '2000-01-01T00:00:00Z' } }]) {
        await seed.query('UPDATE directories SET state=$2,policy=$3 WHERE id=$1', [directory, change.state, change.policy]); await deny(() => check('review_content'));
      }
      await seed.query("UPDATE directories SET state='active',policy='{}' WHERE id=$1", [directory]);
      for (const filePolicy of [{ expires_at: '2000-01-01T00:00:00Z' }, { valid_from: '2999-01-01T00:00:00Z' }, { expires_at: 'invalid-time' }]) {
        await seed.query('UPDATE files SET policy=$2 WHERE id=$1', [file, filePolicy]); await deny(() => check('review_content'));
      }
      await seed.query("UPDATE files SET policy='{}' WHERE id=$1", [file]);
    });
    await t.test('review metadata can reject unsafe drafts; content requires security, storage and mandatory scan', async () => {
      await seed.query('UPDATE tenants SET settings=$2 WHERE id=$1', [tenant, { mandatory_scan: true }]);
      await seed.query('UPDATE file_versions SET source=$2 WHERE id=$1', [version, { scan_state: 'not_scanned' }]);
      await check('review'); await deny(() => check('review_content'), 'MANDATORY_SCANNER_UNAVAILABLE');
      await seed.query('UPDATE tenants SET settings=$2 WHERE id=$1', [tenant, {}]);
      await seed.query("UPDATE file_versions SET security_state='quarantined' WHERE id=$1", [version]);
      await check('review'); await deny(() => check('review_content'));
      await seed.query("UPDATE file_versions SET security_state='passed',storage_state='unavailable' WHERE id=$1", [version]);
      await deny(() => check('review_content'));
      await seed.query("UPDATE file_versions SET storage_state='local',state='released' WHERE id=$1", [version]);
    });
    await t.test('request_access and discover retain read parent gates without consuming a read-content grant', async () => {
      await seed.query('UPDATE tenants SET settings=$2 WHERE id=$1', [tenant, { require_content_approval: true }]);
      await check('request_access', 'reader'); await check('discover', 'reader');
      await deny(() => check('read', 'reader'), 'ACCESS_APPROVAL_REQUIRED');
      const request = randomUUID(), grant = randomUUID();
      await seed.query("INSERT INTO access_requests(id,tenant_id,actor_id,version_id,actions,channel,reason,state)VALUES($1,$2,$3,$4,$5,'web','synthetic','approved')", [request, tenant, actors.reader!.id, version, ['read_content']]);
      await seed.query("INSERT INTO access_grants(id,tenant_id,request_id,actor_id,version_id,actions,expires_at)VALUES($1,$2,$3,$4,$5,$6,now()+interval '1 hour')", [grant, tenant, request, actors.reader!.id, version, ['read_content']]);
      const until = new Date(Date.now() + 3600000).toISOString();
      const actor = { ...actors.reader! }, structure = await tx(actor, db => buildAccessApprovalSnapshot(db, actor, version));
      await seed.query('UPDATE access_requests SET requested_until=$2,approval_snapshot=$3 WHERE id=$1', [request, until, { ...structure, binding: { tenant_id: tenant, actor_id: actor.id, version_id: version, actions: ['read_content'], channel: 'web', requested_until: until } }]);
      await check('read', 'reader');
      await seed.query("UPDATE access_grants SET revoked_at=now() WHERE id=$1", [grant]);
      await deny(() => check('read', 'reader'), 'ACCESS_APPROVAL_REQUIRED');
      await seed.query('UPDATE access_grants SET revoked_at=NULL WHERE id=$1', [grant]);
      await seed.query('UPDATE files SET revision=revision+1 WHERE id=$1', [file]);
      await deny(() => check('read', 'reader'), 'ACCESS_APPROVAL_REQUIRED');
      await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [space, { ...policy, deny_users: [actors.reader!.id] }]);
      for (const action of ['read', 'request_access', 'discover']) await deny(() => check(action, 'reader'));
    });
  } finally { await pool.end(); await seed.end(); }
});
