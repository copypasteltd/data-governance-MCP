import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { audit, transaction } from '../src/db.js';
import { registerMaintenance, runMaintenance, sweepTenant } from '../src/maintenance.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
async function fixture(fn: (f: any) => Promise<void>) {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL }), pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 6 });
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-maintenance-')), app = Fastify({ logger: false });
  const tenant = randomUUID(), account = randomUUID(), session = randomUUID(), space = randomUUID();
  const actor: Actor = { id: account, name: 'maintenance test', email: account + '@test.invalid', tenant_id: tenant, roles: ['tenant_admin'], group_ids: [], session_id: session, kind: 'web', scopes: [], platform_admin: false };
  const ctx: Context = { app, pool, config: { dataDir: directory, publicUrl: 'http://127.0.0.1' } as any, tx: transaction(pool), audit, authenticate: async () => ({ ...actor }) };
  app.setErrorHandler((error: any, request, reply) => reply.code(error instanceof ApiError ? error.status : 500).send({ request_id: request.id, error: { code: error.code, message: error.message } }));
  try {
    await admin.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)', [tenant, 'Synthetic maintenance', 'maintenance-' + tenant]);
    await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [account, actor.email, 'Synthetic maintenance admin', 'synthetic-no-login']);
    await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), tenant, account, ['tenant_admin']]);
    await admin.query('INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval \'1 hour\')', [session, randomUUID(), account, tenant, 'synthetic-csrf']);
    await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant, 'Synthetic space', account, JSON.stringify({ allow_users: [account], actions: ['read', 'write', 'download'] })]);
    const exportDir = path.join(directory, 'exports', tenant); await fs.mkdir(exportDir, { recursive: true });
    async function batch(expired = true) {
      const id = randomUUID(), version = randomUUID(), zip = path.join(exportDir, id + '.zip'), partial = path.join(exportDir, id + '.part'), source = path.join(exportDir, id + '.' + version + '.source');
      await fs.writeFile(zip, 'owned ZIP bytes'); await fs.writeFile(partial, 'partial'); await fs.writeFile(source, 'source');
      await admin.query('INSERT INTO download_batches(id,tenant_id,actor_id,version_ids,state,local_path,sha256,size_bytes,expires_at)VALUES($1,$2,$3,$4,\'ready\',$5,$6,$7,now()+($8||\' seconds\')::interval)', [id, tenant, account, [version], zip, 'a'.repeat(64), 15, expired ? -60 : 3600]);
      for (const reference of ['batch-output:' + id, 'batch-sources:' + id]) await admin.query('INSERT INTO storage_disk_reservations(id,tenant_id,reference_id,kind,bytes_reserved,bytes_actual,state)VALUES($1,$2,$3,\'temporary\',100,50,\'retained\')', [randomUUID(), tenant, reference]);
      return { id, version, zip, partial, source };
    }
    async function plan(state = 'staged', expired = true, committed = false) {
      const id = randomUUID(), file = randomUUID(), version = randomUUID(), upload = randomUUID(), target = path.join(directory, version + '.blob'); await fs.writeFile(target, 'retained candidate bytes');
      await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [file, tenant, space, 'candidate.txt', account]);
      await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,local_path,state,security_state,processing_state)VALUES($1,$2,$3,$4,$5,$6,24,$7,$8,$9,\'passed\',\'complete\')', [version, tenant, file, space, account, 'candidate.txt', 'b'.repeat(64), target, state]);
      await admin.query('INSERT INTO ingest_plans(id,tenant_id,actor_id,space_id,payload_digest,items,state,expires_at,lease_expires_at)VALUES($1,$2,$3,$4,$5,$6,$7,now()-interval \'2 hours\',now()+($8||\' seconds\')::interval)', [id, tenant, account, space, 'c'.repeat(64), JSON.stringify([{ client_item_id: 'one', size_bytes: 24 }]), committed ? 'committed' : 'uploading', expired ? -10 : 3600]);
      await admin.query('INSERT INTO uploads(id,tenant_id,plan_id,item_id,actor_id,part_size,part_count,total_size,sha256,candidate_id,local_path,expires_at)VALUES($1,$2,$3,\'one\',$4,262144,1,24,$5,$6,$7,now()+($8||\' seconds\')::interval)', [upload, tenant, id, account, 'b'.repeat(64), version, target, expired ? -10 : 3600]);
      return { id, file, version, upload, target };
    }
    await fn({ admin, pool, app, ctx, actor, tenant, account, session, space, directory, exportDir, batch, plan });
  } finally { await app.close(); await pool.end(); await admin.end(); await fs.rm(directory, { recursive: true, force: true }); }
}

test('maintenance disabled skips byte/metadata processing; only real Web tenant admin may invoke the endpoint', { skip: !enabled }, () => fixture(async f => {
  const old = await f.batch(); await f.admin.query('UPDATE tenants SET settings=\'{"maintenance_enabled":false}\'::jsonb WHERE id=$1', [f.tenant]);
  const result = await sweepTenant(f.ctx, f.actor); assert.equal(result.state, 'disabled'); assert.equal(result.considered, 0); assert.equal((await fs.readFile(old.zip)).toString(), 'owned ZIP bytes');
  await registerMaintenance(f.ctx); const response = await f.app.inject({ method: 'POST', url: '/api/v1/maintenance/sweep', payload: { force: true } }); assert.equal(response.statusCode, 422);
  f.ctx.authenticate = async () => ({ ...f.actor, kind: 'bearer' }); const bearer = await f.app.inject({ method: 'POST', url: '/api/v1/maintenance/sweep', payload: {} }); assert.equal(bearer.statusCode, 403);
  f.ctx.authenticate = async () => ({ ...f.actor, roles: ['employee'] }); await f.admin.query('UPDATE memberships SET roles=\'{employee}\' WHERE tenant_id=$1 AND account_id=$2', [f.tenant, f.account]); const employee = await f.app.inject({ method: 'POST', url: '/api/v1/maintenance/sweep', payload: {} }); assert.equal(employee.statusCode, 403);
}));
test('expired DB-owned batches unlink only exact manifest files before releasing both exact reservations', { skip: !enabled }, () => fixture(async f => {
  const expired = await f.batch(), current = await f.batch(false), unrelated = path.join(f.exportDir, 'unrelated.bin'); await fs.writeFile(unrelated, 'not in manifest');
  const result = await sweepTenant(f.ctx, f.actor); assert.equal(result.batches_cleaned, 1); assert.ok(result.considered <= 25);
  for (const file of [expired.zip, expired.partial, expired.source]) await assert.rejects(fs.stat(file), (error: any) => error.code === 'ENOENT');
  assert.equal((await fs.readFile(current.zip)).toString(), 'owned ZIP bytes'); assert.equal((await fs.readFile(unrelated)).toString(), 'not in manifest');
  const row = (await f.admin.query('SELECT state,local_path FROM download_batches WHERE id=$1', [expired.id])).rows[0]; assert.equal(row.state, 'cleaned'); assert.equal(row.local_path, null);
  const reservations = (await f.admin.query('SELECT state,bytes_reserved,bytes_actual FROM storage_disk_reservations WHERE tenant_id=$1 AND reference_id=ANY($2::text[])', [f.tenant, ['batch-output:' + expired.id, 'batch-sources:' + expired.id]])).rows; assert.equal(reservations.length, 2); for (const value of reservations) { assert.equal(value.state, 'released'); assert.equal(Number(value.bytes_reserved), 0); assert.equal(Number(value.bytes_actual), 0); }
  const events = (await f.admin.query('SELECT action,detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 ORDER BY occurred_at', [f.tenant, expired.id])).rows; assert.equal(events[0].action, 'maintenance.batch.start'); assert.equal(events.at(-1).detail.state, 'cleaned'); assert.equal(events.at(-1).detail.retained_audit, true);
}));
test('symlink and mismatched paths fail unknown without unlinking targets or releasing conservative reservations', { skip: !enabled }, () => fixture(async f => {
  const linked = await f.batch(), target = path.join(f.directory, 'not-owned.txt'); await fs.writeFile(target, 'do not remove'); await fs.unlink(linked.zip); await fs.symlink(target, linked.zip, 'file');
  const mismatched = await f.batch(); await f.admin.query('UPDATE download_batches SET local_path=$2 WHERE id=$1', [mismatched.id, target]);
  const result = await sweepTenant(f.ctx, f.actor); assert.equal(result.batches_unknown, 2); assert.equal(result.batches_cleaned, 0);
  assert.equal((await fs.readFile(target)).toString(), 'do not remove'); assert.equal((await fs.lstat(linked.zip)).isSymbolicLink(), true); assert.equal((await fs.readFile(mismatched.zip)).toString(), 'owned ZIP bytes');
  const reservations = (await f.admin.query('SELECT state FROM storage_disk_reservations WHERE tenant_id=$1', [f.tenant])).rows; assert.ok(reservations.every((row: any) => row.state === 'retained'));
  const states = (await f.admin.query('SELECT state FROM download_batches WHERE tenant_id=$1', [f.tenant])).rows; assert.ok(states.every((row: any) => row.state === 'unknown'));
}));
test('future leases, submitted/released/held/managed candidates are preserved; only expired local staged plans enqueue cleanup once', { skip: !enabled }, () => fixture(async f => {
  const future = await f.plan('staged', false), committed = await f.plan('released', true, true), pending = await f.plan('queued_review'), held = await f.plan(), managed = await f.plan(), local = await f.plan();
  await f.admin.query('INSERT INTO retention_holds(id,tenant_id,resource_id,reason,created_by)VALUES($1,$2,$3,$4,$5)', [randomUUID(), f.tenant, held.file, 'test hold', f.account]);
  await f.admin.query('UPDATE file_versions SET locator=$2 WHERE id=$1', [managed.version, JSON.stringify({ connection_id: randomUUID(), binding_id: randomUUID() })]);
  await f.admin.query('INSERT INTO jobs(id,tenant_id,kind,payload,state,created_by,lease_token,leased_until)VALUES($1,$2,\'content.parse\',$3,\'running\',$4,4,now()+interval \'1 hour\')', [randomUUID(), f.tenant, JSON.stringify({ version_id: local.version }), f.account]);
  const result = await sweepTenant(f.ctx, f.actor); assert.equal(result.plans_queued, 1); assert.equal(result.plans_manual, 3);
  const jobs = (await f.admin.query('SELECT kind,payload,state,lease_token FROM jobs WHERE tenant_id=$1', [f.tenant])).rows; const cleanups = jobs.filter((row: any) => row.kind === 'content.cleanup'); assert.equal(cleanups.length, 1); assert.equal(cleanups[0].payload.plan_id, local.id); const parse = jobs.find((row: any) => row.kind === 'content.parse'); assert.equal(parse.state, 'cancelled'); assert.equal(Number(parse.lease_token), 5);
  for (const candidate of [future, committed, pending, held, managed, local]) assert.equal((await fs.readFile(candidate.target)).toString(), 'retained candidate bytes');
  assert.equal((await f.admin.query('SELECT state FROM ingest_plans WHERE id=$1', [future.id])).rows[0].state, 'uploading'); assert.equal((await f.admin.query('SELECT state FROM ingest_plans WHERE id=$1', [committed.id])).rows[0].state, 'committed');
  await sweepTenant(f.ctx, f.actor); assert.equal((await f.admin.query('SELECT count(*)::int count FROM jobs WHERE tenant_id=$1 AND kind=\'content.cleanup\'', [f.tenant])).rows[0].count, 1);
}));
test('a tenant sweep handles at most25 owned metadata records and never deletes unresolved ledger or append-only audit', { skip: !enabled }, () => fixture(async f => {
  for (let n = 0; n < 30; n++) await f.admin.query('INSERT INTO idempotency_keys(tenant_id,actor_id,operation,key,payload_digest,result,created_at)VALUES($1,$2,$3,$4,$5,$6,now()-interval \'8 days\')', [f.tenant, f.account, 'synthetic.old', 'old_' + String(n).padStart(16, '0'), 'e'.repeat(64), JSON.stringify({ completed: true })]);
  await f.admin.query('INSERT INTO idempotency_keys(tenant_id,actor_id,operation,key,payload_digest,created_at)VALUES($1,$2,\'synthetic.unknown\',$3,$4,now()-interval \'8 days\')', [f.tenant, f.account, 'unknown_000000000000', 'f'.repeat(64)]);
  const before = await f.ctx.tx(f.actor, (db: any) => f.ctx.audit(db, f.actor, 'synthetic.retained.audit', null, {}));
  const result = await sweepTenant(f.ctx, f.actor); assert.equal(result.considered, 25); assert.equal(result.idempotency_deleted, 25);
  assert.equal((await f.admin.query('SELECT count(*)::int count FROM idempotency_keys WHERE tenant_id=$1 AND operation=\'synthetic.old\'', [f.tenant])).rows[0].count, 5);
  assert.equal((await f.admin.query('SELECT count(*)::int count FROM idempotency_keys WHERE tenant_id=$1 AND result IS NULL', [f.tenant])).rows[0].count, 1);
  assert.equal((await f.admin.query('SELECT id FROM audit_events WHERE id=$1', [before])).rowCount, 1);
}));
test('periodic pass uses active admin system-purpose without Web impersonation and honors tenant disable', { skip: !enabled }, () => fixture(async f => {
  const expired = await f.batch(); const originalPool = f.ctx.pool;
  // Restrict scheduler discovery to this random test tenant; no other test or
  // demonstration tenant is inspected or modified by the integration fixture.
  f.ctx.pool = { connect: () => originalPool.connect(), query: (sql: string, params?: any[]) => sql.startsWith('SELECT id FROM tenants WHERE') ? f.admin.query('SELECT id FROM tenants WHERE id=$1 AND state=\'active\' AND coalesce(settings->>\'maintenance_enabled\',\'true\')<>\'false\'', [f.tenant]) : originalPool.query(sql, params) } as any;
  await f.admin.query('UPDATE sessions SET revoked_at=now() WHERE id=$1', [f.session]);
  await runMaintenance(f.ctx); assert.equal((await f.admin.query('SELECT state FROM download_batches WHERE id=$1', [expired.id])).rows[0].state, 'cleaned');
  const next = await f.batch(); await f.admin.query('UPDATE tenants SET settings=\'{"maintenance_enabled":false}\'::jsonb WHERE id=$1', [f.tenant]); await runMaintenance(f.ctx); assert.equal((await fs.readFile(next.zip)).toString(), 'owned ZIP bytes');
}));
