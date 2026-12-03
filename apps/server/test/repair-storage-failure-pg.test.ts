import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import pg from 'pg';
import ts from 'typescript';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { transaction, audit } from '../src/db.js';
import { StorageEngine } from '../src/storage/service.js';
import { normalizeTarget } from '../src/storage/config.js';
import { encryptCredentials } from '../src/storage/credentials.js';
import { runOne } from '../src/jobs.js';
import type { Row, StorageAdapter, StorageJob } from '../src/storage/model.js';

const runtimeUrl=process.env.STORAGE_FAILURE_TEST_DATABASE_URL||process.env.TEST_DATABASE_URL;
const adminUrl=process.env.STORAGE_FAILURE_TEST_ADMIN_DATABASE_URL||process.env.TEST_ADMIN_DATABASE_URL;
const enabled=Boolean(runtimeUrl&&adminUrl);
const fakeCredentials = { access_key_id: 'INERT-TEST-KEY', secret_access_key: 'synthetic-no-cloud-secret' };
const controls = [
  { code: 'BLOCKED_CREDENTIALS', name: 'InvalidAccessKeyId', status: 401, state: 'blocked' },
  { code: 'INSUFFICIENT_STORAGE_SCOPE', name: 'AccessDenied', status: 403, state: 'blocked' },
  { code: 'STORAGE_UNREACHABLE', name: 'TimeoutError', status: 503, state: 'waiting_retry' },
  { code: 'STORAGE_DAILY_BUDGET_EXCEEDED', name: '', status: 0, state: 'blocked' },
  { code: 'STORAGE_DISK_BUDGET_EXCEEDED', name: '', status: 0, state: 'blocked' },
] as const;
type Failure = { code: string; name: string; status: number };

// Only SDK-shaped errors are fake. Jobs, leases, RLS, usage reservations, manifests,
// audit, StorageEngine.runJob and scheduler admission/failure persistence are real.
async function fixture(failure: Failure) {
  const pool = new pg.Pool({ connectionString: runtimeUrl, max: 3, connectionTimeoutMillis: 5000, statement_timeout: 10000 });
  const owner = new pg.Pool({ connectionString: adminUrl, max: 1, connectionTimeoutMillis: 5000 });
  const root = await mkdtemp(join(tmpdir(), 'ekg-repair-storage-failure-'));
  const actor: Actor = { id: randomUUID(), tenant_id: randomUUID(), email: randomUUID() + '@example.invalid', name: 'Storage failure regression', roles: ['tenant_admin'], platform_admin: false, group_ids: [], session_id: '', kind: 'web', scopes: [] };
  const target = normalizeTarget({ provider: 's3', bucket: 'test-' + randomUUID(), region: 'us-east-1', prefix: 'docs/', mode: 'source_readonly' });
  const connectionId = randomUUID(), bindingId = randomUUID(), spaceId = randomUUID(), runId = randomUUID(), jobId = randomUUID(), key = randomBytes(32);
  const item = { object_id: randomUUID(), key: 'docs/one.txt', etag: 'opaque', version_id: '', size_bytes: 8, candidate_id: randomUUID(), file_id: randomUUID(), submission_id: randomUUID(), file_name: 'one.txt', state: 'planned' };
  const calls: string[] = [];
  const ctx = { pool, config: { storageKey: key, dataDir: root }, tx: transaction(pool), audit } as unknown as Context;
  const forbidden = async (): Promise<never> => { throw new Error('Unexpected provider operation'); };
  const adapter: StorageAdapter = {
    target, listPage: forbidden,
    async head(object) {
      calls.push('head');
      if (failure.code === 'STORAGE_DISK_BUDGET_EXCEEDED') return { key: object.key, etag: 'opaque', size_bytes: 8 };
      throw Object.assign(new Error('provider-secret-message-never-persist'), { name: failure.name, $metadata: { httpStatusCode: failure.status } });
    },
    openReadExact: forbidden, putNew: forbidden, deleteOwned: forbidden, close() {},
  };
  const engine = new StorageEngine(ctx, { adapterFactory: async (_connection, credentials) => { assert.deepEqual(credentials, fakeCredentials); return adapter; } });
  ctx.storage = engine;
  const query = <T extends Row = Row>(sql: string, values: any[] = []) => ctx.tx(actor, db => db.query<T>(sql, values));
  const cleanup = async () => {
    try {
      // Never leave queued/running/retry jobs available to another worker. No
      // global DELETE, admin cleanup, audit tampering or other-tenant mutation.
      await query('DELETE FROM jobs WHERE tenant_id=$1 AND created_by=$2', [actor.tenant_id, actor.id]);
      await query("UPDATE storage_runs SET state='cancelled' WHERE tenant_id=$1 AND id=$2 AND state IN('queued','running')", [actor.tenant_id, runId]);
      await query("UPDATE storage_disk_reservations SET state='released',bytes_reserved=0,bytes_actual=0 WHERE tenant_id=$1", [actor.tenant_id]);
      assert.equal((await query('SELECT id FROM jobs WHERE tenant_id=$1 AND created_by=$2', [actor.tenant_id, actor.id])).rowCount, 0);
    } finally { engine.close(); await Promise.all([pool.end(), owner.end()]); await rm(root, { recursive: true, force: true }); }
  };
  try {
    const role = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
    assert.equal(role.rolsuper, false, 'Application pool must not be superuser');
    assert.equal(role.rolbypassrls, false, 'Application pool must obey RLS');
    // TEST_ADMIN is used exclusively to INSERT this random identity; operational
    // storage state and every assertion use the non-superuser RLS transaction.
    await owner.query('INSERT INTO accounts(id,email,name,password_hash) VALUES($1,$2,$3,$4)', [actor.id, actor.email, actor.name, 'unusable-test-hash']);
    await owner.query('INSERT INTO tenants(id,name,slug,settings) VALUES($1,$2,$3,$4)', [actor.tenant_id, actor.name, randomUUID(), JSON.stringify(failure.code === 'STORAGE_DAILY_BUDGET_EXCEEDED' ? { storage_limits: { daily_requests: 0 } } : failure.code === 'STORAGE_DISK_BUDGET_EXCEEDED' ? { storage_limits: { snapshot_bytes: 0, temporary_bytes: 0 } } : {})]);
    await owner.query('INSERT INTO memberships(id,tenant_id,account_id,roles) VALUES($1,$2,$3,$4)', [randomUUID(), actor.tenant_id, actor.id, ['tenant_admin']]);
    await query("INSERT INTO storage_connections(id,tenant_id,name,provider,bucket,region,endpoint,prefix,mode,namespace_id,encrypted_credentials,state) VALUES($1,$2,'Failure fixture','s3',$3,'us-east-1',$4,'docs/','source_readonly',$5,$6,'ready_readonly')", [connectionId, actor.tenant_id, target.bucket, target.endpoint, target.namespace_id, JSON.stringify(encryptCredentials(key, actor.tenant_id!, connectionId, 1, fakeCredentials))]);
    await query("INSERT INTO spaces(id,tenant_id,name,owner_id) VALUES($1,$2,'Failure fixture',$3)", [spaceId, actor.tenant_id, actor.id]);
    await query("INSERT INTO storage_bindings(id,tenant_id,space_id,connection_id,prefix,mode) VALUES($1,$2,$3,$4,'docs/','source_readonly')", [bindingId, actor.tenant_id, spaceId, connectionId]);
    await query("INSERT INTO storage_objects(id,tenant_id,connection_id,binding_id,key,etag,size_bytes) VALUES($1,$2,$3,$4,'docs/one.txt','opaque',8)", [item.object_id, actor.tenant_id, connectionId, bindingId]);
    await query("INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,manifest,created_by) VALUES($1,$2,$3,$4,'import',$5,$6,$7,$8)", [runId, actor.tenant_id, connectionId, bindingId, JSON.stringify({ binding_revision: 1, config_revision: 1, confirm_local_snapshot: true }), JSON.stringify({ objects: 100, requests: 100, bytes: 10000, temporary_bytes: 10000, seconds: 120 }), JSON.stringify([item]), actor.id]);
    await query("INSERT INTO jobs(id,tenant_id,kind,payload,created_by) VALUES($1,$2,'storage.import',$3,$4)", [jobId, actor.tenant_id, JSON.stringify({ run_id: runId, connection_id: connectionId, binding_id: bindingId }), actor.id]);
    assert.equal((await pool.query('SELECT id FROM jobs WHERE id=$1', [jobId])).rowCount, 0, 'Unscoped application pool cannot see tenant job');
    const claim = async () => (await query<StorageJob>("UPDATE jobs SET state='running',lease_token=lease_token+1,leased_until=now()+interval '2 minutes' WHERE tenant_id=$1 AND id=$2 RETURNING *", [actor.tenant_id, jobId])).rows[0]!;
    const run = async () => (await query('SELECT * FROM storage_runs WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, runId])).rows[0]!;
    return { actor, ctx, engine, calls, claim, run, query, jobId, runId, cleanup };
  } catch (error) { await cleanup(); throw error; }
}

// Counterfactual is compiled/imported in memory only: restore the pre-fix short
// control allowlist at both catches, never edit or roll back the working tree.
async function legacyDispatcher() {
  const url = new URL('../src/storage/jobs.ts', import.meta.url);
  const source = await readFile(url, 'utf8');
  const before = 'if(mustPropagateStorageControl(error.code))throw error;';
  assert.equal(source.split(before).length - 1, 2, 'Both patched catch boundaries must be present');
  const oldGuard = "if(['LEASE_LOST','STORAGE_PAUSED','STORAGE_GENERATION_CHANGED','STORAGE_ACTOR_REVOKED','STORAGE_RUN_STOPPED'].includes(error.code))throw error;";
  const legacy = source.replaceAll(before, oldGuard);
  let compiled = ts.transpileModule(legacy, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText;
  compiled = compiled.replace(/from (['"])(\.[^'"]+)\1/g, (_match, _quote, relative: string) => 'from ' + JSON.stringify(new URL(relative.replace(/\.js$/, '.ts'), url).href));
  return (await import('data:text/javascript;base64,' + Buffer.from(compiled).toString('base64'))).runStorageJob as (engine: StorageEngine, actor: Actor, job: StorageJob) => Promise<void>;
}

test('RED baseline: legacy import catch resolves each control failure as completed_mixed', { skip: !enabled }, async t => {
  const dispatch = await legacyDispatcher();
  for (const failure of controls) {
    const f = await fixture(failure);
    try {
      const execution = dispatch(f.engine, f.actor, await f.claim());
      await assert.rejects(assert.rejects(execution, (error: unknown) => (error as ApiError).code === failure.code), { code: 'ERR_ASSERTION' }, 'New rejection contract is RED under old catch');
      const run = await f.run();
      assert.equal(run.state, 'completed_mixed', failure.code);
      // This in-memory pre-fix dispatcher resolves the failure instead of rejecting.
      // Its separately loaded local disk error may be scrubbed to the public generic
      // code; the modern runJob/scheduler assertions below still require exact codes.
      const expectedLegacyCodes = failure.code === 'STORAGE_DISK_BUDGET_EXCEEDED' ? [failure.code, 'STORAGE_OPERATION_FAILED'] : [failure.code];
      assert.ok(expectedLegacyCodes.includes(run.manifest[0].error_code), 'Counterfactual exposes only a stable public error code');
      assert.equal(run.manifest[0].state, 'failed');
      assert.ok(!JSON.stringify(run.manifest).includes('provider-secret-message'));
      t.diagnostic(failure.code + ': old catch resolved, manifest failed, run completed_mixed; rejection assertion RED');
    } finally { await f.cleanup(); }
  }
});

for (const failure of controls) test('native PG import runJob rejects ' + failure.code + '; scoped IO scheduler persists ' + failure.state, { skip: !enabled }, async t => {
  const f = await fixture(failure);
  try {
    await assert.rejects(f.engine.runJob(await f.claim()), (error: unknown) => error instanceof ApiError && error.code === failure.code);
    let run = await f.run();
    assert.equal(run.state, 'queued');
    assert.equal(run.manifest[0].state, 'planned');
    assert.equal(run.manifest[0].error_code, undefined);
    assert.equal(Number(run.stats.failed ?? 0), 0);
    await f.query("UPDATE jobs SET state='queued',leased_until=NULL,run_after=now() WHERE tenant_id=$1 AND id=$2", [f.actor.tenant_id, f.jobId]);
    assert.equal(await runOne(f.ctx, 'io', { tenantId: f.actor.tenant_id!, accountId: f.actor.id, periodic: false }), true, 'Own tenant IO job must be claimed; no global CPU worker');
    const job = (await f.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2', [f.actor.tenant_id, f.jobId])).rows[0]!;
    assert.equal(job.state, failure.state);
    assert.equal(job.error_code, failure.code);
    assert.equal(job.leased_until, null);
    assert.equal(job.attempts, 1);
    if (failure.state === 'waiting_retry') assert.ok(new Date(job.run_after).getTime() > Date.now());
    run = await f.run();
    assert.equal(run.state, 'queued');
    assert.equal(run.manifest[0].state, 'planned');
    assert.equal((await f.query('SELECT id FROM file_versions WHERE tenant_id=$1', [f.actor.tenant_id])).rowCount, 0);
    const events = (await f.query("SELECT action,detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='task.failed'", [f.actor.tenant_id, f.jobId])).rows;
    assert.equal(events.length, 1);
    assert.equal(events[0]!.detail.code, failure.code);
    assert.ok(!JSON.stringify(events).includes('provider-secret-message'));
    assert.deepEqual(f.calls, failure.code === 'STORAGE_DAILY_BUDGET_EXCEEDED' ? [] : ['head', 'head']);
    t.diagnostic('RLS=true; real runJob rejected; manifest planned; scheduler=' + job.state + '; raw provider calls=' + f.calls.length);
  } finally { await f.cleanup(); }
});

for (const failure of [{ code: 'SOURCE_MISSING', name: 'NoSuchKey', status: 404 }, { code: 'SOURCE_CHANGED', name: 'PreconditionFailed', status: 412 }]) test('native PG object-only ' + failure.code + ' remains completed_mixed and scheduler succeeded', { skip: !enabled }, async () => {
  const f = await fixture(failure);
  try {
    assert.equal(await runOne(f.ctx, 'io', { tenantId: f.actor.tenant_id!, accountId: f.actor.id, periodic: false }), true);
    const run = await f.run();
    assert.equal(run.state, 'completed_mixed');
    assert.equal(run.manifest[0].state, 'failed');
    assert.equal(run.manifest[0].error_code, failure.code);
    assert.equal(run.stats.failed, 1);
    const job = (await f.query('SELECT state,error_code,leased_until FROM jobs WHERE tenant_id=$1 AND id=$2', [f.actor.tenant_id, f.jobId])).rows[0]!;
    assert.equal(job.state, 'succeeded');
    assert.equal(job.error_code, null);
    assert.equal(job.leased_until, null);
    assert.deepEqual(f.calls, ['head']);
  } finally { await f.cleanup(); }
});
