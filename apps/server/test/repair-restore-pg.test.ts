import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID, randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import pg from 'pg';
const ops = await import(pathToFileURL(path.resolve('scripts/preflight.mjs')).href);
const reconcile = await import(pathToFileURL(path.resolve('scripts/reconcile-restore.mjs')).href);
const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
async function fixture(fn: (f: any) => Promise<void>) {
  const admin = new pg.Client({ connectionString: process.env.TEST_ADMIN_DATABASE_URL }), runtime = new pg.Client({ connectionString: process.env.TEST_DATABASE_URL });
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(),'ekg-reconcile-pg-')), tenant = randomUUID(), foreign = randomUUID(), account = randomUUID(), membership = randomUUID(), foreignMembership = randomUUID(), grant = randomUUID();
  const config = { dataDir, databaseUrl: process.env.TEST_DATABASE_URL, storageKey: randomBytes(32) };
  await admin.connect(); await runtime.connect();
  try {
    await admin.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3),($4,$2,$5)',[tenant,'Synthetic restore','restore-'+tenant,foreign,'restore-'+foreign]);
    await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[account,account+'@test.invalid','Synthetic restore','synthetic-no-login']);
    await admin.query('INSERT INTO memberships(id,tenant_id,account_id)VALUES($1,$2,$3),($4,$5,$3)',[membership,tenant,account,foreignMembership,foreign]);
    await admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource)VALUES($1,$2,$3,$4,$5)',[grant,account,'synthetic-restore',tenant,'http://127.0.0.1/mcp']);
    const required = await ops.beginRestoration({ ...config, backup_manifest_sha256:'a'.repeat(64),database_dump_sha256:'b'.repeat(64),plan_sha256:'c'.repeat(64) });
    await ops.markRestorationNeedsReconciliation(config,required);
    const base = { schema:'ekg-restore-decisions/v1',backup_manifest_sha256:'a'.repeat(64),database_target_sha256:ops.databaseFingerprint(config.databaseUrl),actor:account,purpose:'Current synthetic restore decisions',reviewed_at:new Date().toISOString(),maintenance_confirmed:true,current_decisions_complete:true,external_objects_reconciled:true,tenants:[tenant],decisions:[] };
    const backup = { manifest_sha256:'a'.repeat(64),manifest:{database:{sha256:'b'.repeat(64)}} };
    await fn({admin,runtime,config,tenant,foreign,account,membership,foreignMembership,grant,base,backup});
  } finally { await runtime.end(); await admin.end(); await fs.rm(dataDir,{recursive:true,force:true}); }
}
test('OPS-E1 real non-super PG dry-run has no mutations; explicit decisions commit and gate becomes accepted', {skip:!enabled}, () => fixture(async f => {
  const old=process.env.MAINTENANCE_MODE; process.env.MAINTENANCE_MODE='true';
  try {
    const ledger={...f.base,decisions:[{action:'membership.revoke',tenant_id:f.tenant,id:f.membership,expected_state:'active'},{action:'grant_binding.revoke',tenant_id:f.tenant,id:f.grant,expected_revoked:false}]};
    const preview=await reconcile.reconcileAndAccept(f.config,ledger,ops.contentHash(ops.canonicalJson(ledger)),{backup:f.backup}); assert.equal(preview.mode,'dry-run');
    assert.equal((await f.admin.query('SELECT state FROM memberships WHERE id=$1',[f.membership])).rows[0].state,'active');
    await assert.rejects(ops.assertRestorationReady(f.config),/RESTORATION_NOT_READY/);
    await reconcile.reconcileAndAccept(f.config,ledger,ops.contentHash(ops.canonicalJson(ledger)),{backup:f.backup,confirm:true});
    assert.equal((await f.admin.query('SELECT state FROM memberships WHERE id=$1',[f.membership])).rows[0].state,'revoked');
    assert.ok((await f.admin.query('SELECT revoked_at FROM grant_bindings WHERE id=$1',[f.grant])).rows[0].revoked_at);
    assert.equal((await f.admin.query('SELECT state FROM memberships WHERE id=$1',[f.foreignMembership])).rows[0].state,'active');
    assert.equal((await ops.assertRestorationReady(f.config)).phase,'accepted');
  } finally { if(old===undefined)delete process.env.MAINTENANCE_MODE;else process.env.MAINTENANCE_MODE=old; }
}));
test('OPS-E1 real PG cross-tenant IDs and global account reach outside explicit tenant scope keep gate closed', {skip:!enabled}, () => fixture(async f => {
  const ledger={...f.base,decisions:[{action:'membership.revoke',tenant_id:f.tenant,id:f.foreignMembership,expected_state:'active'}]};
  await assert.rejects(reconcile.reconcileDecisions(f.runtime,ledger,{mutate:true}),/cross-tenant|absent/);
  const global={...f.base,decisions:[{action:'account.disable',tenant_id:f.tenant,id:f.account,expected_disabled:false,global_account_scope_confirmed:true}]};
  await assert.rejects(reconcile.reconcileDecisions(f.runtime,global,{mutate:true}),/outside explicit/);
  assert.equal((await f.admin.query('SELECT disabled FROM accounts WHERE id=$1',[f.account])).rows[0].disabled,false);
  await assert.rejects(ops.assertRestorationReady(f.config),/RESTORATION_NOT_READY/);
}));
test('OPS-E1 only explicit holds, withdrawals, global-account and tenant revocations are applied and rechecked', {skip:!enabled}, () => fixture(async f => {
 const old=process.env.MAINTENANCE_MODE;process.env.MAINTENANCE_MODE='true';
 try {
  const space=randomUUID(),file=randomUUID(),version=randomUUID(),entry=randomUUID(),hold=randomUUID(),newHold=randomUUID(),job=randomUUID();
  await f.admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id)VALUES($1,$2,$3,$4)',[space,f.tenant,'Synthetic reconciliation',f.account]);
  await f.admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)',[file,f.tenant,space,'synthetic.txt',f.account]);
  await f.admin.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state)VALUES($1,$2,$3,$4,$5,$6,1,$7,'released')",[version,f.tenant,file,space,f.account,'synthetic.txt','e'.repeat(64)]);
  await f.admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[file,version]);
  await f.admin.query("INSERT INTO knowledge_entries(id,tenant_id,space_id,title,body,owner_id,state)VALUES($1,$2,$3,$4,$5,$6,'released')",[entry,f.tenant,space,'Synthetic','Synthetic only',f.account]);
  await f.admin.query('INSERT INTO retention_holds(id,tenant_id,resource_id,reason,created_by)VALUES($1,$2,$3,$4,$5)',[hold,f.tenant,file,'Explicit hold',f.account]);
  await f.admin.query("INSERT INTO jobs(id,tenant_id,kind,payload,created_by)VALUES($1,$2,'content.parse',$3,$4)",[job,f.tenant,{version_id:version},f.account]);
  const ledger={...f.base,tenants:[f.tenant,f.foreign],decisions:[
   {action:'hold.preserve',tenant_id:f.tenant,id:hold,resource_id:file},
   {action:'hold.add',tenant_id:f.tenant,id:newHold,resource_id:entry,reason:'Explicit current preservation'},
   {action:'file_version.withdraw',tenant_id:f.tenant,id:version,expected_state:'released',expected_revision:1},
   {action:'knowledge.withdraw',tenant_id:f.tenant,id:entry,expected_state:'released',expected_revision:1},
   {action:'job.cancel',tenant_id:f.tenant,id:job,expected_state:'queued'},
   {action:'account.disable',tenant_id:f.tenant,id:f.account,expected_disabled:false,global_account_scope_confirmed:true},
   {action:'tenant.suspend',tenant_id:f.tenant,id:f.tenant,expected_state:'active'}]};
  await reconcile.reconcileAndAccept(f.config,ledger,ops.contentHash(ops.canonicalJson(ledger)),{backup:f.backup});
  assert.equal((await f.admin.query('SELECT state FROM file_versions WHERE id=$1',[version])).rows[0].state,'released');
  await reconcile.reconcileAndAccept(f.config,ledger,ops.contentHash(ops.canonicalJson(ledger)),{backup:f.backup,confirm:true});
  assert.equal((await f.admin.query('SELECT released_version_id FROM files WHERE id=$1',[file])).rows[0].released_version_id,null);
  assert.equal((await f.admin.query('SELECT released_at FROM retention_holds WHERE id=$1',[hold])).rows[0].released_at,null);
  assert.equal((await f.admin.query('SELECT count(*)::int n FROM retention_holds WHERE tenant_id=$1 AND released_at IS NULL',[f.tenant])).rows[0].n,2);
  assert.equal((await f.admin.query('SELECT state FROM jobs WHERE id=$1',[job])).rows[0].state,'cancelled');
  assert.equal((await f.admin.query('SELECT state FROM tenants WHERE id=$1',[f.foreign])).rows[0].state,'active');
  assert.equal((await ops.assertRestorationReady(f.config)).phase,'accepted');
 }finally{if(old===undefined)delete process.env.MAINTENANCE_MODE;else process.env.MAINTENANCE_MODE=old;}
}));
test('OPS-E1 mismatched source digests, missing key, or postcommit source change keep gate closed', {skip:!enabled}, () => fixture(async f => {
 const old=process.env.MAINTENANCE_MODE;process.env.MAINTENANCE_MODE='true';
 try{
  const ledger={...f.base,decisions:[{action:'membership.revoke',tenant_id:f.tenant,id:f.membership,expected_state:'active'}]},sha=ops.contentHash(ops.canonicalJson(ledger));
  await assert.rejects(reconcile.reconcileAndAccept(f.config,ledger,'f'.repeat(64),{backup:f.backup,confirm:true}),/digest/);
  await assert.rejects(reconcile.reconcileAndAccept(f.config,ledger,sha,{backup:{...f.backup,manifest_sha256:'f'.repeat(64)},confirm:true}),/digest/);
  await assert.rejects(reconcile.reconcileAndAccept({...f.config,storageKey:randomBytes(32)},ledger,sha,{backup:f.backup,confirm:true}),/RESTORATION_NOT_READY/);
  let reads=0;
  await assert.rejects(reconcile.reconcileAndAccept(f.config,ledger,sha,{backup:f.backup,confirm:true,recheckSources:async()=>{if(++reads===2)throw new Error('synthetic source changed');}}),/source changed/);
  assert.equal((await f.admin.query('SELECT state FROM memberships WHERE id=$1',[f.membership])).rows[0].state,'revoked');
  await assert.rejects(ops.assertRestorationReady(f.config),/RESTORATION_NOT_READY/);
 }finally{if(old===undefined)delete process.env.MAINTENANCE_MODE;else process.env.MAINTENANCE_MODE=old;}
}));
test('OPS-E1 real deferred PG COMMIT failure rolls back decisions and never opens restoration gate', {skip:!enabled}, () => fixture(async f => {
  // Test-only TEMP tables/functions on this same non-super PG connection. This is
  // a real deferred FK COMMIT error, not a mocked SDK/query return value.
  await f.runtime.query('CREATE TEMP TABLE restore_parent(id uuid PRIMARY KEY); CREATE TEMP TABLE restore_child(id uuid REFERENCES restore_parent(id) DEFERRABLE INITIALLY DEFERRED)');
  await f.runtime.query("CREATE FUNCTION pg_temp.fail_restore_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO restore_child VALUES(NEW.id); RETURN NEW; END $$");
  // A connection-local shadow relation supplies the deferred failure through the
  // actual reconciliation SQL path, without mutating any shared schema/trigger.
  await f.runtime.query('CREATE TEMP TABLE memberships(id uuid PRIMARY KEY,tenant_id uuid,state text)');
  await f.runtime.query('INSERT INTO memberships VALUES($1,$2,$3)',[f.membership,f.tenant,'active']);
  await f.runtime.query('CREATE TRIGGER restore_probe_failure AFTER UPDATE ON memberships FOR EACH ROW EXECUTE FUNCTION pg_temp.fail_restore_commit()');
  const ledger={...f.base,decisions:[{action:'membership.revoke',tenant_id:f.tenant,id:f.membership,expected_state:'active'}]};
  await assert.rejects(reconcile.reconcileDecisions(f.runtime,ledger,{mutate:true}),(error:any)=>error.code==='23503');
  assert.equal((await f.runtime.query('SELECT state FROM memberships WHERE id=$1',[f.membership])).rows[0].state,'active');
  await assert.rejects(ops.assertRestorationReady(f.config),/RESTORATION_NOT_READY/);
  assert.equal((await f.runtime.query('SELECT count(*)::int n FROM restore_child')).rows[0].n,0);
  await f.runtime.query('DROP FUNCTION pg_temp.fail_restore_commit() CASCADE');
}));
