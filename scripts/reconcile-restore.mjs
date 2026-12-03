#!/usr/bin/env node
/** Offline, explicit current-decision reconciliation; default is read-only. */
import path from 'node:path';
import { applicationPg, acceptRestoration, canonicalJson, contentHash, databaseFingerprint, fail, inspectKeyFiles, isMain, loadEnvironment, parseArgs, readRestorationState, readSmall } from './preflight.mjs';
import { dataDirectory, maintenanceRequired } from './backup.mjs';
import { validateBackup } from './restore.mjs';

const HASH = /^[0-9a-f]{64}$/, UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ROOT_FIELDS = ['schema','backup_manifest_sha256','database_target_sha256','actor','purpose','reviewed_at','maintenance_confirmed','current_decisions_complete','external_objects_reconciled','tenants','decisions'];
const ACTION_FIELDS = {
  'account.disable': ['expected_disabled','global_account_scope_confirmed'],
  'membership.revoke': ['expected_state'], 'tenant.suspend': ['expected_state'],
  'grant_binding.revoke': ['expected_revoked'], 'access_grant.revoke': ['expected_revoked'], 'session.revoke': ['expected_revoked'],
  'hold.preserve': ['resource_id'], 'hold.add': ['resource_id','reason'],
  'file_version.withdraw': ['expected_state','expected_revision'], 'knowledge.withdraw': ['expected_state','expected_revision'],
  'job.cancel': ['expected_state'],
};
function strict(value, fields) { return value && typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === fields.length && fields.every(key => Object.hasOwn(value,key)); }
function shortText(value, max = 500) { return typeof value === 'string' && value.trim().length > 0 && value.length <= max && !/[\r\n\0]/.test(value); }
export function validateDecisionLedger(value) {
  if (!strict(value, ROOT_FIELDS) || value.schema !== 'ekg-restore-decisions/v1' || !HASH.test(value.backup_manifest_sha256) || !HASH.test(value.database_target_sha256) || !UUID.test(value.actor) || !shortText(value.purpose) || typeof value.reviewed_at !== 'string' || !Number.isFinite(Date.parse(value.reviewed_at)) || Math.abs(Date.now()-Date.parse(value.reviewed_at)) > 24*60*60*1000 || value.maintenance_confirmed !== true || value.current_decisions_complete !== true || value.external_objects_reconciled !== true) fail('Invalid current-decision ledger or explicit maintenance/completeness confirmation');
  if (!Array.isArray(value.tenants) || !value.tenants.length || value.tenants.length > 10 || value.tenants.some(id => !UUID.test(id)) || new Set(value.tenants).size !== value.tenants.length || !Array.isArray(value.decisions) || value.decisions.length > 100) fail('Decision ledger must be bounded to 1..10 unique tenants and at most 100 decisions');
  const seen = new Set();
  for (const d of value.decisions) {
    const extra = Object.hasOwn(ACTION_FIELDS,d?.action) ? ACTION_FIELDS[d.action] : null;
    if (!extra || !strict(d, ['action','tenant_id','id',...extra]) || !value.tenants.includes(d.tenant_id) || !shortText(d.id,128) || (d.action !== 'grant_binding.revoke' && !UUID.test(d.id))) fail('Invalid decision or tenant scope in ledger');
    const key = d.action + ':' + d.tenant_id + ':' + d.id;
    if (seen.has(key)) fail('Duplicate decision in ledger'); seen.add(key);
    if (extra.includes('expected_state') && !shortText(d.expected_state,40)) fail('Invalid expected state in ledger decision');
    if (extra.includes('expected_revision') && (!Number.isInteger(d.expected_revision) || d.expected_revision < 1)) fail('Invalid decision revision in ledger');
    if (extra.includes('expected_revoked') && typeof d.expected_revoked !== 'boolean') fail('Invalid grant/session ledger decision');
    if (d.action === 'account.disable' && (typeof d.expected_disabled !== 'boolean' || d.global_account_scope_confirmed !== true)) fail('Account ledger decision requires explicit global scope confirmation');
    if (extra.includes('resource_id') && !UUID.test(d.resource_id)) fail('Invalid hold resource in ledger decision');
    if (extra.includes('reason') && !shortText(d.reason)) fail('Invalid hold reason in ledger decision');
    if (d.action === 'tenant.suspend' && d.id !== d.tenant_id) fail('Tenant decision does not match ledger scope');
  }
  return value;
}
async function scope(db, ledger, tenant, account = ledger.actor) {
  await db.query("SELECT set_config('ekg.tenant_id',$1,true),set_config('ekg.account_id',$2,true),set_config('ekg.platform','false',true)",[tenant,account]);
}
function matched(result) { if (result.rowCount !== 1) fail('Decision target absent, cross-tenant, or changed since current ledger; no readiness approval'); return result.rows[0]; }
async function applyDecision(db, ledger, d, mode) {
  const mutate = mode === 'apply', committed = mode === 'verify';
  const lock = mode === 'preview' ? '' : ' FOR UPDATE';
  await scope(db, ledger, d.tenant_id);
  const args = [d.tenant_id,d.id];
  if (d.action === 'account.disable') {
    await scope(db, ledger, d.tenant_id, d.id);
    const memberships = (await db.query('SELECT tenant_id FROM ekg_my_memberships($1) LIMIT 11',[d.id])).rows;
    if (!memberships.length || memberships.length > 10 || memberships.some(row => !ledger.tenants.includes(row.tenant_id)) || !memberships.some(row => row.tenant_id === d.tenant_id)) fail('Account decision reaches memberships outside explicit ledger tenant scope');
    await scope(db, ledger, d.tenant_id);
    const row = matched(await db.query('SELECT id,disabled FROM accounts WHERE id=$1'+lock,[d.id]));
    if (row.disabled !== (committed ? true : d.expected_disabled)) fail('Account disabled state differs from decision ledger');
    if (mutate) matched(await db.query('UPDATE accounts SET disabled=true WHERE id=$1 RETURNING id',[d.id]));
  } else if (d.action === 'tenant.suspend') {
    const row = matched(await db.query('SELECT id,state FROM tenants WHERE id=$1'+lock,[d.id]));
    if (row.state !== (committed ? 'suspended' : d.expected_state)) fail('Tenant state differs from decision ledger');
    if (mutate) matched(await db.query("UPDATE tenants SET state='suspended',authz_epoch=authz_epoch+1 WHERE id=$1 RETURNING id",[d.id]));
  } else if (d.action === 'membership.revoke') {
    const row = matched(await db.query('SELECT id,state FROM memberships WHERE tenant_id=$1 AND id=$2'+lock,args));
    if (row.state !== (committed ? 'revoked' : d.expected_state)) fail('Membership state differs from decision ledger');
    if (mutate) matched(await db.query("UPDATE memberships SET state='revoked' WHERE tenant_id=$1 AND id=$2 RETURNING id",args));
  } else if (['grant_binding.revoke','access_grant.revoke','session.revoke'].includes(d.action)) {
    // Table selection is a fixed program allowlist, never ledger SQL/identifiers.
    const table = { 'grant_binding.revoke':'grant_bindings', 'access_grant.revoke':'access_grants', 'session.revoke':'sessions' }[d.action];
    const row = matched(await db.query('SELECT id,revoked_at IS NOT NULL AS revoked FROM '+table+' WHERE tenant_id=$1 AND id=$2'+lock,args));
    if (row.revoked !== (committed ? true : d.expected_revoked)) fail('Grant/session revocation differs from decision ledger');
    if (mutate) matched(await db.query('UPDATE '+table+' SET revoked_at=coalesce(revoked_at,now()) WHERE tenant_id=$1 AND id=$2 RETURNING id',args));
  } else if (d.action === 'hold.preserve' || d.action === 'hold.add') {
    if (d.action === 'hold.add' && mode !== 'verify') {
      const resource = await db.query('SELECT id FROM files WHERE tenant_id=$1 AND id=$2 UNION ALL SELECT id FROM file_versions WHERE tenant_id=$1 AND id=$2 UNION ALL SELECT id FROM knowledge_entries WHERE tenant_id=$1 AND id=$2 LIMIT 2',[d.tenant_id,d.resource_id]);
      if (resource.rowCount !== 1) fail('Hold resource must identify exactly one explicit tenant resource');
      if (mode === 'preview') { if ((await db.query('SELECT id FROM retention_holds WHERE tenant_id=$1 AND id=$2',args)).rowCount) fail('Hold decision target already exists'); return; }
      matched(await db.query('INSERT INTO retention_holds(id,tenant_id,resource_id,reason,created_by)VALUES($2,$1,$3,$4,$5) RETURNING id',[...args,d.resource_id,d.reason,ledger.actor]));
    }
    const row = matched(await db.query('SELECT id,resource_id,released_at FROM retention_holds WHERE tenant_id=$1 AND id=$2'+lock,args));
    if (row.resource_id !== d.resource_id || row.released_at) fail('Current preservation hold does not match decision ledger');
  } else if (d.action === 'file_version.withdraw') {
    const row = matched(await db.query('SELECT id,file_id,state,snapshot_revision FROM file_versions WHERE tenant_id=$1 AND id=$2'+lock,args));
    if (row.state !== (committed ? 'revoked' : d.expected_state) || row.snapshot_revision !== d.expected_revision+(committed?1:0)) fail('File version differs from withdrawal ledger');
    if (mutate) {
      matched(await db.query("UPDATE file_versions SET state='revoked',snapshot_revision=snapshot_revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id",args));
      await db.query('UPDATE files SET released_version_id=NULL,revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND released_version_id=$3',[d.tenant_id,row.file_id,d.id]);
    } else if (committed && (await db.query('SELECT 1 FROM files WHERE tenant_id=$1 AND id=$2 AND released_version_id=$3',[d.tenant_id,row.file_id,d.id])).rowCount) fail('Withdrawn file version remains released');
  } else if (d.action === 'knowledge.withdraw') {
    const row = matched(await db.query('SELECT id,state,revision FROM knowledge_entries WHERE tenant_id=$1 AND id=$2'+lock,args));
    if (row.state !== (committed ? 'withdrawn' : d.expected_state) || row.revision !== d.expected_revision+(committed?1:0)) fail('Knowledge differs from withdrawal ledger');
    if (mutate) matched(await db.query("UPDATE knowledge_entries SET state='withdrawn',revision=revision+1,updated_at=now() WHERE tenant_id=$1 AND id=$2 RETURNING id",args));
  } else if (d.action === 'job.cancel') {
    const row = matched(await db.query('SELECT id,state FROM jobs WHERE tenant_id=$1 AND id=$2'+lock,args));
    if (row.state !== (committed ? 'cancelled' : d.expected_state)) fail('Explicit job differs from decision ledger');
    if (mutate) matched(await db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2 RETURNING id",args));
  }
}
export async function reconcileDecisions(db, ledger, { mutate = false } = {}) {
  validateDecisionLedger(ledger);
  await db.query(mutate ? 'BEGIN ISOLATION LEVEL SERIALIZABLE' : 'BEGIN READ ONLY');
  try {
    await db.query("SET LOCAL statement_timeout='5000'; SET LOCAL lock_timeout='2000'");
    if (mutate) await db.query('SELECT pg_advisory_xact_lock(8037062)');
    for (const tenant of ledger.tenants) matched(await db.query('SELECT id FROM tenants WHERE id=$1',[tenant]));
    for (const d of ledger.decisions) await applyDecision(db, ledger, d, mutate ? 'apply' : 'preview');
    if (!mutate) { await db.query('ROLLBACK'); return; }
    await db.query('COMMIT'); // Any rejection/unknown outcome throws: caller NEVER accepts the gate.
  } catch (error) { await db.query('ROLLBACK').catch(()=>{}); throw error; }
}
async function verifyCommitted(db, ledger) {
  await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
  try { for (const d of ledger.decisions) await applyDecision(db,ledger,d,'verify'); await db.query('ROLLBACK'); }
  catch (error) { await db.query('ROLLBACK').catch(()=>{}); throw error; }
}
export async function reconcileAndAccept(config, ledger, ledgerSha256, { confirm = false, backup, recheckSources, ledgerBytes } = {}) {
  maintenanceRequired(); validateDecisionLedger(ledger);
  const confirmedBytes = ledgerBytes ?? Buffer.from(canonicalJson(ledger));
  let confirmed; try { confirmed = JSON.parse(confirmedBytes); } catch { fail('Malformed current-decision ledger bytes'); }
  if (!HASH.test(ledgerSha256) || contentHash(confirmedBytes) !== ledgerSha256 || canonicalJson(confirmed) !== canonicalJson(ledger) || ledger.database_target_sha256 !== databaseFingerprint(config.databaseUrl)) fail('Current ledger digest/target mismatch');
  const state = await readRestorationState(config);
  if (state.phase !== 'needs_reconciliation' || state.backup_manifest_sha256 !== ledger.backup_manifest_sha256 || backup?.manifest_sha256 !== ledger.backup_manifest_sha256 || backup.manifest.database.sha256 !== state.database_dump_sha256) fail('Restore phase or backup digest does not match current ledger');
  const pg = applicationPg(), client = new pg.Client({ connectionString: config.databaseUrl, connectionTimeoutMillis:5000, query_timeout:7000, application_name:'ekg-offline-reconcile', options:'-c search_path=public,pg_temp' });
  try {
    await client.connect();
    const role = (await client.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
    const owned = await client.query("SELECT 1 FROM pg_tables WHERE schemaname='public' AND tableowner=current_user LIMIT 1");
    if (!role || role.rolsuper || role.rolbypassrls || owned.rowCount) fail('Reconciliation requires a non-owner non-superuser NOBYPASSRLS connection');
    // Preview only reads explicit targets in a read-only transaction. No COMMIT,
    // no marker changes, jobs, application startup or cloud/remote object calls.
    if (recheckSources) await recheckSources();
    await reconcileDecisions(client, ledger, { mutate:confirm });
    if (!confirm) return { mode:'dry-run', decisions:ledger.decisions.length, transaction_rolled_back:true, service_started:false, network_opened:false };
    await verifyCommitted(client,ledger); maintenanceRequired();
    if (recheckSources) await recheckSources();
    await acceptRestoration(config,state.required,{ ledger_sha256:ledgerSha256,actor:ledger.actor,purpose:ledger.purpose,decision_count:ledger.decisions.length,database_verified_at:new Date().toISOString() });
    return { mode:'accepted',decisions:ledger.decisions.length,ledger_sha256:ledgerSha256,service_started:false,network_opened:false };
  } finally { await client.end().catch(()=>{}); }
}
export async function main(args=process.argv.slice(2)) {
  const options=parseArgs(args,['--help','--confirm','--dry-run'],['--env-file','--backup','--backup-sha256','--ledger','--ledger-sha256']);
  if(options['--help']) { console.log('Usage: node scripts/reconcile-restore.mjs --backup ABSOLUTE_DIR --backup-sha256 SHA256 --ledger ABSOLUTE_JSON --ledger-sha256 SHA256 [--confirm | --dry-run] [--env-file FILE]\nDefault dry-run checks decisions using READ ONLY SELECTs and ROLLS BACK; maintenance required in both modes. --confirm applies only <=100 explicit current decisions in <=10 listed tenants and re-queries PG before authenticated local readiness approval. No arbitrary SQL, re-grants, hold release, deletes, guessed backup revocations, app startup or network changes. Ledger must confirm current_decisions_complete and external_objects_reconciled; these remain explicit operator attestations, not verification of all historical/current external facts. Account.disable additionally requires global_account_scope_confirmed and all current memberships inside listed tenants. All service instances/writers must remain stopped, ingress/egress blocked. Missing/changed backup/key/ledger and unknown PG commit keep gate CLOSED.');return; }
  if(options['--confirm']&&options['--dry-run']) fail('Choose confirm or dry-run');
  await loadEnvironment(options['--env-file']); maintenanceRequired();
  const dataDir=await dataDirectory(), databaseUrl=process.env.RECONCILE_DATABASE_URL||process.env.DATABASE_URL;
  const config={dataDir,databaseUrl}; await inspectKeyFiles(dataDir,{required:true});
  for(const name of ['--backup','--ledger']) if(!options[name]||!path.isAbsolute(options[name])) fail('Backup and current-decision ledger require absolute paths');
  if(!HASH.test(options['--backup-sha256']||'')||!HASH.test(options['--ledger-sha256']||'')) fail('Explicit backup and ledger SHA256 confirmations required');
  const backup=await validateBackup(path.resolve(options['--backup']),dataDir);
  if(backup.manifest_sha256!==options['--backup-sha256']) fail('Backup digest mismatch');
  const ledgerPath=path.resolve(options['--ledger']), bytes=await readSmall(ledgerPath,256*1024);
  if(contentHash(bytes)!==options['--ledger-sha256']) fail('Ledger content digest mismatch');
  let ledger;try{ledger=JSON.parse(bytes);}catch{fail('Malformed current-decision ledger');}validateDecisionLedger(ledger);
  const recheckSources=async()=>{
    if(contentHash(await readSmall(ledgerPath,256*1024))!==options['--ledger-sha256']) fail('Ledger changed after confirmation; keep gate closed');
    const fresh=await validateBackup(path.resolve(options['--backup']),dataDir);
    if(fresh.manifest_sha256!==backup.manifest_sha256||fresh.key_references_sha256!==backup.key_references_sha256) fail('Backup source changed; keep gate closed');
    await inspectKeyFiles(dataDir,{required:true});
  };
  console.log(JSON.stringify(await reconcileAndAccept(config,ledger,options['--ledger-sha256'],{confirm:Boolean(options['--confirm']),backup,recheckSources,ledgerBytes:bytes}),null,2));
}
if(isMain(import.meta.url))main().catch(error=>{console.error(error.safe?error.message:'Reconciliation failed/commit uncertain; gate remains closed. Database/URL/key/ledger values withheld.');process.exitCode=1;});
