import { randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import type { Actor } from '@ekg/contracts';
import { fail, requireTenant } from '../types.js';
import type { Row, StorageJob } from './model.js';
import { MAX_FILE_BYTES } from './model.js';
import { normalizedStorageError } from './adapters.js';
export function mustPropagateStorageControl(code:string){return new Set(['LEASE_LOST','STORAGE_PAUSED','STORAGE_GENERATION_CHANGED','STORAGE_ACTOR_REVOKED','STORAGE_RUN_STOPPED','BLOCKED_CREDENTIALS','CREDENTIAL_EXPIRED','INSUFFICIENT_STORAGE_SCOPE','STORAGE_DAILY_BUDGET_EXCEEDED','STORAGE_RUN_BUDGET_EXCEEDED','STORAGE_BUDGET_EXCEEDED','STORAGE_CAPACITY_EXCEEDED','STORAGE_DISK_QUOTA_EXCEEDED','STORAGE_DISK_BUDGET_EXCEEDED','TENANT_DISABLED','ACCESS_REVOKED','STORAGE_UNREACHABLE','STORAGE_OPERATION_FAILED','STORAGE_REDIRECT_REJECTED','SSRF_TARGET_REJECTED']).has(code);}
import { assertScope, ownedPrefix } from './config.js';
import { connection, binding, assertJob, enqueue } from './repository.js';
import { hashLocal, materialize } from './local.js';
import type { StorageEngine } from './service.js';
import { policyAllows,checkTagAccess,assertJobVersion } from '../authz.js';
import { reserveDisk,retainDisk,releaseDisk } from './usage.js';
import { storageDigest } from './manifest.js';

function statsJSON(stats:Row){const {provider_requests,provider_bytes_reserved,...rest}=stats;return JSON.stringify(rest);}
export const defaultScanBudget={objects:10000,requests:100,bytes:1073741824,temporary_bytes:2147483648,seconds:120};
export const defaultImportBudget={objects:100,requests:2000,bytes:1073741824,temporary_bytes:2147483648,seconds:120};
async function loadRun(engine:StorageEngine,actor:Actor,job:StorageJob) {
  return engine.ctx.tx(actor,async db=>{await assertJob(db,job);const run=(await db.query('SELECT * FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,job.payload.run_id])).rows[0];if(!run)fail(404,'STORAGE_RUN_NOT_FOUND','Storage run not found');if(!['queued','running'].includes(run.state))return undefined;const b=await binding(db,requireTenant(actor),(await db.query('SELECT space_id FROM storage_bindings WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,run.binding_id])).rows[0]?.space_id);const c=await connection(db,requireTenant(actor),run.connection_id);if(b.id!==run.binding_id||run.cursor.binding_revision!==b.revision||run.cursor.config_revision!==c.config_revision)fail(409,'STORAGE_GENERATION_CHANGED','The storage scope changed; start a new run');return {run,b,c};});
}
async function current(engine:StorageEngine,actor:Actor,job:StorageJob,b:Row,c:Row) {
  await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const now=await binding(db,requireTenant(actor),b.space_id);if(now.revision!==b.revision||now.config_revision!==c.config_revision)fail(409,'STORAGE_GENERATION_CHANGED','The storage scope changed');if(job.kind==='storage.transfer'&&job.payload.active_source_version_id)await assertJobVersion(db,actor,job.payload.active_source_version_id,'read');if(job.kind==='storage.write')await assertJobVersion(db,actor,job.payload.version_id,'write');});
}
async function saveRun(engine:StorageEngine,actor:Actor,job:StorageJob,run:Row,state:string,cursor:Row,stats:Row,manifest:Row[],followup=false,error?:string) {
  await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const active=(await db.query('SELECT state FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,run.id])).rows[0];if(!active||!['queued','running'].includes(active.state))fail(409,'STORAGE_RUN_STOPPED','The storage run is paused or cancelled');await db.query('UPDATE storage_runs SET state=$3,cursor=$4,stats=stats || $5::jsonb,manifest=$6,error_code=$7,updated_at=now() WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,run.id,state,JSON.stringify(cursor),statsJSON(stats),JSON.stringify(manifest),error??null]);if(followup)await enqueue(db,actor,job.kind,{run_id:run.id,connection_id:run.connection_id,binding_id:run.binding_id});await engine.ctx.audit(db,actor,'storage.run.step',run.id,{kind:run.kind,state,objects:stats.objects??0,requests:stats.requests??0});await assertJob(db,job);});
}
async function scan(engine:StorageEngine,actor:Actor,job:StorageJob,reconciling=false) {
  const data=await loadRun(engine,actor,job);if(!data)return;const {run,b,c}=data;const adapter=await engine.metered(c,actor,job,run);const budget={...defaultScanBudget,...run.budget};let cursor={...run.cursor},stats={objects:0,requests:0,bytes:0,seconds:0,...run.stats};const start=Date.now();let completed=false;
  for(let page=0;page<2;page++) {
    if(stats.objects>=budget.objects||stats.requests>=budget.requests||stats.seconds+(Date.now()-start)/1000>=budget.seconds)break;
    await current(engine,actor,job,b,c);const remaining=Math.min(500,budget.objects-stats.objects);const result=await adapter.listPage(b.prefix,cursor.continuation,remaining);stats.requests++;
    if(result.next_cursor&&result.next_cursor===cursor.continuation)fail(502,'STORAGE_INVALID_RESPONSE','The provider repeated its pagination cursor');
    const records=result.objects.filter(o=>!o.key.startsWith(ownedPrefix(b.prefix,b.id)));
    await engine.ctx.tx(actor,async db=>{
      await assertJob(db,job);const now=await binding(db,requireTenant(actor),b.space_id);if(now.revision!==b.revision||now.config_revision!==c.config_revision)fail(409,'STORAGE_GENERATION_CHANGED','The storage scope changed');
      const active=(await db.query('SELECT state FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,run.id])).rows[0];if(!active||!['queued','running'].includes(active.state))fail(409,'STORAGE_RUN_STOPPED','The storage run is paused or cancelled');
      for(const object of records){assertScope(b.prefix,object.key);await db.query('INSERT INTO storage_objects(id,tenant_id,connection_id,binding_id,key,version_id,etag,size_bytes,last_modified,storage_class,state,scan_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(tenant_id,binding_id,key,version_id) DO UPDATE SET etag=EXCLUDED.etag,size_bytes=EXCLUDED.size_bytes,last_modified=EXCLUDED.last_modified,storage_class=EXCLUDED.storage_class,scan_id=EXCLUDED.scan_id,updated_at=now(),state=CASE WHEN storage_objects.etag IS DISTINCT FROM EXCLUDED.etag OR storage_objects.size_bytes<>EXCLUDED.size_bytes THEN \'discovered\' ELSE storage_objects.state END',[randomUUID(),actor.tenant_id,c.id,b.id,object.key,object.version_id??'',object.etag??null,object.size_bytes,object.last_modified??null,object.storage_class??null,object.kind==='symlink'?'symlink':object.kind==='directory'?'directory':'discovered',run.id]);}
      cursor.continuation=result.next_cursor??null;stats.objects+=result.objects.length;stats.bytes+=records.reduce((s,o)=>s+o.size_bytes,0);
      await db.query('UPDATE storage_runs SET cursor=$3,stats=stats || $4::jsonb,updated_at=now() WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,run.id,JSON.stringify(cursor),statsJSON(stats)]);await assertJob(db,job);
    });
    if(!result.next_cursor){completed=true;break;}
  }
  stats.seconds+=(Date.now()-start)/1000;const bounded=stats.objects>=budget.objects||stats.requests>=budget.requests||stats.seconds>=budget.seconds;
  // Even a completed List is not a point-in-time bucket snapshot. Reconciliation must HEAD exact identities.
  if(completed&&reconciling){cursor.phase='verify_objects';cursor.verification_cursor=null;await saveRun(engine,actor,job,run,'queued',cursor,stats,[],true);}
  else await saveRun(engine,actor,job,run,completed?'completed':bounded?'partial':'queued',cursor,stats,[],!completed&&!bounded);
}
function checkBudget(run:Row,item:Row,stats:Row) {const budget={...defaultImportBudget,...run.budget};if(item.size_bytes>MAX_FILE_BYTES||stats.objects+1>budget.objects||stats.bytes+Number(item.size_bytes)>budget.bytes||stats.temporary_bytes+Number(item.size_bytes)>budget.temporary_bytes||stats.requests+4>budget.requests)fail(409,'STORAGE_BUDGET_EXCEEDED','Import exceeds its confirmed budget');}
async function createCandidate(engine:StorageEngine,actor:Actor,job:StorageJob,b:Row,item:Row,copy:Row,locator:Row,source:Row,storageState='ready') {
  await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const now=await binding(db,requireTenant(actor),b.space_id);if(now.revision!==b.revision)fail(409,'STORAGE_GENERATION_CHANGED','The binding changed');
    if((await db.query('SELECT id FROM file_versions WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,item.candidate_id])).rows[0])return;
    if(source.external&&source.storage_object_id){await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[actor.tenant_id+':'+source.storage_object_id+':'+copy.sha256]);const duplicate=(await db.query('SELECT id FROM file_versions WHERE tenant_id=$1 AND source->>\'storage_object_id\'=$2 AND sha256=$3 LIMIT 1',[actor.tenant_id,source.storage_object_id,copy.sha256])).rows[0];if(duplicate){item.candidate_id=duplicate.id;return;}}
    await db.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id) VALUES($1,$2,$3,$4,$5)',[item.file_id,actor.tenant_id,b.space_id,item.file_name,actor.id]);
    await db.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,local_path,state,security_state,processing_state,storage_state,locator,source) VALUES($1,$2,$3,$4,$5,$6,\'application/octet-stream\',$7,$8,$9,\'queued_review\',\'pending\',\'pending\',$10,$11,$12)',[item.candidate_id,actor.tenant_id,item.file_id,b.space_id,actor.id,item.file_name,copy.size_bytes,copy.sha256,copy.path,storageState,JSON.stringify(locator),JSON.stringify(source)]);
    await db.query('INSERT INTO ingest_submissions(id,tenant_id,actor_id,candidate_ids) VALUES($1,$2,$3,$4)',[item.submission_id,actor.tenant_id,actor.id,[item.candidate_id]]);
    await enqueue(db,actor,'content.parse',{version_id:item.candidate_id});await engine.ctx.audit(db,actor,'storage.import.candidate',item.candidate_id,{external:source.external===true,storage_state:storageState});await assertJob(db,job);
  });
}
async function imports(engine:StorageEngine,actor:Actor,job:StorageJob) {
  const data=await loadRun(engine,actor,job);if(!data)return;const {run,b,c}=data;const adapter=await engine.metered(c,actor,job,run);const manifest:Row[]=run.manifest;const stats={objects:0,bytes:0,temporary_bytes:0,requests:0,failed:0,...run.stats};
  const item=manifest.find(v=>v.state==='planned');if(!item){await saveRun(engine,actor,job,run,stats.failed?'completed_mixed':'completed',run.cursor,stats,manifest);return;}
  checkBudget(run,item,stats);await current(engine,actor,job,b,c);assertScope(b.prefix,item.key);
  try {
    const head=await adapter.head({key:item.key,version_id:item.version_id||undefined,etag:item.etag,size_bytes:Number(item.size_bytes)});stats.requests++;
    if(head.kind==='symlink'||head.kind==='directory')fail(409,'SPECIAL_OBJECT_UNSUPPORTED','This special object cannot be imported automatically');await (await import('./restore.js')).assertColdReady(adapter,head);
    const exactVersion=c.provider!=='r2'&&c.capabilities?.get_exact_version&&head.version_id?head.version_id:undefined;
    if(!exactVersion&&!item.etag)fail(409,'EXACT_IDENTITY_REQUIRED','An unversioned object requires a conditional identity');
    if(!exactVersion&&!run.cursor.confirm_local_snapshot)fail(409,'SNAPSHOT_CONFIRMATION_REQUIRED','Confirm local immutable snapshot capacity first');
    const disk=await reserveDisk(engine.ctx,actor,item.candidate_id,'snapshot',Number(item.size_bytes),c.id,job);const temporary=await reserveDisk(engine.ctx,actor,item.candidate_id,'temporary',Number(item.size_bytes),c.id,job);
    const remote=await adapter.openReadExact({key:item.key,version_id:exactVersion,etag:item.etag,size_bytes:Number(item.size_bytes)});stats.requests++;
    const copy=await materialize(engine.ctx.config.dataDir,requireTenant(actor),item.candidate_id,remote.stream,Math.min(MAX_FILE_BYTES,run.budget.temporary_bytes??defaultImportBudget.temporary_bytes),{size_bytes:Number(item.size_bytes)},()=>current(engine,actor,job,b,c));
    await retainDisk(engine.ctx,actor,disk,copy.size_bytes,job);await releaseDisk(engine.ctx,actor,temporary);
    const locator={tenant_id:actor.tenant_id,space_id:b.space_id,binding_id:b.id,binding_revision:b.revision,connection_id:c.id,namespace_id:c.namespace_id,bucket:c.bucket,key:item.key,provider_version_id:exactVersion,etag_opaque:remote.etag,size:copy.size_bytes,sha256:copy.sha256,stability_mode:exactVersion?'fixed_remote_version':'platform_snapshot',snapshot_locator:{kind:'local',path:copy.path}};
    await createCandidate(engine,actor,job,b,item,copy,locator,{external:true,origin:'bucket_import',storage_object_id:item.object_id,imported_by:actor.id,run_id:run.id});
    item.state='candidate';item.sha256=copy.sha256;stats.objects++;stats.bytes+=copy.size_bytes;stats.temporary_bytes+=copy.size_bytes;
    await engine.ctx.tx(actor,async db=>{await assertJob(db,job);await db.query('UPDATE storage_objects SET sha256=$3,locator=$4,state=\'candidate\',updated_at=now() WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,item.object_id,copy.sha256,JSON.stringify(locator)]);await assertJob(db,job);});
  } catch(e) {const error=normalizedStorageError(e);if(mustPropagateStorageControl(error.code))throw error;item.state='failed';item.error_code=error.code;stats.failed++;}
  await saveRun(engine,actor,job,run,manifest.some(v=>v.state==='planned')?'queued':stats.failed?'completed_mixed':'completed',run.cursor,stats,manifest,manifest.some(v=>v.state==='planned'));
}
async function write(engine:StorageEngine,actor:Actor,job:StorageJob) {
  const tenant=requireTenant(actor);const data=await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const row=(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[tenant,job.payload.version_id])).rows[0];if(!row)fail(404,'CANDIDATE_NOT_FOUND','Candidate not found');const space=(await db.query('SELECT * FROM spaces WHERE tenant_id=$1 AND id=$2',[tenant,row.space_id])).rows[0];const groups=(await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2',[tenant,actor.id])).rows;actor.group_ids=groups.map(g=>g.group_id);if(row.source?.external!==true){if(!space||space.state!=='active'||space.kind==='personal'&&space.owner_id!==actor.id||!policyAllows(space.policy??{},actor,'write').allowed||!await checkTagAccess(db,actor,row.tag_ids??[]))fail(403,'STORAGE_WRITE_REVOKED','Candidate write authority is no longer valid');}const b=await binding(db,tenant,row.space_id);if(b.mode!=='managed_readwrite'||!b.capabilities.create_only)fail(409,'READONLY_STORAGE','Managed write is unavailable');const c=await connection(db,tenant,b.connection_id);const locator=row.locator?.key?row.locator:job.payload.locator;const managed=(await db.query('SELECT * FROM managed_objects WHERE tenant_id=$1 AND binding_id=$2 AND key=$3 FOR UPDATE',[tenant,b.id,locator.key])).rows[0];if(!managed)fail(409,'OWNED_MANIFEST_REQUIRED','A durable owned manifest is required');return {row,b,c,locator,managed};});
  const {row,b,c,locator,managed}=data;if(row.storage_state==='ready')return;
  const local=await hashLocal(engine.ctx.config.dataDir,row.local_path);if(local.sha256!==row.sha256||local.size_bytes!==Number(row.size_bytes))fail(409,'INTEGRITY_MISMATCH','Candidate bytes changed');
  const disk=await reserveDisk(engine.ctx,actor,row.id+':verified','snapshot',local.size_bytes,c.id,job),temporary=await reserveDisk(engine.ctx,actor,row.id+':verified','temporary',local.size_bytes,c.id,job);
  const adapter=await engine.metered(c,actor,job);await current(engine,actor,job,b,c);let stored:Row|undefined;
  const existingMultipart=await engine.ctx.tx(actor,async db=>(await db.query('SELECT id FROM storage_upload_manifests WHERE tenant_id=$1 AND managed_object_id=$2',[tenant,managed.id])).rows[0]);
  if(managed.state==='unknown'&&!existingMultipart){
    try {stored=await adapter.head({key:managed.key});const remote=await adapter.openReadExact({key:managed.key,version_id:stored.version_id,etag:stored.etag,size_bytes:local.size_bytes});await materialize(engine.ctx.config.dataDir,tenant,row.id,remote.stream,MAX_FILE_BYTES,{sha256:row.sha256,size_bytes:local.size_bytes},()=>current(engine,actor,job,b,c));}catch(e){if(normalizedStorageError(e).code!=='SOURCE_MISSING')throw e;}
  }
  const multipartEnabled=local.size_bytes>=5*1024*1024&&await engine.ctx.tx(actor,async db=>(await db.query('SELECT settings FROM tenants WHERE id=$1',[tenant])).rows[0]?.settings?.storage_multipart_enabled===true);if(existingMultipart&&!multipartEnabled)fail(409,'MULTIPART_RECONCILIATION_REQUIRED','The existing multipart effect must be reconciled before another write path');
  if(!stored&&multipartEnabled){const {writeMultipart}=await import('./multipart.js');stored=await writeMultipart(engine,actor,job,data,local,adapter);}
  if(!stored){await engine.ctx.tx(actor,async db=>{await assertJob(db,job);await db.query('UPDATE managed_objects SET state=\'unknown\' WHERE tenant_id=$1 AND id=$2',[tenant,managed.id]);await assertJob(db,job);});stored=await adapter.putNew({key:managed.key,binding_id:b.id,binding_prefix:b.prefix,sha256:row.sha256},createReadStream(local.path),local.size_bytes);}
  if(!stored.etag&&!stored.version_id)fail(409,'EXACT_IDENTITY_REQUIRED','Provider did not return a stable stored identity');
  const remote=await adapter.openReadExact({key:managed.key,version_id:stored.version_id,etag:stored.etag,size_bytes:local.size_bytes});const verified=await materialize(engine.ctx.config.dataDir,tenant,row.id,remote.stream,MAX_FILE_BYTES,{sha256:row.sha256,size_bytes:local.size_bytes},()=>current(engine,actor,job,b,c));
  await retainDisk(engine.ctx,actor,disk,verified.size_bytes,job);await releaseDisk(engine.ctx,actor,temporary);
  const fixed={...locator,etag_opaque:stored.etag,provider_version_id:stored.version_id,snapshot_locator:{kind:'verified_cache',path:verified.path}};
  await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const now=await binding(db,tenant,row.space_id);if(now.revision!==b.revision||now.config_revision!==c.config_revision)fail(409,'STORAGE_GENERATION_CHANGED','Binding changed before write completion');await db.query('UPDATE managed_objects SET state=\'ready\',etag=$3,provider_version_id=$4 WHERE tenant_id=$1 AND id=$2',[tenant,managed.id,stored!.etag??null,stored!.version_id??null]);await db.query('UPDATE file_versions SET storage_state=\'ready\',locator=$3 WHERE tenant_id=$1 AND id=$2',[tenant,row.id,JSON.stringify(fixed)]);await engine.ctx.audit(db,actor,'storage.write.ready',row.id,{sha256:row.sha256});await assertJob(db,job);});
}
async function transfers(engine:StorageEngine,actor:Actor,job:StorageJob) {
  const data=await loadRun(engine,actor,job);if(!data)return;const {run,b,c}=data;const manifest:Row[]=run.manifest;const stats={objects:0,bytes:0,temporary_bytes:0,requests:0,failed:0,...run.stats};const item=manifest.find(v=>v.state==='planned');
  if(!item){await saveRun(engine,actor,job,run,stats.failed?'completed_mixed':'completed',run.cursor,stats,manifest);return;}
  checkBudget(run,item,stats);
  try{job.payload.active_source_version_id=item.version_id;const source=await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const row=await assertJobVersion(db,actor,item.version_id,'read');if(row.space_id!==run.cursor.source_space_id)fail(404,'VERSION_NOT_FOUND','Source version is outside the frozen manifest');const f=(await db.query('SELECT revision,released_version_id FROM files WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,row.file_id])).rows[0];if(row.sha256!==item.source_sha256||row.snapshot_revision!==item.source_snapshot_revision||storageDigest(row.locator)!==item.source_locator_digest||f.revision!==item.source_file_revision||f.released_version_id!==row.id)fail(412,'REVISION_MISMATCH','The frozen transfer source changed');return row;});
    const disk=await reserveDisk(engine.ctx,actor,item.candidate_id,'snapshot',Number(source.size_bytes),c.id,job),temporary=await reserveDisk(engine.ctx,actor,item.candidate_id,'temporary',Number(source.size_bytes),c.id,job);
    const read=await engine.readVersion(actor,source,job);const copy=await materialize(engine.ctx.config.dataDir,requireTenant(actor),item.candidate_id,read.stream!,MAX_FILE_BYTES,{sha256:source.sha256,size_bytes:Number(source.size_bytes)},()=>current(engine,actor,job,b,c));
    await engine.ctx.tx(actor,async db=>{await assertJob(db,job);await assertJobVersion(db,actor,item.version_id,'read');});
    await retainDisk(engine.ctx,actor,disk,copy.size_bytes,job);await releaseDisk(engine.ctx,actor,temporary);
    const pending={...source,id:item.candidate_id,file_id:item.file_id,space_id:b.space_id,local_path:copy.path};
    await createCandidate(engine,actor,job,b,item,copy,{tenant_id:actor.tenant_id,space_id:b.space_id,stability_mode:'local',path:copy.path},{external:true,origin:'transfer',source_version_ids:[source.id],source_version_id:source.id,run_id:run.id},'writing');
    const persisted=await engine.persistCandidate(actor,pending,job);await engine.ctx.tx(actor,async db=>{await assertJob(db,job);await db.query('UPDATE file_versions SET storage_state=$3,locator=$4 WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,item.candidate_id,persisted.state,JSON.stringify(persisted.locator)]);await assertJob(db,job);});item.state='candidate';stats.objects++;stats.bytes+=copy.size_bytes;stats.temporary_bytes+=copy.size_bytes;
  }catch(e){const error=normalizedStorageError(e);if(mustPropagateStorageControl(error.code))throw error;item.state='failed';item.error_code=error.code;stats.failed++;}
  await saveRun(engine,actor,job,run,manifest.some(v=>v.state==='planned')?'queued':stats.failed?'completed_mixed':'completed',run.cursor,stats,manifest,manifest.some(v=>v.state==='planned'));
}

async function reconcile(engine:StorageEngine,actor:Actor,job:StorageJob) {
  const loaded=await loadRun(engine,actor,job);if(!loaded)return;
  if(!loaded.run.cursor.phase||loaded.run.cursor.phase==='discover')return scan(engine,actor,job,true);
  const {run,b,c}=loaded,cursor={...run.cursor},stats={objects:0,requests:0,bytes:0,seconds:0,verified:0,missing:0,unknown:0,changed:0,...run.stats},budget={...defaultScanBudget,...run.budget};
  const adapter=await engine.metered(c,actor,job,run);const started=Date.now();
  if(stats.requests>=budget.requests||stats.seconds>=budget.seconds){await saveRun(engine,actor,job,run,'partial',cursor,stats,[]);return;}
  const versions=cursor.phase==='verify_versions';
  const records=await engine.ctx.tx(actor,async db=>{await assertJob(db,job);if(versions)return (await db.query("SELECT id,locator->>'key' AS key,locator->>'provider_version_id' AS version_id,locator->>'etag_opaque' AS etag,size_bytes FROM file_versions WHERE tenant_id=$1 AND locator->>'binding_id'=$2 AND id>coalesce($3::uuid,'00000000-0000-0000-0000-000000000000') AND storage_state<>'purged' ORDER BY id LIMIT 25",[actor.tenant_id,b.id,cursor.verification_cursor??null])).rows;
    return (await db.query("SELECT id,key,version_id,etag,size_bytes FROM storage_objects WHERE tenant_id=$1 AND binding_id=$2 AND scan_id IS DISTINCT FROM $3::uuid AND id>coalesce($4::uuid,'00000000-0000-0000-0000-000000000000') AND state NOT IN('directory','symlink') ORDER BY id LIMIT 25",[actor.tenant_id,b.id,run.id,cursor.verification_cursor??null])).rows;});
  let consumed=0;
  for(const object of records){if(stats.requests>=budget.requests||stats.seconds+(Date.now()-started)/1000>=budget.seconds)break;
    await current(engine,actor,job,b,c);assertScope(b.prefix,object.key);
    if(!versions)await engine.ctx.tx(actor,async db=>{await assertJob(db,job);await db.query("UPDATE storage_objects SET state='missing_suspected',updated_at=now() WHERE tenant_id=$1 AND id=$2 AND scan_id IS DISTINCT FROM $3",[actor.tenant_id,object.id,run.id]);await assertJob(db,job);});
    let outcome='present';try{await adapter.head({key:object.key,version_id:object.version_id||undefined,etag:object.etag||undefined,size_bytes:Number(object.size_bytes)});}catch(error){const safe=normalizedStorageError(error);if(mustPropagateStorageControl(safe.code))throw safe;outcome=safe.code==='SOURCE_MISSING'?'source_missing':safe.code==='SOURCE_CHANGED'?'source_changed':'source_unknown';}
    stats.requests++;stats.verified++;if(outcome==='source_missing')stats.missing++;if(outcome==='source_changed')stats.changed++;if(outcome==='source_unknown')stats.unknown++;
    await engine.ctx.tx(actor,async db=>{await assertJob(db,job);const active=(await db.query('SELECT state FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,run.id])).rows[0];if(!active||!['queued','running'].includes(active.state))fail(409,'STORAGE_RUN_STOPPED','The reconciliation was paused or cancelled');
      if(!versions)await db.query("UPDATE storage_objects SET state=$3,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND scan_id IS DISTINCT FROM $4",[actor.tenant_id,object.id,outcome==='present'?'discovered':outcome,run.id]);
      if(outcome!=='present'){const {blockSource}=await import('./lifecycle.js');await blockSource(db,actor,c.id,object.key,outcome,{version_id:object.version_id??''});await engine.ctx.audit(db,actor,'storage.source.blocked',versions?object.id:null,{connection_id:c.id,error_code:outcome});}
      cursor.verification_cursor=object.id;await db.query('UPDATE storage_runs SET cursor=$3,stats=stats || $4::jsonb,updated_at=now() WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,run.id,JSON.stringify(cursor),statsJSON(stats)]);await assertJob(db,job);
    });consumed++;
  }
  stats.seconds+=(Date.now()-started)/1000;const exhausted=records.length<25&&consumed===records.length;
  if(exhausted&&!versions){cursor.phase='verify_versions';cursor.verification_cursor=null;await saveRun(engine,actor,job,run,'queued',cursor,stats,[],true);}
  else if(exhausted){cursor.phase='complete';await saveRun(engine,actor,job,run,stats.unknown?'completed_mixed':'completed',cursor,stats,[]);}
  else {const partial=stats.requests>=budget.requests||stats.seconds>=budget.seconds;await saveRun(engine,actor,job,run,partial?'partial':'queued',cursor,stats,[],!partial);}
}
async function purge(engine:StorageEngine,actor:Actor,job:StorageJob) {
  await engine.ctx.tx(actor,async db=>{await assertJob(db,job);await engine.ctx.audit(db,actor,'storage.purge.manual_required',job.payload.managed_object_id,{reason:'retention_reference_race_not_proven_safe'});await assertJob(db,job);});
  fail(409,'MANUAL_PURGE_REQUIRED','Automatic physical purge is disabled; manual retention and exact-version reconciliation is required');
}
export async function runStorageJob(engine:StorageEngine,actor:Actor,job:StorageJob) {
  switch(job.kind){case 'storage.scan':return scan(engine,actor,job);case 'storage.reconcile':return reconcile(engine,actor,job);case 'storage.import':return imports(engine,actor,job);case 'storage.write':return write(engine,actor,job);case 'storage.transfer':return transfers(engine,actor,job);case 'storage.purge':return purge(engine,actor,job);default:fail(400,'UNKNOWN_STORAGE_JOB','Unknown storage job kind');}
}
