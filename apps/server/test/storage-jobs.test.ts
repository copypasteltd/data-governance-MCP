import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID,randomBytes,createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { mkdtemp,rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { StorageEngine } from '../src/storage/service.js';
import { runStorageJob } from '../src/storage/jobs.js';
import { normalizeTarget } from '../src/storage/config.js';
import { encryptCredentials } from '../src/storage/credentials.js';
import type { Row,StorageAdapter,StorageJob } from '../src/storage/model.js';

function fixtures(dataDir:string,kind='storage.scan') {
  const actor:Actor={id:randomUUID(),tenant_id:randomUUID(),email:'test@example.invalid',name:'Test',roles:['tenant_admin'],platform_admin:false,group_ids:[],kind:'web',scopes:[],session_id:'job'};
  const target=normalizeTarget({provider:'s3',bucket:'test-bucket',region:'us-east-1',prefix:'docs/',mode:'source_readonly'});const key=randomBytes(32);
  const c:Row={...target,id:randomUUID(),tenant_id:actor.tenant_id,config_revision:1,credential_revision:1,state:'ready_readonly',capabilities:{list:true,head:true}};c.encrypted_credentials=encryptCredentials(key,actor.tenant_id!,c.id,1,{access_key_id:'FAKEACCESS',secret_access_key:'fake-secret-for-test'});
  const b:Row={id:randomUUID(),tenant_id:actor.tenant_id,space_id:randomUUID(),connection_id:c.id,prefix:'docs/',mode:'source_readonly',state:'active',revision:1,config_revision:1,credential_revision:1,connection_state:c.state,capabilities:c.capabilities,bucket:c.bucket,namespace_id:c.namespace_id};
  const run:Row={id:randomUUID(),tenant_id:actor.tenant_id,connection_id:c.id,binding_id:b.id,kind:kind.split('.')[1],state:'queued',cursor:{binding_revision:1,config_revision:1,confirm_local_snapshot:true},budget:{objects:10000,requests:100,bytes:1073741824,temporary_bytes:2147483648,seconds:120},stats:{},manifest:[]};
  const job:StorageJob={id:randomUUID(),tenant_id:actor.tenant_id!,kind,payload:{run_id:run.id},lease_token:'4',created_by:actor.id};const queries:{sql:string;values:any[]}[]=[],calls:string[]=[],audits:string[]=[],candidates:Row[]=[],jobs:Row[]=[],objects:Row[]=[];let lease=true;let loseAfterList=false;let list=0;
  const db={async query(sql:string,values:any[]=[]):Promise<any>{queries.push({sql,values});

    if(sql.startsWith('SELECT m.roles'))return {rows:[{roles:['tenant_admin']}]};
    if(sql.startsWith('SELECT settings FROM tenants'))return {rows:[{settings:{}}]};
    if(sql.startsWith('INSERT INTO storage_usage_daily'))return {rows:[{usage_date:'2026-12-01',requests_reserved:0,requests_actual:0,bytes_reserved:0,bytes_actual:0}]};
    if(sql.startsWith('SELECT budget,stats FROM storage_runs'))return {rows:[{budget:run.budget,stats:run.stats}]};
    if(sql.startsWith('SELECT * FROM storage_disk_reservations'))return {rows:[]};
    if(sql.startsWith('SELECT coalesce(sum('))return {rows:[{total:'0'}]};
    if(sql.startsWith('SELECT id FROM jobs'))return {rows:lease?[{id:job.id}]:[]};
    if(sql.startsWith('SELECT * FROM storage_runs'))return {rows:[run]};
    if(sql.startsWith('SELECT state FROM storage_runs'))return {rows:[{state:run.state}]};
    if(sql.startsWith('SELECT space_id FROM storage_bindings'))return {rows:[{space_id:b.space_id}]};
    if(sql.startsWith('SELECT b.*, c.state'))return {rows:[{...b,connection_state:c.state,config_revision:c.config_revision}]};
    if(sql.startsWith('SELECT * FROM storage_connections'))return {rows:[c]};
    if(sql.includes('pg_advisory_xact_lock'))return {rows:[]};
    if(sql.startsWith('SELECT id FROM file_versions'))return {rows:candidates.filter(v=>v.id===values[1])};
    if(sql.startsWith('INSERT INTO file_versions')){candidates.push({id:values[0],sha256:values[7],local_path:values[8],state:'queued_review',storage_state:values[9],locator:JSON.parse(values[10]),source:JSON.parse(values[11])});return {rows:[]};}
    if(sql.startsWith('INSERT INTO jobs')){jobs.push({id:values[0],kind:values[2],payload:JSON.parse(values[3])});return {rows:[]};}
    if(sql.startsWith('INSERT INTO storage_objects')){objects.push({key:values[4]});return {rows:[]};}
    if(sql.startsWith('UPDATE storage_runs SET cursor')){run.cursor=JSON.parse(values[2]);run.stats={...run.stats,...JSON.parse(values[3])};return {rows:[]};}
    if(sql.startsWith('UPDATE storage_runs SET state')){run.state=values[2];run.cursor=JSON.parse(values[3]);run.stats={...run.stats,...JSON.parse(values[4])};run.manifest=JSON.parse(values[5]);return {rows:[]};}
    if(sql.startsWith('INSERT ')||sql.startsWith('UPDATE '))return {rows:[]};
    throw new Error('Unhandled fake SQL: '+sql);
  }};
  const content=Buffer.from('exact imported content');const adapter:StorageAdapter={target:c as any,async listPage(_prefix,cursor,limit){calls.push('list');assert.equal(limit,500);list++;if(loseAfterList)lease=false;return {objects:[{key:'docs/a'+list+'.txt',etag:'opaque',size_bytes:content.length},{key:'docs/_ekg/'+b.id+'/snapshots/internal',etag:'private',size_bytes:1}],next_cursor:'page-'+list};},async head(o){calls.push('head');return {key:o.key,etag:'opaque',size_bytes:content.length};},async openReadExact(o){calls.push('get');assert.equal(o.etag,'opaque');return {key:o.key,etag:'opaque',size_bytes:content.length,stream:Readable.from(content)};},async putNew(){calls.push('put');throw new Error('No write allowed');},async deleteOwned(){calls.push('delete');throw new Error('No delete allowed');},close(){}};
  const ctx={config:{storageKey:key,dataDir},tx:async(_actor:Actor,fn:any)=>fn(db),audit:async(_db:any,_actor:Actor,event:string)=>{audits.push(event);return randomUUID();}} as unknown as Context;
  const engine=new StorageEngine(ctx,{adapterFactory:async()=>adapter});return {actor,c,b,run,job,queries,calls,audits,candidates,jobs,objects,engine,content,setLoseLease(){loseAfterList=true;},setPaused(){c.state='paused';}};
}
test('scan dispatch reads at most 2 metadata pages, no Get and excludes reserved objects',async()=>{const f=fixtures('.');await runStorageJob(f.engine,f.actor,f.job);assert.deepEqual(f.calls,['list','list']);assert.equal(f.objects.length,2);assert.equal(f.run.state,'queued');assert.equal(f.run.cursor.continuation,'page-2');assert.equal(f.jobs.length,1);assert.equal(f.jobs[0]?.kind,'storage.scan');assert.ok(!f.queries.some(q=>/DELETE FROM|source_missing|missing_suspected/.test(q.sql)));});
test('lost lease after provider response cannot commit discovered rows or cursor',async()=>{const f=fixtures('.');f.setLoseLease();await assert.rejects(runStorageJob(f.engine,f.actor,f.job),e=>(e as ApiError).code==='LEASE_LOST');assert.deepEqual(f.calls,['list']);assert.equal(f.objects.length,0);assert.equal(f.jobs.length,0);assert.equal(f.run.cursor.continuation,undefined);});
test('import freezes conditional identity, calculates actual SHA and queues review not release',async()=>{
  const root=await mkdtemp(join(tmpdir(),'ekg-import-test-'));try{const f=fixtures(root,'storage.import');const item={object_id:randomUUID(),key:'docs/a.txt',etag:'opaque',version_id:'',size_bytes:f.content.length,candidate_id:randomUUID(),file_id:randomUUID(),submission_id:randomUUID(),file_name:'a.txt',state:'planned'};f.run.manifest=[item];await runStorageJob(f.engine,f.actor,f.job);assert.deepEqual(f.calls,['head','get']);assert.equal(f.candidates.length,1);const candidate=f.candidates[0]!;assert.equal(candidate.sha256,createHash('sha256').update(f.content).digest('hex'));assert.equal(candidate.state,'queued_review');assert.equal(candidate.source.external,true);assert.equal(candidate.locator.stability_mode,'platform_snapshot');assert.ok(f.jobs.some(j=>j.kind==='content.parse'));assert.ok(!f.queries.some(q=>q.sql.includes('released_version_id')));assert.equal(f.run.state,'completed');}finally{await rm(root,{recursive:true,force:true});}
});
test('unversioned readonly import without confirmed snapshot does not Get',async()=>{const f=fixtures('.','storage.import');f.run.cursor.confirm_local_snapshot=false;f.run.manifest=[{object_id:randomUUID(),key:'docs/a.txt',etag:'opaque',size_bytes:f.content.length,state:'planned'}];await runStorageJob(f.engine,f.actor,f.job);assert.deepEqual(f.calls,['head']);assert.equal(f.candidates.length,0);assert.equal(f.run.manifest[0].error_code,'SNAPSHOT_CONFIRMATION_REQUIRED');});
test('connection pause blocks scheduled scan and retained snapshot before bytes',async()=>{const f=fixtures('.');f.setPaused();await assert.rejects(runStorageJob(f.engine,f.actor,f.job),e=>(e as ApiError).code==='STORAGE_PAUSED');const locator={tenant_id:f.actor.tenant_id,space_id:f.b.space_id,binding_id:f.b.id,binding_revision:1,connection_id:f.c.id,namespace_id:f.c.namespace_id,bucket:f.c.bucket,key:'docs/a.txt',snapshot_locator:{kind:'local',path:'not-used'},stability_mode:'platform_snapshot'};assert.equal(await f.engine.isAvailable(f.actor,locator),false);await assert.rejects(f.engine.readVersion(f.actor,{id:randomUUID(),tenant_id:f.actor.tenant_id,space_id:f.b.space_id,storage_state:'ready',sha256:'a'.repeat(64),size_bytes:10,locator}),e=>(e as ApiError).code==='STORAGE_PAUSED');assert.equal(f.calls.length,0);});
