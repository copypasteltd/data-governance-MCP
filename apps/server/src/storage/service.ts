import { createReadStream } from 'node:fs';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../types.js';
import { fail, requireTenant, requireRole, ApiError } from '../types.js';
import type { StorageAdapter, AdapterFactory, Credentials, Row, StorageJob, StorageService, StorageOptions, Capabilities } from './model.js';
import { EMPTY_CAPABILITIES, LIVE_STATES, MAX_FILE_BYTES } from './model.js';
import { createAdapter, normalizedStorageError } from './adapters.js';
import { targetFromRow, assertScope, ownedPrefix } from './config.js';
import { decryptCredentials } from './credentials.js';
import { connection, binding, reserve, assertJob, enqueue, jobActor, admin } from './repository.js';
import { hashLocal, materialize, checkedStream } from './local.js';
import { meteredAdapter,reserveDisk,retainDisk,releaseDisk } from './usage.js';
import { assertJobVersion } from '../authz.js';
import {reconcileProbe,verifyProbe} from './probe.js';

export class StorageEngine implements StorageService {
  private clients=new Map<string,{client:StorageAdapter;last:number;connection_id:string}>();
  private readers=new Set<string>();
  private factory:AdapterFactory;
  constructor(readonly ctx:Context, options:StorageOptions={}) {this.factory=options.adapterFactory??((c,credentials)=>createAdapter(c,credentials,(ctx.config as any).storageEndpointProfiles??[]));}
  close(){for(const v of this.clients.values())v.client.close();this.clients.clear();}
  invalidate(connectionId:string){for(const [key,v] of this.clients)if(v.connection_id===connectionId){v.client.close();this.clients.delete(key);}}
  async adapter(c:Row,credentials?:Credentials) {
    const key=[c.tenant_id,c.id,c.config_revision,c.credential_revision].join(':');
    for(const [k,v] of this.clients)if(Date.now()-v.last>300000){v.client.close();this.clients.delete(k);}
    const currentCredentials=credentials??decryptCredentials(this.ctx.config.storageKey,c);
    const existing=!credentials&&this.clients.get(key);if(existing){existing.last=Date.now();return existing.client;}
    const client=await this.factory(c,currentCredentials);
    if(credentials) return client;
    while(this.clients.size>=16){const oldest=[...this.clients.entries()].sort((a,b)=>a[1].last-b[1].last)[0]!;oldest[1].client.close();this.clients.delete(oldest[0]);}
    this.clients.set(key,{client,last:Date.now(),connection_id:c.id});return client;
  }

  async authorizeIO(actor:Actor,c:Row,job?:StorageJob,adminRequired=false) {
    await this.ctx.tx(actor,async db=>{if(job)await assertJob(db,job);const current=await connection(db,requireTenant(actor),c.id);if(current.config_revision!==c.config_revision||current.credential_revision!==c.credential_revision||['paused','disconnected'].includes(current.state)||(job||LIVE_STATES.includes(c.state))&&!LIVE_STATES.includes(current.state))fail(409,'STORAGE_PAUSED','Storage configuration changed or paused');
      const active=(await db.query("SELECT m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND t.state='active' AND NOT a.disabled",[actor.tenant_id,actor.id])).rows[0];if(!active)fail(403,'STORAGE_ACTOR_REVOKED','Storage actor is no longer active');actor.roles=active.roles;if(adminRequired||job&&job.kind!=='storage.write')admin(actor);if(job?.kind==='storage.write')await assertJobVersion(db,actor,job.payload.version_id,'write');if(job?.kind==='storage.transfer'&&job.payload.active_source_version_id)await assertJobVersion(db,actor,job.payload.active_source_version_id,'read');
    });
  }
  async metered(c:Row,actor:Actor,job?:StorageJob,run?:Row,credentials?:Credentials,adminRequired=false) {const raw=await this.adapter(c,credentials);const wrapped=meteredAdapter(this.ctx,actor,c,raw,()=>this.authorizeIO(actor,c,job,adminRequired),job,run);if(credentials)wrapped.close=()=>raw.close();return wrapped;}
  async scheduleReconcile(actor:Actor,spaceId:string,periodic=false) {
    admin(actor);return this.ctx.tx(actor,async db=>{await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[actor.tenant_id+':reconcile:'+spaceId]);const b=await binding(db,requireTenant(actor),spaceId);const queue=Number((await db.query("SELECT count(*)::int AS count FROM storage_runs WHERE tenant_id=$1 AND state IN('queued','running')",[actor.tenant_id])).rows[0].count);if(queue>=20)fail(429,'STORAGE_QUEUE_LIMIT','Too many active storage runs');const existing=(await db.query("SELECT * FROM storage_runs WHERE tenant_id=$1 AND binding_id=$2 AND kind='reconcile' AND state IN('queued','running') ORDER BY created_at DESC LIMIT 1",[actor.tenant_id,b.id])).rows[0];if(existing)return existing;
      if(periodic){const settings=(await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0]?.settings??{};if(settings.storage_reconcile_enabled!==true)return null;const interval=Math.max(15,Math.min(1440,Number(settings.storage_reconcile_interval_minutes??15)));const recent=(await db.query("SELECT 1 FROM storage_runs WHERE tenant_id=$1 AND binding_id=$2 AND kind='reconcile' AND created_at>now()-($3 * interval '1 minute') LIMIT 1",[actor.tenant_id,b.id,interval])).rows[0];if(recent)return null;}
      const id=randomUUID(),cursor={phase:'discover',generation:randomUUID(),binding_revision:b.revision,config_revision:b.config_revision};const budget={objects:10000,requests:100,bytes:1073741824,temporary_bytes:2147483648,seconds:120};const run=(await db.query("INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,created_by) VALUES($1,$2,$3,$4,'reconcile',$5,$6,$7) RETURNING *",[id,actor.tenant_id,b.connection_id,b.id,JSON.stringify(cursor),JSON.stringify(budget),actor.id])).rows[0];await enqueue(db,actor,'storage.reconcile',{run_id:id,connection_id:b.connection_id,binding_id:b.id});await this.ctx.audit(db,actor,'storage.reconcile.created',id,{periodic});return run;
    });
  }
  async schedulePeriodic() {
    const tenants=(await this.ctx.pool.query("SELECT id FROM tenants WHERE state='active' AND settings->>'storage_reconcile_enabled'='true' ORDER BY last_dispatched_at LIMIT 100")).rows;
    for(const tenant of tenants){const actor:Actor={id:'00000000-0000-0000-0000-000000000000',tenant_id:tenant.id,name:'storage-scheduler',email:'',platform_admin:false,roles:[],group_ids:[],session_id:'storage-scheduler',kind:'web',scopes:[]};
      const candidate=await this.ctx.tx(actor,async db=>{const m=(await db.query("SELECT m.account_id,m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.state='active' AND 'tenant_admin'=ANY(m.roles) AND NOT a.disabled ORDER BY m.created_at LIMIT 1",[tenant.id])).rows[0];if(!m)return null;return {member:m,spaces:(await db.query("SELECT b.space_id FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.state='active' AND c.state IN('ready_readonly','ready_readwrite') ORDER BY b.created_at LIMIT 100",[tenant.id])).rows};});
      if(!candidate)continue;actor.id=candidate.member.account_id;actor.roles=candidate.member.roles;for(const b of candidate.spaces)await this.scheduleReconcile(actor,b.space_id,true);
    }
  }

  async reconcileOwnedForHandoff(actor:Actor,versionId:string){return (await import('./reconcile-owned.js')).reconcileOwnedForHandoff(this,actor,versionId);}
  reconcileProbe(actor:Actor,c:Row){return reconcileProbe(this,actor,c);}
  async testConnection(actor:Actor,c:Row,writeProbe=false,credentials?:Credentials) {
    admin(actor);await this.authorizeIO(actor,c);admin(actor);const reservation=await reserve(this.ctx,actor,c); // No SDK construction/call before cross-tenant reservation succeeds.
    if(writeProbe&&c.capabilities?.probe?.state==='unknown')fail(409,'PROBE_RECONCILIATION_REQUIRED','An unknown probe must be reconciled before another write probe');
    const adapter=await this.metered(c,actor,undefined,undefined,credentials,true),capabilities:Capabilities={...EMPTY_CAPABILITIES};let probe:Row|undefined;
    try {
      const page=await adapter.listPage(c.prefix,undefined,1);capabilities.list=true;
      const sample=page.objects.find(o=>o.kind!=='directory'&&o.kind!=='symlink');
      if(sample){await adapter.head(sample);capabilities.head=true;capabilities.conditional_get=!!sample.etag;}
      if(writeProbe&&c.capabilities?.probe?.state==='retained') {
        const old=c.capabilities.probe;
        const previous=await verifyProbe(adapter,old);
        let enforced=false;try{await adapter.putNew({...old,binding_id:reservation.binding_id},randomBytes(32),32);}catch(e){if(normalizedStorageError(e).code==='SOURCE_CHANGED')enforced=true;else throw e;}
        if(!enforced)fail(409,'CREATE_ONLY_UNSUPPORTED','The provider did not enforce conditional creation');
        capabilities.create_only=true;capabilities.head=true;capabilities.conditional_get=!!previous.etag;
      } else if(writeProbe) {
        if(c.mode!=='managed_readwrite')fail(409,'READONLY_STORAGE','A read-only source cannot run a write probe');
        const body=randomBytes(32),sha256=createHash('sha256').update(body).digest('hex');probe={id:randomUUID(),key:ownedPrefix(c.prefix,reservation.binding_id)+'probes/'+randomUUID(),binding_id:reservation.binding_id,sha256,size_bytes:body.length};
        await this.ctx.tx(actor,async db=>{
          const current=await connection(db,requireTenant(actor),c.id,true);if(current.config_revision!==c.config_revision||current.credential_revision!==c.credential_revision)fail(412,'REVISION_MISMATCH','The configuration has changed');if(current.capabilities?.probe)fail(409,'PROBE_RECONCILIATION_REQUIRED','An existing probe must be reconciled before another write');
          await db.query('UPDATE storage_reservations SET state=\'unknown\' WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,reservation.id]);
          // Probe binding is not yet a space binding: track it in a run-free connection capability manifest before any remote write.
          await db.query('UPDATE storage_connections SET capabilities=capabilities || $3::jsonb WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,c.id,JSON.stringify({probe:{...probe,state:'unknown',reservation_id:reservation.id}})]);
          await this.ctx.audit(db,actor,'storage.probe.start',c.id,{probe_id:probe!.id});
        });
        const stored=await adapter.putNew(probe as any,body,body.length);probe={...probe,reservation_id:reservation.id,provider_version_id:stored.version_id,etag:stored.etag,state:'retained'};await verifyProbe(adapter,probe);
        let atomic=false;
        try {await adapter.putNew(probe as any,randomBytes(32),32);}catch(e){if(normalizedStorageError(e).code==='SOURCE_CHANGED')atomic=true;else throw e;}
        if(!atomic)fail(409,'CREATE_ONLY_UNSUPPORTED','The provider did not enforce conditional creation');
        capabilities.create_only=true;capabilities.head=true;capabilities.conditional_get=!!stored.etag;
      }
      if(writeProbe&&probe)await verifyProbe(adapter,probe);
      const state=c.mode==='managed_readwrite'&&capabilities.create_only?'ready_readwrite':'ready_readonly';
      const detail={...capabilities,probe:probe??c.capabilities?.probe??null,version_support:'unverified',tested_at:new Date().toISOString()};
      if(!credentials) await this.ctx.tx(actor,async db=>{
        const current=await connection(db,requireTenant(actor),c.id,true);if(current.config_revision!==c.config_revision||current.credential_revision!==c.credential_revision)fail(412,'REVISION_MISMATCH','The configuration has changed');if(current.capabilities?.probe?.id!==(probe?.id??c.capabilities?.probe?.id))fail(412,'PROBE_RECONCILIATION_REQUIRED','A concurrent probe cannot be overwritten by test results');
        await db.query('UPDATE storage_connections SET state=$3,capabilities=$4,updated_at=now() WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,c.id,state,JSON.stringify(detail)]);
        await db.query('UPDATE storage_reservations SET state=CASE WHEN state=\'unknown\' AND $3 THEN state ELSE \'active\' END WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,reservation.id,!!c.capabilities?.probe&&c.capabilities.probe.state==='unknown']);await this.ctx.audit(db,actor,'storage.test.completed',c.id,{state,write_probe:writeProbe});
      });
      return {state,capabilities:detail,reservation_id:reservation.id};
    }catch(error){const safe=normalizedStorageError(error);if(!credentials)await this.ctx.tx(actor,async db=>{
      await db.query('UPDATE storage_connections SET state=$3,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND config_revision=$4 AND credential_revision=$5',[actor.tenant_id,c.id,safe.code==='BLOCKED_CREDENTIALS'?'invalid_credentials':safe.code==='INSUFFICIENT_STORAGE_SCOPE'?'insufficient_scope':'degraded',c.config_revision,c.credential_revision]);
      await this.ctx.audit(db,actor,'storage.test.failed',c.id,{error_code:safe.code,probe_unknown:!!probe});
    });throw safe;}finally{if(credentials)adapter.close();}
  }
  async currentBinding(actor:Actor,space:string){return this.ctx.tx(actor,db=>binding(db,requireTenant(actor),space));}
  async assertSource(actor:Actor,locator:Row,depth=0) {
    const tenant=requireTenant(actor);if(locator.tenant_id!==tenant)fail(404,'STORAGE_VERSION_NOT_FOUND','Storage version not found');
    if(depth>30)fail(409,'SOURCE_CONSTRAINT_LIMIT','Source constraints require review');for(const source of locator.source_constraints??[])await this.assertSource(actor,source,depth+1);
    if(locator.stability_mode==='local')return;
    const b=await this.currentBinding(actor,locator.space_id);
    if(b.id!==locator.binding_id||b.revision!==locator.binding_revision||b.connection_id!==locator.connection_id||b.namespace_id!==locator.namespace_id||b.bucket!==locator.bucket)fail(409,'STORAGE_SOURCE_CHANGED','The source binding has changed');
    assertScope(b.prefix,locator.key);
  }
  async isAvailable(actor:Actor,locator:Row) {try{await this.assertSource(actor,locator);return true;}catch{return false;}}
  async persistCandidate(actor:Actor,row:Row,job?:StorageJob):Promise<{locator:Row;state:string}> {
    const tenant=requireTenant(actor);if(row.tenant_id!==tenant)fail(404,'CANDIDATE_NOT_FOUND','Candidate not found');
    const stored=await this.ctx.tx(actor,async db=>{
      const space=(await db.query('SELECT id FROM spaces WHERE tenant_id=$1 AND id=$2 AND state=\'active\'',[tenant,row.space_id])).rows[0];if(!space)fail(404,'SPACE_NOT_FOUND','Space not found');
      return (await db.query('SELECT * FROM storage_bindings WHERE tenant_id=$1 AND space_id=$2',[tenant,row.space_id])).rows[0];
    });
    if(!stored){const verified=await hashLocal(this.ctx.config.dataDir,row.local_path);if(verified.sha256!==row.sha256||verified.size_bytes!==Number(row.size_bytes))fail(409,'INTEGRITY_MISMATCH','Candidate bytes do not match');const locator={tenant_id:tenant,space_id:row.space_id,stability_mode:'local',sha256:row.sha256,size:verified.size_bytes,path:verified.path};await this.ctx.tx(actor,async db=>{await db.query('UPDATE file_versions SET storage_state=\'ready\',locator=$3 WHERE tenant_id=$1 AND id=$2',[tenant,row.id,JSON.stringify(locator)]);});return {state:'ready',locator};}
    const b=await this.currentBinding(actor,row.space_id);if(b.mode!=='managed_readwrite'||!b.capabilities?.create_only)fail(409,'READONLY_STORAGE','Uploads require a verified managed binding');
    const locator={tenant_id:tenant,space_id:row.space_id,binding_id:b.id,binding_revision:b.revision,connection_id:b.connection_id,namespace_id:b.namespace_id,bucket:b.bucket,key:ownedPrefix(b.prefix,b.id)+'objects/'+row.file_id+'/'+row.id+'/'+randomUUID(),size:Number(row.size_bytes),sha256:row.sha256,stability_mode:'platform_snapshot'};
    return this.ctx.tx(actor,async db=>{
      if(job)await assertJob(db,job);
      const previous=(await db.query('SELECT storage_state,locator FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[tenant,row.id])).rows[0];
      if(!previous)fail(404,'CANDIDATE_NOT_FOUND','Candidate must be committed before storage persistence');
      if(previous.locator?.binding_id)return {state:previous.storage_state,locator:previous.locator};
      await db.query('INSERT INTO managed_objects(id,tenant_id,connection_id,binding_id,key,sha256,size_bytes,state) VALUES($1,$2,$3,$4,$5,$6,$7,\'planned\')',[randomUUID(),tenant,b.connection_id,b.id,locator.key,row.sha256,row.size_bytes]);
      await db.query('UPDATE file_versions SET storage_state=\'writing\',locator=$3 WHERE tenant_id=$1 AND id=$2',[tenant,row.id,JSON.stringify(locator)]);
      await enqueue(db,actor,'storage.write',{version_id:row.id,connection_id:b.connection_id,binding_id:b.id,locator});
      if(job)await assertJob(db,job);
      return {state:'writing',locator};
    });
  }
  async readVersion(actor:Actor,row:Row,job?:StorageJob) {
    const tenant=requireTenant(actor);if(row.tenant_id!==tenant)fail(404,'STORAGE_VERSION_NOT_FOUND','Storage version not found');
    const locator:Row=row.locator??{tenant_id:tenant,space_id:row.space_id,stability_mode:'local',path:row.local_path};
    if(!row.sha256||row.storage_state!=='ready'&&row.storage_state!=='local')fail(409,'STORAGE_NOT_READY','Version storage is not ready');
    await this.assertSource(actor,locator);
    if(this.readers.size>=2||this.readers.has(tenant))fail(429,'STORAGE_BUSY','Storage reader capacity is busy',true);
    this.readers.add(tenant);
    try {
      let path:string;
      if(locator.stability_mode==='local'||locator.snapshot_locator?.kind==='local') {
        if(locator.stability_mode!=='local'){const c=await this.ctx.tx(actor,db=>connection(db,tenant,locator.connection_id));const adapter=await this.metered(c,actor,job);const head=await adapter.head({key:locator.key,version_id:locator.provider_version_id,etag:locator.etag_opaque,size_bytes:Number(row.size_bytes)});await (await import('./restore.js')).assertColdReady(adapter,head);}
        const checked=await hashLocal(this.ctx.config.dataDir,locator.snapshot_locator?.path??locator.path??row.local_path);
        if(checked.sha256!==row.sha256||checked.size_bytes!==Number(row.size_bytes))fail(409,'INTEGRITY_MISMATCH','Stored bytes do not match the reviewed version');path=checked.path;
      } else {
        const c=await this.ctx.tx(actor,db=>connection(db,tenant,locator.connection_id));const adapter=await this.metered(c,actor,job);
        const disk=await reserveDisk(this.ctx,actor,row.id+':verified','snapshot',Number(row.size_bytes),c.id),temporary=await reserveDisk(this.ctx,actor,row.id+':verified','temporary',Number(row.size_bytes),c.id);
        const head=await adapter.head({key:locator.key,version_id:locator.provider_version_id,etag:locator.etag_opaque,size_bytes:Number(row.size_bytes)});await (await import('./restore.js')).assertColdReady(adapter,head);const remote=await adapter.openReadExact({key:locator.key,version_id:locator.provider_version_id,etag:locator.etag_opaque,size_bytes:Number(row.size_bytes)});
        const copy=await materialize(this.ctx.config.dataDir,tenant,row.id,remote.stream,MAX_FILE_BYTES,{sha256:row.sha256,size_bytes:Number(row.size_bytes)},()=>this.assertSource(actor,locator));await retainDisk(this.ctx,actor,disk,copy.size_bytes);await releaseDisk(this.ctx,actor,temporary);path=copy.path;
      }
      await this.assertSource(actor,locator);
      const stream=checkedStream(path,async()=>{await this.assertSource(actor,locator);if(job)await this.ctx.tx(actor,async db=>{await assertJob(db,job);await assertJobVersion(db,actor,row.id,'read');});});
      const release=()=>this.readers.delete(tenant);stream.once('close',release);stream.once('end',release);stream.once('error',release);
      // A verified stream is returned, never an unguarded remote URL or an unverified partial body.
      return {stream};
    }catch(e){this.readers.delete(tenant);const safe=normalizedStorageError(e);if(['INTEGRITY_MISMATCH','SOURCE_CHANGED','SOURCE_MISSING'].includes(safe.code))await this.ctx.tx(actor,async db=>{if(job)await assertJob(db,job);await db.query('UPDATE file_versions SET storage_state=$3 WHERE tenant_id=$1 AND id=$2',[tenant,row.id,safe.code==='INTEGRITY_MISMATCH'?'integrity_mismatch':'unavailable']);if(locator.connection_id){const {blockSource}=await import('./lifecycle.js');await blockSource(db,actor,locator.connection_id,locator.key,safe.code==='INTEGRITY_MISMATCH'?'integrity_mismatch':safe.code==='SOURCE_MISSING'?'source_missing':'source_changed',{version_id:locator.provider_version_id??''});}if(job)await assertJob(db,job);});throw safe;}
  }
  async runJob(job:StorageJob):Promise<void> {
    const actor=await jobActor(this.ctx,job);if(job.kind!=='storage.write')admin(actor);
    const {runStorageJob}=await import('./jobs.js');return runStorageJob(this,actor,job);
  }
}
