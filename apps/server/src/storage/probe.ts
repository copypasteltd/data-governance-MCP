import {createHash,randomBytes} from 'node:crypto';
import type {Actor} from '@ekg/contracts';
import type {StorageEngine} from './service.js';
import type {Row,StorageAdapter} from './model.js';
import {fail,requireTenant} from '../types.js';
import {admin,connection} from './repository.js';
import {assertOwned} from './config.js';
import {normalizedStorageError} from './adapters.js';
/** Only an exact pre-written ownership manifest can recover an uncertain remote write. */
export async function verifyProbe(adapter:StorageAdapter,probe:Row){
 if(!/^[a-f0-9]{64}$/.test(probe.sha256)||probe.size_bytes!==32)fail(409,'INVALID_PROBE_MANIFEST','The stored probe manifest is invalid');
 const info=await adapter.head({key:probe.key,version_id:probe.provider_version_id,etag:probe.etag,size_bytes:32});
 if(!info.etag&&!info.version_id)fail(409,'EXACT_IDENTITY_REQUIRED','Probe recovery requires a fixed remote identity');
 if(info.metadata?.['ekg-binding']!==probe.binding_id||info.metadata?.['ekg-sha256']!==probe.sha256)fail(409,'PROBE_OWNERSHIP_MISMATCH','Remote probe ownership is not proven');
 const remote=await adapter.openReadExact({key:probe.key,version_id:info.version_id,etag:info.etag,size_bytes:32});
 const hash=createHash('sha256');let bytes=0;try{for await(const chunk of remote.stream){bytes+=chunk.length;if(bytes>32)fail(409,'INTEGRITY_MISMATCH','Probe bytes exceeded the owned manifest');hash.update(chunk);}}finally{remote.stream.destroy();}
 if(bytes!==32||hash.digest('hex')!==probe.sha256)fail(409,'INTEGRITY_MISMATCH','Probe bytes do not match the owned manifest');
 await adapter.head({key:probe.key,version_id:info.version_id,etag:info.etag,size_bytes:32});return info;
}
export async function reconcileProbe(engine:StorageEngine,actor:Actor,initial:Row){
 admin(actor);await engine.authorizeIO(actor,initial);admin(actor);
 const tenant=requireTenant(actor),{c,probe}=await engine.ctx.tx(actor,async db=>{const c=await connection(db,tenant,initial.id,true);const probe=c.capabilities?.probe;if(!probe||!['unknown','retained'].includes(probe.state))fail(409,'PROBE_RECONCILIATION_NOT_REQUIRED','There is no owned probe to reconcile');const r=(await db.query('SELECT * FROM storage_reservations WHERE tenant_id=$1 AND id=$2 AND connection_id=$3 FOR UPDATE',[tenant,probe.reservation_id,c.id])).rows[0];if(!r||r.namespace_id!==c.namespace_id||r.binding_id!==probe.binding_id||r.prefix!==c.prefix)fail(409,'PROBE_OWNERSHIP_MISMATCH','The old reservation does not own this probe');assertOwned(c.prefix,r.binding_id,probe.key);return {c,probe};});
 const adapter=await engine.metered(c,actor,undefined,undefined,undefined,true);let verified:Row;
 try{
  verified=await verifyProbe(adapter,probe);
  // Conditional conflict is checked against the SAME owned key, never a fresh probe.
  let enforced=false;try{await adapter.putNew({key:probe.key,binding_id:probe.binding_id,binding_prefix:c.prefix,sha256:probe.sha256},randomBytes(32),32);}catch(error){if(normalizedStorageError(error).code==='SOURCE_CHANGED')enforced=true;else throw error;}
  if(!enforced)fail(409,'CREATE_ONLY_UNSUPPORTED','The provider did not enforce immutable creation');
  await verifyProbe(adapter,{...probe,provider_version_id:verified.version_id,etag:verified.etag});
  await engine.authorizeIO(actor,c);admin(actor);
  return await engine.ctx.tx(actor,async db=>{const now=await connection(db,tenant,c.id,true);if(now.config_revision!==c.config_revision||now.credential_revision!==c.credential_revision||now.capabilities?.probe?.id!==probe.id||now.capabilities?.probe?.key!==probe.key)fail(412,'REVISION_MISMATCH','The probe configuration changed');const retained={...probe,state:'retained',provider_version_id:verified.version_id,etag:verified.etag,reconciled_at:new Date().toISOString()};await db.query('UPDATE storage_connections SET capabilities=capabilities || $3::jsonb,updated_at=now() WHERE tenant_id=$1 AND id=$2',[tenant,c.id,JSON.stringify({probe:retained,create_only:true,head:true,conditional_get:!!verified.etag})]);await db.query("UPDATE storage_reservations SET state='active' WHERE tenant_id=$1 AND id=$2 AND binding_id=$3",[tenant,probe.reservation_id,probe.binding_id]);await engine.ctx.audit(db,actor,'storage.probe.reconciled',c.id,{probe_id:probe.id,reservation_id:probe.reservation_id,ownership_retained:true});return {probe:{id:probe.id,state:'retained'},reservation_retained:true};});
 }catch(error){const safe=normalizedStorageError(error);await engine.ctx.tx(actor,async db=>{await db.query("UPDATE storage_reservations SET state='unknown' WHERE tenant_id=$1 AND id=$2",[tenant,probe.reservation_id]);await engine.ctx.audit(db,actor,'storage.probe.reconcile_unknown',c.id,{probe_id:probe.id,error_code:safe.code,ownership_retained:true});});throw safe;}
}
