import { createHash, randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { FastifyRequest } from 'fastify';
import type { PoolClient } from 'pg';
import { fail, requireTenant, requireRole } from '../types.js';
import type { Context } from '../types.js';
import type { Row, StorageJob } from './model.js';
import { LIVE_STATES } from './model.js';
import { prefixesOverlap } from './config.js';
import {assertMetadataReplay,beginMetadataOperation,finishMetadataOperation,storageMetadataOperationSupported,withStorageResponsibility,currentOperationContext} from '../operation-recovery.js';

export function admin(actor:Actor) {requireTenant(actor);requireRole(actor,['tenant_admin']);if(actor.kind!=='web') fail(403,'WEB_ADMIN_REQUIRED','Storage administration is available only in the tenant Web console');}
export function revision(request:FastifyRequest,current:number) {const value=request.headers['if-match'];if(typeof value!=='string') fail(428,'REVISION_REQUIRED','If-Match is required');if(value!==String(current)&&value!=='"'+current+'"') fail(412,'REVISION_MISMATCH','The configuration has changed');}
export async function connection(db:PoolClient,tenant:string,id:string,lock=false):Promise<Row> {const row=(await db.query('SELECT * FROM storage_connections WHERE tenant_id=$1 AND id=$2'+(lock?' FOR UPDATE':''),[tenant,id])).rows[0];if(!row) fail(404,'STORAGE_CONNECTION_NOT_FOUND','Storage connection not found');return row;}
export async function binding(db:PoolClient,tenant:string,space:string,live=true):Promise<Row> {const row=(await db.query('SELECT b.*, c.state AS connection_state,c.config_revision,c.credential_revision,c.capabilities,c.namespace_id,c.bucket,c.provider FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id JOIN spaces s ON s.tenant_id=b.tenant_id AND s.id=b.space_id WHERE b.tenant_id=$1 AND b.space_id=$2 AND s.state=\'active\'',[tenant,space])).rows[0];if(!row) fail(404,'STORAGE_BINDING_NOT_FOUND','Storage binding not found');if(live&&(row.state!=='active'||!LIVE_STATES.includes(row.connection_state))) fail(409,'STORAGE_PAUSED','Storage connection or binding is not active');return row;}
export async function assertJob(db:PoolClient,job:StorageJob) {
  // Locking this row fences all writes in the surrounding transaction; a stale executor cannot commit metadata.
  const row=(await db.query('SELECT id FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state=\'running\' AND leased_until>clock_timestamp() FOR UPDATE',[job.tenant_id,job.id,String(job.lease_token)])).rows[0];
  if(!row) fail(409,'LEASE_LOST','Storage job lease was lost');
}
export async function jobActor(ctx:Context,job:StorageJob):Promise<Actor> {
  const actor:Actor={id:job.created_by,tenant_id:job.tenant_id,name:'storage-job',email:'',platform_admin:false,roles:[],group_ids:[],session_id:'job:'+job.id,kind:'web',scopes:[]};
  await ctx.tx(actor,async db=>{await assertJob(db,job);const m=(await db.query('SELECT m.roles FROM memberships m JOIN tenants t ON t.id=m.tenant_id JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state=\'active\' AND t.state=\'active\' AND NOT a.disabled',[job.tenant_id,job.created_by])).rows[0];if(!m)fail(403,'JOB_ACTOR_REVOKED','The job submitter is no longer active');actor.roles=m.roles;});
  return actor;
}
export async function reserve(ctx:Context,actor:Actor,c:Row):Promise<Row> {
  return ctx.tx(actor,async db=>{const current=await connection(db,requireTenant(actor),c.id,true);if(current.config_revision!==c.config_revision)fail(412,'REVISION_MISMATCH','The configuration has changed');
    const old=(await db.query('SELECT * FROM storage_reservations WHERE tenant_id=$1 AND connection_id=$2 ORDER BY created_at LIMIT 1 FOR UPDATE',[actor.tenant_id,c.id])).rows[0];
    const id=old?.id??randomUUID(),bindingId=old?.binding_id??randomUUID();
    try {await db.query('SELECT public.ekg_reserve_storage($1,$2,$3,$4,$5,$6)',[actor.tenant_id,c.id,c.namespace_id,c.prefix,bindingId,id]);}
    catch(e) {const message=String((e as any)?.message??'');if(message.includes('STORAGE_NAMESPACE_CONFLICT'))fail(409,'STORAGE_NAMESPACE_CONFLICT','The physical bucket or prefix is already reserved');if(message.includes('STORAGE_RESERVATION_LIMIT'))fail(429,'STORAGE_RESERVATION_LIMIT','Too many pending storage reservations');throw e;}
    await ctx.audit(db,actor,'storage.reserved',c.id,{reservation_id:id});return {id,binding_id:bindingId,...(old??{})};
  });
}
export async function ensureBindingRange(db:PoolClient,tenant:string,c:Row,prefix:string,spaceId:string) {
  await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[c.namespace_id]);
  const rows=(await db.query('SELECT b.id,b.space_id,b.prefix FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND c.namespace_id=$2',[tenant,c.namespace_id])).rows;
  if(rows.some((b:Row)=>b.space_id!==spaceId&&prefixesOverlap(prefix,b.prefix))) fail(409,'STORAGE_PREFIX_CONFLICT','Storage prefixes overlap an existing binding or tombstone');
}
export async function enqueue(db:PoolClient,actor:Actor,kind:string,payload:Row) {const id=randomUUID();await db.query('INSERT INTO jobs(id,tenant_id,kind,payload,created_by) VALUES($1,$2,$3,$4,$5)',[id,actor.tenant_id,kind,JSON.stringify(payload),actor.id]);return id;}
function canonical(value:any):string {if(value===null||typeof value!=='object')return JSON.stringify(value);if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonical(value[k])).join(',')+'}';}
export async function idempotent<T>(ctx:Context,actor:Actor,request:FastifyRequest,operation:string,body:unknown,run:()=>Promise<T>):Promise<T> {
  const key=request.headers['idempotency-key'];if(typeof key!=='string'||!/^[A-Za-z0-9_-]{16,80}$/.test(key))fail(400,'IDEMPOTENCY_KEY_REQUIRED','A 16-80 character Idempotency-Key is required');
  const digest=createHash('sha256').update(canonical(body)).digest('hex');
  let responsibility:string|null=null;
  const previous=await ctx.tx(actor,async db=>{await currentOperationContext(db,actor);admin(actor);await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[actor.tenant_id+':'+actor.id+':'+operation+':'+key]);const row=(await db.query('SELECT payload_digest,result FROM idempotency_keys WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND key=$4',[actor.tenant_id,actor.id,operation,key])).rows[0];if(row){if(row.payload_digest!==digest)fail(409,'IDEMPOTENCY_CONFLICT','This key belongs to another request');if(row.result===null)fail(409,'OPERATION_UNKNOWN','A previous operation is in progress or needs reconciliation');await assertMetadataReplay(db,actor,operation,key,body,digest,ctx);return row.result;}responsibility=await beginMetadataOperation(db,actor,operation,key,body,digest);await db.query('INSERT INTO idempotency_keys(tenant_id,actor_id,operation,key,payload_digest) VALUES($1,$2,$3,$4,$5)',[actor.tenant_id,actor.id,operation,key,digest]);return undefined;});
  if(previous!==undefined)return previous as T;
  const result=responsibility&&storageMetadataOperationSupported(operation)?await withStorageResponsibility(actor,responsibility,operation,key,body,digest,run):await run();
  await ctx.tx(actor,async db=>{await currentOperationContext(db,actor);admin(actor);if(responsibility)await finishMetadataOperation(db,actor,responsibility,operation,body,result);await db.query('UPDATE idempotency_keys SET result=$5 WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND key=$4 AND payload_digest=$6',[actor.tenant_id,actor.id,operation,key,JSON.stringify(result),digest]);});return result;
}
