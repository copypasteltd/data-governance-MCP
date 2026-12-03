import {z} from 'zod';
import type {Actor} from '@ekg/contracts';
import type {Context,Queryable} from './types.js';
import {ApiError,fail,json,requireRole,requireTenant} from './types.js';
import {freshActor,assertSpace} from './authz.js';
const uuid=z.string().uuid(),key=z.string().regex(/^[A-Za-z0-9_-]{16,80}$/),digest=z.string().regex(/^[a-f0-9]{64}$/);
export const receiptKind=z.enum(['audit_export','storage_purge','storage_restore','storage_probe']);
export type ReceiptKind=z.infer<typeof receiptKind>;
export const receiptQuery=z.object({kind:receiptKind,request_key:key.optional(),limit:z.coerce.number().int().min(1).max(50).default(20),offset:z.coerce.number().int().min(0).max(100000).default(0)}).strict();
type Row=Record<string,any>;
export type DedicatedReceipt={kind:ReceiptKind;operation:string;request_key:string;payload_digest:string;created_at:string;observed_at:string|null;expires_at:string|null;state_basis:'recorded'|'manifest'|'locally_expired';revision_bound:boolean;target_ref:string|null;result_ref:string|null;state:string;result_linked:boolean;details_path:string;mutation_replayed:false;remote_io:false};
const paths:Record<ReceiptKind,string>={audit_export:'/app/audit',storage_purge:'/app/storage-advanced',storage_restore:'/app/storage-advanced',storage_probe:'/app/storage'};
/** Closed business grammar. Secret, identity, platform and anonymous routes never match. */
export function dedicatedReceiptTarget(kind:ReceiptKind,operation:unknown):string|null|undefined {
 if(typeof operation!=='string')return undefined;
 if(kind==='audit_export')return operation==='audit.export'?null:undefined;
 if(kind==='storage_restore')return operation==='storage.restore.request'?null:undefined;
 const prefix=kind==='storage_purge'?'storage.purge:':'storage.connection.test:';
 if(!operation.startsWith(prefix))return undefined;
 const parsed=uuid.safeParse(operation.slice(prefix.length));return parsed.success?parsed.data:undefined;
}
function safeId(value:unknown){const p=uuid.safeParse(value);return p.success?p.data:null;}
function state(value:unknown,allowed:string[]){return typeof value==='string'&&allowed.includes(value)?value:'unknown';}
function safeTime(value:unknown){if(value==null)return null;const d=value instanceof Date?value:new Date(String(value));return Number.isFinite(d.getTime())?d.toISOString():null;}
function revision(value:unknown):number|undefined{if(typeof value!=='number'&&typeof value!=='string')return undefined;const n=Number(value);return Number.isSafeInteger(n)&&n>=1?n:undefined;}
async function storageScope(db:Queryable,actor:Actor,bindingId:string,connectionId:string,configRevision?:number,bindingRevision?:number){
 const row=(await db.query('SELECT b.space_id,b.revision,b.state,c.config_revision,c.state connection_state FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.id=$2 AND b.connection_id=$3',[actor.tenant_id,bindingId,connectionId])).rows[0];
 if(!row||row.state!=='active'||row.connection_state==='disconnected'||configRevision!==undefined&&Number(row.config_revision)!==configRevision||bindingRevision!==undefined&&Number(row.revision)!==bindingRevision)fail(404,'RECEIPT_UNAVAILABLE','原回执或存储上下文已改变');
 await assertSpace(db,actor,row.space_id,'manage');
}
/** Project safe original metadata only. No cached bodies, adapters, refresh, retry or remote I/O. */
export async function inspectDedicatedReceipt(db:Queryable,actor:Actor,kind:ReceiptKind,row:Row):Promise<DedicatedReceipt|null>{
 const target=dedicatedReceiptTarget(kind,row.operation),created=safeTime(row.created_at);
 if(target===undefined||!key.safeParse(row.request_key).success||!digest.safeParse(row.payload_digest).success||!created)return null;
 const resultRef=safeId(row.result_ref);let observed='unknown',linked=false,targetRef=target,observedAt=safeTime(row.observed_at),expiresAt:string|null=null,basis:DedicatedReceipt['state_basis']='recorded',revisionBound=false;
 if(kind==='audit_export'){
  requireRole(actor,['tenant_admin','auditor']);if(resultRef){observed=state(row.recorded_state,['ready','unknown']);linked=true;}
 }else{
  requireRole(actor,['tenant_admin']);
  if(kind==='storage_purge'){
   const object=(await db.query('SELECT id,binding_id,connection_id FROM managed_objects WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,target])).rows[0];if(!object)return null;
   await storageScope(db,actor,object.binding_id,object.connection_id);
   if(resultRef){const p=(await db.query('SELECT id,managed_object_id,connection_id,binding_id,config_revision,binding_revision,state,updated_at FROM storage_deletion_manifests WHERE tenant_id=$1 AND id=$2 AND created_by=$3',[actor.tenant_id,resultRef,actor.id])).rows[0];
    if(!p||p.managed_object_id!==target||p.binding_id!==object.binding_id||p.connection_id!==object.connection_id)return null;
    const config=revision(p.config_revision),binding=revision(p.binding_revision);if(config!==undefined&&binding!==undefined){await storageScope(db,actor,p.binding_id,p.connection_id,config,binding);revisionBound=true;}
    observed=state(p.state,['manual_required','purging','done','unknown','blocked']);observedAt=safeTime(p.updated_at);basis='manifest';linked=true;
   }
  }else if(kind==='storage_restore'){
   if(resultRef){const p=(await db.query('SELECT id,object_id,connection_id,binding_id,config_revision,binding_revision,state,expires_at,updated_at FROM storage_restore_requests WHERE tenant_id=$1 AND id=$2 AND created_by=$3',[actor.tenant_id,resultRef,actor.id])).rows[0];if(!p)return null;
    const config=revision(p.config_revision),binding=revision(p.binding_revision);if(config===undefined||binding===undefined)return null;
    await storageScope(db,actor,p.binding_id,p.connection_id,config,binding);revisionBound=true;targetRef=safeId(p.object_id);observedAt=safeTime(p.updated_at);expiresAt=safeTime(p.expires_at);basis='manifest';
    observed=state(p.state,['requested','pending','restored','expired','unknown','failed']);if(observed==='restored'){if(!expiresAt)observed='unknown';else if(Date.parse(expiresAt)<=Date.now()){observed='expired';basis='locally_expired';}}
    linked=true;
   }
  }else{
   const c=(await db.query('SELECT id,state,namespace_id,config_revision,credential_revision FROM storage_connections WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,target])).rows[0];if(!c||c.state==='disconnected')return null;
   const config=revision(row.recorded_revision),credential=revision(row.recorded_credential_revision);
   if(config!==undefined&&config!==Number(c.config_revision)||credential!==undefined&&credential!==Number(c.credential_revision))return null;
   revisionBound=config!==undefined&&credential!==undefined;
   const bindings=(await db.query('SELECT id FROM storage_bindings WHERE tenant_id=$1 AND connection_id=$2 ORDER BY id LIMIT 101',[actor.tenant_id,target])).rows;if(bindings.length>100)fail(409,'RECEIPT_SCOPE_LIMIT','原连接范围超出只读回执预算');
   for(const b of bindings)await storageScope(db,actor,b.id,c.id);
   if(resultRef){const reservation=(await db.query('SELECT id,connection_id,namespace_id FROM storage_reservations WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,resultRef])).rows[0];if(!reservation||reservation.connection_id!==target||reservation.namespace_id!==c.namespace_id)return null;
    observed=state(row.recorded_state,['ready_readonly','ready_readwrite','unknown']);linked=true;
   }
  }
 }
 return{kind,operation:row.operation,request_key:row.request_key,payload_digest:row.payload_digest,created_at:created,observed_at:observedAt,expires_at:expiresAt,state_basis:basis,revision_bound:revisionBound,target_ref:targetRef,result_ref:linked?resultRef:null,state:linked?observed:'unknown',result_linked:linked,details_path:paths[kind],mutation_replayed:false,remote_io:false};
}
export async function readDedicatedReceipts(db:Queryable,actor:Actor,input:z.infer<typeof receiptQuery>){
 await freshActor(db,actor);requireTenant(actor);if(actor.kind!=='web')fail(403,'WEB_ONLY','请使用本人Web会话读取原操作回执');
 requireRole(actor,input.kind==='audit_export'?['tenant_admin','auditor']:['tenant_admin']);
 const pattern=input.kind==='audit_export'?'audit.export':input.kind==='storage_restore'?'storage.restore.request':input.kind==='storage_purge'?'storage.purge:%':'storage.connection.test:%';
 const resultField=input.kind==='audit_export'?'export_id':input.kind==='storage_probe'?'reservation_id':'id';
 const candidates=(await db.query(
  `SELECT operation,key AS request_key,payload_digest,created_at,result->>$6 AS result_ref,result->>'config_revision' AS recorded_revision,result->>'credential_revision' AS recorded_credential_revision,result->'capabilities'->>'tested_at' AS observed_at,result->>'state' AS recorded_state FROM idempotency_keys WHERE tenant_id=$1 AND actor_id=$2 AND operation LIKE $3 AND ($4::text IS NULL OR key=$4) AND created_at>now()-interval '7 days' ORDER BY created_at DESC,operation,key LIMIT $5 OFFSET $7`,
  [actor.tenant_id,actor.id,pattern,input.request_key??null,input.limit+1,resultField,input.offset])).rows;
 // Projection authorization is bounded separately from authenticate/freshActor, candidate selection and audit.
 let remainingProjectionQueries=128;
 const boundedDb={query:async(sql:string,values?:any[])=>{if(--remainingProjectionQueries<0)fail(409,'RECEIPT_SCOPE_LIMIT','原回执授权投影超过本次只读预算，请缩小分页');return db.query(sql,values);}} as Queryable;
 const items:DedicatedReceipt[]=[];for(const row of candidates.slice(0,input.limit)){try{const item=await inspectDedicatedReceipt(boundedDb,actor,input.kind,row);if(item)items.push(item);}catch(e){if(!(e instanceof ApiError)||![403,404].includes(e.status))throw e;}}
 return{items,next_offset:candidates.length>input.limit?input.offset+input.limit:null,scan_budget:input.limit,projection_query_budget:128,mutation_replayed:false as const,remote_io:false as const};
}
export async function registerOperationReceipts(ctx:Context){ctx.app.get('/api/v1/operation-receipts',async request=>{const actor=await ctx.authenticate(request),input=receiptQuery.parse(request.query);return ctx.tx(actor,async db=>{const result=await readDedicatedReceipts(db,actor,input);await ctx.audit(db,actor,'operation.receipts.viewed',null,{kind:input.kind,returned:result.items.length,mutation_replayed:false,remote_io:false});return json(request,result);});});}
