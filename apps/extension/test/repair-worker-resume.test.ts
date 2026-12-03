import test from 'node:test';
import assert from 'node:assert/strict';
import { confirmationForPlan } from '../src/schema';
import { extensionId, root } from './fixtures';

// Broker unit harness: real worker and Zod schemas, simulated Chrome storage/network.
// This is not a substitute for the native PG + official MCP SDK integration test.
const actor='33333333-3333-4333-8333-333333333333',tenant='44444444-4444-4444-8444-444444444444';
const id='11111111-1111-4111-8111-111111111111',baseVersion='22222222-2222-4222-8222-222222222222';
const uploadId='55555555-5555-4555-8555-555555555555',planId='66666666-6666-4666-8666-666666666666';
const publicBase='http://127.0.0.1:3000',originalSource='https://docs.example.invalid/original';
const item={id,client_item_id:id,file_name:'original.txt',size_bytes:6,sha256:'a'.repeat(64),intent:'update' as const,file_id:id,base_version_id:baseVersion,tag_ids:[baseVersion],source_url:originalSource,owner_id:actor};
const plan={id:planId,space_id:id,revision:2,snapshot_revision:2,payload_digest:'b'.repeat(64),items:[item]};
const upload={id:uploadId,plan_id:planId,item_id:id,part_size:262144,expires_at:new Date(Date.now()+3600000).toISOString(),plan_revision:2,plan_digest:plan.payload_digest,parts:[]};
const keys={create_key:'resume-create-key-12345',complete_key:'resume-complete-key-12345',commit_key:'resume-commit-key-12345'};
const record={profile_id:'local',actor_id:actor,tenant_id:tenant,plan_id:planId,space_id:id,plan_digest:plan.payload_digest,item_id:id,snapshot_revision:2,upload_id:uploadId,client_item_id:id,file_name:item.file_name,size_bytes:item.size_bytes,sha256:item.sha256,part_size:262144,lease_expires_at:upload.expires_at,...keys};
const local:Record<string,any>={profile_id:'local',recovery:[record],plan_recovery:[{profile_id:'local',actor_id:actor,tenant_id:tenant,plan,keys:[['create:'+id,keys.create_key],['complete:'+id,keys.complete_key],['create:'+baseVersion,'second-original-create-key'],['commit',keys.commit_key]]}]};
const session:Record<string,any>={context:{generation:7,session:{profileId:'local',actorId:actor,tenantId:tenant,accessToken:'synthetic-memory-only-token',expiresAt:Date.now()+3600000}}};
let listener:(message:unknown,sender:unknown,reply:(value:any)=>void)=>void;
function storage(data:Record<string,any>){return {get:async()=>structuredClone(data),set:async(value:Record<string,any>)=>Object.assign(data,structuredClone(value)),clear:async()=>{for(const key of Object.keys(data))delete data[key];},remove:async(value:string|string[])=>{for(const key of Array.isArray(value)?value:[value])delete data[key];},setAccessLevel:async(value:unknown)=>assert.deepEqual(value,{accessLevel:'TRUSTED_CONTEXTS'})};}
Object.assign(globalThis,{__EKG_PROFILES__:[{id:'local',label:'Local synthetic',publicBase,clientId:'extension'}],__BUILD_KIND__:'development',chrome:{runtime:{id:extensionId,getURL:(path:string)=>root+path,sendMessage:async()=>{},onMessage:{addListener:(fn:typeof listener)=>{listener=fn;}},onInstalled:{addListener:()=>{}},onStartup:{addListener:()=>{}}},storage:{local:storage(local),session:storage(session)},identity:{getRedirectURL:()=> 'https://'+extensionId+'.chromiumapp.org/oauth2'},action:{onClicked:{addListener:()=>{}}},sidePanel:{open:async()=>{}},tabs:{create:async()=>{}}}});
let changed=false;const writes:{url:string;key:string}[]=[];
globalThis.fetch=(async(input:string|URL|Request,options:RequestInit={})=>{
 const url=String(input),result=(data:unknown)=>new Response(JSON.stringify({request_id:'resume-unit',data}),{status:200,headers:{'Content-Type':'application/json'}});
 if(url.endsWith('/me'))return result({actor:{id:actor,name:'Unit subject',email:'unit@example.invalid',tenant_id:tenant,roles:['employee']},tenants:[{id:tenant,name:'Unit tenant'}]});
 if(url.endsWith('/me/targets'))return result({spaces:[{id,name:'Original space'}]});
 if(url.endsWith('/ingest-plans/'+planId))return result(changed?{...plan,payload_digest:'c'.repeat(64)}:{...plan,body:'private-body-marker',secret:'secret-marker'});
 if(url.endsWith('/uploads/'+uploadId))return result(upload);
 if(url.endsWith('/uploads')&&options.method==='POST'){writes.push({url,key:(options.headers as Record<string,string>)['Idempotency-Key']!});return result(upload);}
 if(url.endsWith('/complete')){writes.push({url,key:(options.headers as Record<string,string>)['Idempotency-Key']!});throw new Error('network result unknown');}
 throw new Error('Unexpected route');
}) as typeof fetch;
await import('../src/worker');
const sender={id:extensionId,url:root+'sidepanel.html',documentId:'resumed-ui'};
const send=(message:unknown)=>new Promise<any>(resolve=>listener(message,sender,resolve));

test('PE04 worker waking from trusted storage keeps update summary, keys and lease identity',async()=>{
 const hi=await send({v:1,type:'UI_HELLO'});const auth={v:1,nonce:hi.data.nonce,generation:hi.data.generation};
 const status=await send({...auth,type:'STATUS'});assert.equal(status.ok,true);assert.equal(status.data.plan_recovery[0].id,planId);assert.ok(!JSON.stringify(status).includes(keys.create_key));
 const resumed=await send({...auth,type:'UPLOAD_READ',upload_id:uploadId});assert.equal(resumed.ok,true);assert.ok(local.plan_recovery[0].keys.some(([operation,key]:string[])=>operation==='create:'+baseVersion&&key==='second-original-create-key'));assert.deepEqual(resumed.data.plan.items[0],item);assert.equal(JSON.stringify(resumed).includes('private-body-marker'),false);assert.equal(JSON.stringify(resumed).includes('secret-marker'),false);
 assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).error.code,'CONFIRM_REQUIRED');
 for(const patch of [{source_url:'https://evil.invalid/'},{base_version_id:actor},{file_id:tenant},{tag_ids:[]},{owner_id:tenant},{intent:'create',file_id:undefined,base_version_id:undefined}]){
  const summary={...confirmationForPlan(plan),items:[{...item,...patch}]};
  const rejected=await send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:2,summary});assert.equal(rejected.ok,false);assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).error.code,'CONFIRM_REQUIRED');
 }
 const confirmed=()=>send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:2,summary:confirmationForPlan(plan)});
 assert.equal((await confirmed()).ok,true);
 const malformed={...confirmationForPlan(plan),items:[{...item,intent:'create'}]};assert.equal((await send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:2,summary:malformed})).ok,false);
 assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).error.code,'CONFIRM_REQUIRED');await confirmed();
 assert.equal((await send({...auth,type:'UPLOAD_CREATE',plan_id:planId,item_id:id})).ok,true);assert.equal(writes.at(-1)?.key,keys.create_key);
 for(let attempt=0;attempt<2;attempt++)assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).error.code,'NETWORK_UNKNOWN');
 assert.deepEqual(writes.filter(x=>x.url.endsWith('/complete')).map(x=>x.key),[keys.complete_key,keys.complete_key]);
 await send({...auth,type:'INVALIDATE_PLAN',plan_id:planId});assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).error.code,'CONFIRM_REQUIRED');
 changed=true;assert.equal((await send({...auth,type:'PLAN_READ',plan_id:planId})).error.code,'RECOVERY_MISMATCH');assert.equal((await send({...auth,type:'UPLOAD_READ',upload_id:uploadId})).error.code,'RECOVERY_MISMATCH');
});
