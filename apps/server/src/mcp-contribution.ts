import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { Actor } from '@ekg/contracts';
import { contributionToolSchemas,decodeStrictPart,webContributionConfirmationSchema,type ContributionTool } from '@ekg/contracts/contribution';
import { freshActor,assertSpace } from './authz.js';
import { canonical } from './db.js';
import { fail,json,requireTenant,type Context,type Queryable } from './types.js';
const uuid=z.string().uuid(),hash=(v:unknown)=>createHash('sha256').update(canonical(v)).digest('hex');
const principal=(a:Actor)=>a as Actor&{client_id:string,grant_id:string};
export async function contributionEnabled(ctx:Context,actor:Actor){if(!actor.tenant_id)return false;return ctx.tx(actor,async db=>(await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0]?.settings?.mcp_contribution_enabled===true);}
async function capable(db:Queryable,actor:Actor){if((await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0]?.settings?.mcp_contribution_enabled!==true)fail(503,'FEATURE_NOT_CONFIGURED','MCP贡献能力尚未由企业管理员启用');}
function exact(row:any){return {plan_id:row.id,tenant_id:row.tenant_id,subject_id:row.actor_id,target_space_id:row.space_id,snapshot_revision:row.revision,payload_digest:row.payload_digest,expires_at:new Date(row.expires_at).toISOString(),items:row.items};}
function confirmation(binding:any,plan:any){return {plan_hash:binding.plan_hash,snapshot_revision:plan.revision,target_space_id:plan.space_id,lease_expires_at:new Date(binding.expires_at).toISOString(),items:plan.items.map((i:any)=>({item_id:i.client_item_id,sha256:i.sha256,size_bytes:i.size_bytes,intent:i.intent||'create',...(i.file_id?{file_id:i.file_id}:{}),...(i.base_version_id?{base_version_id:i.base_version_id}:{})}))};}
export async function assertContributionCurrent(db:Queryable,actor:Actor,id:string,confirmed=true){
 await freshActor(db,actor);await capable(db,actor);const p=principal(actor);
 const b=(await db.query('SELECT * FROM mcp_contribution_plans WHERE tenant_id=$1 AND plan_id=$2 AND subject_id=$3 FOR UPDATE',[actor.tenant_id,id,actor.id])).rows[0];
 if(!b||actor.kind!=='web'&&(b.client_id!==p.client_id||b.grant_id!==p.grant_id)||new Date(b.expires_at)<=new Date())fail(409,'CONTRIBUTION_UNAVAILABLE','计划不存在或当前不可用');
 const grant=(await db.query("SELECT 1 FROM grant_bindings WHERE id=$1 AND subject_id=$2 AND client_id=$3 AND tenant_id=$4 AND revoked_at IS NULL AND scopes @> ARRAY['ingest:write']::text[]",[b.grant_id,actor.id,b.client_id,actor.tenant_id])).rows[0];if(!grant)fail(409,'CONTRIBUTION_UNAVAILABLE','计划不存在或当前不可用');
 const plan=(await db.query('SELECT * FROM ingest_plans WHERE tenant_id=$1 AND id=$2 AND actor_id=$3',[actor.tenant_id,id,actor.id])).rows[0];
 if(!plan||!['planned','uploading','committed'].includes(plan.state)||b.plan_hash!==hash(exact(plan))||plan.revision!==b.plan_revision||plan.space_id!==b.target_space_id)fail(409,'CONTRIBUTION_UNAVAILABLE','计划不存在或当前不可用');
 await assertSpace(db,actor,plan.space_id,'write');if(confirmed&&(!b.confirmed_at||!b.confirmed_session_id||b.confirmation_hash!==hash(confirmation(b,plan))))fail(409,'WEB_CONFIRMATION_REQUIRED','请先由本人在Web确认原始计划');return {binding:b,plan};
}
export async function registerMcpContribution(ctx:Context){
 const content=(name:string)=>{const fn=ctx.content?.[name];if(typeof fn!=='function')fail(503,'FEATURE_NOT_CONFIGURED','贡献服务尚未配置');return fn.bind(ctx.content);};
 const service={async call(actor:Actor,name:ContributionTool,raw:unknown){
  if(actor.kind!=='bearer'||!actor.scopes.includes('ingest:write'))fail(403,'CONTRIBUTION_UNAVAILABLE','当前授权不允许贡献');const input:any=contributionToolSchemas[name].parse(raw);await ctx.tx(actor,async db=>{await freshActor(db,actor);await capable(db,actor);});
  if(name==='prepare_ingest'){
   if(input.plan.items.length>10||input.plan.items.reduce((n:number,i:any)=>n+i.size_bytes,0)>100*1024*1024)fail(413,'CONTRIBUTION_LIMIT','单次最多10项及100MiB');
   const planned=await content('createPlan')(actor,input.plan,input.idempotency_key);
   return ctx.tx(actor,async db=>{await freshActor(db,actor);await capable(db,actor);const row=(await db.query('SELECT * FROM ingest_plans WHERE tenant_id=$1 AND id=$2 AND actor_id=$3',[actor.tenant_id,planned.id,actor.id])).rows[0];if(!row)fail(409,'CONTRIBUTION_UNAVAILABLE','计划不可用');const p=principal(actor),digest=hash(exact(row));
    await db.query('INSERT INTO mcp_contribution_plans(tenant_id,plan_id,subject_id,client_id,grant_id,plan_hash,plan_revision,target_space_id,expires_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)ON CONFLICT DO NOTHING',[actor.tenant_id,row.id,actor.id,p.client_id,p.grant_id,digest,row.revision,row.space_id,row.expires_at]);
    const {binding}=await assertContributionCurrent(db,actor,row.id,false);if(binding.client_id!==p.client_id||binding.grant_id!==p.grant_id)fail(409,'CONTRIBUTION_UNAVAILABLE','计划不可用');await ctx.audit(db,actor,'mcp.contribution.prepared',row.id,{plan_hash:digest,client_id:p.client_id});return {plan_id:row.id,plan_hash:digest,confirmation_url:new URL('/app/automation?confirm_plan='+row.id,ctx.config.publicUrl).href,state:'awaiting_web_confirmation',expires_at:new Date(binding.expires_at).toISOString()};});
  }
  const {binding,plan}=await ctx.tx(actor,async db=>{const result=await assertContributionCurrent(db,actor,input.plan_id);if(result.binding.plan_hash!==input.plan_hash)fail(409,'CONTRIBUTION_UNAVAILABLE','计划不可用');if(input.upload_id){const upload=(await db.query('SELECT plan_id,actor_id FROM uploads WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,input.upload_id])).rows[0];if(upload?.plan_id!==planId(result.plan)||upload?.actor_id!==actor.id)fail(409,'CONTRIBUTION_UNAVAILABLE','上传不可用');}return result;});
  if(name==='begin_ingest_upload'){if(!plan.items.some((i:any)=>i.client_item_id===input.item_id))fail(409,'CONTRIBUTION_UNAVAILABLE','计划项不可用');const result=await content('startUpload')(actor,{plan_id:plan.id,item_id:input.item_id,part_size:262144},input.idempotency_key);return {plan_id:plan.id,upload_id:result.id,part_size:result.part_size,part_count:result.part_count,state:result.state};}
  if(name==='upload_ingest_part'){let bytes:Buffer;try{bytes=decodeStrictPart(input.bytes_base64);}catch{fail(422,'INVALID_PART','必须提供规范base64且单片不超过256KiB');}const result=await content('putUploadPart')(actor,input.upload_id,input.part_number,bytes,input.idempotency_key);return {plan_id:plan.id,part_number:result.part_number,size_bytes:result.size_bytes,sha256:result.sha256};}
  if(name==='complete_ingest_upload'){const result=await content('completeUpload')(actor,input.upload_id,input.idempotency_key);return {plan_id:plan.id,upload_id:input.upload_id,candidate_id:result.candidate_id,state:result.state};}
  const result=await content('commitPlan')(actor,plan.id,{snapshot_revision:binding.plan_revision},input.idempotency_key);return {plan_id:plan.id,submission_id:result.id,state:result.state,enterprise_release:false};
 }};
 function planId(plan:any){return plan.id;}
 (ctx as Context&{contribution:typeof service}).contribution=service;
 async function web(request:any,fn:(db:any,actor:Actor)=>Promise<any>){const actor=await ctx.authenticate(request);if(actor.kind!=='web')fail(403,'WEB_ONLY','本人Web确认不可由MCP代替');requireTenant(actor);return json(request,await ctx.tx(actor,async db=>fn(db,actor)));}
 ctx.app.get('/api/v1/contributions/plans/:id',request=>web(request,async(db,actor)=>{const {binding,plan}=await assertContributionCurrent(db,actor,uuid.parse((request.params as any).id),false);return {plan_id:plan.id,plan_hash:binding.plan_hash,client_id:binding.client_id,state:binding.confirmed_at?'confirmed':'awaiting_web_confirmation',confirmation:confirmation(binding,plan),items:plan.items};}));
 ctx.app.post('/api/v1/contributions/plans/:id/confirm',request=>web(request,async(db,actor)=>{const input=webContributionConfirmationSchema.parse(request.body),id=uuid.parse((request.params as any).id);const {binding,plan}=await assertContributionCurrent(db,actor,id,false);const expected=confirmation(binding,plan);if(canonical(input)!==canonical(expected))fail(409,'CONTRIBUTION_UNAVAILABLE','确认信息与原始计划不一致');await db.query('UPDATE mcp_contribution_plans SET confirmed_at=coalesce(confirmed_at,now()),confirmed_session_id=$3,confirmation_hash=$4 WHERE tenant_id=$1 AND plan_id=$2',[actor.tenant_id,id,actor.session_id,hash(input)]);await ctx.audit(db,actor,'mcp.contribution.confirmed',id,{plan_hash:binding.plan_hash,client_id:binding.client_id,lease_expires_at:binding.expires_at,enterprise_release:false});return {plan_id:id,plan_hash:binding.plan_hash,state:'confirmed'};}));
 return service;
}
