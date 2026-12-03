import { createHash,randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { Actor } from '@ekg/contracts';
import { archiveScheduleSchema,archiveCreateSchema,scheduleSpecSchema,type ScheduleSpec } from '@ekg/contracts/automation';
import { canonical,idempotent,queueJob } from './db.js';
import { assertSpace,assertVersion,assertJobSpace,assertJobVersion,freshActor,buildAccessApprovalSnapshot,checkTagAccess } from './authz.js';
import { ApiError,fail,json,requireRole,requireTenant,type Context,type Queryable } from './types.js';
const uuid=z.string().uuid(),hash=(v:unknown)=>createHash('sha256').update(canonical(v)).digest('hex');
function parts(format:Intl.DateTimeFormat,date:Date){return Object.fromEntries(format.formatToParts(date).filter(p=>p.type!=='literal').map(p=>[p.type,p.value]));}
/** Resolve by actual offset candidates, not host timezone. Missing clock times skip;
 * ambiguous clock times always select the earlier instant (even after it passed). */
function localInstant(date:string,time:string,zone:string):Date|null {
 const fmt=new Intl.DateTimeFormat('en-CA',{timeZone:zone,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
 const naive=Date.parse(date+'T'+time+':00Z'),offsets=new Set<number>();
 for(let h=-36;h<=36;h+=3){const t=naive+h*3600000,p=parts(fmt,new Date(t));offsets.add(Date.parse(p.year+'-'+p.month+'-'+p.day+'T'+p.hour+':'+p.minute+':'+p.second+'Z')-t);}
 const candidates=[...offsets].map(o=>naive-o).filter(t=>{const p=parts(fmt,new Date(t));return p.year+'-'+p.month+'-'+p.day===date&&p.hour+':'+p.minute===time;}).sort((a,b)=>a-b);
 return candidates.length?new Date(candidates[0]!):null;
}
export function nextOccurrence(raw:ScheduleSpec|unknown,after:Date):Date|null {
 const spec=scheduleSpecSchema.parse(raw),start=Date.parse(spec.start_date+'T00:00:00Z'),end=Date.parse(spec.end_date+'T00:00:00Z');
 for(let d=start;d<=end;d+=86400000){const day=new Date(d),date=day.toISOString().slice(0,10);if(spec.frequency==='weekly'&&!spec.weekdays!.includes(day.getUTCDay()))continue;const t=localInstant(date,spec.local_time,spec.timezone);if(t&&t>after)return t;}
 return null;
}
async function capability(db:Queryable,tenant:string){const row=(await db.query('SELECT settings FROM tenants WHERE id=$1',[tenant])).rows[0];if(row?.settings?.scheduled_archive_enabled!==true)fail(503,'FEATURE_NOT_CONFIGURED','定时归档尚未由企业管理员启用');}
function jobActor(row:any):Actor{return {id:row.actor_id,tenant_id:row.tenant_id,roles:[],group_ids:[],kind:'web',session_id:'scheduled-job',scopes:[],email:'',name:'',platform_admin:false};}
/** Shared server-only proof builder used independently by the candidate writer.
 * All hashes are sha256(canonical(value)); no text/body/locator is returned. */
export async function buildArchiveAuthorization(db:Queryable,actor:Actor,input:unknown,job=false){
 if(job){const member=(await db.query("SELECT a.name,a.email,m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND NOT a.disabled",[actor.tenant_id,actor.id])).rows[0];if(!member)fail(403,'ACCESS_REVOKED','归档执行人已失效');const groups=(await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2',[actor.tenant_id,actor.id])).rows;Object.assign(actor,{roles:member.roles,name:member.name,email:member.email,group_ids:groups.map(g=>g.group_id)});}
 const parsed=archiveScheduleSchema.parse(input),space=await (job?assertJobSpace:assertSpace)(db,actor,parsed.target_space_id,'write');
 const enriched:any[]=[];const allTags=new Set<string>();
 for(const ref of parsed.references){const version=await (job?assertJobVersion:assertVersion)(db,actor,ref.version_id,'read');if(version.snapshot_revision!==ref.snapshot_revision||version.sha256!==ref.sha256)fail(409,'SNAPSHOT_CHANGED','来源快照已变化');const owner=version.file_owner_id;
 const member=(await db.query("SELECT a.id,a.name,a.email,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$1 WHERE a.id=$2 AND NOT a.disabled AND m.state='active'",[actor.tenant_id,owner])).rows[0];if(!member)fail(409,'OWNER_UNAVAILABLE','来源维护人不可用');await assertJobSpace(db,{...actor,id:owner,name:member.name,email:member.email,roles:member.roles,group_ids:[]},parsed.target_space_id,'write');
 const tagIds=[...(version.tag_ids||[])].sort();if(!await checkTagAccess(db,actor,tagIds))fail(409,'TAG_ACCESS_CHANGED','来源标签权限已变化');for(const tag of tagIds)allTags.add(tag);
 const {authz_epoch:_epoch,...snapshot}=await buildAccessApprovalSnapshot(db,actor,version.id);enriched.push({...ref,owner_id:owner,tag_ids:tagIds,source_fingerprint:hash(snapshot)});}
 const tagRows=(await db.query('SELECT t.id,t.dimension_id,t.revision,t.allow_groups,t.deny_groups,d.kind,d.operator,d.revision dimension_revision FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id WHERE t.tenant_id=$1 AND t.id=ANY($2::uuid[]) ORDER BY t.id',[actor.tenant_id,[...allTags].sort()])).rows;
 const rule_hash=hash(parsed),target_snapshot={space_revision:space.revision,policy_hash:hash(space.policy||{}),tags_hash:hash(tagRows)};
 return {v:1,tenant_id:actor.tenant_id,actor_id:actor.id,target_space_id:parsed.target_space_id,target_snapshot,references:enriched,spec:parsed.spec,rule_hash};
}
async function checkRefs(db:Queryable,actor:Actor,row:any,job=false){
 await (job?assertJobSpace:assertSpace)(db,actor,row.target_space_id,'write');
 for(const ref of row.refs){const v=await (job?assertJobVersion:assertVersion)(db,actor,ref.version_id,'read');if(v.snapshot_revision!==ref.snapshot_revision||v.sha256!==ref.sha256)fail(409,'SNAPSHOT_CHANGED','归档来源快照已变化');}
 if(row.rule_hash!==hash({target_space_id:row.target_space_id,references:row.refs,spec:row.spec}))fail(409,'SNAPSHOT_CHANGED','规则快照已变化');
 if(row.authorization_proof){const current=await buildArchiveAuthorization(db,actor,{target_space_id:row.target_space_id,references:row.refs,spec:row.spec},job);if(hash(current)!==row.authorization_hash||canonical(current)!==canonical(row.authorization_proof))fail(409,'AUTHORIZATION_CHANGED','归档授权快照已变化，请重新预览确认');}
}
export async function assertArchiveLease(db:Queryable,job:any){const lease=await db.query("SELECT 1 FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now() FOR UPDATE",[job.tenant_id,job.id,String(job.lease_token)]);if(!lease.rowCount)fail(409,'LEASE_LOST','任务租约已失效');}
async function occurrence(db:Queryable,ctx:Context,row:any,key:string){
 const id=randomUUID(),created=await db.query("INSERT INTO automation_occurrences(tenant_id,schedule_id,occurrence_key,id,rule_hash)VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING *",[row.tenant_id,row.id,key,id,row.rule_hash]);
 if(!created.rows[0])return (await db.query('SELECT * FROM automation_occurrences WHERE tenant_id=$1 AND schedule_id=$2 AND occurrence_key=$3',[row.tenant_id,row.id,key])).rows[0];
 const actor=jobActor(row),job=await queueJob(db,actor,'automation.archive',{schedule_id:row.id,occurrence_id:id,rule_hash:row.rule_hash});await db.query('UPDATE automation_occurrences SET job_id=$3 WHERE tenant_id=$1 AND id=$2',[row.tenant_id,id,job]);
 await ctx.audit(db,actor,'automation.archive.queued',id,{schedule_id:row.id,rule_hash:row.rule_hash,job_id:job});return {...created.rows[0],job_id:job};
}
export async function registerAutomation(ctx:Context){
 const service={
  async enqueueDue(tenant:string,now=new Date()){
   // One tenant per bounded call. The existing fair SKIP LOCKED job scheduler claims jobs.
   const actor={id:'00000000-0000-0000-0000-000000000000',tenant_id:tenant,platform_admin:false} as Actor;
   return ctx.tx(actor,async db=>{await capability(db,tenant);const rows=(await db.query("SELECT * FROM automation_schedules WHERE tenant_id=$1 AND state='active' AND next_run_at<=$2 ORDER BY next_run_at,id LIMIT 20 FOR UPDATE SKIP LOCKED",[tenant,now])).rows;
    for(const row of rows){if(new Date(row.expires_at)<=now||row.occurrences>=row.spec.max_occurrences){await db.query("UPDATE automation_schedules SET state='exhausted',next_run_at=NULL WHERE tenant_id=$1 AND id=$2",[tenant,row.id]);continue;}
     await occurrence(db,ctx,row,'due:'+new Date(row.next_run_at).toISOString());const next=nextOccurrence(row.spec,now),exhausted=!next||row.occurrences+1>=row.spec.max_occurrences;
     await db.query('UPDATE automation_schedules SET occurrences=occurrences+1,next_run_at=$3,state=$4 WHERE tenant_id=$1 AND id=$2',[tenant,row.id,exhausted?null:next,exhausted?'exhausted':'active']);
    }return {queued:rows.length};});
  },
  async runJob(job:any){
   if(job.kind!=='automation.archive')return false;
   const actor={id:job.run_as_account_id||job.created_by,tenant_id:job.tenant_id,platform_admin:false} as Actor;
   async function phase(fn:(db:any,row:any,occ:any,current:Actor)=>Promise<any>){return ctx.tx(actor,async db=>{
    await assertArchiveLease(db,job);
    const row=(await db.query('SELECT * FROM automation_schedules WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[job.tenant_id,job.payload.schedule_id])).rows[0];
    const occ=(await db.query('SELECT * FROM automation_occurrences WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[job.tenant_id,job.payload.occurrence_id])).rows[0];
    if(!row||!occ||occ.schedule_id!==row.id||occ.job_id!==job.id||row.actor_id!==actor.id||row.rule_hash!==job.payload.rule_hash)fail(409,'SCHEDULE_INACTIVE','归档任务不可用');
    return fn(db,row,occ,jobActor(row));
   });}
   let prepared:any;
   try{prepared=await phase(async(db,row,occ,current)=>{
    if(occ.state==='completed')return null;
    await capability(db,row.tenant_id);
    if(!row.authorization_proof||!row.confirmed_at||!row.confirmed_session_id||['cancelled','paused','blocked'].includes(row.state)||new Date(row.expires_at)<=new Date())fail(409,'SCHEDULE_INACTIVE','归档授权已停止或到期');
    await checkRefs(db,current,row,true);
    await db.query("UPDATE automation_occurrences SET state='running',error_code=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2",[row.tenant_id,occ.id]);
    return {row,occ,current};
   });}catch(error){if(!(error instanceof ApiError)||error.code==='LEASE_LOST'||error.retryable)throw error;await phase(async(db,row,occ,current)=>{await db.query("UPDATE automation_occurrences SET state='blocked',error_code=$3,updated_at=now() WHERE tenant_id=$1 AND id=$2",[row.tenant_id,occ.id,error.code]);await ctx.audit(db,current,'automation.archive.blocked',occ.id,{code:error.code,schedule_id:row.id});});return true;}
   if(!prepared)return true;
   const {row,occ,current}=prepared;
   try{
    if(typeof ctx.content?.prepareArchiveCandidate!=='function')fail(503,'FEATURE_NOT_CONFIGURED','归档候选服务未配置');
    for(const source of row.authorization_proof.references){
     const phaseKey='archive-'+hash({tenant:row.tenant_id,occurrence:occ.id,version:source.version_id});
     const result=await ctx.content.prepareArchiveCandidate(current,{version_id:source.version_id,target_space_id:row.target_space_id,reason:'Finite Web-authorized scheduled archive',source_snapshot:{snapshot_revision:source.snapshot_revision,sha256:source.sha256,source_fingerprint:source.source_fingerprint},owner_id:source.owner_id,tag_ids:source.tag_ids},phaseKey,job);
     if(!result?.candidate_id||result.state!=='queued_review')fail(409,'ARCHIVE_CANDIDATE_NOT_SUBMITTED','归档候选未进入待审');
     await phase(async(db,latest,latestOcc,who)=>{
      await checkRefs(db,who,latest,true);if(['cancelled','paused','blocked'].includes(latest.state))fail(409,'SCHEDULE_INACTIVE','归档规则已停止');
      const results={...(latestOcc.phase_results||{}),[source.version_id]:{candidate_id:result.candidate_id,plan_id:result.plan_id,submission_id:result.submission_id,state:result.state,snapshot_digest:result.snapshot_digest}};
      const ids=Object.values(results).map((v:any)=>v.candidate_id);
      await db.query('UPDATE automation_occurrences SET phase_results=$3,candidate_ids=$4,updated_at=now() WHERE tenant_id=$1 AND id=$2',[latest.tenant_id,latestOcc.id,JSON.stringify(results),ids]);
     });
    }
    await phase(async(db,latest,latestOcc,who)=>{
     await checkRefs(db,who,latest,true);if(['cancelled','paused','blocked'].includes(latest.state))fail(409,'SCHEDULE_INACTIVE','归档规则已停止');
     const resultId=randomUUID();await db.query('INSERT INTO automation_archives(tenant_id,id,actor_id,space_id,schedule_id,occurrence_id,refs,rule_hash)VALUES($1,$2,$3,$4,$5,$6,$7,$8)ON CONFLICT(tenant_id,occurrence_id)DO NOTHING',[latest.tenant_id,resultId,latest.actor_id,latest.target_space_id,latest.id,latestOcc.id,JSON.stringify(latest.refs),latest.rule_hash]);
     const archive=(await db.query('SELECT id FROM automation_archives WHERE tenant_id=$1 AND occurrence_id=$2',[latest.tenant_id,latestOcc.id])).rows[0];
     await db.query("UPDATE automation_occurrences SET state='completed',result_id=$3,error_code=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2",[latest.tenant_id,latestOcc.id,archive.id]);
     await ctx.audit(db,who,'automation.archive.submitted',latestOcc.id,{archive_id:archive.id,candidate_ids:latestOcc.candidate_ids,rule_hash:latest.rule_hash,state:'queued_review',enterprise_release:false});
    });
   }catch(error){if(!(error instanceof ApiError)||error.code==='LEASE_LOST'||error.retryable)throw error;
    await phase(async(db,latest,latestOcc,who)=>{await db.query("UPDATE automation_occurrences SET state='blocked',error_code=$3,updated_at=now() WHERE tenant_id=$1 AND id=$2",[latest.tenant_id,latestOcc.id,error.code]);await ctx.audit(db,who,'automation.archive.blocked',latestOcc.id,{code:error.code,candidate_ids:latestOcc.candidate_ids,preserved_candidates:true});});
   }
   return true;
  }
 };
 (ctx as Context&{automation:typeof service}).automation=service;
 async function web(request:any,fn:(db:any,actor:Actor)=>Promise<any>){const actor=await ctx.authenticate(request);if(actor.kind!=='web')fail(403,'WEB_ONLY','请使用Web本人会话');return json(request,await ctx.tx(actor,async db=>{await freshActor(db,actor);return fn(db,actor);}));}
 ctx.app.get('/api/v1/automation/capabilities',request=>web(request,async(db,actor)=>{const settings=(await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0]?.settings;return {scheduled_archive_enabled:settings?.scheduled_archive_enabled===true,alerts_enabled:settings?.alerts_enabled===true,mcp_contribution_enabled:settings?.mcp_contribution_enabled===true,dst_policy:'skip_missing_earlier_repeated',archive_effect:'immutable_candidate_pending_review',catch_up:'latest_due_only'};}));
 ctx.app.put('/api/v1/automation/capabilities',request=>web(request,async(db,actor)=>{requireRole(actor,['tenant_admin']);const input=z.object({scheduled_archive_enabled:z.boolean(),alerts_enabled:z.boolean(),mcp_contribution_enabled:z.boolean()}).strict().parse(request.body);await db.query('UPDATE tenants SET settings=settings||$2::jsonb,authz_epoch=authz_epoch+1 WHERE id=$1',[actor.tenant_id,JSON.stringify(input)]);await ctx.audit(db,actor,'automation.capabilities.updated',null,input);return input;}));
 ctx.app.post('/api/v1/automation/schedules/preview',request=>web(request,async(db,actor)=>{
  await capability(db,requireTenant(actor));const input=archiveScheduleSchema.parse(request.body),authorization=await buildArchiveAuthorization(db,actor,input),authorization_hash=hash(authorization);
  await db.query("DELETE FROM automation_previews WHERE tenant_id=$1 AND actor_id=$2 AND expires_at<=now()",[actor.tenant_id,actor.id]);
  await db.query("INSERT INTO automation_previews(tenant_id,id,actor_id,session_id,rule_hash,authorization_hash,authorization_proof,expires_at)VALUES($1,$2,$3,$4,$5,$6,$7,now()+interval '10 minutes') ON CONFLICT(tenant_id,actor_id,session_id,rule_hash,authorization_hash)DO UPDATE SET expires_at=excluded.expires_at",[actor.tenant_id,randomUUID(),actor.id,actor.session_id,authorization.rule_hash,authorization_hash,JSON.stringify(authorization)]);
  return {rule_hash:authorization.rule_hash,authorization_hash,authorization,next_run_at:nextOccurrence(input.spec,new Date()),timezone:input.spec.timezone,dst_policy:'skip_missing_earlier_repeated',effects:['immutable_candidate','queue_review'],enterprise_release:false};
 }));
 ctx.app.post('/api/v1/automation/schedules',request=>web(request,async(db,actor)=>{
  await capability(db,requireTenant(actor));const parsed=archiveCreateSchema.parse(request.body),input=parsed.schedule,authorization=await buildArchiveAuthorization(db,actor,input),authorization_hash=hash(authorization);
  if(parsed.confirmation.rule_hash!==authorization.rule_hash||parsed.confirmation.authorization_hash!==authorization_hash)fail(409,'PREVIEW_CHANGED','规则、来源或目标已变化，请重新预览');
  const preview=(await db.query('SELECT 1 FROM automation_previews WHERE tenant_id=$1 AND actor_id=$2 AND session_id=$3 AND rule_hash=$4 AND authorization_hash=$5 AND expires_at>now()',[actor.tenant_id,actor.id,actor.session_id,authorization.rule_hash,authorization_hash])).rowCount;
  if(!preview)fail(409,'WEB_CONFIRMATION_REQUIRED','请在当前Web会话预览并确认确切规则');
  return idempotent(db,actor,'automation.schedule.create',request.headers['idempotency-key'],parsed,async()=>{
   await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',['automation-limit:'+actor.tenant_id]);const count=(await db.query("SELECT count(*)::int n FROM automation_schedules WHERE tenant_id=$1 AND state IN('active','paused')",[actor.tenant_id])).rows[0].n;if(count>=50)fail(429,'SCHEDULE_LIMIT','企业定时规则上限50');
   const next=nextOccurrence(input.spec,new Date());if(!next)fail(422,'NO_FUTURE_OCCURRENCE','没有未来执行时点');const id=randomUUID(),expires=new Date((localInstant(input.spec.end_date,'23:59',input.spec.timezone)?.getTime()??Date.parse(input.spec.end_date+'T23:59:00Z'))+60000);
   await db.query('INSERT INTO automation_schedules(tenant_id,id,actor_id,target_space_id,spec,refs,rule_hash,next_run_at,expires_at,authorization_proof,authorization_hash,confirmed_session_id,confirmed_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,now())',[actor.tenant_id,id,actor.id,input.target_space_id,JSON.stringify(input.spec),JSON.stringify(input.references),authorization.rule_hash,next,expires,JSON.stringify(authorization),authorization_hash,actor.session_id]);
   await ctx.audit(db,actor,'automation.schedule.created',id,{rule_hash:authorization.rule_hash,authorization_hash,timezone:input.spec.timezone,effects:['immutable_candidate','queue_review'],enterprise_release:false});return {id,rule_hash:authorization.rule_hash,next_run_at:next,state:'active'};
  });
 }));
 ctx.app.get('/api/v1/automation/schedules',request=>web(request,async(db,actor)=>{
  const schedules=(await db.query('SELECT * FROM automation_schedules WHERE tenant_id=$1 AND actor_id=$2 ORDER BY created_at DESC LIMIT 50',[actor.tenant_id,actor.id])).rows,items=[];
  for(const row of schedules){let latest=null;try{await checkRefs(db,actor,row);latest=(await db.query('SELECT id,state,error_code,candidate_ids,result_id,updated_at FROM automation_occurrences WHERE tenant_id=$1 AND schedule_id=$2 ORDER BY created_at DESC LIMIT 1',[actor.tenant_id,row.id])).rows[0]||null;}catch(e){if(!(e instanceof ApiError)||![403,404,409].includes(e.status))throw e;}
   items.push({id:row.id,rule_hash:row.rule_hash,spec:row.spec,state:row.state,next_run_at:row.next_run_at,occurrences:row.occurrences,expires_at:row.expires_at,latest_occurrence:latest});}
  return {items};
 }));
 ctx.app.post('/api/v1/automation/schedules/:id/:action',request=>web(request,async(db,actor)=>{const id=uuid.parse((request.params as any).id),action=z.enum(['run','cancel','pause','resume']).parse((request.params as any).action);const row=(await db.query('SELECT * FROM automation_schedules WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 FOR UPDATE',[actor.tenant_id,id,actor.id])).rows[0];if(!row)fail(404,'NOT_FOUND','规则不存在或无权访问');const key=z.string().regex(/^[A-Za-z0-9_-]{16,80}$/).parse(request.headers['idempotency-key']);
  if(row.state==='cancelled'&&action!=='cancel')fail(409,'SCHEDULE_CANCELLED','取消规则不可复活');if(action==='cancel'||action==='pause'){const state=action==='cancel'?'cancelled':'paused';await db.query('UPDATE automation_schedules SET state=$3 WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,id,state]);await ctx.audit(db,actor,'automation.schedule.'+action,id,{preserved_candidates:true});return{id,state};}
  await capability(db,requireTenant(actor));await checkRefs(db,actor,row);if(!row.authorization_proof||!row.confirmed_at)fail(409,'WEB_CONFIRMATION_REQUIRED','旧规则需重新预览确认');if(new Date(row.expires_at)<=new Date())fail(409,'SCHEDULE_EXPIRED','规则期限已结束');
  if(action==='run'){if(['cancelled','paused','blocked'].includes(row.state))fail(409,'SCHEDULE_INACTIVE','规则未激活');const occurrenceKey='manual:'+hash({actor:actor.id,key}),old=(await db.query('SELECT * FROM automation_occurrences WHERE tenant_id=$1 AND schedule_id=$2 AND occurrence_key=$3',[actor.tenant_id,id,occurrenceKey])).rows[0];
   if(old){if(old.state==='blocked'){await db.query("UPDATE jobs SET state='queued',lease_token=lease_token+1,leased_until=NULL,run_after=now(),error_code=NULL WHERE tenant_id=$1 AND id=$2 AND state<>'running'",[actor.tenant_id,old.job_id]);await db.query("UPDATE automation_occurrences SET state='queued',error_code=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,old.id]);return {...old,state:'queued',error_code:null};}return old;}
   if(row.occurrences>=row.spec.max_occurrences)fail(409,'SCHEDULE_EXHAUSTED','有限执行次数已用尽');const created=await occurrence(db,ctx,row,occurrenceKey);await db.query('UPDATE automation_schedules SET occurrences=occurrences+1 WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,id]);return created;
  }
  if(row.state==='cancelled')fail(409,'SCHEDULE_CANCELLED','取消规则不可复活，请创建新规则');const next=nextOccurrence(row.spec,new Date());if(!next||row.occurrences>=row.spec.max_occurrences)fail(409,'SCHEDULE_EXHAUSTED','执行次数或期限已用尽');await db.query("UPDATE automation_schedules SET state='active',next_run_at=$3 WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,id,next]);await ctx.audit(db,actor,'automation.schedule.resume',id,{rule_hash:row.rule_hash});return {id,state:'active',next_run_at:next};}));
 ctx.app.get('/api/v1/automation/archives/:id',request=>web(request,async(db,actor)=>{const archive=(await db.query('SELECT a.*,s.spec,s.target_space_id,s.authorization_proof,s.authorization_hash,o.candidate_ids,o.phase_results FROM automation_archives a JOIN automation_schedules s ON s.tenant_id=a.tenant_id AND s.id=a.schedule_id JOIN automation_occurrences o ON o.tenant_id=a.tenant_id AND o.id=a.occurrence_id WHERE a.tenant_id=$1 AND a.id=$2 AND a.actor_id=$3',[actor.tenant_id,uuid.parse((request.params as any).id),actor.id])).rows[0];if(!archive)fail(404,'NOT_FOUND','归档不存在');await checkRefs(db,actor,archive);return {id:archive.id,refs:archive.refs,created_at:archive.created_at,rule_hash:archive.rule_hash,candidate_ids:archive.candidate_ids,results:archive.phase_results,state:'queued_review',enterprise_release:false};}));
 return service;
}
export const automationJobMetadata={kind:'automation.archive',resource_class:'io',delivery:'at_least_once',dedup:'tenant_schedule_occurrence_phase'} as const;
