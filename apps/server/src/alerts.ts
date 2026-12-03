import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { Actor } from '@ekg/contracts';
import { alertRuleSchema,type AlertRule } from '@ekg/contracts/automation';
import { freshActor } from './authz.js';
import { idempotent } from './db.js';
import { enqueueNotificationDelivery } from './mail-delivery.js';
import { fail,json,requireRole,requireTenant,type Context,type Queryable } from './types.js';
const uuid=z.string().uuid(),admins=['tenant_admin','operator'];
async function enabled(db:Queryable,tenant:string){const row=(await db.query('SELECT settings FROM tenants WHERE id=$1',[tenant])).rows[0];if(row?.settings?.alerts_enabled!==true)fail(503,'FEATURE_NOT_CONFIGURED','阈值告警尚未由企业管理员启用');}
/** Fixed metadata aggregates only. LIMIT and statement timeout bound rows/time. */
export async function measureAlert(db:Queryable,tenant:string,rule:AlertRule,now=new Date()):Promise<number>{
 const previous=(await db.query("SELECT current_setting('statement_timeout') timeout,(SELECT setting::int FROM pg_settings WHERE name='statement_timeout') budget")).rows[0];
 const cap=previous.budget>0?Math.min(1500,previous.budget):1500;
 await db.query("SELECT set_config('statement_timeout',$1,true)",[cap+'ms']);
 // A failed query aborts this transaction and its LOCAL setting rolls back. Never
 // issue a cleanup query in an aborted transaction and mask the original error.
 const value=await measureAlertMetadata(db,tenant,rule,now);
 await db.query("SELECT set_config('statement_timeout',$1,true)",[previous.timeout]);
 return value;
}
async function measureAlertMetadata(db:Queryable,tenant:string,rule:AlertRule,now:Date):Promise<number>{
 const since=new Date(now.getTime()-rule.window_seconds*1000);let sql:string;
 if(rule.metric==='backlog'){const row=(await db.query("SELECT count(*)::int value FROM (SELECT 1 FROM jobs WHERE tenant_id=$1 AND state IN('queued','waiting_retry','running') AND created_at<=$2 LIMIT 100001) b",[tenant,now])).rows[0];return Number(row.value);}
 if(rule.metric==='audit_tail_age'){const row=(await db.query("SELECT max(occurred_at) last FROM audit_events WHERE tenant_id=$1 AND occurred_at<=$2 AND action NOT LIKE 'alerts.%' AND action NOT LIKE 'automation.%'",[tenant,now])).rows[0];return row.last?Math.max(0,Math.floor((now.getTime()-new Date(row.last).getTime())/1000)):rule.window_seconds;}
 const filter=rule.metric==='audit_count'?"AND action NOT LIKE 'alerts.%' AND action NOT LIKE 'automation.%' AND action NOT LIKE 'http.%'":rule.metric==='denial'?"AND action IN('http.denied','mcp.tool.failed')":rule.metric==='read_spike'?"AND action IN('excerpt.start','knowledge.read.start','download.start','mcp.disclosure.start')":"AND action='mcp.tool.failed' AND detail->>'code' IN('AI_CHANNEL_DENIED','AI_CLIENT_NOT_APPROVED','AI_EGRESS_DENIED','INSUFFICIENT_SCOPE','CURSOR_INVALID')";
 sql='SELECT count(*)::int value FROM (SELECT 1 FROM audit_events WHERE tenant_id=$1 AND occurred_at>=$2 AND occurred_at<=$3 '+filter+' LIMIT 100001) b';return Number((await db.query(sql,[tenant,since,now])).rows[0].value);
}
async function recipients(db:Queryable,tenant:string,rule:AlertRule):Promise<string[]>{return (await db.query("SELECT DISTINCT m.account_id FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.state='active' AND NOT a.disabled AND (m.roles&&$2::text[] OR EXISTS(SELECT 1 FROM group_members gm WHERE gm.tenant_id=m.tenant_id AND gm.account_id=m.account_id AND gm.group_id=ANY($3::uuid[]))) ORDER BY m.account_id LIMIT 101",[tenant,rule.recipients.roles,rule.recipients.group_ids])).rows.map(r=>r.account_id);}
/** Current recipient authority, not a grant from yesterday's delivery snapshot.
 * Caller has already hydrated the actor; this function never uses a synthetic session. */
export async function canReadAlert(db:Queryable,actor:Actor,id:string):Promise<boolean>{
 const row=(await db.query('SELECT a.recipient_ids,r.rule FROM alerts a JOIN alert_rules r ON r.tenant_id=a.tenant_id AND r.id=a.rule_id WHERE a.tenant_id=$1 AND a.id=$2',[actor.tenant_id,id])).rows[0];if(!row)return false;
 if(actor.roles.includes('tenant_admin'))return true;
 if(!row.recipient_ids.includes(actor.id))return false;
 const rule=alertRuleSchema.parse(row.rule);return actor.roles.some(role=>rule.recipients.roles.includes(role as any))||actor.group_ids.some(id=>rule.recipients.group_ids.includes(id));
}
export async function registerAlerts(ctx:Context){
 const service={async evaluate(tenant:string,now=new Date(),job?:any){
  const scope={id:'00000000-0000-0000-0000-000000000000',tenant_id:tenant,platform_admin:false} as Actor;
  return ctx.tx(scope,async db=>{if(job){const lease=await db.query("SELECT 1 FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now() FOR UPDATE",[tenant,job.id,String(job.lease_token)]);if(!lease.rowCount)fail(409,'LEASE_LOST','任务租约已失效');}await enabled(db,tenant);await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',['alerts-evaluate:'+tenant]);const rules=(await db.query('SELECT * FROM alert_rules WHERE tenant_id=$1 AND enabled ORDER BY id LIMIT 20',[tenant])).rows;let emitted=0,mailQueued=0,mailConfigured=false;
   for(const item of rules){const current=(await db.query("SELECT a.name,a.email,m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND NOT a.disabled AND m.roles&&$3::text[]",[tenant,item.created_by,admins])).rows[0];if(!current)continue;
    const actor={...scope,id:item.created_by,name:current.name,email:current.email,roles:current.roles,group_ids:[],kind:'web',session_id:'alerts-job',scopes:[]} as Actor,rule=alertRuleSchema.parse(item.rule),value=await measureAlert(db,tenant,rule,now);if(value<rule.threshold)continue;
    const ids=await recipients(db,tenant,rule);if(!ids.length||ids.length>100)continue;const id=randomUUID(),window=Math.floor(now.getTime()/(rule.window_seconds*1000));const result=await db.query('INSERT INTO alerts(tenant_id,id,rule_id,rule_revision,window_key,metric,value,threshold,recipient_ids)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)ON CONFLICT DO NOTHING RETURNING id',[tenant,id,item.id,item.revision,window,rule.metric,value,rule.threshold,ids]);if(!result.rowCount)continue;
    for(const recipient of ids){const notificationId=randomUUID();await db.query('INSERT INTO notifications(id,tenant_id,account_id,title,body)VALUES($1,$2,$3,$4,$5)',[notificationId,tenant,recipient,'alerts.triggered',JSON.stringify({event_code:'alerts.triggered',resource_id:id,state:'triggered'})]);const delivery=await enqueueNotificationDelivery(ctx,db,actor,{notificationId,recipientAccountId:recipient});mailConfigured=mailConfigured||delivery.configured;if(delivery.queued)mailQueued++;}
    await ctx.audit(db,actor,'alerts.triggered',id,{rule_id:item.id,metric:rule.metric,value,threshold:rule.threshold,window_seconds:rule.window_seconds,recipient_count:ids.length,delivery:'in_app'});emitted++;
   }return {evaluated:rules.length,emitted,delivery:'in_app',external_delivery:mailConfigured?'queued_not_sent':'not_configured',mail_queued:mailQueued};});
 },async runJob(job:any){if(job.kind!=='automation.alerts')return false;await service.evaluate(job.tenant_id,new Date(),job);return true;}};
 (ctx as Context&{alerts:typeof service}).alerts=service;
 async function web(request:any,fn:(db:any,actor:Actor)=>Promise<any>){const actor=await ctx.authenticate(request);if(actor.kind!=='web')fail(403,'WEB_ONLY','请使用Web本人会话');return json(request,await ctx.tx(actor,async db=>{await freshActor(db,actor);return fn(db,actor);}));}
 ctx.app.get('/api/v1/automation/alerts/rules',request=>web(request,async(db,actor)=>{requireRole(actor,[...admins,'auditor']);return {items:(await db.query('SELECT id,rule,revision,enabled FROM alert_rules WHERE tenant_id=$1 ORDER BY created_at DESC LIMIT 20',[actor.tenant_id])).rows};}));
 ctx.app.post('/api/v1/automation/alerts/rules',request=>web(request,async(db,actor)=>{requireRole(actor,admins);await enabled(db,requireTenant(actor));const rule=alertRuleSchema.parse(request.body);return idempotent(db,actor,'alerts.rule.create',request.headers['idempotency-key'],rule,async()=>{await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',['alert-rule-limit:'+actor.tenant_id]);const count=(await db.query('SELECT count(*)::int n FROM alert_rules WHERE tenant_id=$1 AND enabled',[actor.tenant_id])).rows[0].n;if(count>=20)fail(429,'ALERT_RULE_LIMIT','最多20条启用规则');const groups=(await db.query('SELECT id FROM groups WHERE tenant_id=$1 AND id=ANY($2::uuid[])',[actor.tenant_id,rule.recipients.group_ids])).rows;if(groups.length!==new Set(rule.recipients.group_ids).size)fail(422,'RECIPIENT_SCOPE_INVALID','接收组不属于当前企业');const ids=await recipients(db,requireTenant(actor),rule);if(!ids.length||ids.length>100)fail(422,'RECIPIENT_LIMIT','接收者须为1至100个活跃成员');const id=randomUUID();await db.query('INSERT INTO alert_rules(tenant_id,id,created_by,rule)VALUES($1,$2,$3,$4)',[actor.tenant_id,id,actor.id,JSON.stringify(rule)]);await ctx.audit(db,actor,'alerts.rule.created',id,{metric:rule.metric,threshold:rule.threshold,window_seconds:rule.window_seconds});return{id,rule,revision:1,enabled:true};});}));
 ctx.app.put('/api/v1/automation/alerts/rules/:id',request=>web(request,async(db,actor)=>{requireRole(actor,admins);const input=z.object({enabled:z.boolean(),revision:z.number().int().positive()}).strict().parse(request.body);const result=await db.query('UPDATE alert_rules SET enabled=$3,revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND revision=$4 RETURNING id,enabled,revision',[actor.tenant_id,uuid.parse((request.params as any).id),input.enabled,input.revision]);if(!result.rows[0])fail(409,'SNAPSHOT_CHANGED','规则已变化');await ctx.audit(db,actor,'alerts.rule.updated',result.rows[0].id,{enabled:input.enabled});return result.rows[0];}));
 ctx.app.post('/api/v1/automation/alerts/evaluate',async request=>{const actor=await ctx.authenticate(request);if(actor.kind!=='web')fail(403,'WEB_ONLY','请使用Web会话');await ctx.tx(actor,async db=>{await freshActor(db,actor);requireRole(actor,admins);});return json(request,await service.evaluate(requireTenant(actor)));});
 ctx.app.get('/api/v1/automation/alerts',request=>web(request,async(db,actor)=>{
  const rows=(await db.query('SELECT id,rule_id,metric,value,threshold,state,created_at FROM alerts WHERE tenant_id=$1 AND ($2=ANY(recipient_ids) OR $3) ORDER BY created_at DESC LIMIT 100',[actor.tenant_id,actor.id,actor.roles.includes('tenant_admin')])).rows,items=[];
  for(const row of rows)if(await canReadAlert(db,actor,row.id))items.push(row);return {items};
 }));
 ctx.app.post('/api/v1/automation/alerts/:id/state',request=>web(request,async(db,actor)=>{const input=z.object({state:z.enum(['acknowledged','resolved','false_positive'])}).strict().parse(request.body),id=uuid.parse((request.params as any).id);const row=(await db.query('SELECT * FROM alerts WHERE tenant_id=$1 AND id=$2 AND ($3=ANY(recipient_ids) OR $4)FOR UPDATE',[actor.tenant_id,id,actor.id,actor.roles.includes('tenant_admin')])).rows[0];if(!row||!await canReadAlert(db,actor,id))fail(404,'NOT_FOUND','告警不存在或无权访问');await db.query('UPDATE alerts SET state=$3,updated_at=now() WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,id,input.state]);await ctx.audit(db,actor,'alerts.'+input.state,id,{previous_state:row.state,rule_id:row.rule_id,metric:row.metric});return {id,state:input.state};}));
 return service;
}
export const alertsJobMetadata={kind:'automation.alerts',resource_class:'io',max_rules:20,max_recipients:100,query_timeout_ms:1500} as const;
