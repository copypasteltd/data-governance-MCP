import{randomUUID}from'node:crypto';
import type{Actor}from'@ekg/contracts';
import type{Context}from'./types.js';
import{fail,json,requireRole,requireTenant}from'./types.js';
import{freshActor}from'./authz.js';
import{queueJob}from'./db.js';
export async function scheduleEnhancements(ctx:Context,signal?:AbortSignal){
 const rows=(await ctx.pool.query('SELECT * FROM ekg_enhancement_tenants($1)',[20])).rows;const result={tenants:0,archive_queued:0,alerts_queued:0,failed:0};
 for(const row of rows){if(signal?.aborted)break;result.tenants++;try{
  if(row.archive_enabled&&ctx.automation){const scheduled=await ctx.automation.enqueueDue(row.tenant_id,new Date());result.archive_queued+=scheduled.queued;}
  if(row.alerts_enabled&&ctx.alerts){const actor={id:randomUUID(),tenant_id:row.tenant_id,platform_admin:false}as Actor;await ctx.tx(actor,async db=>{
   await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',['enhancement-alert-schedule:'+row.tenant_id]);
   const member=(await db.query("SELECT a.id,a.name,a.email,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id WHERE m.tenant_id=$1 AND m.state='active' AND NOT a.disabled AND 'tenant_admin'=ANY(m.roles) ORDER BY a.id LIMIT 1 FOR SHARE OF a,m",[row.tenant_id])).rows[0];if(!member)return;
   const flags=(await db.query("SELECT settings FROM tenants WHERE id=$1 AND state='active'",[row.tenant_id])).rows[0];if(flags?.settings?.alerts_enabled!==true)return;
   const prior=await db.query("SELECT id FROM jobs WHERE tenant_id=$1 AND kind='automation.alerts' AND state IN('queued','running','waiting_retry') LIMIT 1",[row.tenant_id]);if(prior.rowCount)return;
   const purposeActor={...actor,...member,group_ids:[],kind:'web',session_id:'system-purpose:alerts',scopes:[]}as Actor;const id=await queueJob(db,purposeActor,'automation.alerts',{purpose:'bounded_metadata_thresholds'});await ctx.audit(db,purposeActor,'alerts.evaluation.queued',id,{purpose:'bounded_metadata_thresholds'});result.alerts_queued++;
  });}
 }catch{result.failed++;ctx.app.log.warn({code:'ENHANCEMENT_TENANT_SCHEDULE_FAILED',tenant_id:row.tenant_id},'optional scheduling failed for tenant');}}
 return result;
}
export function registerEnhancementStatus(ctx:Context){ctx.app.get('/api/v1/enhancements/status',async request=>{
 const actor=await ctx.authenticate(request);requireTenant(actor);if(actor.kind!=='web')fail(403,'WEB_ONLY','增强配置状态仅供企业Web管理员');requireRole(actor,['tenant_admin']);
 const state=await ctx.tx(actor,async db=>{await freshActor(db,actor);const tenant=(await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0];const providers=(await db.query('SELECT kind,enabled,root_id FROM processing_providers WHERE tenant_id=$1',[actor.tenant_id])).rows;const mail=(await db.query('SELECT enabled,endpoint_id FROM tenant_mail_settings WHERE tenant_id=$1',[actor.tenant_id])).rows[0];return{settings:tenant?.settings||{},providers,mail};});
 const options=ctx.config.enhancements;const processingEnabled=state.providers.some(p=>p.enabled&&(p.kind==='virus'?!!options?.processing.virusEndpoints[p.root_id]:!!options?.processing.roots[p.root_id]));
 const identityEnabled=!!ctx.enterpriseIdentity&&(!!options?.identity.mfaEnabled||!!options?.identity.ssoEnabled||!!options?.identity.scimEnabled);
 const mailEndpoint=state.mail?.endpoint_id||options?.mail.instance?.endpointId,mailConfigured=!!mailEndpoint&&!!options?.mail.endpoints.some(e=>e.id===mailEndpoint),mailEnabled=mailConfigured&&(state.mail?state.mail.enabled===true:options?.mail.instance?.enabled===true);
 return json(request,{enhancements:{identity:{available:!!ctx.enterpriseIdentity,configured:identityEnabled,enabled:identityEnabled},processing:{available:!!ctx.processing,configured:processingEnabled,enabled:processingEnabled},mail:{available:true,configured:mailConfigured,enabled:mailEnabled},storage:{available:!!ctx.storage,configured:!!ctx.storage,enabled:['storage_multipart_enabled','storage_cold_restore_enabled','storage_custom_endpoints_enabled'].some(k=>state.settings[k]===true)},automation:{available:!!ctx.automation&&!!ctx.alerts,configured:!!ctx.automation&&!!ctx.alerts,enabled:['scheduled_archive_enabled','alerts_enabled','mcp_contribution_enabled'].some(k=>state.settings[k]===true)}},external_validation:'not_checked',configuration_never_grants_data_access:true});
 });}
