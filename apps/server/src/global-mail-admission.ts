import{randomUUID}from'node:crypto';
import type{Context,Queryable}from'./types.js';
import{fail}from'./types.js';
import{sha256}from'./security.js';
import{configuredInstanceMail,openMailValue,sendSmtpText,type SmtpEndpoint}from'./mail-delivery.js';
export function mailEndpointHash(endpoint:SmtpEndpoint){return sha256(JSON.stringify([endpoint.host.toLowerCase(),endpoint.port,endpoint.secure]));}
export async function reserveTenantMailEndpoint(db:Queryable,id:string,endpoint:SmtpEndpoint,job:Record<string,any>){const lease=randomUUID();const allowed=(await db.query('SELECT ekg_admit_mail_endpoint($1,$2,$3,$4,2) AS allowed',[id,mailEndpointHash(endpoint),lease,job.id])).rows[0]?.allowed;if(!allowed)fail(409,'MAIL_ENDPOINT_BUSY','SMTP端点已有投递责任，请稍后核对');return lease;}
export async function releaseMailEndpoint(db:Queryable,id:string,lease:string,state:string){await db.query("UPDATE global_mail_admission SET state=$3,leased_until=clock_timestamp(),updated_at=clock_timestamp() WHERE delivery_id=$1 AND lease_token=$2 AND state='active'",[id,lease,state==='unknown'?'unknown':'released']);}
type ResetEnvelope={id:string;purpose:string;recipient:string;token:string;expires_at:string;tenant_id?:string};
async function exactLease(db:Queryable,id:string,lease:string){
 await db.query("SELECT set_config('ekg.lifecycle_delivery_id',$1,true)",[id]);
 const out=(await db.query("SELECT o.*,g.lease_token FROM lifecycle_mail_outbox o JOIN global_mail_admission g ON g.delivery_id=o.id WHERE o.id=$1 AND o.tenant_id IS NULL AND o.created_by IS NULL AND o.state='sending' AND g.lease_token=$2 AND g.state='active' AND g.global_slot AND g.leased_until>clock_timestamp()+interval '35 seconds' FOR UPDATE OF o",[id,lease])).rows[0];
 if(!out)fail(409,'LEASE_LOST','全局邮件投递租约已失效');
 await db.query("SELECT set_config('ekg.lifecycle_token_hash',$1,true)",[out.token_hash]);
 const token=(await db.query("SELECT t.account_id,t.recipient_email,t.token_hash,t.expires_at FROM account_lifecycle_tokens t JOIN accounts a ON a.id=t.account_id WHERE t.id=$1 AND t.purpose='password_reset' AND t.tenant_id IS NULL AND t.created_by IS NULL AND t.consumed_at IS NULL AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND a.credential_version=t.credential_version AND NOT a.disabled AND lower(a.email)=lower(t.recipient_email) FOR SHARE OF t,a",[id])).rows[0];
 if(!token)fail(409,'LIFECYCLE_TOKEN_INACTIVE','恢复凭据已失效');return{out,token};
}
async function scoped<T>(ctx:Context,fn:(db:import('pg').PoolClient)=>Promise<T>){const db=await ctx.pool.connect();try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.tenant_id','',true),set_config('ekg.account_id','',true)");const result=await fn(db);await db.query('COMMIT');return result;}catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}}
/** Existing scheduler invokes at most once per tick. No timer, queue, identity service or synthetic tenant. */
export async function runGlobalMailDeliveryOnce(ctx:Context,options:{io?:number;signal?:AbortSignal;exactDeliveryId?:string}={}){
 if(options.signal?.aborted)return{state:'cancelled',configured:false};const config=configuredInstanceMail(ctx);if(!config)return{state:'FEATURE_NOT_CONFIGURED',configured:false};
 const lease=randomUUID();const admitted=(await ctx.pool.query('SELECT * FROM ekg_admit_global_reset_mail($1,$2,$3,$4)',[mailEndpointHash(config.endpoint),lease,options.io??2,options.exactDeliveryId??null])).rows[0];
 if(!admitted)return{state:'idle',configured:true};const id=admitted.delivery_id as string;let state='unknown',code:string|null='MAIL_DELIVERY_UNKNOWN';
 try{
  const prepared=await scoped(ctx,db=>exactLease(db,id,lease));const envelope=openMailValue<ResetEnvelope>(ctx,id,prepared.out.envelope);
  if(envelope.id!==id||envelope.purpose!=='password_reset'||envelope.tenant_id||envelope.recipient.toLowerCase()!==prepared.token.recipient_email.toLowerCase()||sha256(envelope.token)!==prepared.token.token_hash||Date.parse(envelope.expires_at)<=Date.now())fail(409,'MAIL_ENVELOPE_INVALID','恢复投递凭据不一致');
  if(options.signal?.aborted)fail(409,'MAIL_CANCELLED','投递已停止');
  const result=await sendSmtpText(ctx,config.endpoint,config.instance,{recipient:prepared.token.recipient_email,messageId:prepared.out.message_id,subject:'账号恢复指引',text:'请打开 '+ctx.config.publicUrl+'/account/reset，在受控表单输入一次性令牌：'+envelope.token+'。到期：'+envelope.expires_at+'。请勿转发。'},()=>scoped(ctx,db=>exactLease(db,id,lease)).then(()=>{}));state=result.state;code=result.code;
 }catch(error){code=['LEASE_LOST','LIFECYCLE_TOKEN_INACTIVE','MAIL_ENVELOPE_INVALID','MAIL_CANCELLED'].includes(String((error as any)?.code))?String((error as any).code):'MAIL_DELIVERY_UNKNOWN';state=code==='MAIL_DELIVERY_UNKNOWN'?'unknown':'failed';}
 await scoped(ctx,async db=>{await db.query("SELECT set_config('ekg.lifecycle_delivery_id',$1,true)",[id]);let stillCurrent=true;try{await exactLease(db,id,lease);}catch{stillCurrent=false;}if(!stillCurrent&&state==='sent'){state='unknown';code='MAIL_CURRENT_STATE_CHANGED';}
  const changed=await db.query("UPDATE lifecycle_mail_outbox SET state=$3,error_code=$4,accepted_at=CASE WHEN $3='sent' THEN clock_timestamp() ELSE NULL END,next_retry_at=NULL,updated_at=clock_timestamp() WHERE id=$1 AND state='sending' AND EXISTS(SELECT 1 FROM global_mail_admission g WHERE g.delivery_id=$1 AND g.lease_token=$2 AND g.state='active') RETURNING id",[id,lease,state,code]);
  await releaseMailEndpoint(db,id,lease,state);if(changed.rowCount)await db.query("INSERT INTO security_events(id,event_code,request_id,detail)VALUES($1,'account.reset.delivery',$2,$3)",[randomUUID(),id,{purpose:'public_password_reset',state,provider_accepted:state==='sent',recipient_read:false,error_code:code}]);
 });return{state,configured:true,provider_accepted:state==='sent',recipient_read:false};
}
