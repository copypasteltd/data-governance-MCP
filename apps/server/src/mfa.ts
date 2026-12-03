import { createCipheriv, createDecipheriv, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { generate, generateSecret } from 'otplib';
import { z } from 'zod';
import type { Actor } from '@ekg/contracts';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Context, Queryable } from './types.js';
import { fail, json } from './types.js';
import { authenticationAttempt, requireRecentAuthentication, revokeAccountCredentials, issueWebSession } from './auth.js';
import { secretToken, sha256, verifyPassword } from './security.js';

export function encryptIdentitySecret(key: Buffer, account: string, revision: number, secret: string): string {
  const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv); cipher.setAAD(Buffer.from('ekg.enterprise.identity|'+account+'|'+revision));
  const body=Buffer.concat([cipher.update(secret,'utf8'),cipher.final()]);
  return [iv.toString('base64url'),cipher.getAuthTag().toString('base64url'),body.toString('base64url')].join('.');
}
export function decryptIdentitySecret(key: Buffer, account: string, revision: number, value: string): string {
  const parts=value.split('.'); if(parts.length!==3) throw new Error('Invalid identity envelope');
  const iv=Buffer.from(parts[0]!,'base64url'),tag=Buffer.from(parts[1]!,'base64url'); if(iv.length!==12||tag.length!==16) throw new Error('Invalid identity envelope');
  const decipher=createDecipheriv('aes-256-gcm',key,iv);decipher.setAAD(Buffer.from('ekg.enterprise.identity|'+account+'|'+revision));decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(Buffer.from(parts[2]!,'base64url')),decipher.final()]).toString('utf8');
}
export async function matchedTotpCounter(secret: string, token: string, epoch=Math.floor(Date.now()/1000), digits:6|8=6):Promise<number|null>{
  if(!new RegExp('^[0-9]{'+digits+'}$').test(token))return null;
  const counter=Math.floor(epoch/30);let match:number|null=null;
  for(const offset of [-1,0,1]){ if(counter+offset<0)continue;
    const expected=await generate({secret,epoch:(counter+offset)*30,digits,period:30,algorithm:'sha1'});
    if(timingSafeEqual(Buffer.from(token),Buffer.from(expected)))match=counter+offset;
  }return match;
}
export function assertMfaSession(session:Record<string,any>):void {
  if(session.account_mfa_version!==session.mfa_version || session.account_mfa_enabled && session.assurance!=='mfa')fail(401,'MFA_REQUIRED','认证策略已变化，请重新完成多因素登录');
}
export async function accountIdentityTx<T>(ctx:Context,account:string,fn:(db:Queryable)=>Promise<T>):Promise<T>{
 const db=await ctx.pool.connect();try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.account_id',$1,true)",[account]);const result=await fn(db);await db.query('COMMIT');return result;}catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
}
export async function consumeMfaProof(ctx:Context,db:Queryable,account:string,proof:{otp?:string;recovery_code?:string}):Promise<void>{
 const row=(await db.query('SELECT * FROM account_mfa WHERE account_id=$1 AND confirmed_at IS NOT NULL FOR UPDATE',[account])).rows[0];
 if(!row)fail(403,'MFA_INVALID','验证码或恢复码无效');
 if(proof.otp){const secret=decryptIdentitySecret(ctx.config.storageKey,account,row.revision,row.secret_cipher),counter=await matchedTotpCounter(secret,proof.otp);
   if(counter===null||counter<=Number(row.last_counter))fail(403,'MFA_INVALID','验证码或恢复码无效');
   const updated=await db.query('UPDATE account_mfa SET last_counter=$2 WHERE account_id=$1 AND last_counter<$2 RETURNING account_id',[account,counter]);if(!updated.rowCount)fail(403,'MFA_INVALID','验证码或恢复码无效');
 }else if(proof.recovery_code){const digest=sha256('mfa-recovery|'+account+'|'+row.revision+'|'+proof.recovery_code);const exists=(row.recovery_hashes as string[]).some(hash=>timingSafeEqual(Buffer.from(hash),Buffer.from(digest)));
   if(!exists)fail(403,'MFA_INVALID','验证码或恢复码无效');await db.query('UPDATE account_mfa SET recovery_hashes=array_remove(recovery_hashes,$2) WHERE account_id=$1',[account,digest]);
 }else fail(403,'MFA_REQUIRED','请输入验证码或一次性恢复码');
}
export async function beginMfaLogin(ctx:Context,request:FastifyRequest,reply:FastifyReply,user:Record<string,any>,platform:boolean,source?:import('./enterprise-identity.js').IdentityProvenance):Promise<unknown>{
 const token=secretToken(),csrf=createHmac('sha256',ctx.config.sessionKey).update('mfa-csrf|'+token).digest('base64url'),id=randomUUID();
 await accountIdentityTx(ctx,user.id,async db=>{const inserted=await db.query("INSERT INTO mfa_challenges(id,token_hash,csrf_hash,account_id,platform,credential_version,mfa_version) SELECT $1,$2,$3,id,$5,credential_version,mfa_version FROM accounts WHERE id=$4 AND NOT disabled AND mfa_enabled AND credential_version=$6 AND password_hash=$7 RETURNING id",[id,sha256(token),sha256(csrf),user.id,platform,user.credential_version,user.password_hash]);if(!inserted.rowCount)fail(401,'INVALID_LOGIN','账号或密码不正确');});
 if(source)await accountIdentityTx(ctx,user.id,db=>db.query('UPDATE mfa_challenges SET source_provider_id=$2,source_provider_revision=$3,source_tenant_id=$4,auth_methods=$5 WHERE id=$1',[id,source.provider_id,source.provider_revision,source.tenant_id,['sso']]));
 reply.clearCookie(platform?'ekg_platform':'ekg_session',{path:'/'});reply.setCookie('ekg_mfa_challenge',token,{path:'/auth/mfa',httpOnly:true,secure:ctx.config.production,sameSite:'strict',maxAge:300});reply.header('cache-control','no-store');
 return json(request,{mfa_required:true,challenge_id:id,csrf_token:csrf,expires_in:300,platform});
}
const proofSchema=z.object({otp:z.string().regex(/^[0-9]{6}$/).optional(),recovery_code:z.string().min(20).max(100).optional()}).refine(v=>Boolean(v.otp)!==Boolean(v.recovery_code));
async function currentPassword(ctx:Context,actor:Actor,password:string,request:FastifyRequest){
 await authenticationAttempt(ctx,'mfa-management',actor.id,request.ip,8);
 const row=(await ctx.pool.query('SELECT * FROM accounts WHERE id=$1 AND NOT disabled',[actor.id])).rows[0];
 if(!row||!await verifyPassword(password,row.password_hash))fail(403,'INVALID_PASSWORD','当前密码不正确');return row;
}
export function registerMfa(ctx:Context,enrollmentEnabled=false):void{
 const {app}=ctx;
 app.get('/auth/mfa/status',async(request,reply)=>{const platform=(request.query as {platform?:string}).platform==='true',actor=await ctx.authenticate(request,platform);reply.header('cache-control','no-store');const row=(await ctx.pool.query('SELECT mfa_enabled,mfa_version FROM accounts WHERE id=$1',[actor.id])).rows[0];return json(request,{enabled:row.mfa_enabled,enrollment_available:enrollmentEnabled,revision:row.mfa_version});});
 app.get('/auth/mfa/pending',async(request,reply)=>{
  const raw=request.cookies.ekg_mfa_challenge;if(!raw)fail(401,'MFA_INVALID','认证挑战已失效');
  const db=await ctx.pool.connect();try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.mfa_challenge_hash',$1,true)",[sha256(raw)]);const row=(await db.query('SELECT id,expires_at,platform FROM mfa_challenges WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now()',[sha256(raw)])).rows[0];if(!row)fail(401,'MFA_INVALID','认证挑战已失效');await db.query('COMMIT');reply.header('cache-control','no-store');return json(request,{mfa_required:true,challenge_id:row.id,platform:row.platform,csrf_token:createHmac('sha256',ctx.config.sessionKey).update('mfa-csrf|'+raw).digest('base64url'),expires_in:Math.max(0,Math.floor((new Date(row.expires_at).getTime()-Date.now())/1000))});}catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
 });
 app.post('/auth/mfa/complete',async(request,reply)=>{
   const raw=request.cookies.ekg_mfa_challenge;if(!raw)fail(401,'MFA_INVALID','认证挑战已失效');
   const db=await ctx.pool.connect();let user:any,platform=false,source:import('./enterprise-identity.js').IdentityProvenance|undefined,methods:string[]=['pwd'];
   try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.mfa_challenge_hash',$1,true)",[sha256(raw)]);
     const challenge=(await db.query('SELECT * FROM mfa_challenges WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>now() FOR UPDATE',[sha256(raw)])).rows[0];if(!challenge)fail(401,'MFA_INVALID','认证挑战已失效');
     const csrf=request.headers['x-csrf-token'];if(typeof csrf!=='string'||sha256(csrf)!==challenge.csrf_hash)fail(403,'CSRF_FAILED','请求确认信息已失效');
     if(request.headers.origin&&!ctx.config.allowedOrigins.includes(request.headers.origin))fail(403,'ORIGIN_DENIED','请求来源不允许');
     const proof=proofSchema.parse(request.body);await authenticationAttempt(ctx,'mfa-login',challenge.account_id,'account',8);
     await db.query("SELECT set_config('ekg.account_id',$1,true)",[challenge.account_id]);
     user=(await db.query('SELECT * FROM accounts WHERE id=$1 AND NOT disabled AND credential_version=$2 AND mfa_version=$3 AND mfa_enabled FOR SHARE',[challenge.account_id,challenge.credential_version,challenge.mfa_version])).rows[0];if(!user)fail(401,'MFA_INVALID','认证挑战已失效');
     await consumeMfaProof(ctx,db,user.id,proof);await db.query('UPDATE mfa_challenges SET consumed_at=now() WHERE id=$1',[challenge.id]);platform=challenge.platform;methods=challenge.auth_methods??['pwd'];if(challenge.source_provider_id)source={provider_id:challenge.source_provider_id,provider_revision:challenge.source_provider_revision,tenant_id:challenge.source_tenant_id};await db.query('COMMIT');
   }catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
   reply.clearCookie('ekg_mfa_challenge',{path:'/auth/mfa'});return issueWebSession(ctx,request,reply,user,platform,'mfa',[...methods,'otp'],source);
 });
 app.post('/auth/mfa/setup',async(request,reply)=>{
   const platform=(request.body as any)?.platform===true,actor=await requireRecentAuthentication(ctx,request,platform);if(!enrollmentEnabled)fail(503,'FEATURE_NOT_CONFIGURED','管理员尚未启用MFA注册');
   const input=z.object({current_password:z.string().min(1).max(256),platform:z.boolean().optional()}).strict().parse(request.body),account=await currentPassword(ctx,actor,input.current_password,request);
   if(account.mfa_enabled)fail(409,'MFA_ALREADY_ENABLED','已启用MFA，替换前必须安全停用');
   const secret=generateSecret(),revision=account.mfa_version+1;
   await ctx.tx(actor,async db=>{const locked=await db.query('SELECT id FROM accounts WHERE id=$1 AND credential_version=$2 AND NOT disabled AND NOT mfa_enabled FOR UPDATE',[actor.id,account.credential_version]);if(!locked.rowCount)fail(409,'CREDENTIAL_CHANGED','认证状态已变化');await db.query("INSERT INTO account_mfa(account_id,revision,secret_cipher,setup_expires_at)VALUES($1,$2,$3,now()+interval '5 minutes') ON CONFLICT(account_id)DO UPDATE SET revision=EXCLUDED.revision,secret_cipher=EXCLUDED.secret_cipher,setup_expires_at=EXCLUDED.setup_expires_at,confirmed_at=NULL,last_counter=-1,recovery_hashes='{}'",[actor.id,revision,encryptIdentitySecret(ctx.config.storageKey,actor.id,revision,secret)]);await ctx.audit(db,actor,'identity.mfa.setup.requested',actor.id,{revision,expires_in:300});});
   reply.header('cache-control','no-store');return json(request,{secret,otpauth_uri:'otpauth://totp/'+encodeURIComponent('EKG:'+actor.email)+'?secret='+encodeURIComponent(secret)+'&issuer=EKG&algorithm=SHA1&digits=6&period=30',expires_in:300});
 });
 app.post('/auth/mfa/confirm',async(request,reply)=>{
   const platform=(request.body as any)?.platform===true,actor=await requireRecentAuthentication(ctx,request,platform);if(!enrollmentEnabled)fail(503,'FEATURE_NOT_CONFIGURED','管理员尚未启用MFA注册');
   const input=z.object({current_password:z.string().min(1).max(256),otp:z.string().regex(/^[0-9]{6}$/),platform:z.boolean().optional()}).strict().parse(request.body),account=await currentPassword(ctx,actor,input.current_password,request);
   const codes=Array.from({length:10},()=>secretToken());
   await ctx.tx(actor,async db=>{const row=(await db.query('SELECT * FROM account_mfa WHERE account_id=$1 AND confirmed_at IS NULL AND setup_expires_at>now() FOR UPDATE',[actor.id])).rows[0];if(!row)fail(403,'MFA_SETUP_EXPIRED','注册挑战已失效');
     const counter=await matchedTotpCounter(decryptIdentitySecret(ctx.config.storageKey,actor.id,row.revision,row.secret_cipher),input.otp);if(counter===null)fail(403,'MFA_INVALID','验证码无效');
     const result=await db.query('UPDATE accounts SET mfa_enabled=true,mfa_version=$2 WHERE id=$1 AND NOT mfa_enabled AND credential_version=$3 AND password_hash=$4 RETURNING id',[actor.id,row.revision,account.credential_version,account.password_hash]);if(!result.rowCount)fail(409,'CREDENTIAL_CHANGED','认证状态已变化');
     await db.query('UPDATE account_mfa SET confirmed_at=now(),last_counter=$2,recovery_hashes=$3 WHERE account_id=$1',[actor.id,counter,codes.map(code=>sha256('mfa-recovery|'+actor.id+'|'+row.revision+'|'+code))]);await revokeAccountCredentials(db,actor.id);await ctx.audit(db,actor,'identity.mfa.enabled',actor.id,{revision:row.revision,recovery_code_count:codes.length,revoked_credentials:'all'});
   });reply.header('cache-control','no-store');return json(request,{enabled:true,recovery_codes:codes,sign_in_required:true});
 });
 app.post('/auth/mfa/disable',async(request,reply)=>{
   const platform=(request.body as any)?.platform===true,actor=await requireRecentAuthentication(ctx,request,platform);
   const input=z.object({current_password:z.string().min(1).max(256),otp:z.string().regex(/^[0-9]{6}$/).optional(),recovery_code:z.string().min(20).max(100).optional(),platform:z.boolean().optional()}).strict().parse(request.body),account=await currentPassword(ctx,actor,input.current_password,request);
   await ctx.tx(actor,async db=>{await consumeMfaProof(ctx,db,actor.id,input);const updated=await db.query('UPDATE accounts SET mfa_enabled=false,mfa_version=mfa_version+1 WHERE id=$1 AND credential_version=$2 AND password_hash=$3 AND mfa_enabled RETURNING id',[actor.id,account.credential_version,account.password_hash]);if(!updated.rowCount)fail(409,'CREDENTIAL_CHANGED','认证状态已变化');await db.query('DELETE FROM account_mfa WHERE account_id=$1',[actor.id]);await revokeAccountCredentials(db,actor.id);await ctx.audit(db,actor,'identity.mfa.disabled',actor.id,{proof:input.recovery_code?'recovery':'otp',revoked_credentials:'all'});});
   reply.clearCookie(platform?'ekg_platform':'ekg_session',{path:'/'});return json(request,{enabled:false,sign_in_required:true});
 });
}
