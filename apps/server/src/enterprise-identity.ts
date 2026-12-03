import { randomUUID } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import dns from 'node:dns/promises';
import { isProcessingPublicAddress } from './processing-gateway.js';
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from 'jose';
import { z } from 'zod';
import type { Actor } from '@ekg/contracts';
import { requireRecentAuthentication, memberships, issueWebSession } from './auth.js';
import { beginMfaLogin, encryptIdentitySecret, decryptIdentitySecret } from './mfa.js';
import { secretToken, sha256 } from './security.js';
import type { Context } from './types.js';
import { ApiError, fail, json, requireTenant, requireRole } from './types.js';
import { registerMfa } from './mfa.js';
import { registerScim } from './scim.js';

export type TrustedIdentityProvider={issuer:string;authorizationEndpoint:string;tokenEndpoint:string;jwksUri:string;allow_private_addresses?:string[]};
export type EnterpriseIdentityOptions={mfaEnabled?:boolean;ssoEnabled?:boolean;scimEnabled?:boolean;trustedProviders?:TrustedIdentityProvider[];allowLoopbackForTests?:boolean};
export type EnterpriseIdentityService={options:Readonly<EnterpriseIdentityOptions>};
export function validateTrustedIdentityProvider(policy:TrustedIdentityProvider,allowLoopback=false):void{
 validateIdpPrivateAddresses(policy.allow_private_addresses??[]);
 for(const value of [policy.issuer,policy.authorizationEndpoint,policy.tokenEndpoint,policy.jwksUri]){
  let url:URL;try{url=new URL(value);}catch{fail(422,'IDP_NOT_ALLOWED','IdP地址不合法');}
  if(url.username||url.password||url.hash||url.search||url.protocol!=='https:'&&!(allowLoopback&&url.protocol==='http:'&&url.hostname==='127.0.0.1'))fail(422,'IDP_NOT_ALLOWED','IdP必须是实例预批准的精确HTTPS地址');
 }
}
export async function registerEnterpriseIdentity(ctx:Context,options:EnterpriseIdentityOptions={}):Promise<EnterpriseIdentityService>{
 const policy=Object.freeze({...options,trustedProviders:[...(options.trustedProviders??[])]});
 for(const trusted of policy.trustedProviders)validateTrustedIdentityProvider(trusted,!ctx.config.production&&Boolean(policy.allowLoopbackForTests));
 const service={options:policy};ctx.enterpriseIdentity=service;
 registerMfa(ctx,Boolean(options.mfaEnabled));
 registerScim(ctx,Boolean(options.scimEnabled));
 ctx.app.get('/api/v1/enterprise-identity/status',async(request,reply)=>{
  const platform=(request.query as any)?.platform==='true',actor=await ctx.authenticate(request,platform),tenant=actor.tenant_id;reply.header('cache-control','no-store');if(!tenant)return json(request,{mfa_enrollment:!!options.mfaEnabled,sso:!!options.ssoEnabled,scim:!!options.scimEnabled,providers:[],configuration_state:'TENANT_NOT_SELECTED'});
  return ctx.tx(actor,async db=>{const providers=(await db.query('SELECT id,issuer,client_id,enabled,revision FROM enterprise_identity_providers WHERE tenant_id=$1 ORDER BY id',[tenant])).rows;
   return json(request,{mfa_enrollment:!!options.mfaEnabled,sso:!!options.ssoEnabled,scim:!!options.scimEnabled,providers,identity_policy:(await db.query('SELECT sso_required,revision FROM tenant_identity_policies WHERE tenant_id=$1',[tenant])).rows[0]??{sso_required:false,revision:0},scim_integrations:actor.roles.includes('tenant_admin')?(await db.query('SELECT id,service_account_id,allowed_roles,enabled,revision FROM scim_integrations WHERE tenant_id=$1 ORDER BY id',[tenant])).rows:[],configuration_state:options.ssoEnabled&&policy.trustedProviders.length?'configured':'FEATURE_NOT_CONFIGURED'});
  });
 });
 registerEnterpriseSso(ctx,policy);
 registerIdentityEnforcement(ctx);
 registerIdentityRotation(ctx);
 return service;
}

export type SecureIdpFetchOptions={allow_private_addresses?:string[];allowLoopbackHttp?:boolean;timeoutMs?:number;maxResponseBytes?:number};
function canonicalIp(address:string):string{if(!net.isIP(address)||address.includes('%'))return '';return net.isIPv6(address)?new URL('https://['+address+']/').hostname.slice(1,-1).toLowerCase():address;}
function approvedPrivateIp(address:string):boolean{
 const ip=canonicalIp(address);if(!ip||ip==='fd00:ec2::254')return false;
 if(net.isIPv4(ip)){const [a,b]=ip.split('.').map(Number);return a===10||a===172&&b!>=16&&b!<=31||a===192&&b===168;}
 return /^(?:fc|fd)[0-9a-f]{2}:/.test(ip);
}
export function validateIdpPrivateAddresses(addresses:readonly string[]):void{
 if(!Array.isArray(addresses)||addresses.length>32||new Set(addresses).size!==addresses.length||addresses.some(ip=>typeof ip!=='string'||!approvedPrivateIp(ip)))fail(503,'IDP_ADDRESS_DENIED','IdP私网批准必须是精确RFC1918或ULA地址，禁止回环、元数据与保留地址');
}
function publicIdpIp(ip:string):boolean{
 const normalized=canonicalIp(ip);if(!normalized||!isProcessingPublicAddress(normalized))return false;
 if(net.isIPv6(normalized)&&normalized.startsWith('2001:')){const block=normalized.split(':')[1];if(!block||parseInt(block,16)<=0x1ff)return false;}
 if(net.isIPv4(normalized)){const p=normalized.split('.').map(Number);if(p[0]===192&&p[1]===0&&p[2]===2||normalized==='168.63.129.16')return false;}
 return true;
}
/** No caller-controlled headers, redirects, connection reuse or second DNS lookup. */
export async function secureIdpFetch(value:string,init:{method?:'GET'|'POST';body?:URLSearchParams}={},options:SecureIdpFetchOptions={}):Promise<Record<string,any>>{
 validateIdpPrivateAddresses(options.allow_private_addresses??[]);
 let url:URL;try{url=new URL(value);}catch{fail(503,'IDP_ADDRESS_DENIED','IdP地址不可用');}
 const hostname=url.hostname.replace(/^\[|\]$/g,'').toLowerCase(),testHttp=options.allowLoopbackHttp===true&&url.protocol==='http:'&&hostname==='127.0.0.1';
 if(url.username||url.password||url.hash||url.search||url.protocol!=='https:'&&!testHttp||/^(?:localhost|metadata)(?:\.|$)|\.localhost$|metadata\./i.test(hostname))fail(503,'IDP_ADDRESS_DENIED','IdP必须使用获准HTTPS端点');
 const timeout=Math.min(8000,Math.max(50,options.timeoutMs??8000)),limit=Math.min(65536,Math.max(1,options.maxResponseBytes??65536));
 const payload=init.body===undefined?undefined:Buffer.from(init.body.toString());if(payload&&payload.length>32768)fail(413,'IDP_REQUEST_LIMIT','IdP请求载荷超限');
 return new Promise((resolve,reject)=>{
  let settled=false,request:http.ClientRequest|undefined,response:http.IncomingMessage|undefined;
  const finish=(error?:unknown,body?:Record<string,any>)=>{if(settled)return;settled=true;clearTimeout(timer);if(error){response?.destroy();request?.destroy();reject(error);}else resolve(body!);};
  const unavailable=()=>finish(new ApiError(503,'IDENTITY_PROVIDER_UNAVAILABLE','企业身份服务暂时不可用',true));
  const timer=setTimeout(unavailable,timeout);
  const allowed=new Set((options.allow_private_addresses??[]).map(canonicalIp));
  const addressesAllowed=(addresses:{address:string;family:number}[])=>addresses.length>0&&addresses.every(item=>testHttp&&item.address==='127.0.0.1'||publicIdpIp(item.address)||approvedPrivateIp(item.address)&&allowed.has(canonicalIp(item.address)));
  void (async()=>{
   let addresses:{address:string;family:number}[];try{addresses=net.isIP(hostname)?[{address:hostname,family:net.isIP(hostname)}]:await dns.lookup(hostname,{all:true,verbatim:true});}catch{return unavailable();}
   if(settled)return;if(!addressesAllowed(addresses))return finish(new ApiError(503,'IDP_ADDRESS_DENIED','IdP解析到未经批准的私网或保留地址'));
   const pinned=addresses[0]!;
   const lookup=((_host:string,lookupOptions:any,callback:any)=>{if(lookupOptions?.all)callback(null,[{address:pinned.address,family:pinned.family}]);else callback(null,pinned.address,pinned.family);})as any;
   const requestOptions={method:init.method??(payload?'POST':'GET'),agent:false,lookup,autoSelectFamily:false,rejectUnauthorized:true,maxHeaderSize:16384,headers:{accept:'application/json','accept-encoding':'identity',...(payload?{'content-type':'application/x-www-form-urlencoded','content-length':payload.length}:{})}} satisfies http.RequestOptions & https.RequestOptions & {autoSelectFamily:boolean};
   try{request=(url.protocol==='https:'?https:http).request(url,requestOptions,res=>{
    response=res;if(settled){res.destroy();return;}if(res.statusCode!>=300&&res.statusCode!<400)return finish(new ApiError(503,'IDP_REDIRECT_DENIED','身份端点不允许重定向'));if(res.statusCode!<200||res.statusCode!>=300)return unavailable();
    const size=res.headers['content-length'];if(size!==undefined&&(!/^\d+$/.test(String(size))||Number(size)>limit))return finish(new ApiError(503,'IDP_RESPONSE_LIMIT','身份端点响应超限'));if(res.headers['content-encoding']&&res.headers['content-encoding']!=='identity')return unavailable();
    let bytes=0;const chunks:Buffer[]=[];res.on('data',chunk=>{if(settled)return;const buffer=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);bytes+=buffer.length;if(bytes>limit)return finish(new ApiError(503,'IDP_RESPONSE_LIMIT','身份端点响应超限'));chunks.push(buffer);});
    res.on('error',unavailable);res.on('aborted',unavailable);res.on('end',()=>{if(settled)return;try{const data=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(!data||typeof data!=='object'||Array.isArray(data))return unavailable();finish(undefined,data);}catch{unavailable();}});
   });request.on('error',unavailable);request.end(payload);}catch{unavailable();}
  })().catch(unavailable);
 });
}

function flowActor(tenant:string):Actor{return{id:'00000000-0000-4000-8000-000000000000',email:'',name:'Identity flow',tenant_id:tenant,roles:[],group_ids:[],platform_admin:false,session_id:'',kind:'web',scopes:[]};}
function registerEnterpriseSso(ctx:Context,options:EnterpriseIdentityOptions):void{
 const enabled=()=>{if(!options.ssoEnabled)fail(503,'FEATURE_NOT_CONFIGURED','管理员尚未启用企业SSO');};
 const policy=(row:any)=>{const found=options.trustedProviders?.find(value=>value.issuer===row.issuer&&value.authorizationEndpoint===row.authorization_endpoint&&value.tokenEndpoint===row.token_endpoint&&value.jwksUri===row.jwks_uri);if(!found)fail(503,'FEATURE_NOT_CONFIGURED','IdP尚未获得实例网络策略批准');return found;};
 ctx.app.post('/api/v1/enterprise-identity/providers',async request=>{
  const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor);enabled();
  const input=z.object({issuer:z.string().max(2048),client_id:z.string().min(1).max(255),client_secret:z.string().min(16).max(4096).optional(),enabled:z.boolean().default(false)}).strict().parse(request.body),trusted=options.trustedProviders?.find(item=>item.issuer===input.issuer);if(!trusted)fail(422,'IDP_NOT_ALLOWED','IdP尚未获得实例批准');
  return ctx.tx(actor,async db=>{const id=randomUUID();await db.query('INSERT INTO enterprise_identity_providers(id,tenant_id,issuer,client_id,client_secret_cipher,authorization_endpoint,token_endpoint,jwks_uri,enabled)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)',[id,tenant,input.issuer,input.client_id,input.client_secret?encryptIdentitySecret(ctx.config.storageKey,id,1,input.client_secret):null,trusted.authorizationEndpoint,trusted.tokenEndpoint,trusted.jwksUri,input.enabled]);await ctx.audit(db,actor,'identity.provider.created',id,{issuer:input.issuer});return json(request,{id,revision:1});});
 });
 ctx.app.post('/api/v1/enterprise-identity/bindings',async request=>{
  const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor);enabled();const input=z.object({provider_id:z.string().uuid(),account_id:z.string().uuid(),subject:z.string().min(1).max(255)}).strict().parse(request.body);
  return ctx.tx(actor,async db=>{const provider=(await db.query('SELECT * FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2',[tenant,input.provider_id])).rows[0];if(!provider)fail(404,'NOT_FOUND','IdP不存在');policy(provider);const member=await db.query("SELECT id FROM memberships WHERE tenant_id=$1 AND account_id=$2 AND state='active'",[tenant,input.account_id]);if(!member.rowCount)fail(422,'MEMBERSHIP_REQUIRED','只能绑定本企业现有有效成员');const id=randomUUID();await db.query('INSERT INTO enterprise_identity_bindings(id,tenant_id,provider_id,issuer,subject,account_id,created_by)VALUES($1,$2,$3,$4,$5,$6,$7)',[id,tenant,input.provider_id,provider.issuer,input.subject,input.account_id,actor.id]);await ctx.audit(db,actor,'identity.binding.created',id,{provider_id:input.provider_id,account_id:input.account_id});return json(request,{id});});
 });
 ctx.app.post('/auth/sso/start',async(request,reply)=>{
  enabled();if(request.headers.origin&&!ctx.config.allowedOrigins.includes(request.headers.origin))fail(403,'ORIGIN_DENIED','请求来源不允许');const input=z.object({tenant_id:z.string().uuid(),provider_id:z.string().uuid(),link:z.boolean().default(false)}).strict().parse(request.body);
  const actor=input.link?await requireRecentAuthentication(ctx,request):null;if(actor&&actor.tenant_id!==input.tenant_id)fail(403,'TENANT_MISMATCH','绑定必须属于当前企业');
  const row=await ctx.tx(flowActor(input.tenant_id),async db=>(await db.query('SELECT * FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2 AND enabled',[input.tenant_id,input.provider_id])).rows[0]);if(!row)fail(503,'FEATURE_NOT_CONFIGURED','企业尚未配置可用SSO');policy(row);
  const state=secretToken(),nonce=secretToken(),verifier=secretToken(),cookie=secretToken(),id=randomUUID(),db=await ctx.pool.connect();
  try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.sso_challenge_hash',$1,true)",[sha256(cookie)]);await db.query('INSERT INTO enterprise_sso_challenges(id,token_hash,state_hash,nonce_hash,verifier_cipher,tenant_id,provider_id,provider_revision,link_account_id,link_session_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',[id,sha256(cookie),sha256(state),sha256(nonce),encryptIdentitySecret(ctx.config.storageKey,id,row.revision,verifier),input.tenant_id,row.id,row.revision,actor?.id??null,actor?.session_id??null]);await db.query('COMMIT');}catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
  const target=new URL(row.authorization_endpoint);for(const[key,value]of Object.entries({response_type:'code',client_id:row.client_id,redirect_uri:ctx.config.publicUrl+'/auth/sso/callback',scope:'openid',state,nonce,code_challenge:Buffer.from(sha256(verifier),'hex').toString('base64url'),code_challenge_method:'S256'}))target.searchParams.set(key,value);
  reply.setCookie('ekg_sso_challenge',cookie,{path:'/auth/sso',httpOnly:true,secure:ctx.config.production,sameSite:'lax',maxAge:300});reply.header('cache-control','no-store');return json(request,{authorization_url:target.href});
 });
 registerEnterpriseSsoCallback(ctx,options,policy,enabled);
}

function registerEnterpriseSsoCallback(ctx:Context,options:EnterpriseIdentityOptions,policy:(row:any)=>TrustedIdentityProvider,enabled:()=>void):void{
 ctx.app.get('/auth/sso/callback',async(request,reply)=>{
  enabled();reply.header('cache-control','no-store');const query=z.object({state:z.string().min(32).max(200),code:z.string().min(1).max(4096),iss:z.string().optional()}).strict().parse(request.query),cookie=request.cookies.ekg_sso_challenge;if(!cookie)fail(401,'SSO_INVALID','SSO挑战已失效');
  const db=await ctx.pool.connect();let flow:any;
  try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.sso_challenge_hash',$1,true)",[sha256(cookie)]);flow=(await db.query('UPDATE enterprise_sso_challenges SET consumed_at=now() WHERE token_hash=$1 AND state_hash=$2 AND consumed_at IS NULL AND expires_at>now() RETURNING *',[sha256(cookie),sha256(query.state)])).rows[0];if(!flow)fail(401,'SSO_INVALID','SSO挑战已失效');await db.query('COMMIT');}catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
  reply.clearCookie('ekg_sso_challenge',{path:'/auth/sso'});
  const provider=await ctx.tx(flowActor(flow.tenant_id),async db=>(await db.query('SELECT * FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2 AND enabled AND revision=$3',[flow.tenant_id,flow.provider_id,flow.provider_revision])).rows[0]);if(!provider)fail(401,'SSO_INVALID','SSO配置已变化');policy(provider);if(query.iss&&query.iss!==provider.issuer)fail(401,'SSO_INVALID','SSO签发者无效');
  const verifier=decryptIdentitySecret(ctx.config.storageKey,flow.id,provider.revision,flow.verifier_cipher),body=new URLSearchParams({grant_type:'authorization_code',code:query.code,redirect_uri:ctx.config.publicUrl+'/auth/sso/callback',client_id:provider.client_id,code_verifier:verifier});if(provider.client_secret_cipher)body.set('client_secret',decryptIdentitySecret(ctx.config.storageKey,provider.id,provider.revision,provider.client_secret_cipher));
  const trusted=policy(provider),transport={allow_private_addresses:trusted.allow_private_addresses,allowLoopbackHttp:!ctx.config.production&&options.allowLoopbackForTests===true};const tokens=await secureIdpFetch(provider.token_endpoint,{method:'POST',body},transport),jwks=await secureIdpFetch(provider.jwks_uri,{},transport);let claims:any;
  try{if(typeof tokens.id_token!=='string'||tokens.id_token.length>32768)throw new Error();const verified=await jwtVerify(tokens.id_token,createLocalJWKSet(jwks as JSONWebKeySet),{issuer:provider.issuer,audience:provider.client_id,algorithms:['RS256','ES256'],requiredClaims:['sub','exp','iat','nonce'],maxTokenAge:300,clockTolerance:5});claims=verified.payload;if(typeof claims.sub!=='string'||!claims.sub||claims.sub.length>255||typeof claims.nonce!=='string'||sha256(claims.nonce)!==flow.nonce_hash||claims.azp!==undefined&&claims.azp!==provider.client_id||Array.isArray(claims.aud)&&claims.aud.length>1&&claims.azp!==provider.client_id)throw new Error();}catch{fail(401,'SSO_INVALID','SSO身份断言无效');}
  if(flow.link_account_id){const actor=await ctx.authenticate(request);if(actor.id!==flow.link_account_id||actor.session_id!==flow.link_session_id||actor.tenant_id!==flow.tenant_id)fail(401,'SSO_INVALID','绑定会话已失效');
   await ctx.tx(actor,async db=>{const fresh=await db.query("SELECT id FROM sessions WHERE id=$1 AND revoked_at IS NULL AND reauthenticated_at>now()-interval '5 minutes'",[actor.session_id]);if(!fresh.rowCount)fail(428,'REAUTH_REQUIRED','绑定前需要重新验证身份');await db.query('INSERT INTO enterprise_identity_bindings(id,tenant_id,provider_id,issuer,subject,account_id,created_by)VALUES($1,$2,$3,$4,$5,$6,$6)',[randomUUID(),flow.tenant_id,provider.id,provider.issuer,claims.sub,actor.id]);await ctx.audit(db,actor,'identity.binding.linked',provider.id,{});});return json(request,{linked:true});
  }
  const binding=await ctx.tx(flowActor(flow.tenant_id),async db=>(await db.query('SELECT account_id FROM enterprise_identity_bindings WHERE tenant_id=$1 AND provider_id=$2 AND issuer=$3 AND subject=$4',[flow.tenant_id,provider.id,provider.issuer,claims.sub])).rows[0]);if(!binding)fail(403,'SSO_BINDING_REQUIRED','请联系企业管理员预绑定账号；不能按邮箱自动合并');const accountId=binding.account_id;
  if(!(await memberships(ctx,accountId)).some(member=>member.tenant_id===flow.tenant_id&&member.state==='active'))fail(403,'MEMBERSHIP_REQUIRED','企业成员已停用');const account=(await ctx.pool.query('SELECT * FROM accounts WHERE id=$1 AND NOT disabled',[accountId])).rows[0];if(!account)fail(401,'SSO_INVALID','账号不可用');
  if(account.mfa_enabled){await beginMfaLogin(ctx,request,reply,account,false,{provider_id:provider.id,provider_revision:provider.revision,tenant_id:flow.tenant_id});return reply.redirect('/login?mfa=1');}await issueWebSession(ctx,request,reply,account,false,'sso',['sso'],{provider_id:provider.id,provider_revision:provider.revision,tenant_id:flow.tenant_id});return reply.redirect('/app');
 });
}

export type IdentityProvenance={provider_id:string;provider_revision:number;tenant_id:string};
export async function assertTenantIdentity(ctx:Context,account:string,tenant:string,credential:Record<string,any>):Promise<void>{
 if(!ctx.enterpriseIdentity)return;
 await ctx.tx({...flowActor(tenant),id:account},async db=>{
  const required=(await db.query('SELECT sso_required FROM tenant_identity_policies WHERE tenant_id=$1',[tenant])).rows[0]?.sso_required===true;
  let verified=false;if(credential.source_provider_id&&credential.source_tenant_id!==tenant)fail(403,'SSO_REQUIRED','SSO凭据只能选择对应企业');
  if(credential.source_provider_id&&credential.source_tenant_id===tenant){const live=await db.query('SELECT id FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2 AND enabled AND revision=$3',[tenant,credential.source_provider_id,credential.source_provider_revision]);verified=Boolean(live.rowCount)&&(!credential.auth_methods||credential.auth_methods.includes('sso'));if(!verified)fail(401,'SSO_SOURCE_REVOKED','企业身份来源已失效，请重新SSO登录');}
  if(required&&!verified){const emergency=credential.breakglass_id?await db.query('SELECT id FROM identity_breakglass_requests WHERE tenant_id=$1 AND id=$2 AND account_id=$3 AND approved_by IS NOT NULL AND approved_at IS NOT NULL AND approved_by<>requested_by AND revoked_at IS NULL AND expires_at>now()',[tenant,credential.breakglass_id,account]):null;if(!emergency?.rowCount)fail(403,'SSO_REQUIRED','本企业要求SSO；密码登录不能选择企业或授权OAuth');}
 });
}
export async function assertEnterpriseCredential(ctx:Context,account:string,credential:Record<string,any>,tenant?:string|null):Promise<void>{
 if(!ctx.enterpriseIdentity)return;
 if(credential.source_provider_id&&credential.source_tenant_id)await assertTenantIdentity(ctx,account,credential.source_tenant_id,credential);
 if(tenant)await assertTenantIdentity(ctx,account,tenant,credential);
}
async function revokeTenantCredentials(db:import('./types.js').Queryable,tenant:string):Promise<void>{
 await db.query('UPDATE sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE tenant_id=$1 OR source_tenant_id=$1',[tenant]);
 await db.query('UPDATE grant_bindings SET revoked_at=COALESCE(revoked_at,now()) WHERE tenant_id=$1 OR source_tenant_id=$1',[tenant]);
 await db.query('DELETE FROM oidc_artifacts WHERE grant_id IN(SELECT id FROM grant_bindings WHERE tenant_id=$1 OR source_tenant_id=$1)',[tenant]);
}
function registerIdentityEnforcement(ctx:Context):void{
 ctx.app.put('/api/v1/enterprise-identity/policy',async request=>{const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor),input=z.object({sso_required:z.boolean(),revision:z.number().int().min(0)}).strict().parse(request.body);
 return ctx.tx(actor,async db=>{const current=(await db.query('SELECT * FROM tenant_identity_policies WHERE tenant_id=$1 FOR UPDATE',[tenant])).rows[0];if((current?.revision??0)!==input.revision)fail(412,'REVISION_CHANGED','企业SSO策略已变化');if(input.sso_required){const provider=await db.query('SELECT id FROM enterprise_identity_providers WHERE tenant_id=$1 AND enabled',[tenant]);if(!provider.rowCount)fail(503,'FEATURE_NOT_CONFIGURED','启用强制SSO前必须配置有效IdP');}const revision=input.revision+1;await db.query('INSERT INTO tenant_identity_policies(tenant_id,sso_required,revision,updated_by)VALUES($1,$2,$3,$4)ON CONFLICT(tenant_id)DO UPDATE SET sso_required=EXCLUDED.sso_required,revision=EXCLUDED.revision,updated_by=EXCLUDED.updated_by,updated_at=now()',[tenant,input.sso_required,revision,actor.id]);await revokeTenantCredentials(db,tenant);await ctx.audit(db,actor,'identity.sso.policy.changed',tenant,{sso_required:input.sso_required,revision});return json(request,{revision,sign_in_required:true});});});
 ctx.app.post('/api/v1/enterprise-identity/breakglass',async request=>{const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor),input=z.object({account_id:z.string().uuid(),purpose:z.string().trim().min(8).max(1000),expires_in:z.number().int().min(60).max(3600)}).strict().parse(request.body);
 return ctx.tx(actor,async db=>{const member=await db.query("SELECT m.id FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND NOT a.disabled",[tenant,input.account_id]);if(!member.rowCount)fail(422,'MEMBERSHIP_REQUIRED','应急账号必须是本企业有效实名成员');const id=randomUUID();await db.query("INSERT INTO identity_breakglass_requests(id,tenant_id,account_id,purpose,requested_by,expires_at)VALUES($1,$2,$3,$4,$5,now()+$6*interval '1 second')",[id,tenant,input.account_id,input.purpose,actor.id,input.expires_in]);await ctx.audit(db,actor,'identity.breakglass.requested',id,{account_id:input.account_id,purpose:input.purpose,expires_in:input.expires_in});return json(request,{id,second_admin_approval_required:true});});});
 ctx.app.post('/api/v1/enterprise-identity/breakglass/:id/approve',async request=>{const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor),id=z.string().uuid().parse((request.params as any).id);return ctx.tx(actor,async db=>{const row=(await db.query('UPDATE identity_breakglass_requests SET approved_by=$3,approved_at=now() WHERE tenant_id=$1 AND id=$2 AND requested_by<>$3 AND approved_by IS NULL AND revoked_at IS NULL AND expires_at>now() RETURNING account_id,purpose,expires_at',[tenant,id,actor.id])).rows[0];if(!row)fail(412,'BREAKGLASS_APPROVAL_REQUIRED','需要不同的第二名企业管理员审批有效请求');await ctx.audit(db,actor,'identity.breakglass.approved',id,{account_id:row.account_id,purpose:row.purpose,expires_at:row.expires_at});return json(request,{approved:true});});});
 ctx.app.post('/auth/breakglass/activate',async request=>{const actor=await requireRecentAuthentication(ctx,request),input=z.object({request_id:z.string().uuid()}).strict().parse(request.body);const all=await memberships(ctx,actor.id);let found:any;
 for(const member of all.filter(item=>item.state==='active')){const result=await ctx.tx({...actor,tenant_id:member.tenant_id},async db=>(await db.query('SELECT * FROM identity_breakglass_requests WHERE tenant_id=$1 AND id=$2 AND account_id=$3 AND approved_by IS NOT NULL AND approved_by<>requested_by AND approved_at IS NOT NULL AND revoked_at IS NULL AND expires_at>now()',[member.tenant_id,input.request_id,actor.id])).rows[0]);if(result){found=result;break;}}
 if(!found)fail(403,'BREAKGLASS_UNAVAILABLE','没有已双管理员审批且有效的本账号应急申请');return ctx.tx({...actor,tenant_id:found.tenant_id},async db=>{const updated=await db.query("UPDATE sessions SET breakglass_id=$2,tenant_id=$3,expires_at=LEAST(expires_at,$4),auth_methods=array_append(auth_methods,'breakglass') WHERE id=$1 AND account_id=$5 AND revoked_at IS NULL RETURNING id",[actor.session_id,found.id,found.tenant_id,found.expires_at,actor.id]);if(!updated.rowCount)fail(401,'SESSION_EXPIRED','会话已失效');await ctx.audit(db,{...actor,tenant_id:found.tenant_id},'identity.breakglass.activated',found.id,{purpose:found.purpose,expires_at:found.expires_at});return json(request,{activated:true,tenant_id:found.tenant_id,expires_at:found.expires_at});});});
 ctx.app.post('/api/v1/enterprise-identity/breakglass/:id/revoke',async request=>{const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor),id=z.string().uuid().parse((request.params as any).id);return ctx.tx(actor,async db=>{const r=await db.query('UPDATE identity_breakglass_requests SET revoked_at=COALESCE(revoked_at,now()) WHERE tenant_id=$1 AND id=$2 RETURNING id',[tenant,id]);if(!r.rowCount)fail(404,'NOT_FOUND','申请不存在');await db.query('UPDATE sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE breakglass_id=$1',[id]);await db.query('UPDATE grant_bindings SET revoked_at=COALESCE(revoked_at,now()) WHERE breakglass_id=$1',[id]);await ctx.audit(db,actor,'identity.breakglass.revoked',id,{});return json(request,{revoked:true});});});
}

/** Revalidate long-running actors inside the caller's existing tenant transaction. */
export async function validateIdentityProvenance(db:import('./types.js').Queryable,actor:Actor):Promise<void>{
 const table=actor.kind==='web'?'sessions':'grant_bindings',subject=actor.kind==='web'?'account_id':'subject_id';
 const row=(await db.query('SELECT c.*,a.mfa_version AS current_mfa_version,a.mfa_enabled,a.credential_version AS current_credential_version,a.disabled FROM '+table+' c JOIN accounts a ON a.id=c.'+subject+' WHERE c.id=$1 AND c.'+subject+'=$2 AND c.revoked_at IS NULL',[actor.session_id,actor.id])).rows[0];
 if(!row||row.disabled||row.credential_version!==row.current_credential_version||row.mfa_version!==row.current_mfa_version||row.mfa_enabled&&row.assurance!=='mfa')fail(401,'IDENTITY_REVOKED','身份凭据已撤销或认证策略已变化');
 if(actor.kind==='web'&&new Date(row.expires_at).getTime()<=Date.now())fail(401,'IDENTITY_REVOKED','会话已过期');
 if(!actor.tenant_id)return;
 let source=false;if(row.source_provider_id){if(row.source_tenant_id!==actor.tenant_id)fail(403,'SSO_TENANT_BOUND','SSO会话必须属于对应企业');const p=await db.query('SELECT id FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2 AND enabled AND revision=$3',[actor.tenant_id,row.source_provider_id,row.source_provider_revision]);if(!p.rowCount)fail(401,'SSO_SOURCE_REVOKED','企业IdP已变更');source=true;}
 const required=(await db.query('SELECT sso_required FROM tenant_identity_policies WHERE tenant_id=$1',[actor.tenant_id])).rows[0]?.sso_required;
 if(required&&!source){const emergency=await db.query('SELECT id FROM identity_breakglass_requests WHERE tenant_id=$1 AND id=$2 AND account_id=$3 AND approved_by IS NOT NULL AND approved_by<>requested_by AND revoked_at IS NULL AND expires_at>now()',[actor.tenant_id,row.breakglass_id??null,actor.id]);if(!emergency.rowCount)fail(403,'SSO_REQUIRED','本企业要求有效SSO或临时应急批准');}
}

function registerIdentityRotation(ctx:Context):void{
 ctx.app.patch('/api/v1/enterprise-identity/providers/:id',async request=>{
  const actor=await requireRecentAuthentication(ctx,request);requireRole(actor,['tenant_admin']);const tenant=requireTenant(actor),id=z.string().uuid().parse((request.params as any).id),input=z.object({revision:z.number().int().min(1),enabled:z.boolean().optional(),client_secret:z.string().min(16).max(4096).optional()}).strict().refine(v=>v.enabled!==undefined||v.client_secret!==undefined).parse(request.body);
  return ctx.tx(actor,async db=>{const row=(await db.query('SELECT * FROM enterprise_identity_providers WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[tenant,id])).rows[0];if(!row)fail(404,'NOT_FOUND','IdP不存在');if(row.revision!==input.revision)fail(412,'REVISION_CHANGED','IdP配置已变化');const revision=row.revision+1,secret=input.client_secret??(row.client_secret_cipher?decryptIdentitySecret(ctx.config.storageKey,id,row.revision,row.client_secret_cipher):null);await db.query('UPDATE enterprise_identity_providers SET enabled=COALESCE($3,enabled),revision=$4,client_secret_cipher=$5 WHERE tenant_id=$1 AND id=$2',[tenant,id,input.enabled??null,revision,secret?encryptIdentitySecret(ctx.config.storageKey,id,revision,secret):null]);await revokeTenantCredentials(db,tenant);await ctx.audit(db,actor,'identity.provider.rotated',id,{revision,enabled:input.enabled??row.enabled,secret_rotated:input.client_secret!==undefined});return json(request,{revision,sign_in_required:true});});
 });
}
