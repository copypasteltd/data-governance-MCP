import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, lstat, readFile, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { PoolClient } from 'pg';
import type { FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import { roles } from '@ekg/contracts';
import { z } from 'zod';
import type { Config, Context } from './types.js';
import { ApiError, fail, json, requireRole, requireTenant } from './types.js';
import { authenticationAttempt, requireRecentAuthentication, revokeAccountCredentials } from './auth.js';
import { passwordHash, secretToken, sha256, validatePassword } from './security.js';
import { idempotent } from './db.js';
import { confirmOperation, operationDigest, operationKey, prepareOperation, registerOperationAdapter } from './operation-recovery.js';
import { persistLifecycleDelivery } from './mail-delivery.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const tokenSchema = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const emailSchema = z.string().email().max(254).transform(value => value.toLowerCase());
const requestMessage = '如账号可用，将通过受控渠道提供重置指引；不表示已发送邮件';
export type AccountLifecycleDelivery = { id: string; purpose: 'invite'|'password_reset'; recipient: string; token: string; expires_at: string; tenant_id?: string };
type DeliveryConfig = Pick<Config, 'dataDir'|'sessionKey'|'storageKey'>;

function deliveryDirectory(config: DeliveryConfig): string { return join(config.dataDir, 'private', 'account-lifecycle-outbox'); }
function deliveryKey(config: DeliveryConfig): Buffer { if(!Buffer.isBuffer(config.storageKey)||config.storageKey.length!==32) fail(503,'FEATURE_NOT_CONFIGURED','未配置私有配置加密密钥'); return config.storageKey; }
function legacyDeliveryKey(config:DeliveryConfig){return createHash('sha256').update('account-lifecycle-outbox-v1\0').update(config.sessionKey).digest();}
function deliveryFile(config: DeliveryConfig, id: string): string {
  if (!UUID.test(id)) throw new Error('Invalid lifecycle delivery ID');
  return join(deliveryDirectory(config), id + '.json');
}
async function writeDelivery(config: DeliveryConfig, delivery: AccountLifecycleDelivery): Promise<void> {
  const directory = deliveryDirectory(config);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const stat = await lstat(directory);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Private lifecycle outbox must be an owned directory');
  const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', deliveryKey(config), iv);
  cipher.setAAD(Buffer.from(delivery.id));
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(delivery), 'utf8'), cipher.final()]);
  await writeFile(deliveryFile(config, delivery.id), JSON.stringify({ version: 2, iv: iv.toString('base64'), ciphertext: ciphertext.toString('base64'), tag: cipher.getAuthTag().toString('base64') }), { flag: 'wx', mode: 0o600 });
}
/** Local administrator/CLI only. Never expose this function through a public API or static file mount. */
export async function readAccountLifecycleDelivery(config: DeliveryConfig, id: string): Promise<AccountLifecycleDelivery> {
  const file = deliveryFile(config, id), stat = await lstat(file);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 16384) throw new Error('Invalid private lifecycle delivery');
  const envelope = JSON.parse(await readFile(file, 'utf8'));
  if (![1,2].includes(envelope.version)) throw new Error('Unsupported lifecycle delivery');
  const decipher = createDecipheriv('aes-256-gcm', envelope.version===1?legacyDeliveryKey(config):deliveryKey(config), Buffer.from(envelope.iv, 'base64'));
  decipher.setAAD(Buffer.from(id)); decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  const delivery = JSON.parse(Buffer.concat([decipher.update(Buffer.from(envelope.ciphertext, 'base64')), decipher.final()]).toString('utf8')) as AccountLifecycleDelivery;
  if (delivery.id !== id || !Number.isFinite(Date.parse(delivery.expires_at)) || Date.parse(delivery.expires_at) <= Date.now()) throw new Error('Lifecycle delivery expired');
  return delivery;
}
async function discardDelivery(config: DeliveryConfig, id: string) { await unlink(deliveryFile(config,id)).catch(() => {}); }
function checkPublicOrigin(ctx: Context, request: FastifyRequest) {
  if (request.headers.origin && !ctx.config.allowedOrigins.includes(request.headers.origin)) fail(403,'ORIGIN_DENIED','请求来源不允许');
}
async function withToken<T>(ctx: Context, token: string, fn: (db: PoolClient) => Promise<T>): Promise<T> {
  const db = await ctx.pool.connect();
  try {
    await db.query('BEGIN'); await db.query("SELECT set_config('ekg.lifecycle_token_hash',$1,true)",[sha256(token)]);
    const result = await fn(db); await db.query('COMMIT'); return result;
  } catch (error) { await db.query('ROLLBACK'); throw error; }
  finally { db.release(); }
}
async function activeToken(db: PoolClient, token: string, purpose: string) {
  const result = await db.query('SELECT * FROM account_lifecycle_tokens WHERE token_hash=$1 AND purpose=$2 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR UPDATE',[sha256(token),purpose]);
  if (!result.rowCount) fail(400,'INVALID_ONE_TIME_TOKEN','链接已失效或不可使用');
  return result.rows[0];
}
async function currentInvitationAdmin(db: PoolClient, actor: Actor, request: FastifyRequest) {
  // Lock in the same order as normal credential changes; recheck after any preceding scrypt.
  const account = await db.query('SELECT id FROM accounts WHERE id=$1 AND NOT disabled FOR SHARE',[actor.id]);
  const tenant = await db.query("SELECT id FROM tenants WHERE id=$1 AND state='active' FOR SHARE",[actor.tenant_id]);
  const member = await db.query("SELECT roles FROM memberships WHERE tenant_id=$1 AND account_id=$2 AND state='active' FOR SHARE",[actor.tenant_id,actor.id]);
  const session = await db.query("SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND csrf_token=$3 AND revoked_at IS NULL AND expires_at>now() AND credential_version=(SELECT credential_version FROM accounts WHERE id=$2) AND reauthenticated_at>clock_timestamp()-interval '5 minutes' FOR SHARE",[actor.session_id,actor.id,request.headers['x-csrf-token']]);
  if (!account.rowCount || !tenant.rowCount || !member.rows[0]?.roles.includes('tenant_admin') || !session.rowCount) fail(403,'CURRENT_STATE_CHANGED','当前成员或会话不可用');
}

export async function registerAccountLifecycle(ctx: Context): Promise<void> {
  const { app } = ctx;
  registerOperationAdapter(ctx,'member.invitation',{roles:['tenant_admin'],inspect:async(db,actor,row)=>{const result=(await db.query("SELECT result FROM idempotency_keys WHERE tenant_id=$1 AND actor_id=$2 AND operation='member.invitation' AND key=$3",[actor.tenant_id,actor.id,row.request_key])).rows[0]?.result;if(!result?.id)return{found:false};const invitation=(await db.query('SELECT id,consumed_at,revoked_at,expires_at FROM account_lifecycle_tokens WHERE id=$1',[result.id])).rows[0];return invitation?{found:true,resultRef:invitation.id,state:invitation.revoked_at?'revoked':invitation.consumed_at?'consumed':new Date(invitation.expires_at).getTime()<=Date.now()?'expired':'ready'}:{found:false};}});
  app.post('/api/v1/member-invitations', async (request,reply) => {
    const actor = await requireRecentAuthentication(ctx,request); requireTenant(actor); requireRole(actor,['tenant_admin']);
    const key=operationKey(request.headers['idempotency-key']);
    const input = z.object({ email: emailSchema, name:z.string().trim().min(1).max(120).optional(), roles:z.array(z.enum(roles)).min(1).max(roles.length), expires_in_seconds:z.number().int().min(60).max(86400).default(86400) }).strict().parse(request.body);
    if (new Set(input.roles).size !== input.roles.length) fail(422,'INVALID_ROLES','角色不能重复');
    await authenticationAttempt(ctx,'invite-create',actor.id,request.ip,30);
    // Prepare is independently committed before the side effect. It contains no request body or secret.
    const responsibility=await ctx.tx(actor,async db=>{await currentInvitationAdmin(db,actor,request);return prepareOperation(db,actor,{operation:'member.invitation',key,payloadDigest:operationDigest(input)});});
    let createdId:string|undefined;
    try{
      const result=await ctx.tx(actor,async db=>{
        await currentInvitationAdmin(db,actor,request);
        return idempotent(db,actor,'member.invitation',key,input,async()=>{
          const account=(await db.query('SELECT id,disabled FROM accounts WHERE lower(email)=$1',[input.email])).rows[0];
          if(account?.disabled)fail(409,'RECIPIENT_UNAVAILABLE','无法邀请此收件人');
          const id=randomUUID(),token=secretToken(),expires_at=((await db.query("SELECT now()+($1*interval '1 second') AS expires_at",[input.expires_in_seconds])).rows[0].expires_at as Date).toISOString();createdId=id;
          await db.query("INSERT INTO account_lifecycle_tokens(id,purpose,token_hash,recipient_email,account_id,tenant_id,roles,created_by,expires_at)VALUES($1,'invite',$2,$3,$4,$5,$6,$7,$8)",[id,sha256(token),input.email,account?.id??null,actor.tenant_id,input.roles,actor.id,expires_at]);
          const delivery:AccountLifecycleDelivery={id,purpose:'invite',recipient:input.email,tenant_id:actor.tenant_id!,token,expires_at};
          await persistLifecycleDelivery(ctx,db,delivery,actor);
          await writeDelivery(ctx.config,delivery);
          await confirmOperation(db,actor,responsibility.id,id);
          await ctx.audit(db,actor,'identity.invitation.created',id,{roles:input.roles,delivery:'private_outbox'});
          return{id,operation_id:responsibility.id,expires_at,delivery:'private_outbox',delivery_status:'planned',token_delivered:false};
        });
      });
      return reply.code(201).send(json(request,result));
    }catch(error){if(createdId)await discardDelivery(ctx.config,createdId);throw error;}
  });
  const invitationReadActor=async(request:FastifyRequest)=>{const actor=await ctx.authenticate(request);requireTenant(actor);requireRole(actor,['tenant_admin']);return actor;};
  const invitationMetadata=(row:Record<string,any>)=>({id:row.id,expires_at:row.expires_at,created_at:row.created_at,created_by:row.created_by,roles:row.roles,state:row.revoked_at?'revoked':row.consumed_at?'consumed':new Date(row.expires_at).getTime()<=Date.now()?'expired':'ready',delivery_status:row.delivery_status??'unknown',provider_accepted:Boolean(row.accepted_at),recipient_read:false});
  app.get('/api/v1/member-invitations',async request=>{const actor=await invitationReadActor(request),query=z.object({limit:z.coerce.number().int().min(1).max(50).default(20),before:z.string().uuid().optional()}).parse(request.query);return ctx.tx(actor,async db=>{const rows=(await db.query("SELECT t.id,t.expires_at,t.created_at,t.created_by,t.roles,t.consumed_at,t.revoked_at,o.state AS delivery_status,o.accepted_at FROM account_lifecycle_tokens t LEFT JOIN lifecycle_mail_outbox o ON o.id=t.id WHERE t.tenant_id=$1 AND t.purpose='invite' AND ($2::uuid IS NULL OR (t.created_at,t.id)<(SELECT created_at,id FROM account_lifecycle_tokens WHERE id=$2 AND tenant_id=$1)) ORDER BY t.created_at DESC,t.id DESC LIMIT $3",[actor.tenant_id,query.before??null,query.limit+1])).rows;return json(request,{items:rows.slice(0,query.limit).map(invitationMetadata),next_cursor:rows.length>query.limit?rows[query.limit-1].id:null});});});
  app.get('/api/v1/member-invitations/:id',async request=>{const actor=await invitationReadActor(request),id=z.object({id:z.string().uuid()}).parse(request.params).id;return ctx.tx(actor,async db=>{const row=(await db.query("SELECT t.id,t.expires_at,t.created_at,t.created_by,t.roles,t.consumed_at,t.revoked_at,o.state AS delivery_status,o.accepted_at FROM account_lifecycle_tokens t LEFT JOIN lifecycle_mail_outbox o ON o.id=t.id WHERE t.id=$1 AND t.tenant_id=$2 AND t.purpose='invite'",[id,actor.tenant_id])).rows[0];if(!row)fail(404,'INVITATION_NOT_FOUND','邀请不存在');return json(request,invitationMetadata(row));});});
  app.post('/api/v1/member-invitations/:id/revoke',async request=>{const actor=await requireRecentAuthentication(ctx,request);requireTenant(actor);requireRole(actor,['tenant_admin']);const id=z.object({id:z.string().uuid()}).parse(request.params).id;return ctx.tx(actor,async db=>{await currentInvitationAdmin(db,actor,request);const row=(await db.query("UPDATE account_lifecycle_tokens SET revoked_at=coalesce(revoked_at,now()) WHERE id=$1 AND tenant_id=$2 AND purpose='invite' AND consumed_at IS NULL RETURNING id",[id,actor.tenant_id])).rows[0];if(!row)fail(404,'INVITATION_NOT_FOUND','邀请不存在或已领取');await ctx.audit(db,actor,'identity.invitation.revoked',id);return json(request,{id,revoked:true});});});
  app.post('/auth/invitations/consume', async (request,reply) => {
    checkPublicOrigin(ctx,request);
    const input=z.object({token:tokenSchema,password:z.string().min(1).max(256).optional(),name:z.string().trim().min(1).max(120).optional()}).strict().parse(request.body);
    await authenticationAttempt(ctx,'invite-consume','public',request.ip);
    // Existing accounts are joined only by that authenticated recipient; token possession cannot reset their password.
    let actor:Actor|undefined;
    if (request.headers.authorization || request.cookies?.ekg_session) actor=await ctx.authenticate(request);
    if (actor && actor.kind!=='web') fail(403,'WEB_ONLY','请使用本人Web会话');
    if (input.password!==undefined && !validatePassword(input.password)) fail(422,'WEAK_PASSWORD','新密码至少12字符且不能为重复字符');
    const claimed=await withToken(ctx,input.token,async db => {
      const invitation=await activeToken(db,input.token,'invite');
      await db.query("SELECT set_config('ekg.tenant_id',$1,true)",[invitation.tenant_id]);
      const inviter=(await db.query("SELECT m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND NOT a.disabled AND t.state='active' FOR SHARE OF m,a,t",[invitation.tenant_id,invitation.created_by])).rows[0];
      if(!inviter?.roles.includes('tenant_admin'))fail(403,'CURRENT_STATE_CHANGED','邀请创建者的当前职责已失效');
      await db.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",['account-email:'+invitation.recipient_email]);
      const existing=(await db.query('SELECT id,disabled FROM accounts WHERE lower(email)=$1 FOR UPDATE',[invitation.recipient_email])).rows[0];
      let accountId:string;
      if (existing) {
        if (existing.disabled || !actor || actor.id!==existing.id) fail(403,'RECIPIENT_SIGN_IN_REQUIRED','请收件人使用已有账号登录后领取邀请');
        // Recheck the recipient session in the same transaction: no stale cookie or CSRF can claim an invite.
        const session=await db.query('SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND csrf_token=$3 AND revoked_at IS NULL AND expires_at>now() AND credential_version=(SELECT credential_version FROM accounts WHERE id=$2) FOR SHARE',[actor.session_id,actor.id,request.headers['x-csrf-token']]);
        if (!session.rowCount) fail(401,'SESSION_EXPIRED','会话已失效');
        if (input.password!==undefined) fail(422,'PASSWORD_NOT_ALLOWED','已有账号不会通过邀请修改密码');
        accountId=existing.id;
      } else {
        if (!input.password || actor) fail(422,'PASSWORD_REQUIRED','新账号需设置本人密码后领取');
        accountId=randomUUID();
        await db.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[accountId,invitation.recipient_email,input.name??invitation.recipient_email,await passwordHash(input.password)]);
      }
      await db.query("SELECT set_config('ekg.tenant_id',$1,true),set_config('ekg.account_id',$2,true)",[invitation.tenant_id,accountId]);
      const tenant=await db.query("SELECT id FROM tenants WHERE id=$1 AND state='active' FOR SHARE",[invitation.tenant_id]);
      if (!tenant.rowCount) fail(403,'TENANT_UNAVAILABLE','企业当前不可用');
      const prior=await db.query('SELECT id,state FROM memberships WHERE tenant_id=$1 AND account_id=$2 FOR UPDATE',[invitation.tenant_id,accountId]);
      // Never re-enable disabled members or overwrite an existing member's roles through an old invite.
      if (prior.rowCount) fail(409,'MEMBERSHIP_EXISTS','成员已存在，请由企业管理员处理');
      await db.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),invitation.tenant_id,accountId,invitation.roles]);
      await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1',[invitation.tenant_id]);
      const consumed=await db.query('UPDATE account_lifecycle_tokens SET consumed_at=clock_timestamp() WHERE id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() RETURNING id',[invitation.id]);
      if (!consumed.rowCount) fail(400,'INVALID_ONE_TIME_TOKEN','链接已失效或不可使用');
      return invitation.id as string;
    });
    await discardDelivery(ctx.config,claimed);
    return reply.code(200).send(json(request,{accepted:true,sign_in_required:true}));
  });
  app.post('/auth/password-reset/request',async (request,reply) => {
    checkPublicOrigin(ctx,request);
    const input=z.object({email:emailSchema}).strict().parse(request.body);
    // Uniform public status/body, including nonexistent/disabled/rate-limited accounts and delivery failures.
    try {
      await authenticationAttempt(ctx,'reset-request',input.email,request.ip,5);
      await authenticationAttempt(ctx,'reset-ip','public',request.ip,30);
      const account=(await ctx.pool.query('SELECT id,credential_version FROM accounts WHERE lower(email)=$1 AND NOT disabled',[input.email])).rows[0];
      if (account) {
        const id=randomUUID(),token=secretToken(),expires_at=new Date(Date.now()+30*60*1000).toISOString();
        try {
          await withToken(ctx,token,async db => {
            const current=await db.query('SELECT id FROM accounts WHERE id=$1 AND credential_version=$2 AND NOT disabled FOR SHARE',[account.id,account.credential_version]);
            if (!current.rowCount) return;
            await db.query("INSERT INTO account_lifecycle_tokens(id,purpose,token_hash,recipient_email,account_id,credential_version,expires_at)VALUES($1,'password_reset',$2,$3,$4,$5,$6)",[id,sha256(token),input.email,account.id,account.credential_version,expires_at]);
            const delivery:AccountLifecycleDelivery={id,purpose:'password_reset',recipient:input.email,token,expires_at};
            await persistLifecycleDelivery(ctx,db,delivery,{id:account.id}as Actor);
            await writeDelivery(ctx.config,delivery);
          });
        } catch(error) { await discardDelivery(ctx.config,id); throw error; }
      }
    } catch(error) {
      if (!(error instanceof ApiError && error.status===429)) app.log.error({code:'ACCOUNT_RECOVERY_UNAVAILABLE'},'Private account recovery delivery unavailable');
    }
    return reply.code(202).send(json(request,{accepted:true,message:requestMessage}));
  });
  app.post('/auth/password-reset/consume',async (request,reply) => {
    checkPublicOrigin(ctx,request);
    const input=z.object({token:tokenSchema,new_password:z.string().min(1).max(256)}).strict().parse(request.body);
    if (!validatePassword(input.new_password)) fail(422,'WEAK_PASSWORD','新密码至少12字符且不能为重复字符');
    await authenticationAttempt(ctx,'reset-consume','public',request.ip);
    const consumed=await withToken(ctx,input.token,async db => {
      const reset=await activeToken(db,input.token,'password_reset');
      const hash=await passwordHash(input.new_password);
      const account=await db.query('UPDATE accounts SET password_hash=$2,credential_version=credential_version+1 WHERE id=$1 AND credential_version=$3 AND NOT disabled RETURNING id',[reset.account_id,hash,reset.credential_version]);
      if (!account.rowCount) fail(400,'INVALID_ONE_TIME_TOKEN','链接已失效或不可使用');
      const result=await db.query('UPDATE account_lifecycle_tokens SET consumed_at=clock_timestamp() WHERE id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() RETURNING id',[reset.id]);
      if (!result.rowCount) fail(400,'INVALID_ONE_TIME_TOKEN','链接已失效或不可使用');
      await revokeAccountCredentials(db,reset.account_id);
      return reset.id as string;
    });
    await discardDelivery(ctx.config,consumed);
    reply.clearCookie('ekg_session',{path:'/'});reply.clearCookie('ekg_platform',{path:'/'});
    return json(request,{changed:true,sign_in_required:true,revoked_sessions:'all_including_current'});
  });
}
