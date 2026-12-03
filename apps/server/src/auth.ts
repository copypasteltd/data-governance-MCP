import { randomUUID } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { assertEnterpriseCredential, assertTenantIdentity, type IdentityProvenance } from './enterprise-identity.js';
import { assertMfaSession, beginMfaLogin, consumeMfaProof, accountIdentityTx } from './mfa.js';
import type { Actor, Role } from '@ekg/contracts';
import { z } from 'zod';
import type { Context, Queryable } from './types.js';
import { fail, json } from './types.js';
import { passwordHash, verifyPassword, sha256, secretToken, validatePassword } from './security.js';

export const RECENT_AUTH_SECONDS = 300;
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const authenticationTimes = new WeakMap<FastifyRequest, number>();
export function authenticationTime(request: FastifyRequest): number { return authenticationTimes.get(request) ?? 0; }
// Finite, reviewable method/path rules. Neither body flags nor headers grant freshness.
const SENSITIVE_ROUTES: ReadonlyArray<readonly [readonly string[], RegExp]> = [
  [['POST','PUT','PATCH','DELETE'], new RegExp('^/platform-api/v1(?:/|$)')],
  [['POST','PUT','PATCH','DELETE'], new RegExp('^/api/v1/(?:members|member-invitations|groups|roles|settings|channels|tag-dimensions|tags|capability-delegations|emergency-denials)(?:/|$)')],
  [['POST','PUT','PATCH','DELETE'], new RegExp('^/api/v1/storage-connections(?:/|$)')],
  [['PUT'], new RegExp('^/api/v1/spaces/[^/]+/storage-binding$')],
  [['PATCH'], new RegExp('^/api/v1/spaces/[^/]+$')],
  [['PATCH'], new RegExp('^/api/v1/files/[^/]+$')],
  [['PUT'], new RegExp('^/api/v1/directories/[^/]+/(?:policy|state)$')],
  [['PATCH'], new RegExp('^/api/v1/directories/[^/]+$')],
  [['POST'], new RegExp('^/api/v1/(?:declassifications|personal-takeovers)/[^/]+/decisions$')],
  [['POST'], new RegExp('^/api/v1/(?:personal-takeovers|handoffs)$')],
  [['POST'], new RegExp('^/api/v1/handoffs/[^/]+/accept$')],
  [['POST'], new RegExp('^/api/v1/managed-objects/[^/]+/purge-requests$')],
  [['POST'], new RegExp('^/api/v1/storage-transfers(?:/[^/]+/commit)?$')],
  [['PATCH'], new RegExp('^/api/v1/audit-retention$')],
  [['PUT'], new RegExp('^/api/v1/automation/capabilities$')],
  [['POST','PUT'], new RegExp('^/api/v1/automation/alerts/rules(?:/[^/]+)?$')],
  [['POST'], new RegExp('^/api/v1/contributions/plans/[^/]+/confirm$')],
  [['POST'], new RegExp('^/auth/mfa/(?:setup|confirm|disable)$')],
  [['POST','PUT','PATCH','DELETE'], new RegExp('^/api/v1/enterprise-identity(?:/|$)')],
];
export function requiresRecentAuthentication(method: string, url: string): boolean {
  const path = url.split('?')[0] ?? '';
  return SENSITIVE_ROUTES.some(([methods, pattern]) => methods.includes(method) && pattern.test(path));
}

export async function memberships(ctx: Context, id: string) {
  const db = await ctx.pool.connect();
  try {
    await db.query('BEGIN');
    await db.query("SELECT set_config('ekg.account_id',$1,true)", [id]);
    const result = await db.query('SELECT * FROM ekg_my_memberships($1)', [id]);
    await db.query('COMMIT');
    return result.rows;
  } catch (error) { await db.query('ROLLBACK'); throw error; }
  finally { db.release(); }
}

export async function authenticationAttempt(ctx: Context, purpose: string, subject: string, ip: string, maximum = 10): Promise<void> {
  const key = sha256(purpose + '|' + subject + '|' + ip);
  const result = await ctx.pool.query(
    "INSERT INTO login_attempts(key_hash,attempts)VALUES($1,1) ON CONFLICT(key_hash)DO UPDATE SET attempts=CASE WHEN login_attempts.window_start<now()-interval '15 minutes' THEN 1 ELSE login_attempts.attempts+1 END,window_start=CASE WHEN login_attempts.window_start<now()-interval '15 minutes' THEN now() ELSE login_attempts.window_start END RETURNING attempts", [key]);
  if (result.rows[0].attempts > maximum) fail(429, 'AUTH_RATE_LIMIT', '尝试过于频繁，请稍后再试', true);
}

function assertBearerScope(actor: Actor, req: FastifyRequest) {
  const route = req.url.split('?')[0] || '', method = req.method;
  let required: string[] = [];
  if (route === '/api/v1/search') required = ['knowledge:search'];
  else if (route.startsWith('/api/v1/access-requests') && method === 'POST' && !route.includes('/decisions')) required = ['access:request'];
  else if (route.startsWith('/api/v1/ingest-') || route.startsWith('/api/v1/uploads')) required = ['ingest:write','files:write'];
  else if (route.startsWith('/api/v1/tasks')) {
    if (!['GET','HEAD'].includes(method)) fail(403, 'WEB_ONLY', '任务管理需要Web确认');
    required = ['tasks:read'];
  } else if (route.startsWith('/api/v1/knowledge-entries')) required = method === 'GET' ? ['knowledge:read'] : ['ingest:write'];
  else if (route.startsWith('/api/v1/files') || route.startsWith('/api/v1/citations')) required = ['files:read'];
  else if (!READ_METHODS.has(method) && !route.startsWith('/api/v1/me/grants/')) fail(403, 'WEB_ONLY', '此操作需要Web确认');
  if (required.length && !required.some(scope => actor.scopes.includes(scope))) fail(403, 'SCOPE_REQUIRED', '授权不允许此操作');
}

export function authentication(ctx: Context) {
  return async (req: FastifyRequest, platform = false): Promise<Actor> => {
    const authorization = req.headers.authorization, raw = req.cookies?.[platform ? 'ekg_platform' : 'ekg_session'];
    if (authorization && raw) fail(400, 'AMBIGUOUS_IDENTITY', '请只使用一种认证方式');
    if (authorization) {
      if (platform || requiresRecentAuthentication(req.method, req.url) || req.url.startsWith('/auth/')) fail(403, 'WEB_ONLY', '此操作只允许Web会话');
      if (!authorization.startsWith('Bearer ') || !ctx.identity) fail(401, 'AUTH_REQUIRED', '需要有效个人授权');
      const actor: Actor = await ctx.identity.verifyAccessToken(authorization.slice(7), ctx.config.publicUrl + '/api');
      assertBearerScope(actor, req); req.actor = actor; return actor;
    }
    if (!raw) fail(401, 'AUTH_REQUIRED', '请先登录');
    const result = await ctx.pool.query(
      'SELECT s.*,a.email,a.name,a.platform_admin,a.disabled,a.mfa_enabled AS account_mfa_enabled,a.mfa_version AS account_mfa_version FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.token_hash=$1 AND s.platform=$2 AND s.revoked_at IS NULL AND s.expires_at>now() AND s.credential_version=a.credential_version', [sha256(raw), platform]);
    const session = result.rows[0];
    authenticationTimes.set(req, session?.reauthenticated_at ? Math.floor(new Date(session.reauthenticated_at).getTime()/1000) : 0);
    if (!session || session.disabled) fail(401, 'SESSION_EXPIRED', '会话已失效，请重新登录');
    if (platform && !session.platform_admin) fail(403, 'FORBIDDEN', '没有平台管理权限');
    // CSRF always precedes a reauthentication challenge and all password work.
    if (!READ_METHODS.has(req.method)) {
      if (typeof req.headers['x-csrf-token'] !== 'string' || req.headers['x-csrf-token'] !== session.csrf_token) fail(403, 'CSRF_FAILED', '请求确认信息已失效，请刷新页面');
      if (req.headers.origin && !ctx.config.allowedOrigins.includes(req.headers.origin)) fail(403, 'ORIGIN_DENIED', '请求来源不允许');
    }
    assertMfaSession(session);
    await assertEnterpriseCredential(ctx,session.account_id,session,session.tenant_id);
    let roles: Role[] = [], group_ids: string[] = [];
    const selfGrantManagement = new RegExp('^/api/v1/me/grants(?:/|$)').test(req.url.split('?')[0] ?? '');
    // A disabled selected membership must not prevent self-revocation; no content is exposed here.
    if (session.tenant_id && !selfGrantManagement) {
      const member = (await memberships(ctx, session.account_id)).find(row => row.tenant_id === session.tenant_id && row.state === 'active');
      const tenant = await ctx.pool.query('SELECT state FROM tenants WHERE id=$1', [session.tenant_id]);
      if (!member || tenant.rows[0]?.state !== 'active') fail(403, 'TENANT_DISABLED', '当前企业或成员已停用');
      roles = member.roles;
      const db = await ctx.pool.connect();
      try {
        await db.query('BEGIN');
        await db.query("SELECT set_config('ekg.tenant_id',$1,true)", [session.tenant_id]);
        group_ids = (await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2', [session.tenant_id, session.account_id])).rows.map(row => row.group_id);
        await db.query('COMMIT');
      } catch (error) { await db.query('ROLLBACK'); throw error; }
      finally { db.release(); }
    }
    const actor: Actor = { id: session.account_id, email: session.email, name: session.name, platform_admin: session.platform_admin, tenant_id: session.tenant_id, roles, group_ids, session_id: session.id, kind: 'web', scopes: [] };
    req.actor = actor; return actor;
  };
}

export async function requireRecentAuthentication(ctx: Context, request: FastifyRequest, platform = false): Promise<Actor> {
  const actor = await ctx.authenticate(request, platform);
  if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '此操作只允许Web会话');
  const result = await ctx.pool.query(
    "SELECT 1 FROM sessions s JOIN accounts a ON a.id=s.account_id WHERE s.id=$1 AND s.account_id=$2 AND s.platform=$3 AND s.revoked_at IS NULL AND s.expires_at>now() AND NOT a.disabled AND s.credential_version=a.credential_version AND s.reauthenticated_at>clock_timestamp()-interval '5 minutes' AND s.reauthenticated_at<=clock_timestamp()", [actor.session_id, actor.id, platform]);
  if (!result.rowCount) fail(428, 'REAUTH_REQUIRED', '请先验证当前密码后，再确认此敏感操作');
  return actor;
}

const registeredGuards = new WeakSet<Context>();
export function registerRecentAuthentication(ctx: Context): void {
  if (registeredGuards.has(ctx)) return;
  registeredGuards.add(ctx);
  ctx.app.addHook('preHandler', async request => {
    if (requiresRecentAuthentication(request.method, request.url)) await requireRecentAuthentication(ctx, request, request.url.startsWith('/platform-api/'));
  });
}

export async function revokeAccountCredentials(db: Queryable, accountId: string): Promise<void> {
  await db.query('UPDATE sessions SET revoked_at=COALESCE(revoked_at,now()) WHERE account_id=$1', [accountId]);
  await db.query('UPDATE grant_bindings SET revoked_at=COALESCE(revoked_at,now()) WHERE subject_id=$1', [accountId]);
  await db.query("DELETE FROM oidc_artifacts WHERE grant_id IN (SELECT id FROM grant_bindings WHERE subject_id=$1::uuid) OR payload->>'accountId'=$1::text", [accountId]);
}

async function sessionFreshness(ctx: Context, actor: Actor) {
  const result = await ctx.pool.query("SELECT reauthenticated_at,reauthenticated_at+interval '5 minutes' AS recent_until FROM sessions WHERE id=$1", [actor.kind === 'web' ? actor.session_id : null]);
  return { reauthenticated_at: result.rows[0]?.reauthenticated_at ?? null, recent_until: result.rows[0]?.recent_until ?? null };
}

export async function issueWebSession(ctx: Context, request: FastifyRequest, reply: FastifyReply, user: Record<string, any>, platform: boolean, assurance: 'password'|'mfa'|'sso'='password', methods: string[]=['pwd'], source?: IdentityProvenance) {
    const membershipsActive = (await memberships(ctx, user.id)).filter(row => row.state === 'active');
    const active:typeof membershipsActive=[];for(const member of membershipsActive){try{await assertTenantIdentity(ctx,user.id,member.tenant_id,{source_provider_id:source?.provider_id,source_provider_revision:source?.provider_revision,source_tenant_id:source?.tenant_id,auth_methods:methods});active.push(member);}catch(error){if(!(error instanceof Error&&'code' in error&&error.code==='SSO_REQUIRED'))throw error;}}
    const id = randomUUID(), token = secretToken(), csrf = secretToken(), tenant = platform ? null : active.length === 1 ? active[0].tenant_id : null;
    // CAS prevents an in-flight old-password login from surviving a password reset.
    const insertSession = async(db:Queryable)=>db.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,platform,credential_version,reauthenticated_at,mfa_version,assurance,auth_methods,source_provider_id,source_provider_revision,source_tenant_id) SELECT $1,$2,id,$4,$5,now()+interval '8 hours',$6,credential_version,clock_timestamp(),mfa_version,$9,$10,$12,$13,$14 FROM accounts WHERE id=$3 AND NOT disabled AND credential_version=$7 AND password_hash=$8 AND mfa_version=$11 AND (NOT mfa_enabled OR $9='mfa') AND ($12::uuid IS NULL OR EXISTS(SELECT 1 FROM enterprise_identity_providers p WHERE p.id=$12 AND p.tenant_id=$14 AND p.enabled AND p.revision=$13 FOR SHARE)) RETURNING reauthenticated_at", [id, sha256(token), user.id, tenant, csrf, Boolean(platform), user.credential_version, user.password_hash, assurance, methods, user.mfa_version,source?.provider_id??null,source?.provider_revision??null,source?.tenant_id??null]);
    const inserted=source?await ctx.tx({id:user.id,email:user.email,name:user.name,tenant_id:source.tenant_id,roles:[],group_ids:[],platform_admin:false,session_id:id,kind:'web',scopes:[]},insertSession):await insertSession(ctx.pool);
    if (!inserted.rowCount) fail(401, 'INVALID_LOGIN', '账号或密码不正确');
    reply.setCookie(platform ? 'ekg_platform' : 'ekg_session', token, { path: '/', httpOnly: true, secure: ctx.config.production, sameSite: 'lax', maxAge: 28800 });
    return json(request, { user: { id: user.id, email: user.email, name: user.name, platform_admin: user.platform_admin, tenant_id: tenant, roles: tenant ? active[0]?.roles || [] : [] }, csrf_token: csrf, tenants: active, reauthenticated_at: inserted.rows[0].reauthenticated_at });
}

export async function registerAuth(ctx: Context) {
  const { app } = ctx;
  registerRecentAuthentication(ctx);
  app.post('/auth/login', async (request, reply) => {
    if (request.headers.origin && !ctx.config.allowedOrigins.includes(request.headers.origin)) fail(403, 'ORIGIN_DENIED', '请求来源不允许');
    const input = z.object({ email: z.string().email().max(254), password: z.string().min(1).max(256), platform: z.boolean().optional() }).strict().parse(request.body);
    await authenticationAttempt(ctx, 'login', input.email.toLowerCase(), request.ip);
    const user = (await ctx.pool.query('SELECT * FROM accounts WHERE lower(email)=lower($1)', [input.email])).rows[0];
    if (!user || user.disabled || !await verifyPassword(input.password, user.password_hash) || input.platform && !user.platform_admin) fail(401, 'INVALID_LOGIN', '账号或密码不正确');
    if (user.mfa_enabled) return beginMfaLogin(ctx, request, reply, user, Boolean(input.platform));
    return issueWebSession(ctx, request, reply, user, Boolean(input.platform));
  });
  app.get('/api/v1/me', async request => {
    const actor = await ctx.authenticate(request);
    const session = await ctx.pool.query('SELECT csrf_token FROM sessions WHERE id=$1', [actor.kind === 'web' ? actor.session_id : null]);
    return json(request, { actor, tenants: (await memberships(ctx, actor.id)).filter(row => row.state === 'active'), csrf_token: session.rows[0]?.csrf_token || null, ...await sessionFreshness(ctx, actor) });
  });
  app.get('/api/v1/tenants', async request => json(request, (await memberships(ctx, (await ctx.authenticate(request)).id)).filter(row => row.state === 'active')));
  app.post('/auth/tenant', async (request, reply) => {
    const actor = await ctx.authenticate(request);
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '请通过Web选择企业');
    const input = z.object({ tenant_id: z.string().uuid() }).strict().parse(request.body);
    const all = await memberships(ctx, actor.id), member = all.find(row => row.tenant_id === input.tenant_id && row.state === 'active');
    const tenant = await ctx.pool.query('SELECT state FROM tenants WHERE id=$1', [input.tenant_id]);
    if (!member || tenant.rows[0]?.state !== 'active') fail(403, 'TENANT_UNAVAILABLE', '企业当前不可用');
    const provenance=(await ctx.pool.query('SELECT * FROM sessions WHERE id=$1',[actor.session_id])).rows[0];await assertTenantIdentity(ctx,actor.id,input.tenant_id,provenance);
    const token = secretToken(), csrf = secretToken();
    const result = await ctx.pool.query('UPDATE sessions s SET tenant_id=$2,token_hash=$3,csrf_token=$4 FROM accounts a WHERE s.id=$1 AND a.id=s.account_id AND NOT a.disabled AND s.credential_version=a.credential_version AND s.revoked_at IS NULL AND s.expires_at>now() RETURNING s.reauthenticated_at', [actor.session_id, input.tenant_id, sha256(token), csrf]);
    if (!result.rowCount) fail(401, 'SESSION_EXPIRED', '会话已失效，请重新登录');
    reply.setCookie('ekg_session', token, { path: '/', httpOnly: true, secure: ctx.config.production, sameSite: 'lax', maxAge: 28800 });
    return json(request, { actor: { ...actor, tenant_id: input.tenant_id, roles: member.roles, group_ids: [] }, tenants: all, csrf_token: csrf, reauthenticated_at: result.rows[0].reauthenticated_at });
  });
  app.post('/auth/logout', async (request, reply) => {
    const platform = (request.body as { platform?: boolean })?.platform === true, actor = await ctx.authenticate(request, platform);
    await ctx.pool.query('UPDATE sessions SET revoked_at=now() WHERE id=$1', [actor.session_id]);
    reply.clearCookie(platform ? 'ekg_platform' : 'ekg_session', { path: '/' }); return json(request, { signed_out: true });
  });
  app.post('/auth/reauth', async request => {
    const platform = (request.body as { platform?: boolean })?.platform === true;
    const actor = await ctx.authenticate(request, platform);
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '此操作只允许Web会话');
    const input = z.object({ current_password: z.string().min(1).max(256), otp: z.string().regex(/^[0-9]{6}$/).optional(), recovery_code: z.string().min(20).max(100).optional(), platform: z.boolean().optional() }).strict().parse(request.body);
    await authenticationAttempt(ctx, 'reauth', actor.id, request.ip);
    const account = (await ctx.pool.query('SELECT password_hash,credential_version,mfa_enabled,mfa_version FROM accounts WHERE id=$1 AND NOT disabled', [actor.id])).rows[0];
    if (!account || !await verifyPassword(input.current_password, account.password_hash)) fail(403, 'INVALID_PASSWORD', '当前密码不正确');
    if (account.mfa_enabled) await accountIdentityTx(ctx, actor.id, db => consumeMfaProof(ctx, db, actor.id, input));
    const result = await ctx.tx(actor, async db => {
      const current = await db.query('SELECT id FROM accounts WHERE id=$1 AND password_hash=$2 AND credential_version=$3 AND NOT disabled FOR SHARE', [actor.id, account.password_hash, account.credential_version]);
      if (!current.rowCount) fail(401, 'SESSION_EXPIRED', '认证状态已变化，请重新登录');
      if (actor.tenant_id) {
        const tenant = await db.query("SELECT id FROM tenants WHERE id=$1 AND state='active' FOR SHARE", [actor.tenant_id]);
        const member = await db.query("SELECT id FROM memberships WHERE tenant_id=$1 AND account_id=$2 AND state='active' FOR SHARE", [actor.tenant_id, actor.id]);
        if (!tenant.rowCount || !member.rowCount) fail(403, 'TENANT_DISABLED', '当前企业或成员已停用');
      }
      const updated = await db.query("UPDATE sessions SET reauthenticated_at=clock_timestamp() WHERE id=$1 AND account_id=$2 AND platform=$3 AND credential_version=$4 AND revoked_at IS NULL AND expires_at>now() AND csrf_token=$5 RETURNING reauthenticated_at,reauthenticated_at+interval '5 minutes' AS recent_until", [actor.session_id, actor.id, platform, account.credential_version, request.headers['x-csrf-token']]);
      if (!updated.rowCount) fail(401, 'SESSION_EXPIRED', '认证状态已变化，请重新登录');
      return updated.rows[0];
    });
    return json(request, result);
  });
  app.post('/auth/password', async (request, reply) => {
    const platform = (request.body as { platform?: boolean })?.platform === true, actor = await ctx.authenticate(request, platform);
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '此操作只允许Web会话');
    const input = z.object({ current_password: z.string().min(1).max(256), new_password: z.string().min(1).max(256), platform: z.boolean().optional() }).strict().parse(request.body);
    if (!validatePassword(input.new_password)) fail(422, 'WEAK_PASSWORD', '新密码至少12字符且不能为重复字符');
    await authenticationAttempt(ctx, 'password-change', actor.id, request.ip);
    const account = (await ctx.pool.query('SELECT password_hash,credential_version,mfa_enabled,mfa_version FROM accounts WHERE id=$1 AND NOT disabled', [actor.id])).rows[0];
    if (!account || !await verifyPassword(input.current_password, account.password_hash)) fail(403, 'INVALID_PASSWORD', '当前密码不正确');
    const hash = await passwordHash(input.new_password);
    await ctx.tx(actor, async db => {
      const updated = await db.query('UPDATE accounts SET password_hash=$2,credential_version=credential_version+1 WHERE id=$1 AND password_hash=$3 AND credential_version=$4 AND NOT disabled RETURNING id', [actor.id, hash, account.password_hash, account.credential_version]);
      if (!updated.rowCount) fail(409, 'CREDENTIAL_CHANGED', '认证状态已变化，请重新登录');
      await revokeAccountCredentials(db, actor.id);
    });
    reply.clearCookie('ekg_session', { path: '/' }); reply.clearCookie('ekg_platform', { path: '/' });
    return json(request, { changed: true, sign_in_required: true, revoked_sessions: 'all_including_current' });
  });
  app.get('/platform-api/v1/me', async request => {
    const actor = await ctx.authenticate(request, true), session = await ctx.pool.query('SELECT csrf_token FROM sessions WHERE id=$1', [actor.session_id]);
    return json(request, { actor, csrf_token: session.rows[0]?.csrf_token, ...await sessionFreshness(ctx, actor) });
  });
}
