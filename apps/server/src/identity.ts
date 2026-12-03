import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import Provider, { errors } from 'oidc-provider';
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, type JSONWebKeySet } from 'jose';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import { ApiError, type Context } from './types.js';
import { authenticationTime } from './auth.js';
import { assertEnterpriseCredential, assertTenantIdentity } from './enterprise-identity.js';

export const RESOURCE_SCOPES = ['knowledge:search', 'knowledge:read', 'files:read', 'access:request', 'tasks:read', 'ingest:write'] as const;
export const API_SCOPES = [...RESOURCE_SCOPES, 'files:write', 'ingest:write'] as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_GRANT_SECONDS = 8 * 60 * 60;
type Payload = Record<string, any>;
type Binding = { id: string; subject_id: string; client_id: string; tenant_id: string; resource: string; scopes: string[]; revoked_at: unknown; created_at: Date | string; credential_version: number; mfa_version?: number; assurance?: string };
export type BearerActor = Actor & { client_id: string; grant_id: string };
export type IdentityService = { provider: Provider; issuer: string; resources: { api: string; mcp: string }; verifyAccessToken(token: string, resource: string): Promise<BearerActor> };
const services = new WeakMap<Context, Promise<IdentityService>>();

/** Global internal identity storage, not a tenant query bypass. */
export class PgOidcAdapter {
  constructor(private readonly ctx: Pick<Context, 'pool'>, private readonly model: string) {}
  async upsert(id: string, payload: Payload, expiresIn: number): Promise<void> {
    await this.ctx.pool.query(
      "INSERT INTO oidc_artifacts(model,id,payload,expires_at,grant_id,user_code,uid) VALUES($1,$2,$3::jsonb,CASE WHEN $4::double precision IS NULL THEN NULL ELSE now()+($4 * interval '1 second') END,$5,$6,$7) ON CONFLICT(model,id) DO UPDATE SET payload=EXCLUDED.payload,expires_at=EXCLUDED.expires_at,grant_id=EXCLUDED.grant_id,user_code=EXCLUDED.user_code,uid=EXCLUDED.uid",
      [this.model, id, JSON.stringify(payload), Number.isFinite(expiresIn) ? expiresIn : null, payload.grantId ?? null, payload.userCode ?? null, payload.uid ?? null],
    );
  }
  private async lookup(field: 'id' | 'user_code' | 'uid', value: string): Promise<Payload | undefined> {
    const result = await this.ctx.pool.query('SELECT payload,consumed_at FROM oidc_artifacts WHERE model=$1 AND ' + field + '=$2 AND (expires_at IS NULL OR expires_at>now()) LIMIT 1', [this.model, value]);
    const row = result.rows[0];
    return row ? { ...row.payload, ...(row.consumed_at ? { consumed: Math.floor(new Date(row.consumed_at).getTime() / 1000) } : {}) } : undefined;
  }
  async find(id: string): Promise<Payload | undefined> {
    if (this.model === 'Client') {
      const { rows } = await this.ctx.pool.query('SELECT metadata FROM oauth_clients WHERE client_id=$1', [id]);
      return rows[0] ? validateClientMetadata(id, rows[0].metadata) : undefined;
    }
    return this.lookup('id', id);
  }
  findByUserCode(code: string) { return this.lookup('user_code', code); }
  findByUid(uid: string) { return this.lookup('uid', uid); }
  async destroy(id: string): Promise<void> {
    if (this.model === 'Grant') await this.revokeByGrantId(id);
    else await this.ctx.pool.query('DELETE FROM oidc_artifacts WHERE model=$1 AND id=$2', [this.model, id]);
  }
  async consume(id: string): Promise<void> {
    const { rows } = await this.ctx.pool.query('UPDATE oidc_artifacts SET consumed_at=now() WHERE model=$1 AND id=$2 AND consumed_at IS NULL AND (expires_at IS NULL OR expires_at>now()) RETURNING grant_id', [this.model, id]);
    if (rows.length) return;
    // The library handles sequential reuse. Compare-and-set also closes concurrent reuse.
    const prior = await this.ctx.pool.query('SELECT grant_id FROM oidc_artifacts WHERE model=$1 AND id=$2', [this.model, id]);
    if (prior.rows[0]?.grant_id) await this.revokeByGrantId(prior.rows[0].grant_id);
    throw new errors.InvalidGrant('authorization artifact already consumed');
  }
  async revokeByGrantId(grantId: string): Promise<void> {
    const db = await this.ctx.pool.connect();
    try {
      await db.query('BEGIN');
      await db.query('UPDATE grant_bindings SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1', [grantId]);
      await db.query('DELETE FROM oidc_artifacts WHERE grant_id=$1 OR (model=$2 AND id=$1)', [grantId, 'Grant']);
      await db.query('COMMIT');
    } catch (error) { await db.query('ROLLBACK'); throw error; }
    finally { db.release(); }
  }
}

export function validateClientMetadata(clientId: string, raw: unknown): Payload {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Invalid registered OAuth client metadata');
  const metadata = { ...(raw as Payload), client_id: clientId } as Payload;
  const grantTypes = metadata.grant_types ?? ['authorization_code'];
  const responseTypes = metadata.response_types ?? ['code'];
  const redirects = metadata.redirect_uris;
  if (!Array.isArray(grantTypes) || !grantTypes.includes('authorization_code') || grantTypes.some((g: unknown) => g !== 'authorization_code' && g !== 'refresh_token') || !Array.isArray(responseTypes) || responseTypes.length !== 1 || responseTypes[0] !== 'code' || !Array.isArray(redirects) || !redirects.length || redirects.length > 16) throw new Error('OAuth clients must use registered authorization code redirects');
  for (const redirect of redirects) {
    if (typeof redirect !== 'string' || redirect.length > 2048) throw new Error('Invalid OAuth redirect');
    const url = new URL(redirect);
    if (redirect.includes('*') || url.hash || url.username || url.password || (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))) throw new Error('OAuth redirects require HTTPS or a loopback HTTP address');
  }
  if (!['none', 'client_secret_basic', 'client_secret_post', 'private_key_jwt'].includes(metadata.token_endpoint_auth_method ?? 'none')) throw new Error('Unsupported OAuth client authentication');
  return { ...metadata, grant_types: grantTypes, response_types: responseTypes, token_endpoint_auth_method: metadata.token_endpoint_auth_method ?? 'none' };
}

function extensionClientOriginAllowed(origin: string, redirects: readonly string[]): boolean {
  // Chrome's fetch Origin differs from identity.getRedirectURL(); bind both to the same registered extension ID.
  const match = /^chrome-extension:\/\/([a-p]{32})$/.exec(origin);
  return Boolean(match && redirects.includes('https://' + match[1] + '.chromiumapp.org/oauth2'));
}

async function loadKeys(ctx: Context): Promise<JSONWebKeySet> {
  const explicit = (ctx.config as typeof ctx.config & { oidcKeyFile?: string }).oidcKeyFile ?? process.env.OIDC_KEY_FILE;
  const path = explicit ?? join(ctx.config.dataDir, 'keys', 'oidc-jwks.json');
  let text: string;
  try { text = await readFile(path, 'utf8'); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || explicit) throw error;
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const jwk = { ...await exportJWK(privateKey), kid: randomUUID(), alg: 'ES256', use: 'sig' };
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    try { await writeFile(path, JSON.stringify({ keys: [jwk] }), { flag: 'wx', mode: 0o600 }); }
    catch (writeError) { if ((writeError as NodeJS.ErrnoException).code !== 'EEXIST') throw writeError; }
    text = await readFile(path, 'utf8');
  }
  const keys = JSON.parse(text) as JSONWebKeySet;
  if (!Array.isArray(keys.keys) || !keys.keys.some(k => k.kty === 'EC' && k.crv === 'P-256' && k.d && k.kid)) throw new Error('OIDC key file requires a private ES256 JWK with kid');
  return keys;
}

export async function listIdentityMemberships(ctx: Context, accountId: string): Promise<Payload[]> {
  if (!UUID.test(accountId)) throw new ApiError(401, 'INVALID_TOKEN', '身份无效');
  const db = await ctx.pool.connect();
  try {
    await db.query('BEGIN');
    await db.query("SELECT set_config('ekg.account_id',$1,true)", [accountId]);
    const { rows } = await db.query('SELECT * FROM ekg_my_memberships($1::uuid)', [accountId]);
    await db.query('COMMIT');
    return rows;
  } catch (error) { await db.query('ROLLBACK'); throw error; }
  finally { db.release(); }
}

async function bindingActor(ctx: Context, binding: Binding): Promise<BearerActor> {
  if (binding.revoked_at || Date.now() - new Date(binding.created_at).getTime() >= MAX_GRANT_SECONDS * 1000) throw new errors.InvalidGrant('grant expired or revoked');
  const { rows } = await ctx.pool.query('SELECT id,email,name,platform_admin,disabled,credential_version,mfa_version,mfa_enabled FROM accounts WHERE id=$1', [binding.subject_id]);
  const account = rows[0];
  if (!account || account.disabled || account.credential_version !== binding.credential_version) throw new errors.InvalidGrant('account unavailable');
  if ((account.mfa_version ?? 1) !== (binding.mfa_version ?? 1) || account.mfa_enabled && binding.assurance !== 'mfa') throw new errors.InvalidGrant('multi-factor assurance required');
  if(ctx.enterpriseIdentity)await assertEnterpriseCredential(ctx,binding.subject_id,binding,binding.tenant_id);
  const memberships = await listIdentityMemberships(ctx, binding.subject_id);
  const member = memberships.find(m => m.tenant_id === binding.tenant_id && m.state === 'active');
  const tenants = await ctx.pool.query('SELECT state,authz_epoch FROM tenants WHERE id=$1', [binding.tenant_id]);
  if (!member || tenants.rows[0]?.state !== 'active') throw new errors.InvalidGrant('membership unavailable');
  const actor: BearerActor = { id: account.id, email: account.email, name: account.name, platform_admin: false, tenant_id: binding.tenant_id, roles: member.roles, group_ids: [], session_id: binding.id, kind: 'bearer', scopes: [...binding.scopes], client_id: binding.client_id, grant_id: binding.id };
  actor.group_ids = await ctx.tx(actor, async db => (await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2', [binding.tenant_id, account.id])).rows.map(row => row.group_id));
  return actor;
}

async function requireBinding(ctx: Context, id: string, subject: string, client: string, resource?: string): Promise<Binding> {
  const { rows } = await ctx.pool.query('SELECT * FROM grant_bindings WHERE id=$1', [id]);
  const binding = rows[0] as Binding | undefined;
  if (!binding || binding.subject_id !== subject || binding.client_id !== client || (resource !== undefined && binding.resource !== resource)) throw new errors.InvalidGrant('grant binding mismatch');
  await bindingActor(ctx, binding);
  return binding;
}

export function createIdentity(ctx: Context): Promise<IdentityService> {
  let service = services.get(ctx);
  if (!service) { service = buildIdentity(ctx); services.set(ctx, service); service.catch(() => services.delete(ctx)); }
  return service;
}

async function buildIdentity(ctx: Context): Promise<IdentityService> {
  const base = new URL(ctx.config.publicUrl);
  if (base.username || base.password || base.search || base.hash || (base.pathname !== '/' && base.pathname !== '') || (ctx.config.production && base.protocol !== 'https:')) throw new Error('PUBLIC_BASE_URL must be an origin; production requires HTTPS');
  const publicUrl = base.origin;
  const issuer = publicUrl + '/oidc';
  const resources = { api: publicUrl + '/api', mcp: publicUrl + '/mcp' };
  const jwks = await loadKeys(ctx);
  const clients = await ctx.pool.query('SELECT client_id,metadata FROM oauth_clients ORDER BY client_id LIMIT 1001');
  if (clients.rows.length > 1000) throw new Error('Too many OAuth clients');
  const registeredClients = clients.rows.map(row => validateClientMetadata(row.client_id, row.metadata));
  let provider: Provider;
  const configuration: any = {
    adapter: class extends PgOidcAdapter { constructor(model: string) { super(ctx, model); } },
    clients: registeredClients, jwks, clientDefaults: { id_token_signed_response_alg: 'ES256' },
    cookies: { keys: [ctx.config.sessionKey], long: { signed: true, httpOnly: true, secure: ctx.config.production, sameSite: 'lax' }, short: { signed: true, httpOnly: true, secure: ctx.config.production, sameSite: 'lax' } },
    responseTypes: ['code'], scopes: ['openid', 'offline_access'], claims: { openid: ['sub'] },
    pkce: { required: () => true, methods: ['S256'] },
    features: { devInteractions: { enabled: false }, registration: { enabled: false }, revocation: { enabled: true, allowedPolicy: (_oidc: any, client: any, token: any) => client.clientId === token.clientId }, introspection: { enabled: true, allowedPolicy: (_oidc: any, client: any, token: any) => client.clientId === token.clientId }, userinfo: { enabled: false }, rpInitiatedLogout: { enabled: false }, resourceIndicators: {
      enabled: true,
      defaultResource: async () => { throw new errors.InvalidTarget('an explicit resource is required'); },
      useGrantedResource: () => false,
      getResourceServerInfo: async (_oidc: any, resource: string) => {
        if (resource !== resources.api && resource !== resources.mcp) throw new errors.InvalidTarget('unknown resource');
        return { scope: (resource === resources.mcp ? RESOURCE_SCOPES : API_SCOPES).join(' '), audience: resource, accessTokenFormat: 'jwt', accessTokenTTL: 300, jwt: { sign: { alg: 'ES256' } } };
      },
    } },
    interactions: { url: (_oidc: any, interaction: any) => '/oidc/interaction/' + interaction.uid },
    // Never reuse the session client->grant slot: only this interaction's explicit grant is trusted.
    loadExistingGrant: async (oidc: any) => {
      const id = oidc.oidc.result?.consent?.grantId;
      return id ? provider.Grant.find(id) : undefined;
    },
    findAccount: async (_oidc: any, subject: string, token: any) => {
      if (!UUID.test(subject)) return undefined;
      const { rows } = await ctx.pool.query('SELECT id,disabled FROM accounts WHERE id=$1', [subject]);
      if (!rows[0] || rows[0].disabled) return undefined;
      if (token?.grantId) await requireBinding(ctx, token.grantId, subject, token.clientId);
      return { accountId: subject, claims: async () => ({ sub: subject }) };
    },
    extraTokenClaims: async (oidc: any, token: any) => {
      const resource = oidc.oidc.params.resource;
      if (typeof resource !== 'string') throw new errors.InvalidTarget('one explicit resource is required');
      const binding = await requireBinding(ctx, token.grantId, token.accountId, token.clientId, resource);
      const scopes = typeof token.scope === 'string' ? token.scope.split(' ').filter(Boolean) : [];
      if (!scopes.length || scopes.some((scope: string) => !binding.scopes.includes(scope))) throw new errors.InvalidScope('grant scope mismatch', scopes.join(' '));
      return { tenant_id: binding.tenant_id, grant_id: binding.id };
    },
    issueRefreshToken: async (_oidc: any, client: any, source: any) => client.grantTypeAllowed('refresh_token') && source.scopes.has('offline_access'),
    rotateRefreshToken: true, expiresWithSession: () => false, revokeGrantPolicy: () => true,
    ttl: { AccessToken: 300, AuthorizationCode: 60, IdToken: 300, Interaction: 600, Session: MAX_GRANT_SECONDS, Grant: MAX_GRANT_SECONDS, RefreshToken: (_oidc: any, token: any) => Math.max(1, MAX_GRANT_SECONDS - Math.max(0, Math.floor(Date.now()/1000) - (token.iiat ?? Math.floor(Date.now()/1000)))) },
    clientBasedCORS: (_oidc: any, origin: string, client: any) => {
      const redirects: string[] = Array.isArray(client.redirectUris) ? client.redirectUris : [];
      if (origin.startsWith('chrome-extension:')) return extensionClientOriginAllowed(origin, redirects);
      return ctx.config.allowedOrigins.includes(origin) || redirects.some(uri => new URL(uri).origin === origin);
    },
    renderError: async (oidc: any) => { oidc.type = 'html'; oidc.body = '<!doctype html><html lang="zh"><meta charset="utf-8"><title>授权失败</title><h1>授权未完成</h1><p>请求已失效或不被允许，请返回客户端重新授权。</p></html>'; },
  };
  provider = new Provider(issuer, configuration);
  provider.proxy = true;
  const publicKeys = { keys: jwks.keys.map(({ d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, ...key }) => key) };
  const keySet = createLocalJWKSet(publicKeys);
  return { provider, issuer, resources,
    async verifyAccessToken(token: string, resource: string) {
      try {
        if (resource !== resources.api && resource !== resources.mcp) throw new Error('Invalid resource');
        if (typeof token !== 'string' || token.length > 16384) throw new Error('Invalid token');
        const { payload, protectedHeader } = await jwtVerify(token, keySet, { issuer, audience: resource, algorithms: ['ES256'], typ: 'at+jwt', requiredClaims: ['sub', 'client_id', 'scope', 'exp', 'iat', 'jti', 'grant_id', 'tenant_id'], clockTolerance: 0 });
        if (protectedHeader.typ !== 'at+jwt' || payload.aud !== resource || !UUID.test(String(payload.sub)) || !UUID.test(String(payload.tenant_id)) || typeof payload.grant_id !== 'string' || typeof payload.client_id !== 'string' || typeof payload.scope !== 'string' || typeof payload.exp !== 'number' || typeof payload.iat !== 'number' || payload.exp-payload.iat > 300 || payload.iat > Date.now()/1000+1) throw new Error('Invalid access claims');
        const binding = await requireBinding(ctx, payload.grant_id, payload.sub!, payload.client_id, resource);
        const scopes = payload.scope.split(' ').filter(Boolean);
        const allowed: readonly string[] = resource === resources.mcp ? RESOURCE_SCOPES : API_SCOPES;
        if (payload.tenant_id !== binding.tenant_id || !scopes.length || scopes.some(s => !allowed.includes(s) || !binding.scopes.includes(s))) throw new Error('Invalid access scope');
        const actor = await bindingActor(ctx, binding); actor.scopes = scopes; return actor;
      } catch (error) {
        if (!(error instanceof errors.InvalidGrant) && !(error instanceof Error && (error.name.startsWith('JWT') || error.name.startsWith('JWS') || error.name.startsWith('JOSE') || error.message.startsWith('Invalid ')))) throw new ApiError(503, 'IDENTITY_UNAVAILABLE', '身份校验暂不可用', true);
        throw new ApiError(401, 'INVALID_TOKEN', '访问令牌无效或已撤销');
      }
    },
  };
}

export async function verifyAccessToken(ctx: Context, token: string, resource: string): Promise<BearerActor> { return (await createIdentity(ctx)).verifyAccessToken(token, resource); }
function escapeHtml(value: unknown): string { return String(value).replace(/[&<>"']/g, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]!)); }
function interactionCsrf(ctx: Context, uid: string, actor: Actor): string { return createHmac('sha256', ctx.config.sessionKey).update('oidc-interaction\0' + uid + '\0' + actor.id + '\0' + actor.session_id).digest('base64url'); }
function checkCsrf(expected: string, actual: unknown): boolean { return typeof actual === 'string' && Buffer.byteLength(actual) === Buffer.byteLength(expected) && timingSafeEqual(Buffer.from(expected), Buffer.from(actual)); }
function safeHeaders(reply: FastifyReply, redirectOrigins: readonly string[] = []) { reply.header('cache-control', 'no-store').header('pragma', 'no-cache').header('referrer-policy', 'no-referrer').header('x-frame-options', 'DENY').header('content-security-policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" + (redirectOrigins.length ? ' ' + redirectOrigins.join(' ') : '')); }
async function registeredRedirectOrigins(service: IdentityService, details: any): Promise<string[]> {
  const clientId = details.params?.client_id, redirect = details.params?.redirect_uri;
  if (typeof clientId !== 'string' || typeof redirect !== 'string') throw new ApiError(400, 'INVALID_REDIRECT', '授权回调无效');
  const client = await service.provider.Client.find(clientId);
  const redirects = client?.redirectUris;
  if (!Array.isArray(redirects) || !redirects.includes(redirect)) throw new ApiError(400, 'INVALID_REDIRECT', '授权回调未注册');
  // Chromium checks form-action through the final cross-origin authorization redirect.
  // Only the current library-validated client's registered origins may widen this directive.
  const metadata = validateClientMetadata(clientId, { redirect_uris: redirects });
  return [...new Set<string>(metadata.redirect_uris.map((uri: string) => new URL(uri).origin))];
}
async function interactionActor(ctx: Context, request: FastifyRequest): Promise<Actor> {
  if (request.headers.authorization) throw new ApiError(401, 'WEB_SESSION_REQUIRED', '请使用Web登录会话');
  const actor = await ctx.authenticate(request, false);
  if (actor.kind !== 'web') throw new ApiError(401, 'WEB_SESSION_REQUIRED', '请使用Web登录会话');
  return actor;
}
function requestedAccess(service: IdentityService, details: any): { clientId: string; resource: string; scopes: string[]; oidcScopes: string[] } {
  const { params } = details;
  if (typeof params.client_id !== 'string' || typeof params.resource !== 'string' || ![service.resources.api, service.resources.mcp].includes(params.resource)) throw new ApiError(400, 'INVALID_RESOURCE', '授权必须指定单一资源');
  const all: string[] = typeof params.scope === 'string' ? [...new Set<string>(params.scope.split(' ').filter(Boolean))] : [];
  const allowed: readonly string[] = params.resource === service.resources.mcp ? RESOURCE_SCOPES : API_SCOPES;
  if (all.some(s => !allowed.includes(s) && s !== 'openid' && s !== 'offline_access')) throw new ApiError(400, 'INVALID_SCOPE', '不支持的授权范围');
  const scopes = all.filter(s => allowed.includes(s));
  if (!scopes.length) throw new ApiError(400, 'INVALID_SCOPE', '请选择资源访问范围');
  return { clientId: params.client_id, resource: params.resource, scopes, oidcScopes: all.filter(s => s === 'openid' || s === 'offline_access') };
}

type GrantCursorBinding = { subject: string; tenant: string | null; client: string | null; state: string };
export function createGrantCursor(key: string, binding: GrantCursorBinding, offset: number): string {
  const payload = Buffer.from(JSON.stringify({ version: 1, ...binding, offset, expires: Date.now()+15*60*1000 })).toString('base64url');
  return payload+'.'+createHmac('sha256',key).update('grant-page:'+payload).digest('base64url');
}
export function readGrantCursor(key: string, binding: GrantCursorBinding, cursor: string): number {
  try {
    if (cursor.length>2048) throw new Error('large');
    const parts=cursor.split('.'); if(parts.length!==2) throw new Error('parts');
    const expected=createHmac('sha256',key).update('grant-page:'+parts[0]).digest('base64url');
    if(!checkCsrf(expected,parts[1])) throw new Error('signature');
    const value=JSON.parse(Buffer.from(parts[0]!, 'base64url').toString('utf8'));
    if(value.version!==1 || value.subject!==binding.subject || value.tenant!==binding.tenant || value.client!==binding.client || value.state!==binding.state || !Number.isSafeInteger(value.offset) || value.offset<0 || value.offset>100000 || !Number.isFinite(value.expires) || value.expires<=Date.now()) throw new Error('binding');
    return value.offset;
  } catch { throw new ApiError(422,'INVALID_CURSOR','分页游标无效或已失效'); }
}
function grantMetadata(row: Payload) {
  const expires_at=new Date(new Date(row.created_at).getTime()+MAX_GRANT_SECONDS*1000).toISOString();
  return { ...row, expires_at, state:row.revoked_at?'revoked':Date.parse(expires_at)<=Date.now()?'expired':row.current_active===false?'inactive':'active' };
}

export async function registerIdentity(ctx: Context): Promise<IdentityService> {
  const service = await createIdentity(ctx); ctx.identity = service;
  const { app } = ctx;
  await app.register(async scope => {
    scope.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string', bodyLimit: 16384 }, (_request, body, done) => {
      const params = new URLSearchParams(body as string); const output: Record<string, string | string[]> = Object.create(null);
      for (const [key, value] of params) { const existing = output[key]; output[key] = existing === undefined ? value : [...(Array.isArray(existing) ? existing : [existing]), value]; }
      done(null, output);
    });
    scope.get('/oidc/interaction/:uid', async (request, reply) => {
      safeHeaders(reply);
      const uid = (request.params as { uid: string }).uid;
      if (!/^[A-Za-z0-9_-]{1,128}$/.test(uid)) throw new ApiError(400, 'INVALID_INTERACTION', '授权请求无效');
      const details = await service.provider.interactionDetails(request.raw, reply.raw);
      if (details.uid !== uid) throw new ApiError(400, 'INVALID_INTERACTION', '授权请求无效');
      let actor: Actor;
      try { actor = await interactionActor(ctx, request); }
      catch (error) {
        if (error instanceof ApiError && error.status === 401 && !request.headers.authorization) return reply.redirect('/login?returnTo=' + encodeURIComponent('/oidc/interaction/' + uid));
        throw error;
      }
      const access = requestedAccess(service, details);
      safeHeaders(reply, await registeredRedirectOrigins(service, details));
      const memberships = (await listIdentityMemberships(ctx, actor.id)).filter(m => m.state === 'active'); const options: string[] = [];
      for (const member of memberships) {
        const tenant = await ctx.pool.query('SELECT state FROM tenants WHERE id=$1', [member.tenant_id]);
        if (tenant.rows[0]?.state === 'active') options.push('<option value="' + escapeHtml(member.tenant_id) + '">' + escapeHtml(member.tenant_name) + '</option>');
      }
      const webSession = await ctx.pool.query('SELECT csrf_token FROM sessions WHERE id=$1 AND account_id=$2 AND platform=false AND revoked_at IS NULL AND expires_at>now()', [actor.session_id, actor.id]);
      const webCsrf = webSession.rows[0]?.csrf_token;
      if (typeof webCsrf !== 'string') throw new ApiError(401, 'WEB_SESSION_REQUIRED', 'Web会话已失效');
      const html = '<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>授权企业知识访问</title><main><h1>授权企业知识访问</h1><p>客户端：' + escapeHtml(access.clientId) + '</p><p>仅授权选择的一个企业。scope不是文件权限，不能访问待审正文。</p><form method="post" action="/oidc/interaction/' + escapeHtml(uid) + '"><input type="hidden" name="csrf" value="' + interactionCsrf(ctx, uid, actor) + '"><input type="hidden" name="web_csrf" value="' + escapeHtml(webCsrf) + '"><label>企业<select required name="tenant_id">' + options.join('') + '</select></label><fieldset><legend>同意的访问范围</legend>' + access.scopes.map(s => '<label><input type="checkbox" name="scope" value="' + escapeHtml(s) + '" checked>' + escapeHtml(s) + '</label>').join('') + (access.oidcScopes.includes('offline_access') ? '<p>允许刷新，但本次授权最长8小时；可随时撤销。</p>' : '') + '</fieldset><button name="decision" value="approve" type="submit">同意授权</button><button name="decision" value="deny" type="submit">拒绝</button></form></main></html>';
      return reply.type('text/html; charset=utf-8').send(html);
    });
    scope.post('/oidc/interaction/:uid', { bodyLimit: 16384 }, async (request, reply) => {
      safeHeaders(reply); const uid = (request.params as { uid: string }).uid;
      const details = await service.provider.interactionDetails(request.raw, reply.raw);
      if (details.uid !== uid) throw new ApiError(400, 'INVALID_INTERACTION', '授权请求无效');
      safeHeaders(reply, await registeredRedirectOrigins(service, details));
      const body = request.body as Payload | undefined;
      // A native HTML form cannot set headers. Forward its session CSRF field to the existing Web authenticator; do not bypass it.
      if (typeof body?.web_csrf === 'string') request.headers['x-csrf-token'] = body.web_csrf;
      const actor = await interactionActor(ctx, request);
      const origin = request.headers.origin;
      if ((origin !== undefined && origin !== new URL(ctx.config.publicUrl).origin) || !body || !checkCsrf(interactionCsrf(ctx, uid, actor), body.csrf)) throw new ApiError(403, 'CSRF_INVALID', '授权表单已失效，请重新载入');
      if (Object.keys(body).some(k => !['csrf', 'web_csrf', 'decision', 'tenant_id', 'scope'].includes(k))) throw new ApiError(400, 'INVALID_INTERACTION', '不支持的授权字段');
      if (body.decision === 'deny') {
        const location = await service.provider.interactionResult(request.raw, reply.raw, { error: 'access_denied', error_description: 'The user denied authorization' }, { mergeWithLastSubmission: false });
        return reply.redirect(location, 303);
      }
      if (body.decision !== 'approve' || typeof body.tenant_id !== 'string' || !UUID.test(body.tenant_id)) throw new ApiError(400, 'INVALID_INTERACTION', '请选择企业并确认授权');
      const access = requestedAccess(service, details);
      const scopes: string[] = Array.isArray(body.scope) ? body.scope : typeof body.scope === 'string' ? [body.scope] : [];
      if (!scopes.length || scopes.some(s => typeof s !== 'string' || !access.scopes.includes(s))) throw new ApiError(400, 'INVALID_SCOPE', '授权范围无效');
      const memberships = await listIdentityMemberships(ctx, actor.id);
      if (!memberships.some(m => m.tenant_id === body.tenant_id && m.state === 'active')) throw new ApiError(403, 'MEMBERSHIP_REQUIRED', '当前不是该企业的有效成员');
      if(ctx.enterpriseIdentity){const source=(await ctx.pool.query('SELECT * FROM sessions WHERE id=$1',[actor.session_id])).rows[0];await assertTenantIdentity(ctx,actor.id,body.tenant_id,source);}
      const grant = new service.provider.Grant({ accountId: actor.id, clientId: access.clientId });
      grant.addOIDCScope(access.oidcScopes.join(' ')); grant.addResourceScope(access.resource, scopes.join(' '));
      grant.rejectResourceScope(access.resource, access.scopes.filter(s => !scopes.includes(s)).join(' '));
      const id = await grant.save();
      const tenantActor: Actor = { ...actor, tenant_id: body.tenant_id, roles: memberships.find(m => m.tenant_id === body.tenant_id)!.roles };
      try { await ctx.tx(tenantActor, async db => {
        const current = await db.query('SELECT state FROM tenants WHERE id=$1 FOR SHARE', [body.tenant_id]);
        const member = await db.query('SELECT state FROM memberships WHERE tenant_id=$1 AND account_id=$2 FOR SHARE', [body.tenant_id, actor.id]);
        if (current.rows[0]?.state !== 'active' || member.rows[0]?.state !== 'active') throw new ApiError(403, 'MEMBERSHIP_REQUIRED', '企业或成员已停用');
        await db.query("INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes,credential_version,mfa_version,assurance) SELECT $1,$2,$3,$4,$5,$6,a.credential_version,a.mfa_version,s.assurance FROM accounts a JOIN sessions s ON s.account_id=a.id WHERE a.id=$2 AND NOT a.disabled AND s.id=$7 AND NOT s.platform AND s.credential_version=a.credential_version AND s.revoked_at IS NULL AND s.expires_at>now() AND s.csrf_token=$8 AND s.mfa_version=a.mfa_version AND (NOT a.mfa_enabled OR s.assurance='mfa') FOR SHARE OF a,s", [id, actor.id, access.clientId, body.tenant_id, access.resource, scopes, actor.session_id, request.headers['x-csrf-token']]);
        if(ctx.enterpriseIdentity)await db.query('UPDATE grant_bindings b SET source_provider_id=s.source_provider_id,source_provider_revision=s.source_provider_revision,source_tenant_id=s.source_tenant_id,breakglass_id=s.breakglass_id FROM sessions s WHERE b.id=$1 AND s.id=$2',[id,actor.session_id]);
        await ctx.audit(db, tenantActor, 'identity.grant.created', id, { client_id: access.clientId, resource: access.resource, scopes });
      }); } catch (error) { await grant.destroy(); throw error; }
      const location = await service.provider.interactionResult(request.raw, reply.raw, { login: { accountId: actor.id, remember: false, ts: authenticationTime(request) }, consent: { grantId: id } }, { mergeWithLastSubmission: false });
      return reply.redirect(location, 303);
    });
  });
  const callback = service.provider.callback();
  // onRequest precedes Fastify JSON/form parsers: the protocol library alone owns these raw bodies.
  app.all('/oidc/*', { bodyLimit: 65536, onRequest: async (request, reply) => {
    const origin = request.headers.origin;
    const endpoint = request.url.split('?')[0];
    // These raw protocol endpoints parse/authenticate their own client before clientBasedCORS runs.
    // Do not consume the body or approve an extension globally at the Fastify boundary.
    const clientCorsEndpoint = request.method === 'POST' && ['/oidc/token', '/oidc/token/revocation', '/oidc/token/introspection'].includes(endpoint!);
    if (origin && !clientCorsEndpoint && !ctx.config.allowedOrigins.includes(origin) && origin !== new URL(ctx.config.publicUrl).origin) throw new ApiError(403, 'ORIGIN_DENIED', '不允许的请求来源');
    reply.hijack(); reply.raw.setHeader('cache-control', 'no-store');
    const publicOrigin = new URL(ctx.config.publicUrl);
    request.raw.headers.host = publicOrigin.host;
    request.raw.headers['x-forwarded-proto'] = publicOrigin.protocol.slice(0, -1);
    (request.raw as typeof request.raw & { baseUrl: string }).baseUrl = '/oidc';
    delete request.raw.headers['x-forwarded-host']; delete request.raw.headers.forwarded;
    const original = request.raw.url!;
    request.raw.url = original.replace(new RegExp('^/oidc(?=/|$)'), '') || '/';
    try { await callback(request.raw, reply.raw); } finally { request.raw.url = original; }
  } }, async () => undefined);
  app.get('/.well-known/oauth-authorization-server/oidc', async (_request, reply) => reply.redirect('/oidc/.well-known/oauth-authorization-server'));
  app.get('/api/v1/me/grants', async (request, reply) => {
    const actor=await ctx.authenticate(request);reply.header('cache-control','no-store');
    const query=request.query as Record<string,unknown>;
    if(Object.keys(query).some(key=>!['limit','cursor','state'].includes(key)) || (query.limit!==undefined&&!/^[0-9]{1,2}$/.test(String(query.limit))) || (query.cursor!==undefined&&typeof query.cursor!=='string') || (query.state!==undefined&&!['active','all'].includes(String(query.state)))) throw new ApiError(422,'INVALID_QUERY','查询参数无效');
    const limit=query.limit===undefined?20:Number(query.limit),state=String(query.state??'active');
    if(limit<1||limit>50) throw new ApiError(422,'INVALID_QUERY','每页最多50项');
    const binding:GrantCursorBinding={subject:actor.id,tenant:actor.kind==='bearer'?actor.tenant_id:null,client:actor.kind==='bearer'?(actor as BearerActor).client_id:null,state};
    const offset=query.cursor===undefined?0:readGrantCursor(ctx.config.sessionKey,binding,String(query.cursor));
    const source=await ctx.tx(actor,db=>db.query(
      "SELECT id,client_id,tenant_id,resource,scopes,revoked_at,created_at FROM grant_bindings WHERE subject_id=$1 AND ($2::text IS NULL OR client_id=$2) AND ($4::uuid IS NULL OR tenant_id=$4) AND ($5='all' OR (revoked_at IS NULL AND created_at>now()-interval '8 hours' AND credential_version=(SELECT credential_version FROM accounts WHERE id=$1) AND EXISTS(SELECT 1 FROM ekg_my_memberships($1) m JOIN tenants t ON t.id=m.tenant_id WHERE m.tenant_id=grant_bindings.tenant_id AND m.state='active' AND t.state='active'))) ORDER BY created_at DESC,id LIMIT $3 OFFSET $6",
      [actor.id,binding.client,limit+1,binding.tenant,state,offset]));
    const items=source.rows.slice(0,limit).map(grantMetadata),next=source.rows.length>limit?offset+limit:null;
    return {request_id:request.id,data:{items,next_cursor:next!==null&&next<=100000?createGrantCursor(ctx.config.sessionKey,binding,next):null}};
  });
  app.get('/api/v1/me/grants/:id',async (request,reply)=>{
    const actor=await ctx.authenticate(request),id=(request.params as {id:string}).id;
    if(!/^[A-Za-z0-9_-]{1,200}$/.test(id))throw new ApiError(404,'NOT_FOUND','授权不存在或不可访问');
    const rows=await ctx.pool.query('SELECT id,client_id,tenant_id,resource,scopes,revoked_at,created_at FROM grant_bindings WHERE id=$1 AND subject_id=$2 AND ($3::text IS NULL OR client_id=$3) AND ($4::uuid IS NULL OR tenant_id=$4)',[id,actor.id,actor.kind==='bearer'?(actor as BearerActor).client_id:null,actor.kind==='bearer'?actor.tenant_id:null]);
    if(!rows.rowCount)throw new ApiError(404,'NOT_FOUND','授权不存在或不可访问');
    return reply.header('cache-control','no-store').send({request_id:request.id,data:grantMetadata(rows.rows[0])});
  });
  app.post('/api/v1/me/grants/:id/revoke', async (request, reply) => {
    let actor: Actor;
    if (request.headers.authorization) {
      if (request.headers.cookie) throw new ApiError(400, 'AMBIGUOUS_IDENTITY', '请只使用一种认证方式');
      const match = /^Bearer ([A-Za-z0-9._~-]+)$/i.exec(request.headers.authorization);
      if (!match) throw new ApiError(401, 'INVALID_TOKEN', '访问令牌无效');
      // Self-revocation requires authentication, not an unrelated business write scope.
      actor = await service.verifyAccessToken(match[1]!, service.resources.api);
    } else actor = await ctx.authenticate(request);
    const id = (request.params as { id: string }).id;
    if (!/^[A-Za-z0-9_-]{1,200}$/.test(id)) throw new ApiError(404, 'NOT_FOUND', '授权不存在或不可访问');
    await ctx.tx(actor, async db => {
      const { rows } = await db.query('SELECT * FROM grant_bindings WHERE id=$1 AND subject_id=$2 FOR UPDATE', [id, actor.id]);
      const binding = rows[0];
      if (!binding || (actor.kind === 'bearer' && (binding.client_id !== (actor as BearerActor).client_id || binding.tenant_id !== actor.tenant_id))) throw new ApiError(404, 'NOT_FOUND', '授权不存在或不可访问');
      await db.query('UPDATE grant_bindings SET revoked_at=COALESCE(revoked_at,now()) WHERE id=$1', [id]);
      await db.query('DELETE FROM oidc_artifacts WHERE grant_id=$1 OR (model=$2 AND id=$1)', [id, 'Grant']);
      // Audit in the revoked grant tenant, not the Web session's currently selected enterprise.
      await db.query("SELECT set_config('ekg.tenant_id',$1,true)", [binding.tenant_id]);
      await ctx.audit(db, { ...actor, tenant_id: binding.tenant_id }, 'identity.grant.revoked', id, { client_id: binding.client_id, resource: binding.resource });
    });
    return reply.header('cache-control', 'no-store').code(204).send();
  });

  return service;
}
