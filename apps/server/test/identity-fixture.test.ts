import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import Fastify from 'fastify';
import { importJWK, SignJWT } from 'jose';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { createIdentity, registerIdentity } from '../src/identity.js';
import type { Actor } from '@ekg/contracts';

export const SUBJECT = '11111111-1111-4111-8111-111111111111';
export const TENANT_A = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
export const TENANT_B = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
export const FILE = '22222222-2222-4222-8222-222222222222';
export const VERSION = '33333333-3333-4333-8333-333333333333';
export const REDIRECT = 'http://127.0.0.1:19874/callback';
/** SQL-contract fake; protocols, JOSE, Fastify and HTTP are real libraries. No PG/bucket/credential use. */
export class FakeIdentityDb {
  artifacts = new Map<string, any>(); bindings = new Map<string, any>(); events: any[] = [];
  account = { id: SUBJECT, email: 'synthetic@example.invalid', name: 'Synthetic', disabled: false, platform_admin: false };
  tenants = new Map([[TENANT_A, { state: 'active', authz_epoch: 1 }], [TENANT_B, { state: 'active', authz_epoch: 1 }]]);
  members = new Map([[TENANT_A, { tenant_id: TENANT_A, tenant_name: '甲 <script>', tenant_slug: 'a', roles: ['employee'], state: 'active' }], [TENANT_B, { tenant_id: TENANT_B, tenant_name: '乙', tenant_slug: 'b', roles: ['employee'], state: 'active' }]]);
  clients = new Map([['test-client', { client_id: 'test-client', redirect_uris: [REDIRECT], response_types: ['code'], grant_types: ['authorization_code', 'refresh_token'], token_endpoint_auth_method: 'none' }]]);
  fail = false;
  async connect() { return { query: this.query.bind(this), release() {} }; }
  async query(sql: string, params: any[] = []): Promise<any> {
    if (this.fail) throw new Error('synthetic database unavailable');
    const result = (rows: any[] = []) => ({ rows, rowCount: rows.length });
    if (['BEGIN', 'COMMIT', 'ROLLBACK'].includes(sql) || sql.includes('set_config(')) return result();
    if (sql.startsWith('SELECT client_id,metadata')) return result([...this.clients].map(([client_id, metadata]) => ({ client_id, metadata })));
    if (sql.startsWith('SELECT metadata FROM oauth_clients')) return result(this.clients.has(params[0]) ? [{ metadata: this.clients.get(params[0]) }] : []);
    if (sql.startsWith('SELECT csrf_token FROM sessions')) return result([{ csrf_token: 'synthetic-csrf' }]);
    if (sql.includes('FROM accounts WHERE')) return result(params[0] === SUBJECT ? [{ ...this.account }] : []);
    if (sql.includes('FROM ekg_my_memberships')) return result(params[0] === SUBJECT ? [...this.members.values()].map(v => ({ ...v })) : []);
    if (sql.includes('FROM group_members')) return result();
    if (sql.includes('FROM tenants WHERE')) return result(this.tenants.has(params[0]) ? [{ ...this.tenants.get(params[0]) }] : []);
    if (sql.includes('FROM memberships WHERE')) return result(this.members.has(params[0]) && params[1] === SUBJECT ? [{ ...this.members.get(params[0]) }] : []);
    if (sql.startsWith('INSERT INTO grant_bindings')) { const [id, subject_id, client_id, tenant_id, resource, scopes] = params; this.bindings.set(id, { id, subject_id, client_id, tenant_id, resource, scopes, revoked_at: null, created_at: new Date() }); return result(); }
    if (sql.startsWith('SELECT id,client_id,tenant_id,resource,scopes,revoked_at,created_at FROM grant_bindings')) return result([...this.bindings.values()].filter(value => value.subject_id === params[0] && (!params[1] || value.client_id === params[1])).slice(0,params[2]));
    if (sql.startsWith('SELECT * FROM grant_bindings')) { const value=this.bindings.get(params[0]); return result(value && (!params[1] || value.subject_id===params[1]) ? [{...value}] : []); }
    if (sql.startsWith('UPDATE grant_bindings')) { const value = this.bindings.get(params[0]); if (value) value.revoked_at = new Date(); return result(value ? [value] : []); }
    if (sql.startsWith('INSERT INTO oidc_artifacts')) {
      const [model, id, raw, ttl, grant_id, user_code, uid] = params; const key = model + ':' + id;
      this.artifacts.set(key, { model, id, payload: JSON.parse(raw), expires_at: ttl === null ? null : Date.now()+ttl*1000, grant_id, user_code, uid, consumed_at: this.artifacts.get(key)?.consumed_at ?? null }); return result();
    }
    if (sql.startsWith('SELECT payload,consumed_at FROM oidc_artifacts')) {
      const field = sql.includes('user_code=$2') ? 'user_code' : sql.includes('uid=$2') ? 'uid' : 'id';
      const value = [...this.artifacts.values()].find(v => v.model === params[0] && v[field] === params[1] && (v.expires_at === null || v.expires_at > Date.now())); return result(value ? [structuredClone(value)] : []);
    }
    if (sql.startsWith('UPDATE oidc_artifacts SET consumed_at')) { const value = this.artifacts.get(params[0]+':'+params[1]); if (!value || value.consumed_at || value.expires_at <= Date.now()) return result(); value.consumed_at = new Date(); return result([{ grant_id: value.grant_id }]); }
    if (sql.startsWith('SELECT grant_id FROM oidc_artifacts')) { const value = this.artifacts.get(params[0]+':'+params[1]); return result(value ? [{ grant_id: value.grant_id }] : []); }
    if (sql.startsWith('DELETE FROM oidc_artifacts WHERE grant_id')) { for (const [key, value] of this.artifacts) if (value.grant_id === params[0] || (value.model === params[1] && value.id === params[0])) this.artifacts.delete(key); return result(); }
    if (sql.startsWith('DELETE FROM oidc_artifacts WHERE model')) { this.artifacts.delete(params[0]+':'+params[1]); return result(); }
    throw new Error('Unhandled SQL contract: ' + sql);
  }
}
export async function fixture(mount = true) {
  const db = new FakeIdentityDb(); const dir = await mkdtemp(join(tmpdir(), 'ekg-identity-'));
  const app = Fastify({ logger: false });
  app.setErrorHandler((error: any, request, reply) => { reply.code(error instanceof ApiError ? error.status : 500).send({ request_id: request.id, error: { code: error instanceof ApiError ? error.code : 'INTERNAL_ERROR', message: error instanceof ApiError ? error.message : 'Request failed' } }); });
  const actor: Actor = { ...db.account, tenant_id: null, roles: [], group_ids: [], session_id: randomUUID(), kind: 'web', scopes: [] };
  const ctx = { app, pool: db, config: { host: '127.0.0.1', port: 0, publicUrl: 'http://127.0.0.1', dataDir: dir, sessionKey: randomBytes(32).toString('base64url'), storageKey: randomBytes(32), production: false, allowedOrigins: ['https://trusted.example.invalid'], trustedProxy: [], databaseUrl: '', jobEnabled: false }, authenticate: async (request: any) => { if (!request.headers.cookie?.includes('synthetic_web=1')) throw new ApiError(401, 'LOGIN_REQUIRED', 'login required'); return { ...actor }; }, tx: async (_actor: any, fn: any) => fn({ query: db.query.bind(db) }), audit: async (_db: any, current: any, action: string, resource: any, detail: any) => { const id = randomUUID(); db.events.push({ id, actor: current, action, resource, detail }); return id; } } as unknown as Context;
  if (mount) { await app.listen({ host: '127.0.0.1', port: 0 }); await app.close(); } // Reserve no persistent listener; public URL is overridden before mount below.
  const address = await new Promise<number>((resolve, reject) => { import('node:net').then(({ createServer }) => { const probe=createServer(); probe.listen(0,'127.0.0.1',()=>{ const port=(probe.address() as any).port; probe.close(()=>resolve(port)); }); probe.on('error',reject); }); });
  ctx.config.publicUrl = 'http://127.0.0.1:' + address;
  // A fresh Fastify instance is required after a close.
  if (mount) { const fresh=Fastify({ logger:false }); fresh.setErrorHandler((error: any, request, reply)=>reply.code(error instanceof ApiError?error.status:500).send({ request_id:request.id,error:{code:error instanceof ApiError?error.code:'INTERNAL_ERROR',message:'Request failed'} })); ctx.app=fresh; await registerIdentity(ctx); await fresh.listen({host:'127.0.0.1',port:address}); }
  const identity = await createIdentity(ctx);
  async function sign(tenant = TENANT_A, resource = identity.resources.mcp, changes: Record<string, unknown> = {}) {
    const bindingId = randomUUID(); db.bindings.set(bindingId, { id: bindingId, subject_id: SUBJECT, client_id: 'test-client', tenant_id: tenant, resource, scopes: ['knowledge:search','knowledge:read','files:read','access:request','tasks:read'], revoked_at: null, created_at: new Date() });
    const { keys } = JSON.parse(await readFile(join(dir,'keys','oidc-jwks.json'),'utf8')); const jwk=keys[0]; const key=await importJWK(jwk,'ES256');
    const now=Math.floor(Date.now()/1000); const claims={ sub:SUBJECT,client_id:'test-client',tenant_id:tenant,grant_id:bindingId,scope:'knowledge:search knowledge:read files:read access:request tasks:read',iss:identity.issuer,aud:resource,iat:now,exp:now+300,jti:randomUUID(),...changes };
    const token=await new SignJWT(claims).setProtectedHeader({alg:'ES256',typ:'at+jwt',kid:jwk.kid}).sign(key); return { token,bindingId,claims };
  }
  return { ctx, db, identity, actor, dir, sign, close: async () => { await ctx.app.close(); await rm(dir,{recursive:true,force:true}); } };
}
export function pkce() { const verifier=randomBytes(32).toString('base64url'); return { verifier,challenge:createHash('sha256').update(verifier).digest('base64url') }; }
export class CookieJar {
  values=new Map<string,string>(); scoped=new Map<string,{name:string,value:string,path:string}>();
  collect(response:Response) { for(const cookie of response.headers.getSetCookie()) { const first=cookie.split(';')[0]!; const split=first.indexOf('='); const name=first.slice(0,split),value=first.slice(split+1),path=/; path=([^;]+)/i.exec(cookie)?.[1]??'/'; this.scoped.set(name+':'+path,{name,value,path}); } }
  header(url?:string) { const path=url?new URL(url).pathname:'/oidc/auth'; return [...this.values].map(([key,value])=>key+'='+value).concat([...this.scoped.values()].filter(cookie=>path.startsWith(cookie.path)).sort((a,b)=>b.path.length-a.path.length).map(cookie=>cookie.name+'='+cookie.value)).join('; '); }
}
