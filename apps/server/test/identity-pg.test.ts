import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import pg from 'pg';
import { registerIdentity, PgOidcAdapter } from '../src/identity.js';
import { authentication } from '../src/auth.js';
import { transaction, audit } from '../src/db.js';
import { ApiError, type Context } from '../src/types.js';
import { CookieJar, pkce } from './identity-fixture.test.js';

// Run natively with: node scripts/with-test-env.mjs --test-db --import tsx --test apps/server/test/identity-pg.test.ts
// Test URLs are provided only by the ignored local test configuration; never printed, copied or embedded.
test('native PG: persistent OIDC adapter, real cookie-session CSRF, parallel tenant refresh and immediate self revocation', { skip: !process.env.TEST_DATABASE_URL || !process.env.TEST_ADMIN_DATABASE_URL }, async()=>{
  const admin=new pg.Pool({connectionString:process.env.TEST_ADMIN_DATABASE_URL,max:2});
  const pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,max:5});
  const subject=randomUUID(),a=randomUUID(),b=randomUUID(),sessionId=randomUUID(),clientId='identity-pg-'+randomUUID();
  const sessionToken=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url');
  const dir=await mkdtemp(join(tmpdir(),'ekg-identity-pg-'));
  const port=await new Promise<number>((resolve,reject)=>{const server=createServer();server.once('error',reject);server.listen(0,'127.0.0.1',()=>{const port=(server.address() as any).port;server.close(()=>resolve(port));});});
  const publicUrl='http://127.0.0.1:'+port,redirect='http://127.0.0.1:19875/callback';
  const app=Fastify({logger:false});await app.register(cookie);
  app.setErrorHandler((error,request,reply)=>reply.code(error instanceof ApiError?error.status:500).send({request_id:request.id,error:{code:error instanceof ApiError?error.code:'INTERNAL_ERROR'}}));
  const ctx={app,pool,config:{host:'127.0.0.1',port,publicUrl,dataDir:dir,sessionKey:randomBytes(32).toString('base64url'),storageKey:randomBytes(32),production:false,allowedOrigins:[publicUrl],trustedProxy:[],databaseUrl:'',jobEnabled:false},tx:transaction(pool),audit} as unknown as Context;
  ctx.authenticate=authentication(ctx);
  try{
    const role=(await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);
    await admin.query('INSERT INTO accounts(id,email,name,password_hash) VALUES($1,$2,$3,$4)',[subject,'identity-'+subject+'@example.invalid','Synthetic PG subject','not-a-password-login-fixture']);
    for(const [id,name] of [[a,'甲'],[b,'乙']]){await admin.query('INSERT INTO tenants(id,name,slug) VALUES($1,$2,$3)',[id,name,'identity-'+id]);await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles) VALUES($1,$2,$3,$4)',[randomUUID(),id,subject,['employee']]);}
    await admin.query("INSERT INTO sessions(id,token_hash,account_id,csrf_token,expires_at,platform) VALUES($1,$2,$3,$4,now()+interval '1 hour',false)",[sessionId,createHash('sha256').update(sessionToken).digest('hex'),subject,csrf]);
    await admin.query('INSERT INTO oauth_clients(client_id,metadata) VALUES($1,$2)',[clientId,JSON.stringify({client_id:clientId,redirect_uris:[redirect],grant_types:['authorization_code','refresh_token'],response_types:['code'],token_endpoint_auth_method:'none'})]);
    const identity=await registerIdentity(ctx);await app.listen({host:'127.0.0.1',port});
    const jar=new CookieJar();jar.values.set('ekg_session',sessionToken);
    const begin=async()=>{const proof=pkce();const url=new URL(identity.issuer+'/auth');for(const[key,value]of Object.entries({client_id:clientId,redirect_uri:redirect,response_type:'code',scope:'offline_access knowledge:search files:read',prompt:'consent',resource:identity.resources.api,state:randomUUID(),code_challenge:proof.challenge,code_challenge_method:'S256'}))url.searchParams.set(key,value);const response=await fetch(url,{headers:{cookie:jar.header(url.href)},redirect:'manual'});jar.collect(response);assert.equal(response.status,303);return{proof,location:new URL(response.headers.get('location')!,publicUrl).href};};
    const authorize=async(pending:Awaited<ReturnType<typeof begin>>,tenant:string)=>{
      const page=await fetch(pending.location,{headers:{cookie:jar.header(pending.location)},redirect:'manual'});jar.collect(page);assert.equal(page.status,200);const html=await page.text();
      const interactionCsrf=/name="csrf" value="([^"]+)"/.exec(html)![1]!,webCsrf=/name="web_csrf" value="([^"]+)"/.exec(html)![1]!;assert.equal(webCsrf,csrf);
      const posted=await fetch(pending.location,{method:'POST',headers:{cookie:jar.header(pending.location),origin:publicUrl},redirect:'manual',body:new URLSearchParams({csrf:interactionCsrf,web_csrf:webCsrf,tenant_id:tenant,scope:'knowledge:search',decision:'approve'})});jar.collect(posted);assert.equal(posted.status,303,await posted.text());
      const resumeUrl=new URL(posted.headers.get('location')!,publicUrl).href;const resume=await fetch(resumeUrl,{headers:{cookie:jar.header(resumeUrl)},redirect:'manual'});jar.collect(resume);const target=new URL(resume.headers.get('location')!,publicUrl);assert.ok(target.searchParams.get('code'),target.searchParams.get('error')??'authorization did not return code');
      const response=await fetch(identity.issuer+'/token',{method:'POST',body:new URLSearchParams({grant_type:'authorization_code',client_id:clientId,redirect_uri:redirect,code:target.searchParams.get('code')!,code_verifier:pending.proof.verifier,resource:identity.resources.api})});const tokens=await response.json()as any;assert.equal(response.status,200,tokens.error??'token error');return tokens;
    };
    const first=await begin(),second=await begin();const tokenA=await authorize(first,a),tokenB=await authorize(second,b);
    assert.equal((await identity.verifyAccessToken(tokenA.access_token,identity.resources.api)).tenant_id,a);assert.equal((await identity.verifyAccessToken(tokenB.access_token,identity.resources.api)).tenant_id,b);
    const refresh=async(token:string)=>{const response=await fetch(identity.issuer+'/token',{method:'POST',body:new URLSearchParams({grant_type:'refresh_token',client_id:clientId,refresh_token:token,resource:identity.resources.api})});return{status:response.status,body:await response.json()as any};};
    const [rotatedA,rotatedB]=await Promise.all([refresh(tokenA.refresh_token),refresh(tokenB.refresh_token)]);assert.equal(rotatedA.status,200,rotatedA.body.error);assert.equal(rotatedB.status,200,rotatedB.body.error);
    const actorA=await identity.verifyAccessToken(rotatedA.body.access_token,identity.resources.api),actorB=await identity.verifyAccessToken(rotatedB.body.access_token,identity.resources.api);assert.equal(actorA.tenant_id,a);assert.equal(actorB.tenant_id,b);
    // The Web session need not have selected a tenant; the explicit interaction grant owns it.
    const badForm=await begin();const formPage=await fetch(badForm.location,{headers:{cookie:jar.header(badForm.location)}});const html=await formPage.text();const interactionCsrf=/name="csrf" value="([^"]+)"/.exec(html)![1]!;
    const bad=await fetch(badForm.location,{method:'POST',redirect:'manual',headers:{cookie:jar.header(badForm.location),origin:publicUrl},body:new URLSearchParams({csrf:interactionCsrf,web_csrf:'wrong',tenant_id:a,scope:'knowledge:search',decision:'approve'})});assert.equal(bad.status,403);
    const listed=await fetch(publicUrl+'/api/v1/me/grants',{headers:{authorization:'Bearer '+rotatedB.body.access_token}});assert.equal(listed.status,200);const listedItems=(await listed.json()as any).data.items;assert.equal(listedItems.some((item:any)=>item.id===actorA.grant_id),false);assert.ok(listedItems.some((item:any)=>item.id===actorB.grant_id));const crossRevoke=await fetch(publicUrl+'/api/v1/me/grants/'+actorA.grant_id+'/revoke',{method:'POST',headers:{authorization:'Bearer '+rotatedB.body.access_token}});assert.equal(crossRevoke.status,404);
    const revoked=await fetch(publicUrl+'/api/v1/me/grants/'+actorA.grant_id+'/revoke',{method:'POST',headers:{authorization:'Bearer '+rotatedA.body.access_token}});assert.equal(revoked.status,204);await assert.rejects(()=>identity.verifyAccessToken(rotatedA.body.access_token,identity.resources.api));assert.equal((await refresh(rotatedA.body.refresh_token)).status,400);assert.equal((await identity.verifyAccessToken(rotatedB.body.access_token,identity.resources.api)).tenant_id,b);
    await admin.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2",[b,subject]);await assert.rejects(()=>identity.verifyAccessToken(rotatedB.body.access_token,identity.resources.api));await admin.query("UPDATE memberships SET state='active' WHERE tenant_id=$1 AND account_id=$2",[b,subject]);
    const id='cas-'+randomUUID(),adapter=new PgOidcAdapter(ctx,'RefreshToken');await adapter.upsert(id,{grantId:actorB.grant_id},60);const result=await Promise.allSettled([adapter.consume(id),adapter.consume(id)]);assert.equal(result.filter(value=>value.status==='fulfilled').length,1);await assert.rejects(()=>identity.verifyAccessToken(rotatedB.body.access_token,identity.resources.api));
    const events=await admin.query("SELECT action FROM audit_events WHERE actor_id=$1 AND action IN ('identity.grant.created','identity.grant.revoked')",[subject]);assert.equal(events.rows.filter(row=>row.action==='identity.grant.created').length,2);assert.equal(events.rows.filter(row=>row.action==='identity.grant.revoked').length,1);
  }finally{
    await app.close();await pool.end();
    await admin.query("DELETE FROM oidc_artifacts WHERE payload->>'accountId'=$1 OR payload->>'clientId'=$2",[subject,clientId]);
    await admin.query('DELETE FROM audit_events WHERE actor_id=$1',[subject]);await admin.query('DELETE FROM grant_bindings WHERE subject_id=$1',[subject]);await admin.query('DELETE FROM oauth_clients WHERE client_id=$1',[clientId]);await admin.query('DELETE FROM sessions WHERE account_id=$1',[subject]);await admin.query('DELETE FROM memberships WHERE account_id=$1',[subject]);await admin.query('DELETE FROM accounts WHERE id=$1',[subject]);await admin.query('DELETE FROM tenants WHERE id=ANY($1::uuid[])',[[a,b]]);await admin.end();await rm(dir,{recursive:true,force:true});
  }
});
