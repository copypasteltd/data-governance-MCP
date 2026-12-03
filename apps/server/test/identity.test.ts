import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { fixture, pkce, CookieJar, TENANT_A, TENANT_B, SUBJECT, REDIRECT, FakeIdentityDb } from './identity-fixture.test.js';
import { PgOidcAdapter, validateClientMetadata, registerIdentity } from '../src/identity.js';
import { ApiError } from '../src/types.js';

async function begin(f: Awaited<ReturnType<typeof fixture>>, jar: CookieJar, scope = 'openid offline_access knowledge:search files:read') {
  const proof=pkce(); const url=new URL(f.identity.issuer+'/auth');
  for(const [key,value] of Object.entries({client_id:'test-client',redirect_uri:REDIRECT,response_type:'code',prompt:'consent',scope,resource:f.identity.resources.mcp,code_challenge:proof.challenge,code_challenge_method:'S256',state:randomUUID(),nonce:randomUUID()})) url.searchParams.set(key,value);
  if (!scope.split(' ').includes('openid')) url.searchParams.delete('nonce');
  const response=await fetch(url,{redirect:'manual',headers:{cookie:jar.header()}}); jar.collect(response);
  assert.equal(response.status,303,await response.text()); const location=response.headers.get('location')!; assert.ok(location.includes('/oidc/interaction/'),location);
  return {proof,location:new URL(location,f.ctx.config.publicUrl).href};
}
async function approve(f: Awaited<ReturnType<typeof fixture>>, jar: CookieJar, pending: Awaited<ReturnType<typeof begin>>, tenant:string) {
  jar.values.set('synthetic_web','1');
  const page=await fetch(pending.location,{redirect:'manual',headers:{cookie:jar.header(pending.location)}}); jar.collect(page); const html=await page.text(); assert.equal(page.status,200,html);
  const csrf=/name="csrf" value="([^"]+)"/.exec(html)?.[1]; assert.ok(csrf);
  const body=new URLSearchParams({csrf,web_csrf:'synthetic-csrf',tenant_id:tenant,scope:'knowledge:search',decision:'approve'});
  const post=await fetch(pending.location,{method:'POST',redirect:'manual',headers:{cookie:jar.header(pending.location),origin:f.ctx.config.publicUrl},body}); jar.collect(post);assert.equal(post.status,303,await post.text());
  const resume=await fetch(new URL(post.headers.get('location')!,f.ctx.config.publicUrl),{redirect:'manual',headers:{cookie:jar.header(new URL(post.headers.get('location')!,f.ctx.config.publicUrl).href)}}); jar.collect(resume);
  const location=resume.headers.get('location');assert.ok(location,await resume.text());const callback=new URL(location,f.ctx.config.publicUrl);assert.equal(callback.origin,new URL(REDIRECT).origin,location);assert.ok(callback.searchParams.get('code'),location);
  const response=await fetch(f.identity.issuer+'/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:'test-client',redirect_uri:REDIRECT,code:callback.searchParams.get('code')!,code_verifier:pending.proof.verifier,resource:f.identity.resources.mcp})}); const tokens=await response.json() as any;assert.equal(response.status,200,JSON.stringify(tokens));return tokens;
}

test('real oidc-provider discovery and raw form token body; PKCE and no password grant',async()=>{
  const f=await fixture();try{
    const response=await fetch(f.identity.issuer+'/.well-known/openid-configuration');assert.equal(response.status,200);const discovery=await response.json() as any;
    assert.equal(discovery.issuer,f.identity.issuer);assert.equal(discovery.token_endpoint,f.identity.issuer+'/token');assert.deepEqual(discovery.response_types_supported,['code']);assert.deepEqual(discovery.code_challenge_methods_supported,['S256']);
    const denied=await fetch(f.identity.issuer+'/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'password',client_id:'test-client',username:'synthetic',password:'not-a-real-password'})});assert.equal(denied.status,400);assert.equal((await denied.json() as any).error,'unsupported_grant_type');
  }finally{await f.close();}
});
test('two same-user same-client tenant authorizations refresh independently; reuse revokes one grant',async()=>{
  const f=await fixture();try{
    const jar=new CookieJar();const first=await begin(f,jar);const second=await begin(f,jar);
    const a=await approve(f,jar,first,TENANT_A);const b=await approve(f,jar,second,TENANT_B);
    assert.equal((await f.identity.verifyAccessToken(a.access_token,f.identity.resources.mcp)).tenant_id,TENANT_A);assert.equal((await f.identity.verifyAccessToken(b.access_token,f.identity.resources.mcp)).tenant_id,TENANT_B);assert.ok(a.refresh_token);assert.ok(b.refresh_token);
    const refresh=async(token:string,resource=f.identity.resources.mcp)=>{const response=await fetch(f.identity.issuer+'/token',{method:'POST',body:new URLSearchParams({grant_type:'refresh_token',client_id:'test-client',refresh_token:token,resource})});return{status:response.status,body:await response.json() as any};};
    const [ra,rb]=await Promise.all([refresh(a.refresh_token),refresh(b.refresh_token)]);assert.equal(ra.status,200,JSON.stringify(ra.body));assert.equal(rb.status,200,JSON.stringify(rb.body));assert.notEqual(ra.body.refresh_token,a.refresh_token);assert.notEqual(rb.body.refresh_token,b.refresh_token);
    assert.equal((await f.identity.verifyAccessToken(ra.body.access_token,f.identity.resources.mcp)).tenant_id,TENANT_A);assert.equal((await f.identity.verifyAccessToken(rb.body.access_token,f.identity.resources.mcp)).tenant_id,TENANT_B);
    const switched=await refresh(rb.body.refresh_token,f.identity.resources.api);assert.equal(switched.status,400);
    const reused=await refresh(a.refresh_token);assert.equal(reused.status,400);await assert.rejects(()=>f.identity.verifyAccessToken(ra.body.access_token,f.identity.resources.mcp),e=>e instanceof ApiError&&e.status===401);
    assert.equal((await f.identity.verifyAccessToken(rb.body.access_token,f.identity.resources.mcp)).tenant_id,TENANT_B);
  }finally{await f.close();}
});
test('interaction uses current Web session, escaped membership, CSRF, and a strict local returnTo',async()=>{
  const f=await fixture();try{
    const jar=new CookieJar();const pending=await begin(f,jar);const login=await fetch(pending.location,{redirect:'manual',headers:{cookie:jar.header(pending.location)}});assert.equal(login.status,302);const location=login.headers.get('location')!;assert.ok(location.startsWith('/login?returnTo=%2Foidc%2Finteraction%2F'),location);
    jar.values.set('synthetic_web','1');const page=await fetch(pending.location,{headers:{cookie:jar.header(pending.location)}});const html=await page.text();assert.ok(html.includes('甲 &lt;script&gt;'));assert.ok(!html.includes('甲 <script>'));
    const invalid=await fetch(pending.location,{method:'POST',redirect:'manual',headers:{cookie:jar.header(pending.location),origin:f.ctx.config.publicUrl},body:new URLSearchParams({csrf:'invalid',tenant_id:TENANT_A,scope:'knowledge:search',decision:'approve'})});assert.equal(invalid.status,403);assert.equal(f.db.bindings.size,0);
    const csrf=/name="csrf" value="([^"]+)"/.exec(html)![1]!;const foreign=await fetch(pending.location,{method:'POST',redirect:'manual',headers:{cookie:jar.header(pending.location),origin:f.ctx.config.publicUrl},body:new URLSearchParams({csrf,web_csrf:'synthetic-csrf',tenant_id:randomUUID(),scope:'knowledge:search',decision:'approve'})});assert.equal(foreign.status,403);assert.equal(f.db.bindings.size,0);
  }finally{await f.close();}
});
test('access verification checks signature, issuer, audience, token type, scope and all current identity state',async()=>{
  const f=await fixture(false);try{
    const valid=await f.sign();const principal=await f.identity.verifyAccessToken(valid.token,f.identity.resources.mcp);assert.equal(principal.id,SUBJECT);assert.equal(principal.platform_admin,false);
    for(const claims of [{aud:f.identity.resources.api},{iss:'https://wrong.example.invalid/oidc'},{tenant_id:TENANT_B},{scope:'tenant_admin'},{exp:1},{client_id:'wrong-client'},{grant_id:'not-found'}]){const bad=await f.sign(TENANT_A,f.identity.resources.mcp,claims);await assert.rejects(()=>f.identity.verifyAccessToken(bad.token,f.identity.resources.mcp));}
    await assert.rejects(()=>f.identity.verifyAccessToken(valid.token.slice(0,-5)+'abcde',f.identity.resources.mcp));
    f.db.account.disabled=true;await assert.rejects(()=>f.identity.verifyAccessToken(valid.token,f.identity.resources.mcp));f.db.account.disabled=false;
    f.db.members.get(TENANT_A)!.state='disabled';await assert.rejects(()=>f.identity.verifyAccessToken(valid.token,f.identity.resources.mcp));f.db.members.get(TENANT_A)!.state='active';
    f.db.tenants.get(TENANT_A)!.state='disabled';await assert.rejects(()=>f.identity.verifyAccessToken(valid.token,f.identity.resources.mcp));f.db.tenants.get(TENANT_A)!.state='active';
    f.db.bindings.get(valid.bindingId).revoked_at=new Date();await assert.rejects(()=>f.identity.verifyAccessToken(valid.token,f.identity.resources.mcp));f.db.bindings.get(valid.bindingId).revoked_at=null;
    f.db.fail=true;await assert.rejects(()=>f.identity.verifyAccessToken(valid.token,f.identity.resources.mcp),e=>e instanceof ApiError&&e.status===503);f.db.fail=false;
  }finally{await f.close();}
});
test('PG adapter preserves consumed marker, expires, and atomically rejects concurrent consumption',async()=>{
  const db=new FakeIdentityDb();const ctx={pool:db} as any;const adapter=new PgOidcAdapter(ctx,'RefreshToken');const id=randomUUID(),grantId=randomUUID();db.bindings.set(grantId,{id:grantId,revoked_at:null});
  await adapter.upsert(id,{grantId,uid:'uid',userCode:'code'},60);assert.equal((await adapter.findByUid('uid'))!.grantId,grantId);assert.ok(await adapter.findByUserCode('code'));
  const consumes=await Promise.allSettled([adapter.consume(id),adapter.consume(id)]);assert.equal(consumes.filter(v=>v.status==='fulfilled').length,1);assert.ok(db.bindings.get(grantId).revoked_at);assert.equal(await adapter.find(id),undefined);
  await adapter.upsert(id,{grantId},-1);assert.equal(await adapter.find(id),undefined);
});
test('OAuth client metadata refuses wildcard/insecure redirects, implicit/password grants and fragments',()=>{
  for(const redirect of ['http://example.invalid/callback','https://example.invalid/callback#fragment','javascript:alert(1)'])assert.throws(()=>validateClientMetadata('x',{redirect_uris:[redirect]}));
  assert.throws(()=>validateClientMetadata('x',{redirect_uris:[REDIRECT],grant_types:['password']}));assert.throws(()=>validateClientMetadata('x',{redirect_uris:[REDIRECT],response_types:['token']}));
});
test('OAuth-only client obtains rotating bounded refresh without openid; revocation rejects API access token',async()=>{
  const f=await fixture();try{const jar=new CookieJar();const pending=await begin(f,jar,'offline_access knowledge:search');const tokens=await approve(f,jar,pending,TENANT_A);assert.ok(tokens.refresh_token);assert.equal(tokens.id_token,undefined);
    const response=await fetch(f.identity.issuer+'/token',{method:'POST',body:new URLSearchParams({grant_type:'refresh_token',client_id:'test-client',refresh_token:tokens.refresh_token,resource:f.identity.resources.mcp})});const refreshed=await response.json() as any;assert.equal(response.status,200,JSON.stringify(refreshed));assert.notEqual(refreshed.refresh_token,tokens.refresh_token);
    const revoked=await fetch(f.identity.issuer+'/token/revocation',{method:'POST',body:new URLSearchParams({client_id:'test-client',token:refreshed.refresh_token,token_type_hint:'refresh_token'})});assert.equal(revoked.status,200);await assert.rejects(()=>f.identity.verifyAccessToken(refreshed.access_token,f.identity.resources.mcp));
  }finally{await f.close();}
});
test('application grant self-revoke authenticates current subject and binds bearer client',async()=>{
  const f=await fixture();try{
    const signed=await f.sign(TENANT_A,f.identity.resources.api);const other=await f.sign(TENANT_B,f.identity.resources.api);
    f.db.bindings.get(other.bindingId).client_id='different-client';
    const list=await fetch(f.ctx.config.publicUrl+'/api/v1/me/grants',{headers:{authorization:'Bearer '+signed.token}});assert.equal(list.status,401); // fixture authenticator only permits synthetic Web, never silently bearer-falls-back.
    const foreign=await fetch(f.ctx.config.publicUrl+'/api/v1/me/grants/'+other.bindingId+'/revoke',{method:'POST',headers:{authorization:'Bearer '+signed.token}});assert.equal(foreign.status,404);assert.equal(f.db.bindings.get(other.bindingId).revoked_at,null);
    const response=await fetch(f.ctx.config.publicUrl+'/api/v1/me/grants/'+signed.bindingId+'/revoke',{method:'POST',headers:{authorization:'Bearer '+signed.token}});assert.equal(response.status,204);await assert.rejects(()=>f.identity.verifyAccessToken(signed.token,f.identity.resources.api));assert.ok(f.db.events.some(event=>event.action==='identity.grant.revoked'));
  }finally{await f.close();}
});
test('consent CSP allows only current registered callback origins through the HTTP authorization redirect chain',async()=>{
  const f=await fixture(false);try{
    const client='synthetic-extension-client',callback='https://ppnjfnpihmneeknmpgfcidpdkgonggek.chromiumapp.org/oauth2',alternative='https://approved-callback.example.invalid/oauth2';
    f.db.clients.set(client,{client_id:client,redirect_uris:[callback,alternative],response_types:['code'],grant_types:['authorization_code','refresh_token'],token_endpoint_auth_method:'none'});
    f.db.clients.set('unrelated-client',{client_id:'unrelated-client',redirect_uris:['https://unrelated.example.invalid/oauth2'],response_types:['code'],grant_types:['authorization_code'],token_endpoint_auth_method:'none'});
    await registerIdentity(f.ctx);await f.ctx.app.listen({host:'127.0.0.1',port:Number(new URL(f.ctx.config.publicUrl).port)});
    const jar=new CookieJar();jar.values.set('synthetic_web','1');const proof=pkce();const url=new URL(f.identity.issuer+'/auth');
    for(const[key,value]of Object.entries({client_id:client,redirect_uri:callback,response_type:'code',scope:'knowledge:search',resource:f.identity.resources.mcp,code_challenge:proof.challenge,code_challenge_method:'S256',state:randomUUID()}))url.searchParams.set(key,value);
    const authorization=await fetch(url,{redirect:'manual',headers:{cookie:jar.header(url.href)}});jar.collect(authorization);assert.equal(authorization.status,303);
    const interaction=new URL(authorization.headers.get('location')!,f.ctx.config.publicUrl).href;
    const page=await fetch(interaction,{redirect:'manual',headers:{cookie:jar.header(interaction)}});assert.equal(page.status,200);const html=await page.text();
    const csp=page.headers.get('content-security-policy')!;const formAction=csp.split(';').map(value=>value.trim()).find(value=>value.startsWith('form-action'));
    assert.equal(formAction,"form-action 'self' "+new URL(callback).origin+' '+new URL(alternative).origin);assert.ok(csp.includes("default-src 'none'"));assert.ok(csp.includes("frame-ancestors 'none'"));assert.ok(!csp.includes('*'));assert.ok(!csp.includes('unrelated.example.invalid'));
    assert.equal(page.headers.get('cache-control'),'no-store');assert.equal(page.headers.get('referrer-policy'),'no-referrer');
    const csrf=/name="csrf" value="([^"]+)"/.exec(html)![1]!;
    const response=await fetch(interaction,{method:'POST',redirect:'manual',headers:{cookie:jar.header(interaction),origin:f.ctx.config.publicUrl},body:new URLSearchParams({csrf,web_csrf:'synthetic-csrf',tenant_id:TENANT_A,scope:'knowledge:search',decision:'approve'})});jar.collect(response);assert.equal(response.status,303,await response.text());assert.equal(response.headers.get('content-security-policy'),csp);
    const resumeUrl=new URL(response.headers.get('location')!,f.ctx.config.publicUrl).href;const resume=await fetch(resumeUrl,{redirect:'manual',headers:{cookie:jar.header(resumeUrl)}});const finalRedirect=new URL(resume.headers.get('location')!);assert.equal(finalRedirect.origin,new URL(callback).origin);assert.equal(finalRedirect.pathname,'/oauth2');assert.ok(finalRedirect.searchParams.get('code'));
  }finally{await f.close();}
});
test('unregistered or tampered OAuth callback cannot add arbitrary origins to consent CSP',async()=>{
  const f=await fixture();try{
    const jar=new CookieJar();jar.values.set('synthetic_web','1');const proof=pkce(),evil='https://evil-callback.example.invalid/oauth2';
    const url=new URL(f.identity.issuer+'/auth');for(const[key,value]of Object.entries({client_id:'test-client',redirect_uri:evil,response_type:'code',scope:'knowledge:search',resource:f.identity.resources.mcp,code_challenge:proof.challenge,code_challenge_method:'S256',state:randomUUID()}))url.searchParams.set(key,value);
    const unauthorized=await fetch(url,{redirect:'manual',headers:{cookie:jar.header(url.href)}});assert.equal(unauthorized.status,400);assert.equal(unauthorized.headers.get('location'),null);
    const pending=await begin(f,jar);const queryAttempt=await fetch(pending.location+'?redirect_uri='+encodeURIComponent(evil),{redirect:'manual',headers:{cookie:jar.header(pending.location)}});const queryCsp=queryAttempt.headers.get('content-security-policy')!;assert.equal(queryAttempt.status,200);assert.ok(!queryCsp.includes(new URL(evil).origin));
    const html=await queryAttempt.text(),csrf=/name="csrf" value="([^"]+)"/.exec(html)![1]!;
    const postAttempt=await fetch(pending.location,{method:'POST',redirect:'manual',headers:{cookie:jar.header(pending.location),origin:f.ctx.config.publicUrl},body:new URLSearchParams({csrf,web_csrf:'synthetic-csrf',tenant_id:TENANT_A,scope:'knowledge:search',decision:'approve',redirect_uri:evil})});assert.equal(postAttempt.status,400);assert.ok(!postAttempt.headers.get('content-security-policy')!.includes(new URL(evil).origin));assert.equal(f.db.bindings.size,0);
    const uid=new URL(pending.location).pathname.split('/').at(-1)!;const interaction=f.db.artifacts.get('Interaction:'+uid);assert.ok(interaction);interaction.payload.params.redirect_uri=evil;
    const tampered=await fetch(pending.location,{redirect:'manual',headers:{cookie:jar.header(pending.location)}});assert.equal(tampered.status,400);assert.equal(tampered.headers.get('content-security-policy'),"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");assert.equal(f.db.bindings.size,0);
    for(const redirect of ['https://*.chromiumapp.org/oauth2','https://good.example.invalid/oauth2#fragment','https://good.example.invalid/oauth2; form-action *']){
      if(redirect.includes('*')||redirect.includes('#'))assert.throws(()=>validateClientMetadata('synthetic',{redirect_uris:[redirect]}));
    }
  }finally{await f.close();}
});
test('real token exchange CORS permits only extension ID bound to this client exact chromiumapp OAuth callback',async()=>{
  const f=await fixture(false);try{
    const extensionId='ppnjfnpihmneeknmpgfcidpdkgonggek',otherId='aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',origin='chrome-extension://'+extensionId,callback='https://'+extensionId+'.chromiumapp.org/oauth2';
    const client='cors-extension-client';f.db.clients.set(client,{client_id:client,redirect_uris:[callback],response_types:['code'],grant_types:['authorization_code','refresh_token'],token_endpoint_auth_method:'none'});
    const pathMismatch='cors-path-mismatch';f.db.clients.set(pathMismatch,{client_id:pathMismatch,redirect_uris:['https://'+extensionId+'.chromiumapp.org/other'],response_types:['code'],grant_types:['authorization_code'],token_endpoint_auth_method:'none'});
    const unrelated='cors-unrelated-client';f.db.clients.set(unrelated,{client_id:unrelated,redirect_uris:['https://'+otherId+'.chromiumapp.org/oauth2'],response_types:['code'],grant_types:['authorization_code'],token_endpoint_auth_method:'none'});
    await registerIdentity(f.ctx);await f.ctx.app.listen({host:'127.0.0.1',port:Number(new URL(f.ctx.config.publicUrl).port)});
    assert.ok(!f.ctx.config.allowedOrigins.includes(origin));
    const jar=new CookieJar();jar.values.set('synthetic_web','1');const proof=pkce(),url=new URL(f.identity.issuer+'/auth');
    for(const[key,value]of Object.entries({client_id:client,redirect_uri:callback,response_type:'code',scope:'offline_access knowledge:search',prompt:'consent',resource:f.identity.resources.mcp,code_challenge:proof.challenge,code_challenge_method:'S256',state:randomUUID()}))url.searchParams.set(key,value);
    const authorization=await fetch(url,{redirect:'manual',headers:{cookie:jar.header(url.href)}});jar.collect(authorization);assert.equal(authorization.status,303);
    const interaction=new URL(authorization.headers.get('location')!,f.ctx.config.publicUrl).href;const page=await fetch(interaction,{redirect:'manual',headers:{cookie:jar.header(interaction)}});const html=await page.text();assert.equal(page.status,200);
    const csrf=/name="csrf" value="([^"]+)"/.exec(html)![1]!;const approved=await fetch(interaction,{method:'POST',redirect:'manual',headers:{cookie:jar.header(interaction),origin:f.ctx.config.publicUrl},body:new URLSearchParams({csrf,web_csrf:'synthetic-csrf',decision:'approve',tenant_id:TENANT_A,scope:'knowledge:search'})});jar.collect(approved);assert.equal(approved.status,303);
    const resumeUrl=new URL(approved.headers.get('location')!,f.ctx.config.publicUrl).href;const resume=await fetch(resumeUrl,{redirect:'manual',headers:{cookie:jar.header(resumeUrl)}});const returned=new URL(resume.headers.get('location')!);assert.equal(returned.origin,new URL(callback).origin);assert.ok(returned.searchParams.get('code'));
    const response=await fetch(f.identity.issuer+'/token',{method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:client,grant_type:'authorization_code',redirect_uri:callback,code:returned.searchParams.get('code')!,code_verifier:proof.verifier,resource:f.identity.resources.mcp})});const tokens=await response.json() as any;assert.equal(response.status,200,tokens.error);assert.equal(response.headers.get('access-control-allow-origin'),origin);assert.notEqual(response.headers.get('access-control-allow-origin'),'*');assert.ok(tokens.access_token);assert.ok(tokens.refresh_token);
    const refreshed=await fetch(f.identity.issuer+'/token',{method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:client,grant_type:'refresh_token',refresh_token:tokens.refresh_token,resource:f.identity.resources.mcp})});const rotated=await refreshed.json() as any;assert.equal(refreshed.status,200,rotated.error);assert.equal(refreshed.headers.get('access-control-allow-origin'),origin);assert.notEqual(rotated.refresh_token,tokens.refresh_token);
    const blocked:[string,string][]=[[client,'chrome-extension://'+otherId],[unrelated,origin],[pathMismatch,origin],[client,origin+'/'],[client,'chrome-extension://*'],[client,'chrome-extension://'+extensionId+'.evil'],[client,'chrome-extension://'+'q'.repeat(32)]];
    for(const[clientId,badOrigin]of blocked){const denied=await fetch(f.identity.issuer+'/token',{method:'POST',headers:{origin:badOrigin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:clientId,grant_type:'refresh_token',refresh_token:rotated.refresh_token,resource:f.identity.resources.mcp})});assert.equal(denied.status,400,'must reject mismatched extension/client before grant execution');assert.equal(denied.headers.get('access-control-allow-origin'),null);const json=await denied.json() as any;assert.equal(json.error,'invalid_request');}
    const revoked=await fetch(f.identity.issuer+'/token/revocation',{method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({client_id:client,token:rotated.refresh_token,token_type_hint:'refresh_token'})});assert.equal(revoked.status,200);assert.equal(revoked.headers.get('access-control-allow-origin'),origin);await assert.rejects(()=>f.identity.verifyAccessToken(rotated.access_token,f.identity.resources.mcp));
    const authOrigin=await fetch(url,{redirect:'manual',headers:{origin}});assert.equal(authOrigin.status,403);
  }finally{await f.close();}
});
