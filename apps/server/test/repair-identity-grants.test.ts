import test from 'node:test';
import assert from 'node:assert/strict';
import * as identity from '../src/identity.js';

test('grant pagination: opaque cursor is bound to identity, tenant, client and filters', () => {
  const module=identity as Record<string,any>;
  assert.equal(typeof module.createGrantCursor,'function');
  const binding={subject:'person',tenant:'tenant',client:'client',state:'active'};
  const token=module.createGrantCursor('test-secret',binding,40);
  assert.equal(module.readGrantCursor('test-secret',binding,token),40);
  for(const key of ['subject','tenant','client','state']) assert.throws(()=>module.readGrantCursor('test-secret',{...binding,[key]:'changed'},token));
  assert.throws(()=>module.readGrantCursor('test-secret',binding,token+'x'));
});

const skip=!process.env.TEST_DATABASE_URL||!process.env.TEST_ADMIN_DATABASE_URL;
test('native PG grants: complete pagination, active state, Web all-tenants, bearer tenant/client boundary and revoke reconciliation', {skip},async()=>{
  const [{identityFixture},{readFile},{join},{randomUUID},{importJWK,SignJWT}]=await Promise.all([import('./repair-identity-fixture.test.js'),import('node:fs/promises'),import('node:path'),import('node:crypto'),import('jose')]);
  const f=await identityFixture();
  try{
    const service=await identity.registerIdentity(f.ctx);const session=await f.session(),headers={cookie:session.cookie,'x-csrf-token':session.csrf};
    const clients=['repair-client-'+randomUUID(),'repair-client-'+randomUUID()],ids:string[]=[];
    for(let i=0;i<73;i++){
      const id='repair-grant-'+randomUUID();ids.push(id);
      await f.admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes)VALUES($1,$2,$3,$4,$5,$6)',[id,f.subject,clients[i%2],i%3===0?f.otherTenant:f.tenant,service.resources.api,['files:read']]);
    }
    const revoked='revoked-'+randomUUID(),expired='expired-'+randomUUID();
    await f.admin.query("INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes,revoked_at)VALUES($1,$2,$3,$4,$5,$6,now())",[revoked,f.subject,clients[0],f.tenant,service.resources.api,['files:read']]);
    await f.admin.query("INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes,created_at)VALUES($1,$2,$3,$4,$5,$6,now()-interval '9 hours')",[expired,f.subject,clients[0],f.tenant,service.resources.api,['files:read']]);
    const seen:string[]=[];let cursor:string|null=null;
    do{const res:{statusCode:number;body:string;json:()=>any}=await f.app.inject({method:'GET',url:'/api/v1/me/grants?limit=17'+(cursor?'&cursor='+encodeURIComponent(cursor):''),headers});assert.equal(res.statusCode,200,res.body);const page=res.json().data;assert.ok(page.items.length<=17);seen.push(...page.items.map((x:{id:string})=>x.id));cursor=page.next_cursor;}while(cursor);
    assert.equal(seen.length,73);assert.equal(new Set(seen).size,73);assert.equal(seen.includes(revoked),false);assert.equal(seen.includes(expired),false);
    const all=await f.app.inject({method:'GET',url:'/api/v1/me/grants?state=all&limit=50',headers});assert.equal(all.statusCode,200);assert.ok(all.json().data.next_cursor);
    const invalid=await f.app.inject({method:'GET',url:'/api/v1/me/grants?cursor='+encodeURIComponent(all.json().data.next_cursor),headers});assert.equal(invalid.statusCode,422);
    const boundId=ids[2]!,otherClient=ids[1]!,otherTenant=ids[0]!;
    const jwk=JSON.parse(await readFile(join(f.dir,'keys','oidc-jwks.json'),'utf8')).keys[0],key=await importJWK(jwk,'ES256');const now=Math.floor(Date.now()/1000);
    const token=await new SignJWT({sub:f.subject,client_id:clients[0],tenant_id:f.tenant,grant_id:boundId,scope:'files:read',jti:randomUUID()}).setProtectedHeader({alg:'ES256',typ:'at+jwt',kid:jwk.kid}).setIssuer(service.issuer).setAudience(service.resources.api).setIssuedAt(now).setExpirationTime(now+300).sign(key);
    const bearer={authorization:'Bearer '+token};const only=await f.app.inject({method:'GET',url:'/api/v1/me/grants?limit=50',headers:bearer});assert.equal(only.statusCode,200,only.body);assert.ok(only.json().data.items.length);assert.ok(only.json().data.items.every((x:{tenant_id:string;client_id:string})=>x.tenant_id===f.tenant&&x.client_id===clients[0]));
    for(const id of [otherClient,otherTenant]){assert.equal((await f.app.inject({method:'GET',url:'/api/v1/me/grants/'+id,headers:bearer})).statusCode,404);assert.equal((await f.app.inject({method:'POST',url:'/api/v1/me/grants/'+id+'/revoke',headers:bearer})).statusCode,404);}
    // Membership revocation must not trap a Web user into keeping old grant credentials.
    await f.admin.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2",[f.tenant,f.subject]);
    const active=await f.app.inject({method:'GET',url:'/api/v1/me/grants?limit=50',headers});assert.equal(active.statusCode,200);assert.ok(active.json().data.items.every((x:{tenant_id:string})=>x.tenant_id===f.otherTenant));
    const path='/api/v1/me/grants/'+boundId;assert.equal((await f.app.inject({method:'POST',url:path+'/revoke',headers})).statusCode,204);assert.equal((await f.app.inject({method:'POST',url:path+'/revoke',headers})).statusCode,204);
    const reconciled=await f.app.inject({method:'GET',url:path,headers});assert.equal(reconciled.statusCode,200);assert.equal(reconciled.json().data.state,'revoked');assert.ok(reconciled.json().data.revoked_at);
  }finally{await f.close();}
});
