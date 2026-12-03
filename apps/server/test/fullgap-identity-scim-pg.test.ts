import test from 'node:test';import assert from 'node:assert/strict';import {randomUUID,randomBytes} from 'node:crypto';
import {identityFixture} from './repair-identity-fixture.test.js';import {registerEnterpriseIdentity} from '../src/enterprise-identity.js';import {sha256,secretToken} from '../src/security.js';
test('PG real SCIM integration token tenant binding, ETag and soft deactivation',async()=>{
 const f=await identityFixture();f.ctx.config.storageKey=randomBytes(32);await registerEnterpriseIdentity(f.ctx,{scimEnabled:true});const token=secretToken(),integration=randomUUID(),external='scim-'+randomUUID();
 try{
  await f.admin.query('INSERT INTO scim_integrations(id,tenant_id,service_account_id,token_hash,enabled)VALUES($1,$2,$3,$4,true)',[integration,f.tenant,f.subject,sha256(token)]);
  const headers={authorization:'Bearer '+token};
  const created=await f.app.inject({method:'POST',url:'/scim/v2/Users',headers,payload:{schemas:['urn:ietf:params:scim:schemas:core:2.0:User'],externalId:external,userName:external+'@example.invalid',displayName:'SCIM subject',active:true}});assert.equal(created.statusCode,201);
  const user=created.json();assert.ok(user.id);assert.equal(user.active,true);assert.ok(created.headers.etag);
  const list=await f.app.inject({url:'/scim/v2/Users?filter='+encodeURIComponent('externalId eq "'+external+'"'),headers});assert.equal(list.statusCode,200);assert.equal(list.json().totalResults,1);
  const stale=await f.app.inject({method:'PATCH',url:'/scim/v2/Users/'+user.id,headers:{...headers,'if-match':'W/"999"'},payload:{schemas:['urn:ietf:params:scim:api:messages:2.0:PatchOp'],Operations:[{op:'replace',path:'active',value:false}]}});assert.equal(stale.statusCode,412);
  const disabled=await f.app.inject({method:'DELETE',url:'/scim/v2/Users/'+user.id,headers:{...headers,'if-match':String(created.headers.etag)}});assert.equal(disabled.statusCode,204);
  const account=(await f.admin.query('SELECT account_id FROM scim_resources WHERE id=$1',[user.id])).rows[0].account_id;f.seededAccounts.push(account);
  const member=(await f.admin.query('SELECT state FROM memberships WHERE tenant_id=$1 AND account_id=$2',[f.tenant,account])).rows[0];assert.equal(member.state,'disabled');assert.equal((await f.admin.query('SELECT disabled FROM accounts WHERE id=$1',[account])).rows[0].disabled,false,'other tenant credentials must not be globally disabled');
  assert.equal((await f.app.inject({url:'/scim/v2/Users',headers:{authorization:'Bearer '+secretToken()}})).statusCode,401);
  assert.equal((await f.pool.query('SELECT * FROM scim_resources WHERE id=$1',[user.id])).rowCount,0,'no tenant RLS context hides resource');
 }finally{await f.admin.query('DELETE FROM scim_resources WHERE integration_id=$1',[integration]);await f.admin.query('DELETE FROM scim_integrations WHERE id=$1',[integration]);await f.close();}
});
