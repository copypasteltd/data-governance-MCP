import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {identityFixture} from './repair-identity-fixture.test.js';
const skip=!process.env.TEST_DATABASE_URL||!process.env.TEST_ADMIN_DATABASE_URL;
test('G03/G04 PG: invitation requires key, concurrent same key reuses durable responsibility; conflicts and tenant/current-role fail closed',{skip},async()=>{
 const f=await identityFixture();f.ctx.config.storageKey=randomBytes(32);const failures:unknown[]=[];f.app.addHook('onError',async(_request,_reply,error)=>{failures.push({code:(error as any).code,constraint:(error as any).constraint});});
 try {
  const {registerAccountLifecycle}=await import('../src/account-lifecycle.js');await registerAccountLifecycle(f.ctx);
  const s=await f.session(f.tenant,false),key=randomUUID(),headers={cookie:s.cookie,'x-csrf-token':s.csrf,'idempotency-key':key};
  const payload={email:'fullgap-'+randomUUID()+'@example.invalid',roles:['employee']};
  const noKey=await f.app.inject({method:'POST',url:'/api/v1/member-invitations',headers:{cookie:s.cookie,'x-csrf-token':s.csrf},payload});
  assert.equal(noKey.statusCode,422,'missing key must not create a token');
  const attempts=await Promise.all([1,2,3].map(()=>f.app.inject({method:'POST',url:'/api/v1/member-invitations',headers,payload})));
  for(const r of attempts)assert.equal(r.statusCode,201,r.body+JSON.stringify(failures));
  const id=attempts[0]!.json().data.id;for(const r of attempts)assert.equal(r.json().data.id,id);
  assert.equal((await f.admin.query('SELECT id FROM account_lifecycle_tokens WHERE tenant_id=$1',[f.tenant])).rowCount,1);
  const out=(await f.admin.query('SELECT state,envelope FROM lifecycle_mail_outbox WHERE id=$1',[id])).rows[0];assert.equal(out.state,'planned');assert.ok(out.envelope);assert.equal(JSON.stringify(out.envelope).includes(payload.email),false);
  for(const r of attempts){assert.equal(r.body.includes('token_hash'),false);assert.equal('token' in r.json().data,false);}
  const conflict=await f.app.inject({method:'POST',url:'/api/v1/member-invitations',headers,payload:{...payload,roles:['auditor']}});assert.equal(conflict.statusCode,409);
  const listed=await f.app.inject({url:'/api/v1/member-invitations',headers:{cookie:s.cookie}});assert.equal(listed.statusCode,200,listed.body);assert.equal(listed.json().data.items.length,1);
  const other=await f.session(f.otherTenant,false);assert.equal((await f.app.inject({url:'/api/v1/member-invitations/'+id,headers:{cookie:other.cookie}})).statusCode,404);
  await f.admin.query("UPDATE memberships SET roles=ARRAY['employee']::text[] WHERE tenant_id=$1 AND account_id=$2",[f.tenant,f.subject]);
  assert.equal((await f.app.inject({method:'POST',url:'/api/v1/member-invitations',headers,payload})).statusCode,403);
 } finally {await f.admin.query('DELETE FROM lifecycle_mail_outbox WHERE tenant_id=ANY($1::uuid[])',[[f.tenant,f.otherTenant]]).catch(()=>{});await f.admin.query('DELETE FROM operation_recovery WHERE tenant_id=ANY($1::uuid[])',[[f.tenant,f.otherTenant]]).catch(()=>{});await f.admin.query('DELETE FROM idempotency_keys WHERE tenant_id=ANY($1::uuid[])',[[f.tenant,f.otherTenant]]);await f.close();}
});
