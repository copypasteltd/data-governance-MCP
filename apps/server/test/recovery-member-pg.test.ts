import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {identityFixture} from './repair-identity-fixture.test.js';
import {registerAdmin} from '../src/admin.js';
import {registerOperationRecovery,metadataOperationSupported,operationDigest} from '../src/operation-recovery.js';
import {api,mutate,recoverableMutation} from '../../web/src/api.js';
const skip=!process.env.TEST_DATABASE_URL||!process.env.TEST_ADMIN_DATABASE_URL;
async function fixture(){
 const f=await identityFixture();await registerOperationRecovery(f.ctx);await registerAdmin(f.ctx);
 const account=randomUUID(),member=randomUUID(),targetSession=randomUUID(),s=await f.session(f.tenant,false);
 f.seededAccounts.push(account);
 await f.admin.query('INSERT INTO accounts(id,email,name,password_hash)SELECT $1,$2,$3,password_hash FROM accounts WHERE id=$4',[account,'member-'+account+'@example.invalid','private membership target',f.subject]);
 await f.admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[member,f.tenant,account,['employee']]);
 await f.admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,credential_version)SELECT $1,$2,id,$4,$5,now()+interval '1 hour',credential_version FROM accounts WHERE id=$3",[targetSession,operationDigest(targetSession),account,f.tenant,randomUUID()]);
 const headers={cookie:s.cookie,'x-csrf-token':s.csrf};
 const call=(method:string,url:string,payload:any,key=randomUUID())=>f.app.inject({method:method as any,url,payload,headers:{...headers,'idempotency-key':key}});
 const data=(r:any)=>{assert.equal(r.statusCode,200,r.body);return r.json().data;};
 const state=async()=>({epoch:(await f.admin.query('SELECT authz_epoch FROM tenants WHERE id=$1',[f.tenant])).rows[0].authz_epoch,audits:(await f.admin.query("SELECT count(*)::int n FROM audit_events WHERE tenant_id=$1 AND action='member.changed'",[f.tenant])).rows[0].n});
 const close=async()=>{await f.admin.query('DELETE FROM operation_recovery WHERE tenant_id=$1',[f.tenant]);await f.admin.query('DELETE FROM idempotency_keys WHERE tenant_id=$1',[f.tenant]);await f.close();};
 return{...f,account,member,targetSession,s,headers,call,data,state,close};
}
test('G05 member PG RED1 original PATCH key changes epoch, sessions and audit exactly once',{skip},async()=>{
 const f=await fixture();try{
  const key=randomUUID(),url='/api/v1/members/'+f.member,body={roles:['auditor'],state:'disabled'},before=await f.state();
  const first=f.data(await f.call('PATCH',url,body,key)),after=await f.state();
  assert.equal(first.id,f.member);assert.deepEqual(first.roles,body.roles);assert.equal(first.state,'disabled');assert.equal(after.epoch,before.epoch+1);assert.equal(after.audits,before.audits+1);
  const revoked=(await f.admin.query('SELECT revoked_at FROM sessions WHERE id=$1',[f.targetSession])).rows[0].revoked_at;assert.ok(revoked);
  const again=f.data(await f.call('PATCH',url,body,key));assert.equal(again.id,first.id);assert.deepEqual(await f.state(),after,'same original key must not repeat epoch/audit side effects');assert.equal(String((await f.admin.query('SELECT revoked_at FROM sessions WHERE id=$1',[f.targetSession])).rows[0].revoked_at),String(revoked));
  assert.equal((await f.call('PATCH',url,{...body,state:'active'},key)).statusCode,409);
  const rows=(await f.admin.query('SELECT * FROM operation_recovery WHERE tenant_id=$1 AND request_key=$2',[f.tenant,key])).rows;assert.equal(rows.length,1);assert.equal(rows[0].result_ref,f.member);assert.equal(rows[0].phase,'confirmed');assert.deepEqual(rows[0].scope_refs,[{kind:'membership',id:f.member,action:'manage'}]);assert.equal(JSON.stringify(rows).includes('private membership'),false);assert.equal(JSON.stringify(rows).includes('auditor'),false);
  const cached=(await f.admin.query('SELECT result FROM idempotency_keys WHERE tenant_id=$1 AND key=$2',[f.tenant,key])).rows;assert.equal(cached.length,1);assert.equal(cached[0].result.id,f.member);
 }finally{await f.close();}
});
test('G05 member PG RED2 prepared disabled target inspection never replays, changed target and revoked authority deny',{skip},async()=>{
 const f=await fixture();try{
  const key=randomUUID(),operation='admin.member.patch:'+f.member,url='/api/v1/members/'+f.member,body={state:'disabled'};
  const prepared=f.data(await f.call('POST','/api/v1/operations/prepare',{operation,request_key:key,payload_digest:operationDigest(body),scope:{}}));
  f.data(await f.call('PATCH',url,body,key));const state=await f.state();
  const detail=f.data(await f.call('GET','/api/v1/operations/'+prepared.id,undefined));assert.equal(detail.responsibility_allowed,true);assert.equal(JSON.stringify(detail).includes('private membership'),false);
  const reconciliation=f.data(await f.call('POST','/api/v1/operations/'+prepared.id+'/reconcile',{confirm_operation_id:prepared.id,observed_context_digest:detail.current_context_digest}));assert.equal(reconciliation.result_ref,f.member);assert.equal(reconciliation.mutation_replayed,false);assert.deepEqual(await f.state(),state);
  const other=await f.session(f.otherTenant,false);assert.equal((await f.app.inject({url:'/api/v1/operations/'+prepared.id,headers:{cookie:other.cookie}})).statusCode,404);assert.equal((await f.app.inject({method:'PATCH',url,headers:{cookie:other.cookie,'x-csrf-token':other.csrf,'idempotency-key':key},payload:body})).statusCode,404);
  await f.admin.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND id=$2',[f.tenant,f.member,['auditor']]);const stale=await f.call('PATCH',url,body,key);assert.equal(stale.statusCode,403,stale.body);assert.equal(stale.json().error.code,'OPERATION_TARGET_CHANGED');assert.equal(stale.body.includes('auditor'),false);assert.deepEqual(await f.state(),state);
  await f.admin.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND id=$2',[f.tenant,f.member,['employee']]);
  const replacement=randomUUID();f.seededAccounts.push(replacement);await f.admin.query('INSERT INTO accounts(id,email,name,password_hash)SELECT $1,$2,$3,password_hash FROM accounts WHERE id=$4',[replacement,'replacement-'+replacement+'@example.invalid','private replacement target',f.subject]);
  await f.admin.query('UPDATE memberships SET account_id=$3 WHERE tenant_id=$1 AND id=$2',[f.tenant,f.member,replacement]);assert.equal((await f.call('PATCH',url,body,key)).json().error.code,'OPERATION_TARGET_CHANGED');await f.admin.query('UPDATE memberships SET account_id=$3 WHERE tenant_id=$1 AND id=$2',[f.tenant,f.member,f.account]);
  await f.admin.query('UPDATE accounts SET disabled=true WHERE id=$1',[f.account]);assert.equal((await f.call('PATCH',url,body,key)).json().error.code,'OPERATION_TARGET_CHANGED');await f.admin.query('UPDATE accounts SET disabled=false WHERE id=$1',[f.account]);
  await f.admin.query("UPDATE operation_recovery SET expires_at=now()-interval '1 second' WHERE id=$1",[prepared.id]);assert.equal((await f.call('PATCH',url,body,key)).statusCode,409);assert.deepEqual(await f.state(),state);
  await f.admin.query("UPDATE operation_recovery SET expires_at=now()+interval '1 day' WHERE id=$1",[prepared.id]);
  await f.admin.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND account_id=$2',[f.tenant,f.subject,['employee']]);const denied=await f.call('PATCH',url,body,key);assert.equal(denied.statusCode,403);const deniedDetail=f.data(await f.call('GET','/api/v1/operations/'+prepared.id,undefined));assert.equal(deniedDetail.responsibility_allowed,false);assert.equal((await f.call('POST','/api/v1/operations/'+prepared.id+'/reconcile',{confirm_operation_id:prepared.id,observed_context_digest:deniedDetail.current_context_digest})).statusCode,403);assert.deepEqual(await f.state(),state);
 }finally{await f.close();}
});
test('member PG transaction audit failure rolls back epoch, revocation, result and metadata; current guards remain',{skip},async()=>{
 const f=await fixture();try{
  const url='/api/v1/members/'+f.member,key=randomUUID(),before=await f.state(),audit=f.ctx.audit;
  f.ctx.audit=async()=>{throw new Error('injected audit refusal');};
  const failure=await f.call('PATCH',url,{state:'disabled'},key);assert.equal(failure.statusCode,500);f.ctx.audit=audit;
  assert.deepEqual(await f.state(),before);assert.equal((await f.admin.query('SELECT state FROM memberships WHERE tenant_id=$1 AND id=$2',[f.tenant,f.member])).rows[0].state,'active');assert.equal((await f.admin.query('SELECT revoked_at FROM sessions WHERE id=$1',[f.targetSession])).rows[0].revoked_at,null);
  for(const table of ['operation_recovery','idempotency_keys'])assert.equal((await f.admin.query('SELECT count(*)::int n FROM '+table+' WHERE tenant_id=$1',[f.tenant])).rows[0].n,0);
  const own=(await f.admin.query('SELECT id FROM memberships WHERE tenant_id=$1 AND account_id=$2',[f.tenant,f.subject])).rows[0].id;
  for(const body of [{state:'disabled'},{roles:['employee']}]){const response=await f.call('PATCH','/api/v1/members/'+own,body);assert.equal(response.statusCode,409);assert.equal(response.json().error.code,'SELF_LOCKOUT');}
  const old=await f.session(f.tenant,true),reauth=await f.app.inject({method:'PATCH',url,headers:{cookie:old.cookie,'x-csrf-token':old.csrf,'idempotency-key':randomUUID()},payload:{state:'disabled'}});assert.equal(reauth.statusCode,428);assert.equal(reauth.json().error.code,'REAUTH_REQUIRED');assert.deepEqual(await f.state(),before);
  const success=f.data(await f.call('PATCH',url,{roles:['maintainer']},key));assert.equal(success.id,f.member);assert.deepEqual(success.roles,['maintainer']);
 }finally{await f.close();}
});
test('member finite Web mapping is body-free and prepare failure prevents PATCH',async()=>{
 const id=randomUUID(),path='/api/v1/members/'+id,body={roles:['auditor'],state:'disabled'};
 assert.deepEqual(recoverableMutation(path,body,'PATCH'),{operation:'admin.member.patch:'+id,scope:{}});assert.equal(metadataOperationSupported('admin.member.patch:'+id),true);
 for(const bad of [path+'/extra','/api/v1/members/'+ '-'.repeat(36),'/api/v1/members/'+id+'?x=1'])assert.equal(recoverableMutation(bad,body,'PATCH'),null);
 for(const role of ['tenant_admin','operator','space_manager','maintainer','employee','publisher','auditor'])assert.deepEqual(recoverableMutation(path,{roles:[role]},'PATCH')?.scope,{});
 for(const bad of [{password:'never persist'},{email:'private@example.invalid'},{roles:[]},{state:'closed'},{state:{toString:()=> 'active'}},{roles:['unknown']},{roles:['platform_admin']},[],null])assert.equal(recoverableMutation(path,bad,'PATCH'),null);
 for(const operation of ['admin.member.patch:'+id+':extra','admin.member.create:'+id,'admin.member.patch:'+ '-'.repeat(36)])assert.equal(metadataOperationSupported(operation),false);
 const original=globalThis.fetch,calls:{url:string;body:any}[]=[];api.setCsrf('test-csrf');globalThis.fetch=(async(input:any,init:any)=>{calls.push({url:String(input),body:JSON.parse(init.body)});return new Response(JSON.stringify({request_id:'test',error:{code:'FORBIDDEN',message:'denied'}}),{status:403});})as typeof fetch;
 try{await assert.rejects(mutate(path,body,{method:'PATCH',idempotencyKey:randomUUID()}));assert.equal(calls.length,1);assert.equal(calls[0]!.url,'/api/v1/operations/prepare');assert.equal('roles' in calls[0]!.body,false);assert.equal('state' in calls[0]!.body,false);assert.deepEqual(calls[0]!.body.scope,{});}finally{globalThis.fetch=original;api.reset();}
});
