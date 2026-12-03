import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID,randomBytes } from 'node:crypto';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { registerStorage } from '../src/storage/index.js';
import { StorageEngine } from '../src/storage/service.js';
import { normalizeTarget } from '../src/storage/config.js';
import { encryptCredentials } from '../src/storage/credentials.js';
import type { Row,StorageAdapter } from '../src/storage/model.js';

const creds={access_key_id:'FAKEACCESS',secret_access_key:'fake-secret-only-for-tests'};
function actor(role:Actor['roles'][number]='tenant_admin'):Actor{return {id:randomUUID(),tenant_id:randomUUID(),email:'test@example.invalid',name:'Test',platform_admin:false,roles:[role],group_ids:[],session_id:randomUUID(),kind:'web',scopes:[]};}
function fakeAdapter(c:Row,calls:string[]):StorageAdapter {return {target:c as any,async listPage(){calls.push('list');return {objects:[{key:'docs/a.txt',etag:'opaque',size_bytes:3}]};},async head(){calls.push('head');return {key:'docs/a.txt',etag:'opaque',size_bytes:3};},async openReadExact(){calls.push('get');throw new Error('unexpected Get');},async putNew(){calls.push('put');throw new Error('unexpected Put');},async deleteOwned(){calls.push('delete');throw new Error('unexpected Delete');},close(){}};}
function context(who:Actor,options:{conflict?:boolean;staleRole?:boolean;suspendedMember?:boolean;revokedCredential?:boolean}={}) {
  const app=Fastify({logger:false});app.setErrorHandler((e,_req,reply)=>{const error=e as ApiError;reply.code(error.status??500).send({code:error.code??'INTERNAL_ERROR',message:error.status?error.message:'Error'});});
  const key=randomBytes(32),target=normalizeTarget({provider:'s3',bucket:'test-bucket',region:'us-east-1',prefix:'docs/',mode:'source_readonly'}),connection={...target,id:randomUUID(),tenant_id:who.tenant_id,name:'Test',state:'draft',config_revision:1,credential_revision:1,capabilities:{}} as Row;
  connection.encrypted_credentials=encryptCredentials(key,who.tenant_id!,connection.id,1,creds);const queries:{sql:string;values:any[]}[]=[],audit:string[]=[],sdkCalls:string[]=[];let constructed=0;
  // Database identity is independent of the stale request actor; every lookup is owned and parameter-aware.
  const owner={account:who.id,tenant:who.tenant_id,session:who.session_id};
  const current={disabled:false,tenant_state:'active',member_state:options.suspendedMember?'suspended':'active',roles:options.staleRole?['employee']:[...who.roles],credential_version:options.revokedCredential?2:1,mfa_version:1,mfa_enabled:false,authz_epoch:1};
  const expires_at=new Date(Date.now()+60*60*1000).toISOString();
  const result=(rows:Row[])=>({rows,rowCount:rows.length});
  const owns=(values:any[],expected:any[])=>values.length===expected.length&&values.every((value,index)=>value===expected[index]);
  const db={async query(sql:string,values:any[]=[]){
    queries.push({sql,values});
    if(sql==='SELECT a.disabled,t.state tenant_state,m.state member_state,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$2 JOIN tenants t ON t.id=m.tenant_id WHERE a.id=$1')return result(owns(values,[owner.account,owner.tenant])?[{...current,roles:[...current.roles]}]:[]);
    if(sql==='SELECT 1 FROM sessions WHERE id=$1 AND account_id=$2 AND tenant_id=$3 AND revoked_at IS NULL AND expires_at>now()')return result(owns(values,[owner.session,owner.account,owner.tenant])?[{exists:1}]:[]);
    if(sql==='SELECT c.*,a.mfa_version AS current_mfa_version,a.mfa_enabled,a.credential_version AS current_credential_version,a.disabled FROM sessions c JOIN accounts a ON a.id=c.account_id WHERE c.id=$1 AND c.account_id=$2 AND c.revoked_at IS NULL')return result(owns(values,[owner.session,owner.account])?[{id:owner.session,account_id:owner.account,tenant_id:owner.tenant,credential_version:1,current_credential_version:current.credential_version,mfa_version:1,current_mfa_version:current.mfa_version,mfa_enabled:current.mfa_enabled,disabled:current.disabled,assurance:'password',expires_at,source_provider_id:null,source_tenant_id:null,breakglass_id:null}]:[]);
    if(sql==='SELECT sso_required FROM tenant_identity_policies WHERE tenant_id=$1')return result(owns(values,[owner.tenant])?[{sso_required:false}]:[]);
    if(sql==='SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2')return result(owns(values,[owner.tenant,owner.account])?who.group_ids.map(group_id=>({group_id})):[]);
    if(sql==='SELECT credential_version FROM accounts WHERE id=$1 AND NOT disabled')return result(owns(values,[owner.account])&&!current.disabled?[{credential_version:current.credential_version}]:[]);
    if(sql==="SELECT authz_epoch FROM tenants WHERE id=$1 AND state='active'")return result(owns(values,[owner.tenant])&&current.tenant_state==='active'?[{authz_epoch:current.authz_epoch}]:[]);
    if(sql==="SELECT roles FROM memberships WHERE tenant_id=$1 AND account_id=$2 AND state='active'")return result(owns(values,[owner.tenant,owner.account])&&current.member_state==='active'?[{roles:[...current.roles]}]:[]);
    if(sql==="SELECT m.roles FROM memberships m JOIN tenants t ON t.id=m.tenant_id JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND t.state='active' AND NOT a.disabled"||sql==="SELECT m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id WHERE m.tenant_id=$1 AND m.account_id=$2 AND m.state='active' AND t.state='active' AND NOT a.disabled")return result(owns(values,[owner.tenant,owner.account])&&current.member_state==='active'&&current.tenant_state==='active'&&!current.disabled?[{roles:[...current.roles]}]:[]);
    if(sql.startsWith('SELECT settings FROM tenants'))return {rows:[{settings:{}}]};if(sql.startsWith('INSERT INTO storage_usage_daily'))return {rows:[{usage_date:'2026-12-01',requests_reserved:0,requests_actual:0,bytes_reserved:0,bytes_actual:0}]};if(sql.includes('SELECT * FROM storage_connections'))return {rows:values[0]===who.tenant_id&&values[1]===connection.id?[{...connection}]:[]};if(sql.includes('SELECT public.ekg_reserve_storage')){if(options.conflict)throw new Error('STORAGE_NAMESPACE_CONFLICT');return {rows:[{}]};}if(sql.includes('SELECT * FROM storage_reservations'))return {rows:[]};if(sql.includes('SELECT * FROM storage_connections WHERE tenant_id=$1 ORDER'))return {rows:[connection]};if(sql.startsWith('SELECT * FROM storage_connections'))return {rows:[connection]};if(sql.startsWith('UPDATE storage_connections SET state=$3,capabilities')){connection.state=values[2];connection.capabilities=JSON.parse(values[3]);return {rows:[]};}if(sql.includes('SELECT payload_digest,result'))return {rows:[]};if(sql.startsWith('UPDATE ')||sql.startsWith('INSERT ')||sql.includes('pg_advisory'))return {rows:[]};throw new Error('Unhandled fake query: '+sql);}};
  const ctx={app,config:{storageKey:key,dataDir:'.'},authenticate:async()=>who,tx:async(_a:Actor,fn:any)=>fn(db),audit:async(_db:any,_a:any,action:string)=>{audit.push(action);return randomUUID();}} as unknown as Context;
  const factory=async(c:Row)=>{constructed++;return fakeAdapter(c,sdkCalls);};return {app,ctx,connection,queries,audit,sdkCalls,factory,get constructed(){return constructed;}};
}
for(const scenario of [
  {name:'stale tenant-admin role',options:{staleRole:true},status:403,code:'FORBIDDEN'},
  {name:'suspended membership',options:{suspendedMember:true},status:403,code:'ACCESS_REVOKED'},
  {name:'revoked current credential',options:{revokedCredential:true},status:401,code:'IDENTITY_REVOKED'},
] as const)test('storage test rejects '+scenario.name+' before idempotency cache or SDK',async()=>{
  const who=actor(),f=context(who,scenario.options);
  await registerStorage(f.ctx,{adapterFactory:f.factory});
  const reply=await f.app.inject({method:'POST',url:'/api/v1/storage-connections/'+f.connection.id+'/test',headers:{'if-match':'1','idempotency-key':randomUUID()},payload:{}});
  assert.equal(reply.statusCode,scenario.status);
  assert.equal(reply.json().code,scenario.code);
  assert.equal(f.constructed,0);
  assert.deepEqual(f.sdkCalls,[]);
  assert.deepEqual(f.audit,[]);
  assert.ok(f.queries.some(q=>q.sql.startsWith('SELECT a.disabled')&&q.values[0]===who.id&&q.values[1]===who.tenant_id));
  assert.ok(!f.queries.some(q=>q.sql.includes('idempotency_keys')||q.sql.includes('ekg_reserve_storage')));
  if(scenario.code==='IDENTITY_REVOKED')assert.ok(f.queries.some(q=>q.sql.startsWith('SELECT c.*,a.mfa_version')&&q.values[0]===who.session_id&&q.values[1]===who.id));
  assert.ok(!reply.body.includes(creds.secret_access_key));
  assert.ok(!reply.body.includes(creds.access_key_id));
  await f.app.close();
});
test('namespace conflict happens before SDK construction and all remote calls',async()=>{const f=context(actor(),{conflict:true});const service=new StorageEngine(f.ctx,{adapterFactory:f.factory});await assert.rejects(service.testConnection(await f.ctx.authenticate({} as any),f.connection),e=>(e as ApiError).code==='STORAGE_NAMESPACE_CONFLICT');assert.equal(f.constructed,0);assert.deepEqual(f.sdkCalls,[]);assert.ok(f.queries.some(q=>q.sql.includes('ekg_reserve_storage')));await f.app.close();});
test('readonly connection test reserves first then only List/Head, no Get/Put/Delete',async()=>{const f=context(actor());const service=new StorageEngine(f.ctx,{adapterFactory:f.factory});const result=await service.testConnection(await f.ctx.authenticate({} as any),f.connection);assert.equal(result.state,'ready_readonly');assert.deepEqual(f.sdkCalls,['list','head']);assert.ok(f.audit.includes('storage.reserved'));assert.ok(f.audit.includes('storage.test.completed'));service.close();await f.app.close();});
test('storage control routes reject employee and bearer even if tenant admin',async()=>{for(const kind of ['employee','bearer'] as const){const who=actor(kind==='employee'?'employee':'tenant_admin');if(kind==='bearer')who.kind='bearer';const f=context(who);await registerStorage(f.ctx,{adapterFactory:f.factory});const reply=await f.app.inject({method:'GET',url:'/api/v1/storage-connections'});assert.equal(reply.statusCode,403);assert.equal(f.queries.length,0);assert.equal(f.constructed,0);await f.app.close();}});
test('cross-tenant or unknown connection ID is not found and performs no SDK call',async()=>{const f=context(actor());await registerStorage(f.ctx,{adapterFactory:f.factory});const reply=await f.app.inject({method:'POST',url:'/api/v1/storage-connections/'+randomUUID()+'/test',headers:{'if-match':'1','idempotency-key':randomUUID()},payload:{}});assert.equal(reply.statusCode,404);assert.equal(f.constructed,0);await f.app.close();});
test('invalid config extra endpoint or tenant fields are rejected without DB or SDK',async()=>{for(const extra of [{endpoint:'http://169.254.169.254/latest/meta-data'},{tenant_id:randomUUID()}]){const f=context(actor());await registerStorage(f.ctx,{adapterFactory:f.factory});const reply=await f.app.inject({method:'POST',url:'/api/v1/storage-connections',headers:{'idempotency-key':randomUUID()},payload:{name:'Test',provider:'s3',bucket:'test-bucket',region:'us-east-1',prefix:'docs/',mode:'source_readonly',...creds,authorization_confirmed:true,...extra}});assert.equal(reply.statusCode,400);assert.equal(f.queries.length,0);assert.equal(f.constructed,0);await f.app.close();}});
test('test requires revision and explicit write opt-in is not implicit',async()=>{const f=context(actor());await registerStorage(f.ctx,{adapterFactory:f.factory});const missing=await f.app.inject({method:'POST',url:'/api/v1/storage-connections/'+f.connection.id+'/test',headers:{'idempotency-key':randomUUID()},payload:{}});assert.equal(missing.statusCode,428);assert.equal(f.constructed,0);const valid=await f.app.inject({method:'POST',url:'/api/v1/storage-connections/'+f.connection.id+'/test',headers:{'if-match':'1','idempotency-key':randomUUID()},payload:{}});assert.equal(valid.statusCode,200);assert.deepEqual(f.sdkCalls,['list','head']);assert.ok(!valid.body.includes(creds.secret_access_key));assert.ok(!valid.body.includes(creds.access_key_id));await f.app.close();});
