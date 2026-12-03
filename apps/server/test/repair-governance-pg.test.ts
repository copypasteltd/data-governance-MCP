import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import { transaction } from '../src/db.js';
import { ApiError, type Context } from '../src/types.js';
import { registerPermissionRoutes } from '../src/permission-routes.js';
import { registerHandoff } from '../src/handoff.js';
const enabled=Boolean(process.env.TEST_DATABASE_URL&&process.env.TEST_ADMIN_DATABASE_URL);
test('native PG governance closure: bounded impact, replay, immutable history and responsibility handoff',{skip:!enabled,timeout:60000},async t=>{
 const admin=new pg.Pool({connectionString:process.env.TEST_ADMIN_DATABASE_URL,max:2}),pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,max:4}),tx=transaction(pool);
 const app=Fastify({logger:false}),tenant=randomUUID(),foreign=randomUUID(),actors:Record<string,Actor>={},accounts:string[]=[];
 app.setErrorHandler((e:any,req,reply)=>reply.code(e instanceof ApiError?e.status:e.name==='ZodError'?422:500).send({error:{code:e.code||'INTERNAL_ERROR'},request_id:req.id}));
 const ctx={app,pool,tx,audit:async()=>randomUUID(),authenticate:async(req:any)=>({...actors[String(req.headers['x-test-user']||'admin')]!,group_ids:[]})} as unknown as Context;
 const call=(method:any,url:string,payload?:Record<string,any>,who='admin',revision?:number,key=randomUUID())=>app.inject({method,url,...(payload===undefined?{}:{payload}),headers:{'x-test-user':who,'idempotency-key':key,...(revision===undefined?{}:{'if-match':String(revision)})}});
 const data=(r:any)=>{assert.equal(r.statusCode,200,r.body);return r.json().data;};
 try{
  const role=(await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);
  for(const id of[tenant,foreign])await admin.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)',[id,'Governance synthetic','repair-governance-'+id]);
  for(const [name,roles,scope]of[['admin',['tenant_admin'],tenant],['source',['operator'],tenant],['recipient',['operator'],tenant],['requester',['employee'],tenant],['foreign',['tenant_admin'],foreign]]as const){
   const id=randomUUID(),session=randomUUID();accounts.push(id);await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[id,id+'@example.invalid',name,'synthetic-not-login']);
   await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles,state)VALUES($1,$2,$3,$4,$5)',[randomUUID(),scope,id,[...roles],name==='source'?'disabled':'active']);
   await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour')",[session,randomUUID(),id,scope]);
   actors[name]={id,session_id:session,tenant_id:scope,roles:[...roles],email:id+'@example.invalid',name,group_ids:[],scopes:[],kind:'web',platform_admin:false};
  }
  const a=actors.admin!,source=actors.source!,recipient=actors.recipient!,requester=actors.requester!,space=randomUUID(),directory=randomUUID(),file=randomUUID(),version=randomUUID(),old=randomUUID(),derivedFile=randomUUID(),derived=randomUUID();
  const policy={allow_users:[a.id,recipient.id,requester.id],review_users:[recipient.id],actions:['read','write','download'],ai_allowed:true};
  await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)',[space,tenant,'Scope',a.id,policy]);
  await admin.query("INSERT INTO directories(id,tenant_id,space_id,name)VALUES($1,$2,$3,'Directory')",[directory,tenant,space]);
  for(const f of[file,derivedFile])await admin.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id)VALUES($1,$2,$3,'synthetic.txt',$4,$5)",[f,tenant,space,a.id,directory]);
  const seedVersion=async(id:string,f:string,sources:string[]=[])=>admin.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,local_path,source,state,security_state,processing_state,storage_state)VALUES($1,$2,$3,$4,$5,'synthetic.txt',10,$6,'PRIVATE_BODY','PRIVATE_PATH',$7,'released','passed','complete','local')",[id,tenant,f,space,a.id,'a'.repeat(64),{scan_state:'passed',source_version_ids:sources,credentials:{key:'PRIVATE_KEY'}}]);
  await seedVersion(old,file);await seedVersion(version,file);await seedVersion(derived,derivedFile,[old]);
  await registerPermissionRoutes(ctx);await registerHandoff(ctx);await app.ready();
  await t.test('all historical versions and derived metadata are included without body keys or paths',async()=>{
   const x=data(await call('POST','/api/v1/files/'+file+'/policy-impact',{policy}));assert.equal(x.impacts.complete,true);assert.deepEqual(x.impacts.versions.map((v:any)=>v.id).sort(),[old,version].sort());assert.equal(x.impacts.derived_versions[0].id,derived);assert.ok(!JSON.stringify(x).includes('PRIVATE_'));
  });
  await t.test('file same-key replay ignores stale If-Match only after current authority, never writes twice',async()=>{
   const x=data(await call('POST','/api/v1/files/'+file+'/policy-impact',{policy})),key=randomUUID(),body={policy,impact_digest:x.snapshot_digest};
   const first=data(await call('PATCH','/api/v1/files/'+file,body,'admin',x.revision,key));const again=data(await call('PATCH','/api/v1/files/'+file,body,'admin',x.revision,key));assert.deepEqual(again,first);
   assert.equal((await admin.query('SELECT revision FROM files WHERE id=$1',[file])).rows[0].revision,x.revision+1);assert.equal((await admin.query('SELECT count(*) FROM policy_revisions WHERE target_id=$1',[file])).rows[0].count,'1');
   await admin.query('UPDATE spaces SET policy=$2 WHERE id=$1',[space,{...policy,deny_users:[a.id]}]);assert.ok([403,404].includes((await call('PATCH','/api/v1/files/'+file,body,'admin',x.revision,key)).statusCode));await admin.query('UPDATE spaces SET policy=$2 WHERE id=$1',[space,policy]);
  });
  await t.test('directory digest binds editing, history GET is append-only and scoped',async()=>{
   const changed={...policy,ai_allowed:false},x=data(await call('POST','/api/v1/directories/'+directory+'/policy-impact',{policy:changed}));
   assert.equal((await call('PUT','/api/v1/directories/'+directory+'/policy',{policy,impact_digest:x.snapshot_digest},'admin',x.revision)).statusCode,412);
   data(await call('PUT','/api/v1/directories/'+directory+'/policy',{policy:changed,impact_digest:x.snapshot_digest},'admin',x.revision));
   const history=data(await call('GET','/api/v1/policy-revisions?target_type=directory&target_id='+directory));assert.equal(history.append_only,true);assert.equal(history.items[0].revision,x.revision+1);
   assert.equal((await call('GET','/api/v1/policy-revisions?target_type=directory&target_id='+directory,undefined,'foreign')).statusCode,404);
  });
  await t.test('runtime cannot UPDATE/DELETE history and RLS hides foreign intervals/revisions',async()=>{
   for(const table of['group_membership_history','policy_revisions'])for(const verb of['UPDATE','DELETE'])await assert.rejects(()=>tx(a,db=>db.query(verb==='UPDATE'?'UPDATE '+table+' SET tenant_id=tenant_id WHERE tenant_id=$1':'DELETE FROM '+table+' WHERE tenant_id=$1',[tenant])),(e:any)=>e.code==='42501');
   for(const table of['group_membership_history','policy_revisions'])assert.equal((await tx(actors.foreign!,db=>db.query('SELECT id FROM '+table+' WHERE tenant_id=$1',[tenant]))).rowCount,0);
  });
  await t.test('group join/leave/join emits closed v1 then active v2 and history DTO',async()=>{
   const group=randomUUID();await admin.query("INSERT INTO groups(id,tenant_id,name)VALUES($1,$2,'Membership interval')",[group,tenant]);
   await tx(a,db=>db.query('INSERT INTO group_members(tenant_id,group_id,account_id)VALUES($1,$2,$3)',[tenant,group,requester.id]));
   await tx(a,db=>db.query('DELETE FROM group_members WHERE tenant_id=$1 AND group_id=$2 AND account_id=$3',[tenant,group,requester.id]));
   await tx(a,db=>db.query('INSERT INTO group_members(tenant_id,group_id,account_id)VALUES($1,$2,$3)',[tenant,group,requester.id]));
   const rows=(await tx(a,db=>db.query('SELECT * FROM group_membership_history WHERE tenant_id=$1 AND group_id=$2 ORDER BY version',[tenant,group]))).rows;
   assert.deepEqual(rows.map(r=>r.version),[1,2]);assert.ok(rows[0].valid_until);assert.equal(rows[1].valid_until,null);assert.equal(rows[0].legacy_baseline,false);assert.equal(rows[1].recorded_by,a.id);
   const history=data(await call('GET','/api/v1/groups/'+group+'/history'));assert.equal(history.append_only,true);assert.deepEqual(history.items.map((r:any)=>r.revision).sort(),[1,2]);assert.equal((await call('GET','/api/v1/groups/'+group+'/history',undefined,'foreign')).statusCode,404);
  });
  await t.test('legacy baseline reports an observation start, never fabricates pre-migration intervals',async()=>{
   const group=randomUUID(),observed=new Date();await admin.query("INSERT INTO groups(id,tenant_id,name)VALUES($1,$2,'Legacy baseline observation')",[group,tenant]);
   await admin.query('INSERT INTO group_membership_history(tenant_id,group_id,account_id,version,valid_from,legacy_baseline)VALUES($1,$2,$3,1,$4,true)',[tenant,group,requester.id,observed]);
   const history=data(await call('GET','/api/v1/groups/'+group+'/history'));assert.equal(history.items.length,1);assert.equal(history.items[0].legacy_baseline,true);assert.equal(new Date(history.items[0].valid_from).toISOString(),observed.toISOString());assert.equal(history.legacy_history_before_baseline,'unknown');
  });
  await t.test('handoff recipient without current source read remains blocked despite review role',async()=>{
   const request=randomUUID();await admin.query("INSERT INTO access_requests(id,tenant_id,actor_id,version_id,actions,channel,reason,assigned_reviewer_id)VALUES($1,$2,$3,$4,$5,'web','scope must remain original',$6)",[request,tenant,requester.id,version,['read_content'],source.id]);
   await admin.query('UPDATE spaces SET policy=$2 WHERE id=$1',[space,{...policy,allow_users:[a.id,requester.id]}]);
   const preview=data(await call('POST','/api/v1/handoffs',{from_account_id:source.id,to_account_id:recipient.id,reason:'Do not broaden original scope'}));assert.equal(preview.items.find((i:any)=>i.kind==='access_approval'&&i.id===request)?.allowed,false);
   await admin.query('DELETE FROM handoffs WHERE id=$1',[preview.id]);await admin.query('DELETE FROM access_requests WHERE id=$1',[request]);await admin.query('UPDATE spaces SET policy=$2 WHERE id=$1',[space,policy]);
  });
  await t.test('approval handoff rejects self-review, withdraws source requests and revokes credentials',async()=>{
   const assigned=randomUUID(),self=randomUUID(),own=randomUUID(),grant='repair-governance-'+randomUUID();
   for(const[id,requesterId]of[[assigned,requester.id],[self,recipient.id],[own,source.id]])await admin.query("INSERT INTO access_requests(id,tenant_id,actor_id,version_id,actions,channel,reason,assigned_reviewer_id)VALUES($1,$2,$3,$4,$5,'web','synthetic',$6)",[id,tenant,requesterId,version,['read_content'],source.id]);
   await admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes)VALUES($1,$2,$3,$4,$5,$6)',[grant,source.id,'synthetic-client',tenant,'http://127.0.0.1/mcp',['files:read']]);
   const preview=data(await call('POST','/api/v1/handoffs',{from_account_id:source.id,to_account_id:recipient.id,reason:'Synthetic responsibility takeover'}));
   assert.equal(preview.items.find((i:any)=>i.kind==='access_approval'&&i.id===self)?.allowed,false);
   const result=data(await call('POST','/api/v1/handoffs/'+preview.id+'/accept',{confirm:true},'recipient'));assert.ok(result.counts.transferred>=3);
   const rows=(await admin.query('SELECT id,actor_id,assigned_reviewer_id,state FROM access_requests WHERE tenant_id=$1',[tenant])).rows;
   assert.equal(rows.find(r=>r.id===assigned).assigned_reviewer_id,recipient.id);assert.equal(rows.find(r=>r.id===assigned).actor_id,requester.id);
   assert.equal(rows.find(r=>r.id===own).state,'withdrawn');assert.equal(rows.find(r=>r.id===own).actor_id,source.id);assert.equal(rows.find(r=>r.id===self).assigned_reviewer_id,source.id);
   assert.ok((await admin.query('SELECT revoked_at FROM sessions WHERE id=$1',[source.session_id])).rows[0].revoked_at);assert.ok((await admin.query('SELECT revoked_at FROM grant_bindings WHERE id=$1',[grant])).rows[0].revoked_at);assert.equal((await admin.query('SELECT subject_id FROM grant_bindings WHERE id=$1',[grant])).rows[0].subject_id,source.id);
  });
 }finally{
  await app.close();await pool.end();
  try{
   for(const table of['idempotency_keys','policy_revisions','handoffs','access_grants','access_requests','grant_bindings'])await admin.query('DELETE FROM '+table+' WHERE tenant_id=$1',[tenant]);
   await admin.query('UPDATE files SET released_version_id=NULL WHERE tenant_id=$1',[tenant]);for(const table of['file_versions','files','directories','spaces','group_members','group_membership_history','groups'])await admin.query('DELETE FROM '+table+' WHERE tenant_id=$1',[tenant]);
   await admin.query('DELETE FROM sessions WHERE account_id=ANY($1::uuid[])',[accounts]);await admin.query('DELETE FROM memberships WHERE tenant_id=ANY($1::uuid[])',[[tenant,foreign]]);await admin.query('DELETE FROM accounts WHERE id=ANY($1::uuid[])',[accounts]);await admin.query('DELETE FROM tenants WHERE id=ANY($1::uuid[])',[[tenant,foreign]]);
  }finally{await admin.end();}
 }
});
