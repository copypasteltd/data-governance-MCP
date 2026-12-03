import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import {audit,transaction} from '../src/db.js';
import {ApiError,type Context} from '../src/types.js';
import {registerRulesImpact} from '../src/governance-complete.js';
import {registerPermissionRoutes} from '../src/permission-routes.js';

const enabled=!!(process.env.TEST_DATABASE_URL&&process.env.TEST_ADMIN_DATABASE_URL);
test('G07/G08 complete rule impact: history, derived knowledge, current manage and recent immutable confirmation',{skip:!enabled,timeout:180000},async t=>{
 const admin=new pg.Pool({connectionString:process.env.TEST_ADMIN_DATABASE_URL,max:2}),pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,max:2});
 const app=Fastify({logger:false}),tenant=randomUUID(),account=randomUUID(),session=randomUUID(),space=randomUUID(),file=randomUUID(),old=randomUUID(),latest=randomUUID(),derivedFile=randomUUID(),derived=randomUUID(),knowledge=randomUUID(),dimension=randomUUID(),tag=randomUUID(),group=randomUUID();
 const actor:any={id:account,tenant_id:tenant,session_id:session,kind:'web',roles:['tenant_admin'],group_ids:[],email:'synthetic@example.invalid',name:'Synthetic',platform_admin:false,scopes:[]};
 const ctx:Context={app,pool,tx:transaction(pool),audit,config:{} as any,authenticate:async()=>({...actor,roles:[...actor.roles],group_ids:[]})};
 app.setErrorHandler((e:any,req,reply)=>reply.code(e instanceof ApiError?e.status:e.name==='ZodError'?422:500).send({error:{code:e.code||'INTERNAL_ERROR'}}));
 const call=(method:string,url:string,payload?:any,key=randomUUID())=>app.inject({method:method as any,url,payload,headers:{'idempotency-key':key}});
 const data=(r:any)=>{assert.equal(r.statusCode,200,r.body);return r.json().data;};
 try{
  const role=(await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);assert.equal((await pool.query("SELECT count(*)::int n FROM pg_tables WHERE schemaname='public' AND tableowner=current_user")).rows[0].n,0);
  await admin.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)',[tenant,'Rule impact fixture','rules-'+tenant]);
  await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[account,account+'@example.invalid','Rule fixture','synthetic-no-login']);
  await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),tenant,account,['tenant_admin']]);
  await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,reauthenticated_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour',now())",[session,randomUUID(),account,tenant]);
  await admin.query('INSERT INTO groups(id,tenant_id,name)VALUES($1,$2,$3)',[group,tenant,'Restricted group']);
  await admin.query("INSERT INTO tag_dimensions(id,tenant_id,name,kind)VALUES($1,$2,'Security','security')",[dimension,tenant]);
  await admin.query("INSERT INTO tags(id,tenant_id,dimension_id,name)VALUES($1,$2,$3,'Restricted')",[tag,tenant,dimension]);
  await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)',[space,tenant,'Rule fixture',account,{allow_users:[account],actions:['read','write','download']}]);
  for(const id of [file,derivedFile])await admin.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'fixture.txt',$4)",[id,tenant,space,account]);
  for(const [id,f,tags,source]of[[old,file,[tag],{}],[latest,file,[],{}],[derived,derivedFile,[],{source_version_ids:[old]}]] as const)await admin.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,processing_state,tag_ids,source)VALUES($1,$2,$3,$4,$5,'fixture.txt',1,$6,'released','passed','complete',$7,$8)",[id,tenant,f,space,account,'a'.repeat(64),tags,source]);
  await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[file,latest]);
  await admin.query("INSERT INTO knowledge_entries(id,tenant_id,space_id,title,body,owner_id,source_version_ids)VALUES($1,$2,$3,'Derived','PRIVATE-SYNTHETIC-DO-NOT-LEAK',$4,$5)",[knowledge,tenant,space,account,[derived]]);
  await registerRulesImpact(ctx);await registerPermissionRoutes(ctx);await app.ready();
  const input={target_type:'tag',target_id:tag,change:{allow_groups:[group]},reason:'explicit security rule review'};
  await t.test('all historical versions and downstream knowledge are in complete manifest without bodies',async()=>{const p=data(await call('POST','/api/v1/rules/impact-plans',input));assert.equal(p.impact.complete,true);assert.deepEqual(new Set(p.impact.versions.map((v:any)=>v.id)),new Set([old,latest]));assert.ok(p.impact.derived_versions.some((v:any)=>v.id===derived));assert.ok(p.impact.knowledge_versions.some((v:any)=>v.id===knowledge));assert.ok(!JSON.stringify(p).includes('PRIVATE-SYNTHETIC'));assert.ok(p.before_digest&&p.after_digest&&p.authz_epoch);});
  await t.test('requires current recent authentication and denies expired confirmation',async()=>{const p=data(await call('POST','/api/v1/rules/impact-plans',input));await admin.query("UPDATE sessions SET reauthenticated_at=now()-interval '6 minutes' WHERE id=$1",[session]);const refused=await call('POST','/api/v1/rule-impact-plans/'+p.id+'/apply',{snapshot_digest:p.snapshot_digest});assert.equal(refused.statusCode,428);await admin.query('UPDATE sessions SET reauthenticated_at=now() WHERE id=$1',[session]);});
  await t.test('changed history invalidates digest and does not mutate rule',async()=>{const p=data(await call('POST','/api/v1/rules/impact-plans',input));await admin.query('UPDATE file_versions SET snapshot_revision=snapshot_revision+1 WHERE id=$1',[old]);const r=await call('POST','/api/v1/rule-impact-plans/'+p.id+'/apply',{snapshot_digest:p.snapshot_digest});assert.equal(r.statusCode,412,r.body);assert.deepEqual((await admin.query('SELECT allow_groups FROM tags WHERE id=$1',[tag])).rows[0].allow_groups,[]);});
  await t.test('cannot physically delete or close a historically referenced tag',async()=>{for(const change of [{delete:true},{state:'closed'}]){const r=await call('POST','/api/v1/rules/impact-plans',{...input,change});assert.equal(r.statusCode,409,r.body);assert.equal(r.json().error.code,'HISTORICAL_RULE_REFERENCE');}});
  await t.test('file policy mutation requires recent confirmation rather than stale current manage',async()=>{await admin.query("UPDATE sessions SET reauthenticated_at=now()-interval '6 minutes' WHERE id=$1",[session]);const r=await call('PATCH','/api/v1/files/'+file,{policy:{allow_users:[account],actions:['read']}});assert.equal(r.statusCode,428,r.body);await admin.query('UPDATE sessions SET reauthenticated_at=now() WHERE id=$1',[session]);});
  await t.test('same-key application appends one revision and no duplicate mutation',async()=>{const p=data(await call('POST','/api/v1/rules/impact-plans',input)),key=randomUUID(),url='/api/v1/rule-impact-plans/'+p.id+'/apply',body={snapshot_digest:p.snapshot_digest};const first=data(await call('POST',url,body,key)),again=data(await call('POST',url,body,key));assert.equal(first.revision,again.revision);assert.equal((await admin.query('SELECT count(*)::int n FROM rule_revisions WHERE tenant_id=$1',[tenant])).rows[0].n,1);});
 }finally{await app.close();await pool.end();await admin.end();}
});
