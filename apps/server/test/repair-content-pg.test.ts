import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID,createHash} from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import pg from 'pg';
import Fastify from 'fastify';
import type {Actor} from '@ekg/contracts';
import {reviewContextSchema} from '@ekg/contracts';
import type {Context} from '../src/types.js';
import {ApiError} from '../src/types.js';
import {audit,transaction} from '../src/db.js';
import {registerContent} from '../src/content.js';
import{registerAuditContext}from'../src/audit-context.js';
const enabled=Boolean(process.env.TEST_DATABASE_URL&&process.env.TEST_ADMIN_DATABASE_URL);
test('native PG content repairs: reviewer DTO, owner snapshot, task authority, exact source refs and approval gate', {skip:!enabled,timeout:90000}, async t=>{
 const admin=new pg.Pool({connectionString:process.env.TEST_ADMIN_DATABASE_URL,max:2}),pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,max:5});
 const dir=await fs.mkdtemp(path.join(os.tmpdir(),'repair-content-')),app=Fastify({logger:false}),tenant=randomUUID(),space=randomUUID(),hidden=randomUUID();
 const actors:Record<string,Actor>={};
 registerAuditContext(app);
 app.addContentTypeParser('application/octet-stream',{parseAs:'buffer'},(_r,b,done)=>done(null,b));
 app.setErrorHandler((e:any,r,p)=>p.code(e instanceof ApiError?e.status:e.name==='ZodError'?422:500).send({request_id:r.id,error:{code:e.code||'INTERNAL_ERROR',message:e.message}}));
 try{
  await admin.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4)',[tenant,'repair content','repair-content-'+tenant,{retention_days:0,require_content_approval:false}]);
  for(const [name,roles] of [['owner',['employee']],['maintainer',['maintainer']],['reviewer',['operator']],['outsider',['operator']],['reader',['employee']]] as const){
   const id=randomUUID(),session=randomUUID();await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[id,id+'@test.invalid',name,'synthetic-no-login']);
   await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),tenant,id,[...roles]]);
   await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval '1 hour')",[session,randomUUID(),id,tenant,randomUUID()]);
   actors[name]={id,session_id:session,name,email:id+'@test.invalid',roles:[...roles],tenant_id:tenant,kind:'web',scopes:[],group_ids:[],platform_admin:false};
  }
  const policy={allow_users:['owner','maintainer','reviewer','reader'].map(n=>actors[n]!.id),actions:['read','write','download'],review_users:[actors.reviewer!.id]};
  await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5),($6,$2,$7,$8,$9)',[space,tenant,'Trusted target',actors.owner!.id,policy,hidden,'Hidden target',actors.outsider!.id,{allow_users:[actors.outsider!.id],actions:['read','write']}]);
  const ctx:Context={app,pool,config:{dataDir:dir,publicUrl:'http://127.0.0.1',sessionKey:randomUUID()} as any,tx:transaction(pool),audit,authenticate:async r=>({...actors[String(r.headers['x-test-user']||'owner')]!})};
  await registerContent(ctx);await app.ready();
  async function call(method:string,url:string,payload?:any,user='owner',headers:Record<string,string>={}){const r=await app.inject({method:method as any,url,payload,headers:{'x-test-user':user,...(method==='GET'?{}:{'idempotency-key':randomUUID()}),...headers}});return {status:r.statusCode,body:r.headers['content-type']?.includes('json')?r.json():null,response:r};}
  function ok(r:Awaited<ReturnType<typeof call>>){assert.equal(r.status,200,JSON.stringify(r.body));return r.body.data;}
  async function seedVersion(state='released',target=space){const file=randomUUID(),version=randomUUID(),bytes=Buffer.from('first source line\nsecond source line'),sha256=createHash('sha256').update(bytes).digest('hex');
   await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)',[file,tenant,target,'source.txt',actors.owner!.id]);
   await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,security_state,processing_state,storage_state,text_content,source,requested_owner_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$5)',[version,tenant,file,target,actors.owner!.id,'source.txt',bytes.length,sha256,state,'passed','complete','local',bytes.toString(),{url:'https://provenance.invalid/private-token',extraction:{chunks:[{id:'chunk-0',start:0,end:17,locator:{type:'line',start:1,end:1}},{id:'chunk-1',start:18,end:36,locator:{type:'line',start:2,end:2}}]}}]);
   if(state==='released')await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[file,version]);return{file,version,sha256};
  }
  const source=await seedVersion(),candidate=await seedVersion('queued_review');
  await t.test('WD01 queue and detail expose exact safe trusted review_context without raw provenance or body',async()=>{
   const queued=ok(await call('GET','/api/v1/review-queue',undefined,'reviewer')).items.find((r:any)=>r.id===candidate.version);assert.ok(queued);
   const context=reviewContextSchema.parse(queued.review_context);assert.equal(context.target.name,'Trusted target');assert.equal(context.target.id,space);assert.equal(context.content_hash,candidate.sha256);assert.equal(context.snapshot_revision,queued.snapshot_revision);
   const serialized=JSON.stringify(queued);assert.ok(!serialized.includes('private-token'));assert.ok(!serialized.includes('first source line'));
   const detail=ok(await call('GET','/api/v1/reviews/'+candidate.version,undefined,'reviewer'));assert.deepEqual(detail.review_context,context);
  });
  await t.test('WD02 task get/list/actions use run_as responsibility and scoped current authority',async()=>{
   const foreign=randomUUID(),own=randomUUID(),handed=randomUUID();
   for(const [id,creator,payload,runAs] of [[foreign,actors.outsider!.id,{},null],[own,actors.owner!.id,{version_id:source.version},null],[handed,actors.owner!.id,{version_id:source.version},actors.maintainer!.id]] as const)await admin.query('INSERT INTO jobs(id,tenant_id,kind,payload,created_by,run_as_account_id)VALUES($1,$2,$3,$4,$5,$6)',[id,tenant,'content.parse',payload,creator,runAs]);
   assert.notEqual((await call('GET','/api/v1/tasks/'+foreign,undefined,'reviewer')).status,200);
   assert.notEqual((await call('POST','/api/v1/tasks/'+foreign+'/cancel',{},'reviewer')).status,200);
   assert.notEqual((await call('POST','/api/v1/tasks/'+handed+'/cancel',{},'owner')).status,200);
   const status=await ctx.content.getStatus(actors.owner,{kind:'task',id:own});assert.equal(status.kind,'task');assert.equal(status.task_kind,'content.parse');assert.equal(status.error_code,null);assert.deepEqual(status.allowed_actions,['cancel']);
   const item=ok(await call('GET','/api/v1/tasks')).items.find((r:any)=>r.id===own);assert.deepEqual(item.allowed_actions,status.allowed_actions);
   ok(await call('POST','/api/v1/tasks/'+own+'/cancel',{}));assert.deepEqual((await ctx.content.getStatus(actors.owner,{kind:'task',id:own})).allowed_actions,[]);
  });
  await t.test('INGF01 active eligible maintainer is snapshotted separately from uploader and needs review confirmation',async()=>{
   const bytes=Buffer.from('maintained file'),base={space_id:space,items:[{client_item_id:'owner-test',file_name:'owner.txt',size_bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex'),owner_id:actors.maintainer!.id}]};
   const plan=ok(await call('POST','/api/v1/ingest-plans',base));assert.equal(plan.items[0].owner_id,actors.maintainer!.id);
   const invalid=await call('POST','/api/v1/ingest-plans',{...base,items:[{...base.items[0],owner_id:actors.outsider!.id}]});assert.notEqual(invalid.status,200);
   const upload=ok(await call('POST','/api/v1/uploads',{plan_id:plan.id,item_id:'owner-test'}));ok(await call('PUT','/api/v1/uploads/'+upload.id+'/parts/1',bytes,'owner',{'content-type':'application/octet-stream'}));const completed=ok(await call('POST','/api/v1/uploads/'+upload.id+'/complete',{}));
   const stored=(await admin.query('SELECT requested_owner_id,uploaded_by FROM file_versions WHERE id=$1',[completed.id])).rows[0];assert.equal(stored.requested_owner_id,actors.maintainer!.id);assert.equal(stored.uploaded_by,actors.owner!.id);
   ok(await call('POST','/api/v1/ingest-plans/'+plan.id+'/commit',{snapshot_revision:plan.revision},'owner',{'if-match':String(plan.revision)}));
   await admin.query("UPDATE file_versions SET security_state='passed',processing_state='complete' WHERE id=$1",[completed.id]);
   const q=ok(await call('GET','/api/v1/review-queue',undefined,'reviewer')).items.find((r:any)=>r.id===completed.id);assert.equal(q.review_context.effects.requested_owner.id,actors.maintainer!.id);assert.equal(q.review_context.effects.owner_confirmation_required,true);
   assert.equal((await call('POST','/api/v1/reviews/'+completed.id+'/decisions',{decision:'release',reason:'without confirmation',snapshot_revision:q.snapshot_revision},'reviewer')).status,422);
   const reviewed=ok(await call('POST','/api/v1/reviews/'+completed.id+'/decisions',{decision:'release',reason:'confirmed owner',snapshot_revision:q.snapshot_revision,owner_id:actors.maintainer!.id,confirm_owner:true},'reviewer'));
   assert.equal(reviewed.state,'released');assert.equal((await admin.query('SELECT owner_id FROM files WHERE id=$1',[completed.file_id])).rows[0].owner_id,actors.maintainer!.id);
  });
  await t.test('FRKB03 validated exact references persist across revision and visible getKnowledge',async()=>{
   const ref={version_id:source.version,locator:{type:'line',start:1,end:1},verification:'verified'};const body={title:'Located knowledge',body:'Exact source note',space_id:space,source_refs:[ref]};
   const draft=ok(await call('POST','/api/v1/knowledge-entries',body));const persisted=(await admin.query('SELECT source_refs,source_version_ids FROM knowledge_entries WHERE id=$1',[draft.version_id])).rows[0];assert.deepEqual(persisted.source_refs,[ref]);assert.deepEqual(persisted.source_version_ids,[source.version]);
   assert.equal((await admin.query('SELECT verification FROM source_edges WHERE tenant_id=$1 AND knowledge_version_id=$2',[tenant,draft.version_id])).rows[0].verification,'verified');
   const bad=await call('POST','/api/v1/knowledge-entries',{...body,source_refs:[{...ref,locator:{type:'line',start:999,end:999}}]});assert.equal(bad.status,422);
   const revision=ok(await call('PUT','/api/v1/knowledge-entries/'+draft.version_id,{...body,title:'Next located'},'owner',{'if-match':'1'}));assert.deepEqual((await admin.query('SELECT source_refs FROM knowledge_entries WHERE id=$1',[revision.version_id])).rows[0].source_refs,[ref]);
   ok(await call('POST','/api/v1/knowledge-entries/'+draft.version_id+'/submissions',{snapshot_revision:1},'owner',{'if-match':'1'}));ok(await call('POST','/api/v1/knowledge-entries/'+draft.version_id+'/decisions',{decision:'release',reason:'exact references',snapshot_revision:1},'reviewer'));
   assert.deepEqual((await ctx.content.getKnowledge(actors.reader,draft.id)).source_refs,[ref]);
  });
  await t.test('F-ACC03 require_content_approval extra gate permits request_access but never self/parent ACL bypass',async()=>{
   await admin.query('UPDATE tenants SET settings=settings||$2::jsonb WHERE id=$1',[tenant,{require_content_approval:true}]);
   assert.notEqual((await call('GET','/api/v1/files/'+source.file+'/versions/'+source.version+'/preview',undefined,'reader')).status,200);
   const request=await ctx.content.requestAccess(actors.reader,{version_id:source.version,actions:['read_content'],reason:'required content approval'},randomUUID());
   assert.equal((await call('POST','/api/v1/access-requests/'+request.id+'/decisions',{decision:'approve',reason:'self approval',snapshot_revision:request.revision},'reader')).status,403);
   ok(await call('POST','/api/v1/access-requests/'+request.id+'/decisions',{decision:'approve',reason:'approved Web read',snapshot_revision:request.revision},'reviewer'));
   ok(await call('GET','/api/v1/files/'+source.file+'/versions/'+source.version+'/preview',undefined,'reader'));
   await admin.query('UPDATE spaces SET policy=jsonb_set(policy,$2,$3) WHERE id=$1',[space,['deny_users'],JSON.stringify([actors.reader!.id])]);
   assert.notEqual((await call('GET','/api/v1/files/'+source.file+'/versions/'+source.version+'/preview',undefined,'reader')).status,200);
   await admin.query('UPDATE spaces SET policy=policy-$2 WHERE id=$1',[space,'deny_users']);
   await admin.query('UPDATE tenants SET settings=settings||$2::jsonb WHERE id=$1',[tenant,{require_content_approval:false}]);
   ok(await call('GET','/api/v1/files/'+source.file+'/versions/'+source.version+'/preview',undefined,'owner'));
  });
  await t.test('WD02 failed download audit binds attempt/version/actual bytes to matching begin',async()=>{
   const download=ok(await call('POST','/api/v1/downloads',{version_id:source.version}));
   ctx.storage={readVersion:async()=>{throw new ApiError(503,'STORAGE_UNAVAILABLE','synthetic transport failure');}};
   assert.equal((await call('GET',download.uri)).status,503);ctx.storage=undefined;
   const events=(await admin.query("SELECT action,detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action IN('download.start','download.end') ORDER BY occurred_at,id",[tenant,download.id])).rows;
   const begin=events.find(r=>r.action==='download.start')!.detail,end=events.find(r=>r.action==='download.end')!.detail;
   assert.equal(end.attempt_id,begin.attempt_id);assert.equal(end.version_id,begin.version_id);assert.equal(end.actual_bytes,0);assert.equal(end.outcome,'interrupted');
  });
  await t.test('WD03 exact stable decision key reconciles only the current actor operation',async()=>{
   const c=await seedVersion('queued_review'),key=randomUUID(),detail=ok(await call('GET','/api/v1/reviews/'+c.version,undefined,'reviewer'));
   const result=ok(await call('POST','/api/v1/reviews/'+c.version+'/decisions',{decision:'return',reason:'one stable decision',snapshot_revision:detail.snapshot_revision},'reviewer',{'idempotency-key':key}));
   const status=ok(await call('GET','/api/v1/reviews/'+c.version+'/status?idempotency_key='+key,undefined,'reviewer'));
   assert.equal(status.matched_decision.id,result.id);assert.equal(status.matched_decision.idempotency_key,key);assert.equal(status.matched_decision.decision,'return');
   assert.equal(ok(await call('GET','/api/v1/reviews/'+c.version+'/status?idempotency_key='+randomUUID(),undefined,'reviewer')).matched_decision,null);
  });
  await t.test('F-ACC03 pending request and issued grant reject changed policy snapshots',async()=>{
   const pending=await ctx.content.requestAccess(actors.reader,{version_id:source.version,actions:['read_content'],reason:'stale approval test'},randomUUID());
   await admin.query('UPDATE spaces SET revision=revision+1 WHERE id=$1',[space]);
   assert.equal((await call('POST','/api/v1/access-requests/'+pending.id+'/decisions',{decision:'approve',reason:'must reject changed policy',snapshot_revision:pending.revision},'reviewer')).status,412);
  });
  await t.test('WD03 unrelated candidates release sequentially without invalidating batch while real changes still fail',async()=>{
   const a=await seedVersion('queued_review'),b=await seedVersion('queued_review');
   const beforeA=ok(await call('GET','/api/v1/reviews/'+a.version,undefined,'reviewer')),beforeB=ok(await call('GET','/api/v1/reviews/'+b.version,undefined,'reviewer'));
   ok(await call('POST','/api/v1/reviews/'+a.version+'/decisions',{decision:'release',reason:'batch first',snapshot_revision:beforeA.snapshot_revision},'reviewer'));
   const afterB=ok(await call('GET','/api/v1/reviews/'+b.version,undefined,'reviewer'));assert.deepEqual(afterB.review_context,beforeB.review_context);
   ok(await call('POST','/api/v1/reviews/'+b.version+'/decisions',{decision:'release',reason:'batch second original snapshot',snapshot_revision:beforeB.snapshot_revision},'reviewer'));
   const c=await seedVersion('queued_review'),beforeC=ok(await call('GET','/api/v1/reviews/'+c.version,undefined,'reviewer'));
   await admin.query('UPDATE spaces SET revision=revision+1 WHERE id=$1',[space]);
   assert.equal((await call('POST','/api/v1/reviews/'+c.version+'/decisions',{decision:'release',reason:'policy changed must fail',snapshot_revision:beforeC.snapshot_revision},'reviewer')).status,412);
   const d=await seedVersion('queued_review'),beforeD=ok(await call('GET','/api/v1/reviews/'+d.version,undefined,'reviewer'));
   await admin.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1',[tenant]);
   assert.equal((await call('POST','/api/v1/reviews/'+d.version+'/decisions',{decision:'release',reason:'membership epoch changed must fail',snapshot_revision:beforeD.snapshot_revision},'reviewer')).status,412);
  });
  await t.test('F-AUD02 source-free knowledge read persists request and exact knowledge/space revisions without content',async()=>{
   const knowledgeId=randomUUID(),privateBody='audit-private-body-'+randomUUID();
   await admin.query("INSERT INTO knowledge_entries(id,tenant_id,space_id,title,body,owner_id,source_version_ids,state,revision)VALUES($1,$2,$3,'Source-free synthetic',$4,$5,'{}','released',1)",[knowledgeId,tenant,space,privateBody,actors.owner!.id]);
   const response=await call('GET','/api/v1/knowledge-entries/'+knowledgeId,undefined,'reader');assert.equal(response.status,200,JSON.stringify(response.body));assert.ok(response.body.data.sections.some((part:any)=>part.text.includes(privateBody)));
   const event=(await admin.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='knowledge.read.start' ORDER BY occurred_at DESC,id DESC LIMIT 1",[tenant,knowledgeId])).rows[0];
   assert.equal(event.detail._context.request_id,response.body.request_id);assert.equal(event.detail._context.channel,'web');assert.equal(event.detail._context.route,'/api/v1/knowledge-entries/:id');
   const proof=event.detail._context.authorization.find((entry:any)=>entry.version_id===knowledgeId);assert.equal(proof.knowledge_revision,1);assert.equal(proof.space_id,space);assert.ok(Number.isInteger(proof.space_revision));assert.equal(proof.decision,'allowed');
   assert.ok(!JSON.stringify(event.detail).includes(privateBody));assert.ok(!JSON.stringify(event.detail).includes('private-token'));
  });
  await t.test('content cursor cannot be replayed through a different current session',async()=>{
   const first=await ctx.content.excerpt(actors.reader,{file_id:source.file,version_id:source.version,max_chars:4});assert.ok(first.next_cursor);
   const session=randomUUID();await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval '1 hour')",[session,randomUUID(),actors.reader!.id,tenant,randomUUID()]);
   await assert.rejects(ctx.content.excerpt({...actors.reader!,session_id:session},{file_id:source.file,version_id:source.version,max_chars:4,cursor:first.next_cursor}),(e:any)=>e.code==='INVALID_CURSOR');
  });
  const role=(await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);
 }finally{await app.close();await pool.end();await admin.end();await fs.rm(dir,{recursive:true,force:true});}
});
