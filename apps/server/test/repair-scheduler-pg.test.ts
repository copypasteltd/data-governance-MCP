import test from 'node:test';
import assert from 'node:assert/strict';
import pg from 'pg';
import Fastify from 'fastify';
import { randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { transaction } from '../src/db.js';
import { jobActor, registerJobs, runOne, startJobs } from '../src/jobs.js';
const runtimeUrl=process.env.SCHEDULER_TEST_DATABASE_URL||process.env.TEST_DATABASE_URL;
const adminUrl=process.env.SCHEDULER_TEST_ADMIN_DATABASE_URL||process.env.TEST_ADMIN_DATABASE_URL;
const enabled=Boolean(runtimeUrl&&adminUrl);
function deferred<T=void>(){let resolve!:(value:T)=>void;const promise=new Promise<T>(r=>{resolve=r;});return{promise,resolve};}
async function bounded<T>(promise:Promise<T>):Promise<T>{
 let timer:ReturnType<typeof setTimeout>|undefined;
 try{return await Promise.race([promise,new Promise<never>((_resolve,reject)=>{timer=setTimeout(()=>reject(new Error('SCHEDULER_TEST_PROGRESS_TIMEOUT')),10_000);})]);}
 finally{if(timer)clearTimeout(timer);}
}
async function setup(){
 const pool=new pg.Pool({connectionString:runtimeUrl,max:8,connectionTimeoutMillis:15_000}),seed=new pg.Pool({connectionString:adminUrl,max:2,connectionTimeoutMillis:15_000});
 const actors:Actor[]=[0,1].map(()=>({id:randomUUID(),tenant_id:randomUUID(),email:randomUUID()+'@example.invalid',name:'Scheduler test',platform_admin:false,roles:['tenant_admin'],group_ids:[],kind:'web',scopes:[],session_id:randomUUID()}));
 // A failed fixture must close its pools too; otherwise a transient handshake
 // timeout leaks resources into later cases. No automatic DB/job retry is used.
 try {
  for(const actor of actors){await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[actor.id,actor.email,actor.name,'unusable-random-fixture']);await seed.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)',[actor.tenant_id,'Scheduler test',randomUUID()]);await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),actor.tenant_id,actor.id,['tenant_admin']]);}
 } catch (error) {
  await Promise.allSettled([pool.end(),seed.end()]);
  throw error;
 }
 const app=Fastify({logger:false}),tx=transaction(pool),events:string[]=[];
 let authenticated=actors[0]!;
 const ctx={app,pool,tx,config:{},authenticate:async()=>authenticated,audit:async(_db:any,_a:Actor,event:string)=>{events.push(event);return randomUUID();}} as unknown as Context;
 const add=async(index:number,kind:string,payload:Record<string,unknown>={},runAs?:string)=>{
  const actor=actors[index]!,id=randomUUID();await tx(actor,db=>db.query('INSERT INTO jobs(id,tenant_id,kind,payload,created_by,run_as_account_id)VALUES($1,$2,$3,$4,$5,$6)',[id,actor.tenant_id,kind,JSON.stringify(payload),actor.id,runAs??null]));return id;
 };
 const read=async(index:number,id:string)=>tx(actors[index]!,async db=>(await db.query('SELECT * FROM jobs WHERE id=$1',[id])).rows[0]);
 const claim=async(kind:string,cpu=1,io=2,index?:number)=>{
  const definition=await pool.query("SELECT pg_get_functiondef('ekg_claim_job_limited(text,integer,integer)'::regprocedure) AS body");
  assert.ok(definition.rows[0].body.includes('candidate_scope'),'migration014 narrowing must be installed before any claim; never fall through to unscoped old claim');
  const db=await pool.connect();try{await db.query('BEGIN');await db.query("SELECT set_config('ekg.scheduler_tenant_ids',$1,true)",[actors.map(a=>a.tenant_id).join(',')]);
   if(index!==undefined)await db.query("SELECT set_config('ekg.tenant_id',$1,true),set_config('ekg.account_id',$2,true)",[actors[index]!.tenant_id,actors[index]!.id]);
   const result=await db.query('SELECT * FROM ekg_claim_job_limited($1,$2,$3)',[kind,cpu,io]);await db.query('COMMIT');return result.rows[0];
  }catch(error){await db.query('ROLLBACK');throw error;}finally{db.release();}
 };
 const close=async()=>{
  try {
   for(const actor of actors)await tx(actor,db=>db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL WHERE tenant_id=$1 AND state NOT IN ('cancelled','succeeded')",[actor.tenant_id]));
  } finally {
   await app.close();await Promise.allSettled([pool.end(),seed.end()]);
  }
 };
 return{ctx,actors,add,read,claim,tx,events,app,close,setActor:(actor:Actor)=>{authenticated=actor;}};
}

test('native PG classified claims bound CPU/IO, tenant/connection, fair round robin and hide cross-tenant payload',{skip:!enabled},async()=>{
 const f=await setup();try{
  const first=f.actors[0]!,second=f.actors[1]!;
  const io0=await f.add(0,'storage.scan',{connection_id:randomUUID(),private_body:'NOT_RETURNED'}),io1=await f.add(1,'storage.scan',{connection_id:randomUUID(),private_body:'NOT_RETURNED'});
  const cpu0=await f.add(0,'content.parse',{version_id:randomUUID()}),cpu1=await f.add(1,'content.parse',{version_id:randomUUID()});
  const io=await Promise.all([f.claim('io'),f.claim('io'),f.claim('io')]);assert.equal(io.filter(Boolean).length,2);assert.deepEqual(new Set(io.filter(Boolean).map(j=>j.tenant_id)),new Set([first.tenant_id,second.tenant_id]));for(const job of io.filter(Boolean))assert.deepEqual(job.payload,{});
  const cpu=await f.claim('cpu');assert.ok(cpu,'long IO must not block a CPU claim');assert.equal(await f.claim('cpu'),undefined);assert.equal((await f.read(cpu.tenant_id===first.tenant_id?0:1,cpu.id)).state,'running');
  assert.equal((await f.tx(second,db=>db.query('SELECT * FROM jobs WHERE id=$1',[io0]))).rows.length,0,'RLS blocks foreign job body');
  await assert.rejects(f.claim('cpu',3,2),error=>(error as any).code==='22023');
  for(const [index,id]of [[0,io0],[1,io1],[0,cpu0],[1,cpu1]]as const)await f.tx(f.actors[index]!,db=>db.query("UPDATE jobs SET state='cancelled',leased_until=NULL WHERE id=$1",[id]));
  // Both queues stay nonempty: persistent per-class last-dispatched timestamps
  // must rotate, not keep serving the oldest job from one tenant.
  for(let n=0;n<3;n++){await f.add(0,'storage.scan');await f.add(1,'storage.scan');}
  const order:string[]=[];
  for(let n=0;n<4;n++){const next=await f.claim('io');assert.ok(next);order.push(next.tenant_id);const index=next.tenant_id===first.tenant_id?0:1;await f.tx(f.actors[index]!,db=>db.query("UPDATE jobs SET state='succeeded',leased_until=NULL WHERE id=$1 AND lease_token=$2",[next.id,next.lease_token]));}
  assert.notEqual(order[0],order[1]);assert.equal(order[0],order[2]);assert.equal(order[1],order[3]);
 }finally{await f.close();}
});

test('native PG handlers overlap IO/CPU, bound two IO and one tenant/connection, and stop awaits inflight',{skip:!enabled},async()=>{
 const f=await setup(),bothEntered=deferred(),release=deferred(),cpuCompleted=deferred();let count=0,ioActive=0,maxIO=0;const perConnection=new Map<string,number>(),stops:Array<()=>Promise<void>>=[];
 try{
  const connections=[randomUUID(),randomUUID()],runningJobs:string[]=[],queuedJobs:string[]=[];
  for(let index=0;index<2;index++){
   const actor=f.actors[index]!;
   await f.tx(actor,db=>db.query("INSERT INTO storage_connections(id,tenant_id,name,provider,bucket,mode,encrypted_credentials,namespace_id)VALUES($1,$2,'Synthetic scheduler connection','s3',$3,'source_readonly','{}',$4)",[connections[index],actor.tenant_id,'test-'+randomUUID(),randomUUID()]));
   runningJobs.push(await f.add(index,'storage.scan',{connection_id:connections[index]}));
   queuedJobs.push(await f.add(index,'storage.import',{connection_id:connections[index]}));
  }
  const cpu=await f.add(0,'content.parse');
  f.ctx.storage={runJob:async(job:any)=>{
   const key=job.tenant_id+':'+job.payload.connection_id,current=(perConnection.get(key)??0)+1;perConnection.set(key,current);assert.equal(current,1);ioActive++;maxIO=Math.max(maxIO,ioActive);if(ioActive===2)bothEntered.resolve();
   try{await release.promise;}finally{ioActive--;perConnection.set(key,current-1);}
  }};
  f.ctx.content={runJob:async()=>{count++;cpuCompleted.resolve();}};
  for(const actor of f.actors)stops.push(startJobs(f.ctx,{tenantId:actor.tenant_id!,accountId:actor.id,intervalMs:10,periodic:false}));
  await bounded(bothEntered.promise);await bounded(cpuCompleted.promise);assert.equal(count,1);assert.equal(maxIO,2);
  for(let index=0;index<2;index++){assert.equal((await f.read(index,runningJobs[index]!)).state,'running');assert.equal((await f.read(index,queuedJobs[index]!)).state,'queued');}
  let stopped=false;
  // Begin stopping EVERY worker synchronously; never await one before halting
  // claims on the other. Only after both stop calls return promises may the
  // handlers be released. Queued-state assertions below remain strict.
  const stopPromises=stops.map(stop=>stop());assert.equal(stopPromises.length,2);
  const stopping=Promise.all(stopPromises).then(()=>{stopped=true;});
  await new Promise<void>(resolve=>setImmediate(resolve));assert.equal(stopped,false,'shutdown must await IO handlers');
  release.resolve();await bounded(stopping);
  for(let index=0;index<2;index++){assert.equal((await f.read(index,runningJobs[index]!)).state,'succeeded');assert.equal((await f.read(index,queuedJobs[index]!)).state,'queued');}
  assert.equal((await f.read(0,cpu)).state,'succeeded');
 }finally{const stopping=Promise.all(stops.map(stop=>stop()));release.resolve();try{await stopping;}finally{await f.close();}}
});

test('native PG retry budget, blocked errors, run-as and lease/cancel fences preserve task/source state',{skip:!enabled},async()=>{
 const f=await setup();try{
  const actor=f.actors[0]!,scope={tenantId:actor.tenant_id!,accountId:actor.id};
  const space=randomUUID(),file=randomUUID(),version=randomUUID();
  await f.tx(actor,async db=>{await db.query("INSERT INTO spaces(id,tenant_id,name,owner_id)VALUES($1,$2,'Source fixture',$3)",[space,actor.tenant_id,actor.id]);await db.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'Frozen source',$4)",[file,actor.tenant_id,space,actor.id]);await db.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,state,storage_state,source)VALUES($1,$2,$3,$4,$5,'source.txt',8,$6,'released','ready',$7)",[version,actor.tenant_id,file,space,actor.id,'a'.repeat(64),JSON.stringify({external:true,source_state:'present'})]);await db.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[file,version]);});
  const sourceBefore=(await f.tx(actor,db=>db.query('SELECT state,storage_state,source FROM file_versions WHERE id=$1',[version]))).rows[0];
  const id=await f.add(0,'storage.scan',{version_id:version});let code='BLOCKED_CREDENTIALS';f.ctx.storage={runJob:async()=>{throw Object.assign(new Error('SECRET cloud URL'),{code});}};
  await runOne(f.ctx,'io',scope);assert.equal((await f.read(0,id)).state,'blocked');assert.equal((await f.read(0,id)).attempts,1);
  await f.tx(actor,db=>db.query("UPDATE jobs SET state='queued',run_after=now() WHERE id=$1",[id]));code='ETIMEDOUT';await runOne(f.ctx,'io',scope);assert.equal((await f.read(0,id)).state,'waiting_retry');
  await f.tx(actor,db=>db.query('UPDATE jobs SET run_after=now() WHERE id=$1',[id]));await runOne(f.ctx,'io',scope);assert.equal((await f.read(0,id)).state,'needs_attention');assert.equal((await f.read(0,id)).error_code,'ETIMEDOUT');
  const entered=deferred(),release=deferred();f.ctx.storage={runJob:async()=>{entered.resolve();await release.promise;throw Object.assign(new Error(),{code:'STORAGE_UNREACHABLE'});}};
  const cancelled=await f.add(0,'storage.scan');const work=runOne(f.ctx,'io',scope);await bounded(entered.promise);await f.tx(actor,db=>db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL WHERE id=$1",[cancelled]));const auditsBefore=f.events.length;release.resolve();await work;assert.equal((await f.read(0,cancelled)).state,'cancelled');assert.equal(f.events.length,auditsBefore);
  const expired=await f.add(0,'content.parse');const old=await f.claim('cpu',1,2,0);assert.equal(old.id,expired);await f.tx(actor,db=>db.query("UPDATE jobs SET leased_until=now()-interval '1 second' WHERE id=$1",[expired]));const fresh=await f.claim('cpu',1,2,0);assert.equal(BigInt(fresh.lease_token),BigInt(old.lease_token)+1n);assert.equal((await f.tx(actor,db=>db.query("UPDATE jobs SET state='succeeded' WHERE id=$1 AND lease_token=$2 AND leased_until>now()",[expired,old.lease_token]))).rowCount,0);
  assert.equal(jobActor({...fresh,run_as_account_id:f.actors[1]!.id}).id,f.actors[1]!.id);
  await registerJobs(f.ctx);const result=await f.app.inject({method:'GET',url:'/api/v1/tasks/'+id});assert.equal(result.statusCode,200);assert.equal(result.json().data.task_kind,'storage.scan');assert.ok(!result.body.includes('SECRET'));
  f.setActor(f.actors[1]!);assert.equal((await f.app.inject({method:'GET',url:'/api/v1/tasks/'+id})).statusCode,404);
  assert.deepEqual((await f.tx(actor,db=>db.query('SELECT state,storage_state,source FROM file_versions WHERE id=$1',[version]))).rows[0],sourceBefore,'retry/cancel/fencing never changes the frozen source state');
 }finally{await f.close();}
});

test('native PG stop returns a committed but undispatched claim without spending retries and cannot overwrite cancellation',{skip:!enabled},async()=>{
 const f=await setup(),originalTx=f.ctx.tx;try{
  const actor=f.actors[0]!;let handlers=0;f.ctx.content={runJob:async()=>{handlers++;}};
  for(const cancel of [false,true]){
   const id=await f.add(0,'content.parse'),ready=deferred(),release=deferred(),abort=new AbortController();
   await f.tx(actor,db=>db.query("UPDATE jobs SET state='waiting_retry',attempts=2,run_after=now()-interval '1 second',error_code='ETIMEDOUT' WHERE id=$1",[id]));
   const before=await f.read(0,id);
   // The real claim SQL and its transaction commit run unchanged. Only delivery
   // to runOne is gated, deterministically reproducing slow admission at stop.
   f.ctx.tx=async(principal,fn)=>{
    let claimed=false;
    const value=await originalTx(principal,db=>fn(new Proxy(db,{
     get(target,key){
      if(key==='query')return(...args:any[])=>{if(typeof args[0]==='string'&&args[0].includes('ekg_claim_job_limited('))claimed=true;return Reflect.apply(target.query,target,args);};
      const item=Reflect.get(target,key);return typeof item==='function'?item.bind(target):item;
     }
    })));
    if(claimed&&(value as any)?.id===id){ready.resolve();await release.promise;}
    return value;
   };
   const work=runOne(f.ctx,'cpu',{tenantId:actor.tenant_id!,accountId:actor.id,internalAbortSignal:abort.signal});
   try{
    await bounded(ready.promise);const leased=await f.read(0,id);assert.equal(leased.state,'running');assert.equal(leased.attempts,3);
    abort.abort();
    if(cancel)await f.tx(actor,db=>db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL WHERE id=$1",[id]));
    release.resolve();await bounded(work);
    const after=await f.read(0,id);assert.equal(handlers,0);
    assert.equal(after.state,cancel?'cancelled':'queued');assert.equal(after.attempts,cancel?3:2);assert.equal(after.leased_until,null);
    assert.equal(BigInt(after.lease_token),BigInt(leased.lease_token)+1n);assert.equal(after.run_after.getTime(),before.run_after.getTime());assert.equal(after.error_code,'ETIMEDOUT');
    assert.equal(await runOne(f.ctx,'cpu',{tenantId:actor.tenant_id!,accountId:actor.id,internalAbortSignal:abort.signal}),false,'pre-aborted workers must not admit again');
    assert.equal((await f.read(0,id)).lease_token,after.lease_token);
   }finally{abort.abort();release.resolve();await work;f.ctx.tx=originalTx;}
   if(!cancel)await f.tx(actor,db=>db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1 WHERE id=$1",[id]));
  }
 }finally{f.ctx.tx=originalTx;await f.close();}
});
