#!/usr/bin/env node
/** Native-only, synthetic, bounded measurements. Never a benchmark/SLA claim. */
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID, randomBytes, generateKeyPairSync } from 'node:crypto';
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { applicationPg, canonicalJson, contentHash, fail, isMain, noSymlinks, numberOption, parseArgs, readSmall, validateDatabaseUrl } from './preflight.mjs';

export function percentiles(values) {
  if (!Array.isArray(values) || !values.length || values.some(v=>!Number.isFinite(v)||v<0)) fail('Metrics require finite non-negative samples');
  const sorted=[...values].sort((a,b)=>a-b), pick=q=>sorted[Math.max(0,Math.ceil(sorted.length*q)-1)];
  return { samples:sorted.length,p50:pick(.5),p95:pick(.95) };
}

export function measurementMigrations(files) {
  if(!Array.isArray(files)||files.some(file=>typeof file!=='string'))fail('Invalid migration inventory');
  const selected=files.filter(file=>/^[0-9]+.*[.]sql$/.test(file)),seen=new Set();
  if(!selected.length)fail('Empty numbered migration inventory');
  for(const file of selected){if(path.basename(file)!==file||file.includes('/')||file.includes('\\'))fail('Unsafe migration filename');const prefix=BigInt(file.match(/^[0-9]+/)[0]).toString();if(seen.has(prefix))fail('Duplicate numeric migration prefix');seen.add(prefix);}
  return selected.sort((a,b)=>{const x=BigInt(a.match(/^[0-9]+/)[0]),y=BigInt(b.match(/^[0-9]+/)[0]);return x<y?-1:x>y?1:a.localeCompare(b);});
}
export function idleObservationPlan({durationMs=2000,intervalMs=100}={}) {
  if(!Number.isInteger(durationMs)||durationMs<1||durationMs>2000||!Number.isInteger(intervalMs)||intervalMs<10||intervalMs>1000||Math.ceil(durationMs/intervalMs)>100)fail('Idle observation must be bounded to 2000ms and 101 samples');
  return {durationMs,intervalMs,maximum_samples:Math.ceil(durationMs/intervalMs)+1,scope:'measurement harness-inclusive server process after ready; no requests; not service-only RSS'};
}
function checkCancelled(signal){if(signal?.aborted)fail('Measurement cancelled; cleanup required');}
function observationWait(ms,signal){checkCancelled(signal);return new Promise((resolve,reject)=>{const abort=()=>{clearTimeout(timer);signal?.removeEventListener('abort',abort);reject(Object.assign(new Error('Measurement cancelled; cleanup required'),{safe:true}));};const timer=setTimeout(()=>{signal?.removeEventListener('abort',abort);resolve();},ms);signal?.addEventListener('abort',abort,{once:true});});}
export async function observeIdle(options={},source={}) {
  const plan=idleObservationPlan(options),now=source.now??(()=>performance.now()),rss=source.rss??(()=>process.memoryUsage().rss),cpu=source.cpu??(()=>process.cpuUsage()),wait=source.wait??(ms=>observationWait(ms,options.signal));
  const begin=now(),cpuBegin=cpu(),samples=[];
  for(let slot=0;slot<plan.maximum_samples;slot++){checkCancelled(options.signal);if(slot)await wait(Math.min(plan.intervalMs,plan.durationMs-(slot-1)*plan.intervalMs));const value=rss();if(!Number.isFinite(value)||value<0)fail('Invalid RSS observation');samples.push({elapsed_ms:now()-begin,rss_bytes:value});}
  const end=cpu();return {...plan,elapsed_ms:now()-begin,samples,rss_bytes:{minimum:Math.min(...samples.map(x=>x.rss_bytes)),maximum_observed:Math.max(...samples.map(x=>x.rss_bytes)),...percentiles(samples.map(x=>x.rss_bytes))},cpu_ms:{user:(end.user-cpuBegin.user)/1000,system:(end.system-cpuBegin.system)/1000},stable_idle_claim:false,limitation:'Bounded observation window, not a guarantee of system quiescence or OS peak'};
}
export function measurementHost(platform=process.platform,load=os.loadavg()) {
  return {platform,os_release:os.release(),os_version:os.version(),free_memory_bytes_observed:os.freemem(),load_average:platform==='win32'?{status:'UNAVAILABLE',values:null,reason:'Node loadavg is not supported on Windows; zero is not observed zero load'}:{status:'observed',values:load},host_cpu_utilization:{status:'NOT_MEASURED',reason:'Process CPU deltas are not host utilization'}};
}
export function eventLoopObservation(histogram,{scope,elapsed_ms,resolution_ms=10}={}) {
  const count=Number(histogram.count??0),observed=count>0,read=q=>observed?histogram.percentile(q)/1e6:null;
  return {scope,status:observed?'observed':'INSUFFICIENT_SAMPLES',samples:count,resolution_ms,elapsed_ms,p50:read(50),p95:read(95),max:observed?histogram.max/1e6:null};
}
export function correlateAuditRows(expected,rows) {
  const results=expected.map(item=>{const found=rows.filter(row=>row.tenant_id===item.tenant_id&&row.request_id===item.request_id);const actions=found.map(row=>row.action),missing=item.audit_actions_expected.filter(action=>!actions.includes(action));return {request_id:item.request_id,tenant_id:item.tenant_id,kind:item.kind??item.stage,expected_actions:item.audit_actions_expected,observed_actions:actions,missing_actions:missing,status:!item.audit_actions_expected.length?'NO_ASSERTED_AUDIT_CONTRACT':missing.length?'MISSING':'verified',authorization_decisions:found.flatMap(row=>(Array.isArray(row.authorization)?row.authorization:[]).map(x=>x.decision).filter(x=>x==='allowed'||x==='denied'))};});
  return {scope:'Committed audit_events read after responses, exact synthetic tenant + request_id + action; no claim every denial is persisted',state:results.some(x=>x.status==='MISSING')?'partial':'verified_for_expected_actions',requests:results};
}
async function committedAuditCorrelation(database,requests) {
  const expected=requests.filter(item=>item.audit_actions_expected),ids=expected.map(item=>item.request_id).filter(Boolean),tenants=[...new Set(expected.map(item=>item.tenant_id))];
  if(!ids.length)return {state:'NOT_CHECKED',reason:'No synthetic request ids'};
  const result=await database.seed.query("SELECT tenant_id::text,action,detail->'_context'->>'request_id' request_id,detail->'_context'->'authorization' authorization FROM audit_events WHERE tenant_id=ANY($1::uuid[]) AND detail->'_context'->>'request_id'=ANY($2::text[]) ORDER BY occurred_at,id LIMIT 4097",[tenants,ids]);
  if(result.rows.length>4096)return {state:'partial',reason:'Bounded audit metadata row limit exceeded',row_limit:4096};
  return {...correlateAuditRows(expected,result.rows),committed_rows:result.rows.length,correlation:'detail._context.request_id; no plaintext query/document/credentials returned'};
}
async function measurementProvenance() {
  const keySources=['scripts/measure-native.mjs','scripts/preflight.mjs','apps/server/src/app.ts','apps/server/src/content.ts','apps/server/src/auth.ts','apps/server/src/authz.ts','apps/server/src/db.ts','apps/server/src/audit-context.ts','apps/server/src/audit-integrity.ts','apps/server/src/parser-runner.ts','apps/server/src/parser.ts','apps/server/src/native-isolation.ts','scripts/native-isolation/WindowsIsolator.cs'];
  const layout=await fs.readdir(path.resolve(moduleDirectory),{recursive:true}),extension=moduleExtension;
  const modules=layout.filter(file=>file.endsWith(extension)).map(file=>path.join(moduleDirectory,file)).sort();if(modules.length>1000)fail('Executed module inventory exceeds bounded1000 files');
  return {files:await sourceFingerprints(keySources),executed_module_inventory:await sourceFingerprints(modules),module_inventory_scope:'All selected server module-layout files; inventory does not prove each file executed; node_modules dependencies excluded',native_launcher_binary_sha256:null,native_launcher_binary_status:'NOT_CAPTURED: production launcher deletes its owned cache; native source hash is not executable-byte identity'};
}

export function measurementPlan(iterations=5) {
  if(!Number.isInteger(iterations)||iterations<1||iterations>24) fail('Measurement iterations are bounded to integer 1..24 (maximum 100 requests including controls)');
  return { schema:'ekg-native-measurement-plan/v1',iterations,maximum_requests:iterations*4+4,network_listener:false,cloud_requests:false,jobs_enabled:false,synthetic_only:true,database:'new random dedicated temporary database, dropped on completion',measurements:['buildApp startup','process RSS including bounded idle window','upload-only and all-stage event loop delay','real authenticated search/excerpt exact citation vs deny','isolated parser wall-time; child RSS unknown if OS instrumentation unavailable'],limitations:['No ingress/TLS/load or production dataset claim.','Startup is one warm host sample including module load, not cold OS boot.','Parser heap/RSS/server RSS are distinct; native peak is observed, not a constant heap-to-RSS conversion.','Host load on Windows is unavailable, not zero.','Candidate direct parser probe is separate from runJob peak; no scheduler fairness or human approval-wait claim.'] };
}
export function measurementWorkload({users=1,iterations=5,maxRequests=100}={}) {
  if(!Number.isInteger(users)||users<1||users>16||!Number.isInteger(iterations)||iterations<1||iterations>24||!Number.isInteger(maxRequests)||maxRequests<4||maxRequests>1000)fail('Workload users/iterations/request budget must be bounded (max1000 requests)');
  return {users,iterations,maximum_requests:maxRequests,requested_requests:users*iterations*4+4,cancel_cleanup:true,scheduling:'bounded round-robin batches; at most users simultaneous requests',sla_claim:false};
}
export function representativeDataset(){return [
 {id:'records-retention',query:'retention',text:'Employee records retention: retain approved payroll records for seven years.\nDeletion is blocked while an active litigation hold exists.',relevant_fragment:'retain approved payroll records for seven years',locator:{type:'line',start:1,end:1}},
 {id:'vendor-access',query:'vendor',text:'Vendor access: external supplier accounts require a named sponsor.\nAccess must expire after ninety days unless reapproved.',relevant_fragment:'external supplier accounts require a named sponsor',locator:{type:'line',start:1,end:1}},
 {id:'release-policy',query:'release',text:'Release control: only an approved immutable document version may be searched.\nPending drafts must not appear in employee search results.',relevant_fragment:'only an approved immutable document version may be searched',locator:{type:'line',start:1,end:1}},
 {id:'incident-notice',query:'incident',text:'Incident reporting: notify the security response owner within one business day.\nPreserve the approved evidence packet during investigation.',relevant_fragment:'notify the security response owner within one business day',locator:{type:'line',start:1,end:1}}
];}
function assertEqual(a,b,label) { if(canonicalJson(a)!==canonicalJson(b)) fail('Synthetic expected result mismatch: '+label); }
let moduleDirectory='apps/server/src',moduleExtension='.ts';
function moduleUrl(name) { return pathToFileURL(path.resolve(moduleDirectory,name+moduleExtension)).href; }
async function seedDatabase(adminUrl,runtimeUrl) {
  const pg=applicationPg(), u=validateDatabaseUrl(adminUrl), v=validateDatabaseUrl(runtimeUrl);
  if(!['127.0.0.1','localhost','[::1]'].includes(u.hostname)||u.hostname!==v.hostname||(u.port||'5432')!==(v.port||'5432')) fail('Measurements require matching loopback admin/runtime PG targets');
  const name='ekg_measure_'+randomUUID().replaceAll('-',''), admin=new pg.Client({connectionString:adminUrl,connectionTimeoutMillis:5000}), ownerUrl=new URL(adminUrl), appUrl=new URL(runtimeUrl);
  let created=false, seed;
  await admin.connect();
  try {
    const appRole=decodeURIComponent(v.username); if(!/^[a-z][a-z0-9_]{0,62}$/.test(appRole))fail('Unsafe runtime role identifier');
    const runtimeRole=(await admin.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=$1',[appRole])).rows[0];
    if(!runtimeRole||runtimeRole.rolsuper||runtimeRole.rolbypassrls)fail('Metrics runtime role must be non-superuser NOBYPASSRLS');
    // Identifiers are generated or strict-allowlisted, never from request/query text.
    await admin.query('CREATE DATABASE '+name);created=true; ownerUrl.pathname='/'+name;appUrl.pathname='/'+name;
    seed=new pg.Client({connectionString:ownerUrl.href,connectionTimeoutMillis:5000});await seed.connect();
    const migrations=measurementMigrations(await fs.readdir(path.resolve('migrations')));
    const source=[],migrationSql=[];
    for(const file of migrations){const bytes=await readSmall(path.resolve('migrations',file),2*1024*1024);source.push({file,sha256:contentHash(bytes)});migrationSql.push(bytes.toString('utf8'));}
    await seed.query('BEGIN;'+migrationSql.join('\n')+';COMMIT;');
    await seed.query('GRANT USAGE ON SCHEMA public TO '+appRole);
    await seed.query('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO '+appRole);
    await seed.query('REVOKE UPDATE,DELETE,TRUNCATE ON audit_events,security_events FROM '+appRole);
    await seed.query('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO '+appRole);
    return {admin,seed,name,appUrl:appUrl.href,source,async close(){await seed.end();await admin.query('DROP DATABASE '+name+' WITH (FORCE)');await admin.end();}};
  }catch(error){await seed?.end().catch(()=>{});if(created)await admin.query('DROP DATABASE '+name+' WITH (FORCE)').catch(()=>{});await admin.end().catch(()=>{});throw error;}
}
async function syntheticFixtures(db,dataDir,extraction,dataset) {
  const tenant=randomUUID(),account=randomUUID(),denied=randomUUID(),space=randomUUID(),file=randomUUID(),version=randomUUID(),text=extraction.text;
  await db.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4)',[tenant,'Synthetic native measurement','measure-'+tenant,{ai_enabled:true}]);
  const headers=[];
  for(const id of [account,denied]){
    const raw=randomBytes(32).toString('hex'),session=randomUUID(),csrf=randomBytes(16).toString('hex');
    await db.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[id,id+'@test.invalid','Synthetic measure','synthetic-no-login']);
    await db.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),tenant,id,id===account?['employee','operator']:['employee']]);
    const columns=await db.query("SELECT column_name FROM information_schema.columns WHERE table_schema='public' AND table_name='sessions' AND column_name='credential_version'");
    if(columns.rowCount) await db.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,credential_version,mfa_version,reauthenticated_at) SELECT $1,$2,id,$4,$5,now()+interval '30 minutes',credential_version,mfa_version,clock_timestamp() FROM accounts WHERE id=$3",[session,contentHash(raw),id,tenant,csrf]);
    else await db.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '30 minutes')",[session,contentHash(raw),id,tenant,csrf]);
    headers.push({cookie:'ekg_session='+raw,'x-csrf-token':csrf});
  }
  const policy={allow_users:[account],actions:['read','write','download','ai'],ai_allowed:true};
  await db.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)',[space,tenant,'Synthetic native scope',account,policy]);
  await db.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5,$6)',[file,tenant,space,'synthetic.txt',account,policy]);
  const local=path.join(dataDir,'synthetic-'+tenant+'.txt');await fs.writeFile(local,text,{flag:'wx'});
  await db.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,local_path,text_content,state,security_state,processing_state,source)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'released','passed','complete',$11)",[version,tenant,file,space,account,'synthetic.txt',Buffer.byteLength(text),contentHash(text),local,text,{extraction:{chunks:extraction.chunks},scan_state:'not_scanned'}]);
  await db.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[file,version]);
  const goldens=dataset.map(value=>{const chunk=extraction.chunks.find(c=>c.text.includes(value.relevant_fragment));if(!chunk)fail('Representative golden fragment not extracted');return {...value,chunk_text:chunk.text,expected:{resource_type:'file',resource_id:file,version_id:version,chunk_id:chunk.id,locator:chunk.locator,uri:'http://127.0.0.1:3000/app/files/'+file+'?version='+version+'#'+chunk.id}};});
  return {tenant,account,denied,file,version,space,headers,goldens,expected:goldens[0].expected};
}
async function sourceFingerprints(files) {
  return Promise.all(files.map(async file=>({file,sha256:contentHash(await readSmall(path.resolve(file),2*1024*1024))})));
}

async function measureIngestStages(built,database,fixture,requestBudget,{parser,dataDir,signal}={}){
 const stages={},responses=[],milestones={};const begin=performance.now(),lag=monitorEventLoopDelay({resolution:10}),uploadLag=monitorEventLoopDelay({resolution:10});lag.enable();let uploadObservation;
 const auditActions={plan:['ingest.plan'],upload_create:['upload.start'],assemble_verify:['upload.complete'],submit_review:['ingest.submit'],review_decision:['review.release'],postrelease_keyword_index:['search.start']};
 async function call(stage,method,url,payload,extra={}){checkCancelled(signal);requestBudget();const start=performance.now();const response=await built.app.inject({method,url,headers:{...fixture.headers[0],'idempotency-key':randomUUID(),...extra},...(payload===undefined?{}:{payload})});const json=response.json();stages[stage]=(stages[stage]??0)+performance.now()-start;responses.push({stage,path:url.split('?')[0],tenant_id:fixture.tenant,request_id:json.request_id??null,status:response.statusCode,audit_actions_expected:auditActions[stage]??[]});if(response.statusCode!==200)fail('Real ingest measurement failed: '+stage+' HTTP'+response.statusCode+' '+(json.error?.code??'UNKNOWN'));milestones[stage+'_response_ms']=performance.now()-begin;return json.data;}
 try{
  const bytes=Buffer.from('Incident response candidate: preserve the evidence packet for independent review.\n'+('独立审核运营资料。'.repeat(12000))),sha256=contentHash(bytes),item=randomUUID();
  const plan=await call('plan','POST','/api/v1/ingest-plans',{space_id:fixture.space,items:[{client_item_id:item,file_name:'measurement-candidate.txt',size_bytes:bytes.length,sha256,intent:'create',tag_ids:[]}]});
  uploadLag.enable();const uploadBegin=performance.now();await observationWait(20,signal);
  let upload,completed;
  try{
   upload=await call('upload_create','POST','/api/v1/uploads',{plan_id:plan.id,item_id:item,part_size:262144});
   for(let at=0,part=1;at<bytes.length;at+=262144,part++)await call('upload_parts','PUT','/api/v1/uploads/'+upload.id+'/parts/'+part,bytes.subarray(at,at+262144),{'content-type':'application/octet-stream'});
   completed=await call('assemble_verify','POST','/api/v1/uploads/'+upload.id+'/complete',{});
   await observationWait(20,signal);
  }finally{uploadLag.disable();uploadObservation=eventLoopObservation(uploadLag,{scope:'upload create + part requests + complete/assemble only; 20ms monitor arming/tail each; excludes plan, submit, parser and review',elapsed_ms:performance.now()-uploadBegin});}
  await call('submit_review','POST','/api/v1/ingest-plans/'+plan.id+'/commit',{snapshot_revision:plan.revision},{'if-match':String(plan.revision)});
  const queued=(await database.seed.query("SELECT id,created_at FROM jobs WHERE tenant_id=$1 AND kind='content.parse' AND payload->>'version_id'=$2",[fixture.tenant,completed.candidate_id])).rows[0];if(!queued)fail('Actual upload did not queue parser job');
  const job=(await database.seed.query("UPDATE jobs SET state='running',lease_token=lease_token+1,leased_until=now()+interval '120 seconds' WHERE tenant_id=$1 AND id=$2 RETURNING *",[fixture.tenant,queued.id])).rows[0];stages.queue_wait_observed_ms=Date.now()-new Date(queued.created_at).getTime();milestones.manual_job_claim_ms=performance.now()-begin;const parseAt=performance.now();const parsed=await built.ctx.content.runJob(job);stages.parse_storage_audit_ms=performance.now()-parseAt;if(parsed.state!=='complete')fail('Actual measured parser job did not complete');await database.seed.query("UPDATE jobs SET state='succeeded',leased_until=NULL WHERE tenant_id=$1 AND id=$2",[fixture.tenant,job.id]);milestones.parser_job_complete_ms=performance.now()-begin;
  const review=await call('review_snapshot','GET','/api/v1/reviews/'+completed.candidate_id);milestones.review_ready_ms=performance.now()-begin;
  const decisionAt=performance.now();const released=await call('review_decision','POST','/api/v1/reviews/'+completed.candidate_id+'/decisions',{decision:'release',reason:'Explicit synthetic native stage acceptance',snapshot_revision:review.snapshot_revision},{'if-match':String(review.snapshot_revision)});if(released.state!=='released')fail('Actual review did not release candidate');
  const search=await call('postrelease_keyword_index','POST','/api/v1/search',{query:'evidence packet for independent',mode:'keyword',limit:10});if(!search.items.some(row=>row.version_id===completed.candidate_id))fail('Actual released candidate not retrievable');
  const endToEnd=performance.now()-begin;lag.disable();const allStagesLoop=eventLoopObservation(lag,{scope:'all ingest stages, including upload monitor arming/tail; excludes later direct parser probe',elapsed_ms:endToEnd});
  let candidateProbe={state:'NOT_CHECKED',reason:'Windows native parser observation unavailable',run_job_peak_claim:false};
  if(process.platform==='win32'&&parser&&dataDir){checkCancelled(signal);const probeFile=path.join(dataDir,'candidate-observation.blob');await fs.writeFile(probeFile,bytes,{flag:'wx'});try{let metrics=null;const at=performance.now(),result=await parser.parseInChild(probeFile,'measurement-candidate.txt',{expectedSha256:sha256,isolation:{mode:'native-strict',dataDir,onMetrics:value=>{metrics=value;}}});assertEqual(result.processing_state,'complete','same-byte candidate direct probe completion');const probeLines=bytes.toString('utf8').split('\n'),goldenChunks=probeLines.flatMap((line,index)=>Array.from({length:Math.ceil(line.length/2000)},(_,part)=>({text:line.slice(part*2000,(part+1)*2000),locator:{type:'line',start:index+1,end:index+1}})));assertEqual(result.chunks.map(c=>({text:c.text,locator:c.locator})),goldenChunks,'same-byte candidate direct probe chunks and exact lines');assertEqual(result.text,goldenChunks.map(c=>c.text).join('\n'),'same-byte candidate chunk-joined text');candidateProbe={state:'passed',scope:'separate direct parseInChild of exact uploaded bytes; NOT the runJob process',input_bytes:bytes.length,sha256,format:'txt',exact_chunks:true,exact_line_locators:true,expected_chunk_count:goldenChunks.length,extracted_text_sha256:contentHash(result.text),text_normalization:'TXT lines split into at most2000 character chunks joined by newline; extracted-text hash is not input-byte hash',wall_ms:performance.now()-at,peak_rss_bytes:metrics?.peak_rss_bytes??null,native_metrics:metrics,run_job_peak_claim:false,excluded_from_ingest_timing:true};}finally{await fs.unlink(probeFile);}}
  return {state:'passed',end_to_end_ms:endToEnd,stages_ms:stages,milestones_ms:milestones,approval_wait:{scope:'synthetic review-ready to automated decision request; not human approval delay',ms:decisionAt-begin-milestones.review_ready_ms},requests:responses,bytes:bytes.length,parts:Math.ceil(bytes.length/262144),sha256,plan_id:plan.id,upload_id:upload.id,version_id:completed.candidate_id,job_id:job.id,manual_exact_job_claim:true,global_job_claim:false,scheduler_fairness_claim:false,index:{kind:'actual built-in keyword retrieval query; NOT isolated index-build time',embedding:'FEATURE_NOT_CONFIGURED'},event_loop_ms:allStagesLoop,upload_event_loop_ms:uploadObservation,candidate_parser_probe:candidateProbe};
 }finally{lag.disable();uploadLag.disable();}
}

export async function measureNative(iterations=5,options={}) {
  const plan=measurementPlan(iterations),workload=measurementWorkload({iterations,...options}), adminUrl=process.env.TEST_ADMIN_DATABASE_URL, runtimeUrl=process.env.TEST_DATABASE_URL;
  if(!adminUrl||!runtimeUrl)fail('Use the local test-env wrapper; TEST_ADMIN_DATABASE_URL and TEST_DATABASE_URL required (values withheld)');
  if(options.compiled){moduleDirectory='apps/server/dist/apps/server/src';moduleExtension='.js';for(const name of ['app','parser-runner'])await fs.access(path.resolve(moduleDirectory,name+'.js'));}
  const started=new Date().toISOString(),dataDir=await fs.mkdtemp(path.join(os.tmpdir(),'ekg-native-metrics-'));
  let database,built,stage='initialization';const envNames=['SESSION_KEY_FILE','STORAGE_MASTER_KEY_FILE','OIDC_KEY_FILE','LOG_LEVEL'];const old=Object.fromEntries(envNames.map(k=>[k,process.env[k]]));
  const rssBefore=process.memoryUsage().rss,cpuBefore=process.cpuUsage(),lag=monitorEventLoopDelay({resolution:10});lag.enable();
  try {
    // Do not borrow the user's keys. Every fixture and key is random and local.
    process.env.SESSION_KEY_FILE=path.join(dataDir,'session.key');process.env.OIDC_KEY_FILE=path.join(dataDir,'keys','jwks.json');process.env.STORAGE_MASTER_KEY_FILE=path.join(dataDir,'storage.key');process.env.LOG_LEVEL='silent';
    await fs.writeFile(process.env.STORAGE_MASTER_KEY_FILE,randomBytes(32).toString('hex'),{flag:'wx',mode:0o600});
    await fs.mkdir(path.dirname(process.env.OIDC_KEY_FILE),{recursive:true,mode:0o700});
    const {privateKey}=generateKeyPairSync('ec',{namedCurve:'P-256'});
    await fs.writeFile(process.env.OIDC_KEY_FILE,JSON.stringify({keys:[{...privateKey.export({format:'jwk'}),kid:randomUUID(),alg:'ES256',use:'sig'}]}),{flag:'wx',mode:0o600});
    stage='parser'; const parser=await import(moduleUrl('parser-runner'));
    const dataset=representativeDataset(),query=dataset[0].query,text=dataset.map(d=>d.text).join('\n');let nativeMetrics=null;
    const parseFile=path.join(dataDir,'input.blob');await fs.writeFile(parseFile,text,{flag:'wx'});
    const parseStart=performance.now(),extraction=await parser.parseInChild(parseFile,'fixture.txt',{expectedSha256:contentHash(text),...(process.platform==='win32'?{isolation:{mode:'native-strict',dataDir,onMetrics:m=>{nativeMetrics=m;}}}:{})}),parseMs=performance.now()-parseStart;
    assertEqual(extraction.processing_state,'complete','parser completion');
    assertEqual(extraction.text,text,'parser text');
    assertEqual(extraction.chunks.map(chunk=>({id:chunk.id,text:chunk.text,locator:chunk.locator})),text.split('\n').map((line,index)=>({id:'chunk-'+index,text:line,locator:{type:'line',start:index+1,end:index+1}})),'independent expected exact TXT locators');
    stage='new_database_migrations';database=await seedDatabase(adminUrl,runtimeUrl);stage='synthetic_seed';const fixtures=[];for(let user=0;user<workload.users;user++)fixtures.push(await syntheticFixtures(database.seed,dataDir,extraction,dataset));const fixture=fixtures[0];
    console.log('NATIVE_MEASUREMENT_STAGE seed-complete');stage='buildApp';const startup=performance.now(),{buildApp}=await import(moduleUrl('app'));
    built=await buildApp({databaseUrl:database.appUrl,dataDir,jobEnabled:false,production:false,sessionKey:randomBytes(48).toString('hex'),storageKey:randomBytes(32),publicUrl:'http://127.0.0.1:3000',port:3000,...(process.platform==='win32'?{enhancements:{version:1,parserIsolation:{mode:'native-strict'},identity:{},mail:{},processing:{},storage:{}}}:{})});await built.app.ready();
    const startupMs=performance.now()-startup,rssReady=process.memoryUsage().rss;
    const idle=await observeIdle({signal:options.signal});
    // Retrieval histogram excludes migrations/module loading; startup is separate.
    lag.reset();
    let requests=0;const assetTimes=[],assetPaths=new Set();for(const url of ['/','/login','/app']){const at=performance.now(),response=await built.app.inject({url});requests++;assetTimes.push({path:url,status:response.statusCode,ms:performance.now()-at,bytes:response.rawPayload.length,sha256:contentHash(response.rawPayload),coverage:response.statusCode===200?'real built page':'NOT_AVAILABLE: no built web artifact served'});if(response.statusCode===200)for(const match of response.body.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g))assetPaths.add(match[1]);}
    for(const url of [...assetPaths].slice(0,12)){if(++requests>workload.maximum_requests)fail('Asset request budget exceeded');const at=performance.now(),response=await built.app.inject({url});assetTimes.push({path:url,status:response.statusCode,ms:performance.now()-at,bytes:response.rawPayload.length,sha256:contentHash(response.rawPayload),coverage:'actual compiled JS/CSS asset request'});}
    const retrievalSamples=[],times={search_allow:[],search_deny:[],excerpt_allow:[],excerpt_deny:[]},outcomes={exact_search_citations:0,exact_excerpt_citations:0,denied_search_empty:0,denied_excerpt_unavailable:0};
    const excerpt='/api/v1/files/'+fixture.file+'/versions/'+fixture.version+'/excerpt';
    async function request(kind,current=fixture,round=0){const golden=current.goldens[round%dataset.length];if(options.signal?.aborted)fail('Measurement cancelled; cleanup required');if(++requests>workload.maximum_requests)fail('Measurement request budget exceeded');const allow=kind.endsWith('_allow'),headers=current.headers[allow?0:1],search=kind.startsWith('search');const at=performance.now();const response=await built.app.inject({method:search?'POST':'GET',url:search?'/api/v1/search':'/api/v1/files/'+current.file+'/versions/'+current.version+'/excerpt?chunk_ids='+golden.expected.chunk_id+'&chunk_ids=chunk-1',headers,...(search?{payload:{query:golden.query,mode:'keyword',limit:5}}:{})});times[kind].push(performance.now()-at);let json;try{json=response.json();}catch{fail('Synthetic route did not return JSON');}
      if(search&&allow){assertEqual(response.statusCode,200,'allow search status');assertEqual(json.data.items.length,1,'one exact search result');assertEqual(json.data.items[0].citation,golden.expected,'exact search citation');outcomes.exact_search_citations++;}
      if(search&&!allow){assertEqual(response.statusCode,200,'deny search status');assertEqual(json.data.items,[],'deny empty result');outcomes.denied_search_empty++;}
      if(!search&&allow){assertEqual(response.statusCode,200,'allow excerpt status');assertEqual(json.data.citations.find(c=>c.chunk_id===golden.expected.chunk_id),golden.expected,'exact excerpt citation');assertEqual(json.data.chunks.find(c=>c.id===golden.expected.chunk_id)?.text,golden.chunk_text,'exact excerpt bytes');outcomes.exact_excerpt_citations++;}
      if(!search&&!allow){if(![403,404].includes(response.statusCode))fail('Deny excerpt unexpectedly disclosed');outcomes.denied_excerpt_unavailable++;}
      retrievalSamples.push({kind,tenant_id:current.tenant,golden:golden.id,query:golden.query,request_id:json.request_id??null,status:response.statusCode,exact_citation:allow,round,audit_actions_expected:search?['search.start']:allow?['excerpt.start','excerpt.end']:[]});
    }
    stage='authenticated_controls';
    // Four controls are not latency samples; then <=96 bounded measured requests.
    for(const kind of Object.keys(times))await request(kind);for(const values of Object.values(times))values.length=0;
    for(let n=0;n<iterations;n++)for(const kind of Object.keys(times)){const batch=fixtures.slice(0,Math.max(0,workload.maximum_requests-requests));if(!batch.length)break;await Promise.all(batch.map(current=>request(kind,current,n)));}
    const ingest=options.stages?await measureIngestStages(built,database,fixture,()=>{if(++requests>workload.maximum_requests)fail('Stage measurement request budget exceeded');},{parser,dataDir,signal:options.signal}):{state:'NOT_CHECKED',reason:'Run --stages for real upload/queue/parse/review/index timing'};
    const auditCorrelation=await committedAuditCorrelation(database,[...retrievalSamples,...(ingest.requests??[])]),provenance=await measurementProvenance();
    const cpu=process.cpuUsage(cpuBefore),rssEnd=process.memoryUsage().rss;
    lag.disable();
    return {schema:'ekg-native-measurement/v1',mode:'executed',started_at:started,completed_at:new Date().toISOString(),machine:{...measurementHost(),platform:process.platform,arch:process.arch,node:process.versions.node,cpu_count:os.cpus().length,cpu_model_sha256:contentHash(os.cpus()[0]?.model||'unknown'),memory_total_bytes:os.totalmem(),hostname_recorded:false,user_paths_recorded:false,virtualization_used:false},scope:{new_random_temporary_database:true,random_tenants:fixtures.length,accounts:fixtures.length*2,synthetic_files:fixtures.length,input_bytes:Buffer.byteLength(text),iterations,requests,maximum_requests:workload.maximum_requests,jobs_enabled:false,listened:false,cloud_requests:0,authentication:'real database-backed Web cookie + CSRF; no authenticate mock',transport:'Fastify inject; no TCP listener'},startup:{samples:1,module_import_build_ready_ms:startupMs,first_pages:assetTimes,sample_kind:'warm-host fresh app; no cold OS boot claim'},rss:{idle_observation:idle,server_process_scope:'measurement harness-inclusive process; maximum is three snapshots, NOT OS peak',server_process_before_bytes:rssBefore,server_process_ready_bytes:rssReady,server_process_end_bytes:rssEnd,server_process_max_observed_bytes:Math.max(rssBefore,rssReady,rssEnd),parser_child_peak_bytes:nativeMetrics?.peak_rss_bytes??null,parser_child_peak_status:nativeMetrics?'native GetProcessMemoryInfo; distinct from heap/commit':'unknown: no validated native backend on this platform'},event_loop_delay_ms:{scope:'aggregate after idle: built assets, authenticated retrieval, optional ingest, separate candidate parser probe, committed-audit lookup and provenance hashing; excludes setup and idle; use upload_event_loop_ms for upload-only',p50:Number.isFinite(lag.percentile(50))?lag.percentile(50)/1e6:null,p95:Number.isFinite(lag.percentile(95))?lag.percentile(95)/1e6:null,max:lag.max/1e6},cpu_ms:{user:cpu.user/1000,system:cpu.system/1000},latency_ms:Object.fromEntries(Object.entries(times).map(([k,v])=>[k,percentiles(v)])),controls:outcomes,audit_correlation:auditCorrelation,ingest_pipeline:ingest,parser:{format:'txt',samples:1,wall_ms:parseMs,exact_text:true,exact_locator:true,peak_rss_bytes:nativeMetrics?.peak_rss_bytes??null,peak_rss_status:nativeMetrics?'observed by Windows OS':'unknown; no heap-to-RSS substitution',native_metrics:nativeMetrics},workload,retrieval_samples:retrievalSamples,module_layout:{compiled:!!options.compiled,directory:moduleDirectory},dataset:{documents:dataset.map(d=>({id:d.id,query:d.query,relevant_fragment:d.relevant_fragment,exact_fragment_verified:extraction.text.includes(d.relevant_fragment)})),semantic:{status:'FEATURE_NOT_CONFIGURED',claimed:false}},sources:{migrations:database.source,...provenance},limits:plan.limitations};
  }catch(error){error.measurementStage=stage;throw error;}finally{lag.disable();await built?.app.close();await database?.close();await fs.rm(dataDir,{recursive:true,force:true});for(const k of envNames){if(old[k]===undefined)delete process.env[k];else process.env[k]=old[k];}}
}
export async function main(args=process.argv.slice(2)) {
  const options=parseArgs(args,['--help','--execute','--dry-run','--compiled','--stages'],['--iterations','--out','--users','--max-requests']);
  if(options['--help']){console.log('Usage: node --import tsx scripts/measure-native.mjs [--execute | --dry-run] [--iterations 1..24] [--out NEW_JSON] [--users 1..16] [--max-requests 4..1000]\nDefault is a read-only plan. Execute uses local TEST_ADMIN_DATABASE_URL only to create/seed/drop one generated temporary DB, TEST_DATABASE_URL non-super RLS role for real buildApp(jobEnabled=false), Fastify inject bounded <=1000 authenticated synthetic requests, and production parser child. No TCP listener/cloud/user browser/virtualization. Child peak RSS is explicitly unknown unless genuinely observable; no SLA thresholds. Output omits credentials, URLs, hostname, username and paths.');return;}
  if(options['--execute']&&options['--dry-run'])fail('Choose execute or dry-run');
  const iterations=numberOption(options['--iterations'],5,24),plan=measurementPlan(iterations);
  const workload=measurementWorkload({iterations,users:numberOption(options['--users'],1,16),maxRequests:numberOption(options['--max-requests'],100,1000)});
  const controller=new AbortController();const cancel=()=>controller.abort();process.once('SIGINT',cancel);process.once('SIGTERM',cancel);let result;try{result=options['--execute']?await measureNative(iterations,{users:workload.users,maxRequests:workload.maximum_requests,signal:controller.signal,compiled:!!options['--compiled'],stages:!!options['--stages']}):{mode:'dry-run',database_created:false,...plan,workload};}finally{process.removeListener('SIGINT',cancel);process.removeListener('SIGTERM',cancel);}
  if(options['--out']){const output=path.resolve(options['--out']);await noSymlinks(output,{allowMissing:true});await noSymlinks(path.dirname(output));await fs.writeFile(output,JSON.stringify(result,null,2)+'\n',{flag:'wx',mode:0o600});}
  console.log(JSON.stringify(result,null,2));return result;
}
if(isMain(import.meta.url))main().catch(error=>{console.error(error.safe?error.message:'Native synthetic measurement failed at '+(error.measurementStage||'unknown')+' code '+(/^[A-Z0-9_]{1,60}$/.test(error.code||'')?error.code:'WITHHELD')+'; URLs/passwords/key material/path details withheld. Temporary resources cleanup attempted.');process.exitCode=1;});
