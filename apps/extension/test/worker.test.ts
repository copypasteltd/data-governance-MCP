import test from 'node:test';import assert from 'node:assert/strict';import { createHash } from 'node:crypto';
import { extensionId, root, id, version } from './fixtures';
import { confirmationForPlan } from '../src/schema';
const actorId='33333333-3333-4333-8333-333333333333',tenantId='44444444-4444-4444-8444-444444444444',uploadId='55555555-5555-4555-8555-555555555555',planId='66666666-6666-4666-8666-666666666666';
const access='synthetic_access_fixture_never_a_real_credential',refresh='synthetic_refresh_fixture_never_a_real_credential',base='http://127.0.0.1:3000';
const binary=new TextEncoder().encode('user-selected synthetic file');const digest=createHash('sha256').update(binary).digest('hex');
const local:Record<string,unknown>={},session:Record<string,unknown>={};const history:{url:string;options:RequestInit}[]=[];const events:string[]=[];let listener:(message:unknown,sender:unknown,reply:(r:any)=>void)=>boolean|void;let action:(tab:unknown)=>void;
function storage(data:Record<string,unknown>,area:string){return {get:async()=>({...data}),set:async(value:Record<string,unknown>)=>{events.push(area+':set');Object.assign(data,structuredClone(value));},clear:async()=>{events.push(area+':clear');for(const key of Object.keys(data))delete data[key];},remove:async(key:string|string[])=>{for(const entry of Array.isArray(key)?key:[key])delete data[entry];},setAccessLevel:async(value:unknown)=>{assert.deepEqual(value,{accessLevel:'TRUSTED_CONTEXTS'});events.push(area+':trusted');}};}
Object.assign(globalThis,{__EKG_PROFILES__:[{id:'local',label:'Synthetic local profile',publicBase:base,clientId:'ekg-extension'}],__BUILD_KIND__:'development',chrome:{
 runtime:{id:extensionId,getURL:(path:string)=>root+path,sendMessage:async()=>undefined,onMessage:{addListener:(value:typeof listener)=>{listener=value;}},onInstalled:{addListener:()=>{}},onStartup:{addListener:()=>{}}},
 storage:{session:storage(session,'session'),local:storage(local,'local')},
 identity:{getRedirectURL:()=> 'https://'+extensionId+'.chromiumapp.org/oauth2',launchWebAuthFlow:async({url}:{url:string})=>{const value=new URL(url);assert.equal(value.searchParams.get('resource'),base+'/api');assert.equal(value.searchParams.get('code_challenge_method'),'S256');assert.equal(value.searchParams.has('nonce'),false);assert.equal(value.searchParams.has('client_secret'),false);assert.ok(value.searchParams.get('scope')?.includes('offline_access'));return 'https://'+extensionId+'.chromiumapp.org/oauth2?code=synthetic_code&state='+value.searchParams.get('state');}},
 action:{onClicked:{addListener:(value:typeof action)=>{action=value;}}},sidePanel:{open:async()=>{events.push('sidepanel:open');}},tabs:{create:async()=>{},query:async()=>[{id:3,url:'https://docs.example.invalid/',windowId:1}]},scripting:{executeScript:async()=>[]}
}});
const item={id,client_item_id:id,file_name:'synthetic.txt',size_bytes:binary.length,sha256:digest,intent:'create' as const,tag_ids:[],owner_id:actorId};
const plan={id:planId,space_id:version,revision:1,snapshot_revision:1,payload_digest:'b'.repeat(64),expires_at:new Date(Date.now()+1800000).toISOString(),items:[item]};
const upload={id:uploadId,plan_id:planId,item_id:id,part_size:262144,plan_revision:1,plan_digest:plan.payload_digest,expires_at:new Date(Date.now()+86400000).toISOString(),parts:[],state:'uploading'};
globalThis.fetch=(async(input:string|URL|Request,options:RequestInit={})=>{const url=String(input);history.push({url,options});assert.equal(options.credentials,'omit');assert.equal(options.redirect,'error');const json=(value:unknown)=>new Response(JSON.stringify(value),{status:200,headers:{'Content-Type':'application/json'}});const result=(data:unknown)=>json({request_id:'synthetic-trace',data});
 if(url.endsWith('/openid-configuration'))return json({issuer:base+'/oidc',authorization_endpoint:base+'/oidc/auth',token_endpoint:base+'/oidc/token',revocation_endpoint:base+'/oidc/token/revocation',response_types_supported:['code'],code_challenge_methods_supported:['S256']});
 if(url.endsWith('/oidc/token')){const body=options.body as URLSearchParams;assert.equal(body.get('resource'),base+'/api');assert.equal(body.get('client_id'),'ekg-extension');return json({access_token:access,token_type:'Bearer',expires_in:300,refresh_token:refresh});}
 if(url.endsWith('/token/revocation')){assert.equal((options.body as URLSearchParams).get('token_type_hint'),'refresh_token');assert.equal((session.context as any)?.session,null);return new Response(null,{status:200});}
 assert.equal((options.headers as Record<string,string>).Authorization,'Bearer '+access);
 if(options.method==='POST'||options.method==='PUT'){assert.match((options.headers as Record<string,string>)['Idempotency-Key']!,/^[A-Za-z0-9_-]{16,80}$/);assert.equal((options.headers as Record<string,string>)['X-CSRF-Token'],undefined);}
 if(url.endsWith('/me'))return result({actor:{id:actorId,name:'合成员工',email:'employee@example.invalid',tenant_id:tenantId,roles:['employee']},tenants:[{tenant_id:tenantId,tenant_name:'合成企业',state:'active'}],csrf_token:'must_not_leave_worker'});
 if(url.endsWith('/me/targets'))return result({spaces:[{id:version,name:'合成收件区'}]});
 if(url.endsWith('/search')){assert.deepEqual(JSON.parse(options.body as string),{query:'合成',limit:20,offset:0,mode:'keyword'});return result({items:[{id,title:'合成参考',version_id:version,snippet:'合成片段',citation:{uri:base+'/app/files/'+id+'?version='+version}}],retrieval_mode:'keyword'});}
 if(url.endsWith('/ingest-plans')||url.endsWith('/ingest-plans/'+planId))return result(plan);
 if(url.endsWith('/uploads')||url.endsWith('/uploads/'+uploadId)){if(options.method==='POST')assert.deepEqual(JSON.parse(options.body as string),{plan_id:planId,item_id:id,part_size:262144});return result(upload);}
 if(url.endsWith('/parts/1')){assert.deepEqual(options.body,binary);return result({part_number:1});}
 if(url.endsWith('/complete')){assert.deepEqual(JSON.parse(options.body as string),{});return result({candidate_id:version,state:'staged'});}
 if(url.endsWith('/commit')){assert.deepEqual(JSON.parse(options.body as string),{snapshot_revision:1});assert.equal((options.headers as Record<string,string>)['If-Match'],'1');return result({id:version,state:'queued_review'});}
 if(url.endsWith('/tasks'))return result({items:[{id,kind:'task',state:'running',body:'must_not_leave_worker'}],next_offset:null});
 throw new Error('Unexpected route: '+url);
}) as typeof fetch;
await import('../src/worker');
const sender={id:extensionId,url:root+'sidepanel.html',documentId:'trusted-ui'};const send=(message:unknown,from:unknown=sender)=>new Promise<any>(resolve=>listener(message,from,resolve));
test('worker end-to-end broker simulation: login, plan, confirmed 1-based upload, queued review, logout',async()=>{
 action({windowId:1});assert.equal(events[0],'sidepanel:open');
 const hello=await send({v:1,type:'UI_HELLO'});assert.equal(hello.ok,true);let auth={v:1,nonce:hello.data.nonce,generation:hello.data.generation};
 assert.equal((await send({...auth,type:'SEARCH',query:'合成'},{...sender,url:'https://evil.invalid'})).ok,false);
 assert.equal((await send({v:1,type:'CAPTURE_READY',injection_id:id,generation:1},{id:extensionId,tab:{id:3},frameId:0,documentId:'page',url:'https://docs.example.invalid/'})).ok,false);
 const login=await send({...auth,type:'LOGIN'});assert.equal(login.ok,true);assert.equal(login.data.me.tenants[0].name,'合成企业');assert.equal(JSON.stringify(login).includes(access),false);assert.equal(JSON.stringify(login).includes(refresh),false);assert.equal(JSON.stringify(login).includes('csrf_token'),false);
 assert.ok(events.indexOf('session:trusted')<events.indexOf('session:set'));assert.equal(JSON.stringify(local).includes(access),false);assert.equal(JSON.stringify(local).includes(refresh),false);
 const connected=await send({v:1,type:'UI_HELLO'});auth={v:1,nonce:connected.data.nonce,generation:connected.data.generation};
 const found=await send({...auth,type:'SEARCH',query:'合成'});assert.equal(found.data.items.length,1);
 const planned=await send({...auth,type:'PLAN',space_id:version,items:[{client_item_id:id,file_name:'synthetic.txt',size_bytes:binary.length,sha256:digest,intent:'create',tag_ids:[]}]});assert.equal(planned.ok,true);
 assert.equal((await send({...auth,type:'UPLOAD_CREATE',plan_id:planId,item_id:id})).error.code,'CONFIRM_REQUIRED');
 assert.equal((await send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:1,summary:confirmationForPlan(plan)})).ok,true);
 assert.equal((await send({...auth,type:'UPLOAD_CREATE',plan_id:planId,item_id:id})).ok,true);
 const recovered=await send({...auth,type:'UPLOAD_READ',upload_id:uploadId});assert.equal(recovered.ok,true);
 assert.equal((await send({...auth,type:'UPLOAD_CHUNK',upload_id:uploadId,part_number:1,chunk_index:0,data:Buffer.from(binary).toString('base64')})).error.code,'CONFIRM_REQUIRED');
 const tampered={...confirmationForPlan(plan),space_id:actorId};assert.equal((await send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:1,summary:tampered})).error.code,'SNAPSHOT_CHANGED');
 await send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:1,summary:confirmationForPlan(plan)});
 await send({...auth,type:'INVALIDATE_PLAN',plan_id:planId});assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).error.code,'CONFIRM_REQUIRED');
 await send({...auth,type:'CONFIRM_PLAN',plan_id:planId,snapshot_revision:1,summary:confirmationForPlan(plan)});
 assert.equal((await send({...auth,type:'UPLOAD_CHUNK',upload_id:uploadId,part_number:1,chunk_index:0,data:Buffer.from(binary).toString('base64')})).ok,true);
 assert.equal((await send({...auth,type:'UPLOAD_PART',upload_id:uploadId,part_number:1,sha256:digest})).ok,true);
 assert.equal((await send({...auth,type:'UPLOAD_COMPLETE',upload_id:uploadId})).data.state,'staged');
 assert.equal((await send({...auth,type:'COMMIT',plan_id:planId,snapshot_revision:1})).data.state,'queued_review');
 const status=await send({...auth,type:'STATUS'});assert.ok(!JSON.stringify(status).includes('create_key'));assert.ok(!JSON.stringify(status).includes('complete_key'));assert.ok(!JSON.stringify(status).includes('commit_key'));
 const tasks=await send({...auth,type:'TASKS'});assert.equal(tasks.data.items[0].state,'running');assert.equal(JSON.stringify(tasks).includes('must_not_leave_worker'),false);
 const now=Date.now;const expiry=(session.context as any).session.expiresAt;Date.now=()=>expiry-10000;try{const responses=await Promise.all([send({...auth,type:'TASKS'}),send({...auth,type:'TASKS'})]);assert.ok(responses.every(x=>x.ok));assert.equal(history.filter(x=>x.url.endsWith('/oidc/token')&&(x.options.body as URLSearchParams).get('grant_type')==='refresh_token').length,1);}finally{Date.now=now;}
 assert.equal((await send({...auth,type:'LOGOUT'})).data.remoteRevoked,true);
 assert.equal((session.context as any).session,null);assert.deepEqual(local.recovery,[]);assert.equal((await send({...auth,type:'SEARCH',query:'合成'})).ok,false);
 assert.ok(history.some(x=>x.url.endsWith('/parts/1')));assert.ok(history.every(x=>!x.url.includes('/draft-preview')));
});
