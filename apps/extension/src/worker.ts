import { z } from 'zod';
import { planSchema, searchSchema } from '@ekg/contracts';
import { authorize, randomNonce, refresh, revoke, sha256, type Session } from './auth';
import { BrokerError, requestApi } from './api';
import { collectPage } from './capture';
import { receiveCapture, type CaptureBinding } from './capture-guard';
import { bytes, checkSize, controlledUri, helloSchema, isUiSender, isUiPortSender, UI_PORT_NAME, LIMITS, safeSourceUrl, uiMessageSchema, planDto, confirmationForPlan, sameConfirmation, recoveryDto } from './schema';
import type { Capture, Me, Plan, Profile, Recovery, SearchItem, Status, Target, Upload } from './types';

const profiles=__EKG_PROFILES__;
const origins=profiles.map(p=>p.publicBase);
const uuid=z.string().uuid();
const uploadDto=z.object({id:uuid,plan_id:uuid,item_id:uuid.optional(),client_item_id:uuid.optional(),part_size:z.literal(262144),expires_at:z.string().datetime(),plan_revision:z.number().int().positive(),plan_digest:z.string().regex(/^[a-f0-9]{64}$/),parts:z.array(z.object({part_number:z.number().int().min(1).max(400),sha256:z.string().regex(/^[a-f0-9]{64}$/),size_bytes:z.number().int().positive().max(LIMITS.part)})).max(400),candidate_id:uuid.nullable().optional(),submission_id:uuid.nullable().optional(),state:z.string().max(100).optional()});
const meDto=z.object({actor:z.object({id:uuid,name:z.string().max(300),email:z.string().max(254),tenant_id:uuid.nullable(),roles:z.array(z.string()).max(30)}),tenants:z.array(z.union([z.object({id:uuid,name:z.string().max(200)}),z.object({tenant_id:uuid,tenant_name:z.string().max(200)}).transform(x=>({id:x.tenant_id,name:x.tenant_name}))])).max(500)});
let generation=1;let selected=profiles[0]!.id;let session:Session|null=null;let me:Me|null=null;let targets:Target[]=[];let capture:Capture|null=null;let recovering:Recovery[]=[];let authBusy=false;
let initPromise:Promise<void>|undefined;
let refreshFlight:{epoch:number;promise:Promise<Session>}|null=null;
const peers=new Map<string|symbol,{nonce:string;url:string}>();
const uiPorts=new Map<symbol,{port:ChromePort;sender:ChromeSender}>();
const pendingCaptures=new Map<string,CaptureBinding>();
const plans=new Map<string,{plan:Plan;confirmed:boolean;spaceId?:string;keys:Map<string,string>}>();
const activeUploads=new Map<string,{planId:string;item:Plan['items'][number];record:Recovery}>();
const assemblies=new Map<string,{uploadId:string;partNumber:number;next:number;chunks:Uint8Array[];size:number}>();
const controllers=new Set<AbortController>();
const partInFlight=new Set<string>();
const profile=():Profile=>profiles.find(x=>x.id===selected)!;
function requireError(code:string,message:string):never{throw new BrokerError(code,message);}
async function init(){
 if(!initPromise)initPromise=(async()=>{
  await chrome.storage.session.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
  await chrome.storage.local.setAccessLevel({accessLevel:'TRUSTED_CONTEXTS'});
  const persisted=await chrome.storage.session.get(['context']);
  const local=await chrome.storage.local.get(['profile_id','recovery','plan_recovery']);
  if(typeof local.profile_id==='string'&&profiles.some(x=>x.id===local.profile_id))selected=local.profile_id;
  const saved=persisted.context as {generation?:number;session?:Session}|undefined;
  if(saved?.generation&&Number.isSafeInteger(saved.generation))generation=saved.generation;
  if(saved?.session&&saved.session.profileId===selected&&(saved.session.expiresAt>Date.now()||(saved.session.refreshToken&&Number(saved.session.refreshDeadline)>Date.now()))&&typeof saved.session.accessToken==='string')session=saved.session;
  if(Array.isArray(local.recovery))recovering=local.recovery.slice(-10).flatMap(raw=>{const parsed=recoveryDto.safeParse(raw);return parsed.success&&parsed.data.profile_id===selected?[parsed.data]:[];});
  restorePlans(local.plan_recovery);
 })();await initPromise;
}
function restorePlans(savedPlans:unknown){
 if(Array.isArray(savedPlans)&&session?.actorId&&session.tenantId)for(const saved of savedPlans.slice(-10)){
   const entry=z.object({profile_id:z.string(),actor_id:uuid,tenant_id:uuid,plan:planDto,keys:z.array(z.tuple([z.string().max(200),z.string().regex(/^[A-Za-z0-9_-]{16,80}$/)])).max(30)}).safeParse(saved);
   if(entry.success&&!plans.has(entry.data.plan.id)&&entry.data.profile_id===selected&&entry.data.actor_id===session.actorId&&entry.data.tenant_id===session.tenantId)plans.set(entry.data.plan.id,{plan:entry.data.plan,confirmed:false,keys:new Map(entry.data.keys)});
  }
}
async function persist(){await chrome.storage.session.set({context:{generation,session}});}
async function savePlans(){
 const auth=await requireSession();
 await chrome.storage.local.set({plan_recovery:[...plans.values()].slice(-10).map(record=>({profile_id:selected,actor_id:auth.actorId,tenant_id:auth.tenantId,plan:record.plan,keys:[...record.keys]}))});
}
async function saveRecovery(){await chrome.storage.local.set({recovery:recovering.slice(-10)});}
async function dropContext(clearRecovery:boolean){
 generation++;for(const controller of controllers)controller.abort();controllers.clear();session=null;me=null;targets=[];capture=null;plans.clear();activeUploads.clear();assemblies.clear();pendingCaptures.clear();partInFlight.clear();peers.clear();
 await chrome.storage.session.clear();await persist();void chrome.runtime.sendMessage({v:1,type:'CONTEXT_INVALIDATED',generation}).catch(()=>{});if(clearRecovery){recovering=[];await saveRecovery();await chrome.storage.local.remove(['plan_recovery','pending_plan']);}
}
async function requireSession(){
 if(!session)requireError('LOGIN_REQUIRED','请先完成个人授权。企业在同意页选择。');
 if(session.expiresAt>Date.now()+30000)return session;
 const current=session,chosen=profile(),epoch=generation;
 if(!current.refreshToken||!current.refreshDeadline||Date.now()>=current.refreshDeadline){await dropContext(false);requireError('TOKEN_EXPIRED','授权已过期，请重新登录同一企业后查询原上传。');}
 if(!refreshFlight||refreshFlight.epoch!==epoch){
  const promise=(async()=>{try{const next=await refresh(chosen,current);if(epoch!==generation||session!==current){void revoke(chosen,next.refreshToken??next.accessToken,next.refreshToken?'refresh_token':'access_token');requireError('CONTEXT_CHANGED','旧授权刷新结果已丢弃。');}session=next;await persist();return next;}catch(error){if(epoch===generation&&session===current)await dropContext(false);throw error instanceof BrokerError?error:new BrokerError('TOKEN_EXPIRED','刷新失败或结果未知，请重新个人授权；原上传先查状态再恢复。');}finally{if(refreshFlight?.epoch===epoch)refreshFlight=null;}})();refreshFlight={epoch,promise};
 }
 return refreshFlight.promise;
}
async function api<T>(path:string,options:Parameters<typeof requestApi<T>>[3]={}):Promise<T>{
 const auth=await requireSession();const epoch=generation;const controller=new AbortController();const timeout=setTimeout(()=>controller.abort(),30000);controllers.add(controller);
 try{const result=await requestApi<T>(profile(),auth.accessToken,path,{...options,signal:controller.signal});if(epoch!==generation)requireError('CONTEXT_CHANGED','连接或企业已变化，旧结果已丢弃。');return result;}
 catch(error){if(epoch===generation&&session===auth&&error instanceof BrokerError&&['HTTP_401','UNAUTHENTICATED','TOKEN_EXPIRED','AUTH_REQUIRED','INVALID_TOKEN'].includes(error.code)){await dropContext(false);}throw error;}
 finally{clearTimeout(timeout);controllers.delete(controller);}
}
async function refreshContext(){
 me=meDto.parse(await api<unknown>('/api/v1/me'));
 if(!me.actor.tenant_id)requireError('TENANT_REQUIRED','请重新授权并在同意页选择企业。');
 const auth=await requireSession();if(auth.actorId&& (auth.actorId!==me.actor.id||auth.tenantId!==me.actor.tenant_id)){await dropContext(true);requireError('CONTEXT_CHANGED','主体或企业发生变化，请重新授权。');}
 auth.actorId=me.actor.id;auth.tenantId=me.actor.tenant_id;await persist();restorePlans((await chrome.storage.local.get(['plan_recovery'])).plan_recovery);
 const result=z.object({spaces:z.array(z.object({id:uuid,name:z.string().max(200),kind:z.string().max(100).optional()})).max(500)}).parse(await api('/api/v1/me/targets'));targets=result.spaces;
 recovering=recovering.filter(r=>r.actor_id===auth.actorId&&r.tenant_id===auth.tenantId&&r.profile_id===auth.profileId);await saveRecovery();
}
function status():Status{return {profileId:selected,generation,authenticated:!!session&&(session.expiresAt>Date.now()||!!session.refreshToken&&Number(session.refreshDeadline)>Date.now()),me,targets,expiresAt:session?.expiresAt??null,capture:capture?{id:capture.id,title:capture.title,source_url:capture.source_url,mode:capture.mode,byte_length:capture.byte_length,partial:capture.partial}:null,plan_recovery:[...plans.values()].map(({plan})=>({id:plan.id,revision:plan.revision,space_id:plan.space_id})),recovery:recovering.map(({create_key,complete_key,commit_key,...record})=>record)};}
function keyFor(planId:string,operation:string){const plan=plans.get(planId);if(!plan)requireError('PLAN_NOT_ACTIVE','计划已休眠或切换，请查询原上传恢复。');let key=plan.keys.get(operation);if(!key){key=crypto.randomUUID();plan.keys.set(operation,key);}return key;}
function confirmedPlan(planId:string,revision?:number){const record=plans.get(planId);if(!record?.confirmed)requireError('CONFIRM_REQUIRED','请先核对目标、文件和hash并明确确认。');if(revision!==undefined&&revision!==record.plan.revision)requireError('SNAPSHOT_CHANGED','计划修订已变化，请重新生成预览。');return record;}
async function handleUi(raw:unknown,sender:ChromeSender,transportKey?:symbol):Promise<unknown>{
 await init();checkSize(raw);
 const portBound=transportKey!==undefined&&uiPorts.get(transportKey)?.sender===sender;
 if(transportKey!==undefined&&!portBound)requireError('CONTEXT_CHANGED','侧栏连接已关闭。');
 if(!(portBound?isUiPortSender(sender,chrome.runtime.id,chrome.runtime.getURL('')):isUiSender(sender,chrome.runtime.id,chrome.runtime.getURL(''))))requireError('UNTRUSTED_SENDER','消息来源不受信任。');
 const peerKey=portBound?transportKey!:sender.documentId!;
 if(helloSchema.safeParse(raw).success){
  if(peers.size>12)peers.clear();const nonce=randomNonce();peers.set(peerKey,{nonce,url:sender.url!});return {nonce,generation,profiles,buildKind:__BUILD_KIND__,redirectUri:chrome.identity.getRedirectURL('oauth2')};
 }
 const parsed=uiMessageSchema.safeParse(raw);const peer=peers.get(peerKey);
 if(!parsed.success){
  const invalidEdit=z.object({v:z.literal(1),nonce:z.string(),generation:z.number().int(),type:z.enum(['CONFIRM_PLAN','PLAN','INVALIDATE_PLAN']),plan_id:uuid.optional()}).passthrough().safeParse(raw);
  if(invalidEdit.success&&peer?.nonce===invalidEdit.data.nonce&&peer.url===sender.url&&invalidEdit.data.generation===generation){
   if(invalidEdit.data.plan_id){const current=plans.get(invalidEdit.data.plan_id);if(current)current.confirmed=false;}else for(const current of plans.values())current.confirmed=false;
  }
  requireError('INVALID_MESSAGE','输入不符合要求；编辑后的旧确认不可继续使用，请重新核对。');
 }
 const message=parsed.data;
 if(!peer||peer.nonce!==message.nonce||peer.url!==sender.url||message.generation!==generation)requireError('CONTEXT_CHANGED','侧栏已失效，请重新同步连接；旧内容已丢弃。');
 const optionPage=sender.url===chrome.runtime.getURL('options.html');
 if(optionPage&&!['STATUS','LOGIN','LOGOUT','PROFILE_SELECT','OPEN_WEB'].includes(message.type))requireError('UNTRUSTED_OPERATION','该页面不提供此操作。');
 switch(message.type){
  case 'STATUS':if(session){await refreshContext();}return status();
  case 'PROFILE_SELECT':{
   if(authBusy)requireError('AUTH_PENDING','个人授权仍在进行，请先结束授权窗口。');
   if(!profiles.some(p=>p.id===message.profile_id))requireError('PROFILE_UNKNOWN','端点未包含在本构建包中。');
   const old=session,oldProfile=profile();await dropContext(true);selected=message.profile_id;await chrome.storage.local.set({profile_id:selected});
   const remoteRevoked=old?await revoke(oldProfile,old.refreshToken??old.accessToken,old.refreshToken?'refresh_token':'access_token'):true;return {...status(),remoteRevoked};
  }
  case 'LOGIN':{
   if(authBusy)requireError('AUTH_PENDING','个人授权仍在进行。');authBusy=true;
   const old=session,chosen=profile();await dropContext(false);const epoch=generation;
   try{if(old)await revoke(chosen,old.refreshToken??old.accessToken,old.refreshToken?'refresh_token':'access_token');const token=await authorize(chosen);if(epoch!==generation){void revoke(chosen,token.refreshToken??token.token,token.refreshToken?'refresh_token':'access_token');requireError('CONTEXT_CHANGED','授权上下文已变化。');}session={profileId:chosen.id,accessToken:token.token,expiresAt:token.expiresAt,refreshToken:token.refreshToken,refreshDeadline:token.refreshDeadline,actorId:'',tenantId:''};await persist();await refreshContext();return status();}
   catch(error){const failed=session;await dropContext(false);if(failed)void revoke(chosen,failed.refreshToken??failed.accessToken,failed.refreshToken?'refresh_token':'access_token');throw error;}finally{authBusy=false;}
  }
  case 'LOGOUT':{
   const old=session,chosen=profile();await dropContext(true);return {...status(),remoteRevoked:old?await revoke(chosen,old.refreshToken??old.accessToken,old.refreshToken?'refresh_token':'access_token'):true};
  }
  case 'SEARCH':{
   const body=searchSchema.parse({query:message.query,limit:20,offset:0,mode:'keyword'});const response=await api<Record<string,unknown>>('/api/v1/search',{method:'POST',body,key:crypto.randomUUID()});
   const rawItems=z.array(z.object({id:uuid,title:z.string().max(400),version_id:uuid,snippet:z.string().max(16000).optional(),citation:z.object({uri:z.string().max(4096),label:z.string().max(500).optional()}).optional(),citations:z.array(z.object({uri:z.string().max(4096),label:z.string().max(500).optional()})).max(6).optional()})).max(20).parse(response.items);
   const items:SearchItem[]=rawItems.flatMap(item=>{const citation=item.citation??item.citations?.[0];if(!citation)return [];return [{id:item.id,title:item.title,version_id:item.version_id,snippet:item.snippet??'',citation:{...citation,uri:controlledUri(citation.uri,profile().publicBase)}}];});
   return {items,retrieval_mode:'keyword',partial:rawItems.length!==items.length};
  }
  case 'CAPTURE':{
   await requireSession();if(pendingCaptures.size)requireError('CAPTURE_BUSY','已有主动采集进行中，请等待完成。');const [tab]=await chrome.tabs.query({active:true,lastFocusedWindow:true});if(!tab?.id||!tab.url)requireError('TAB_UNAVAILABLE','当前页面不可采集。');
   const sourceUrl=safeSourceUrl(tab.url,origins);const id=crypto.randomUUID();const epoch=generation;capture=null;
   const binding:CaptureBinding={injectionId:id,tabId:tab.id,sourceUrl,generation:epoch,mode:message.mode,expiresAt:Date.now()+60000,next:0,bytes:0,chunks:[]};pendingCaptures.set(id,binding);
   try{const results=await chrome.scripting.executeScript({target:{tabId:tab.id,frameIds:[0]},world:'ISOLATED',func:collectPage,args:[id,epoch,message.mode,[...origins]]});if(epoch!==generation||!capture||!results[0]?.documentId||results[0].documentId!==binding.documentId)requireError('CAPTURE_FAILED','页面变化或采集未完成，请重新主动采集。');return status().capture;}
   finally{pendingCaptures.delete(id);binding.chunks=[];}
  }
  case 'CAPTURE_READ':{
   if(!capture||capture.id!==message.capture_id)requireError('CAPTURE_EXPIRED','采集预览已清理，请重新主动采集。');
   let text='',offset=message.offset,count=0;for(const char of capture.text.slice(offset)){const size=bytes(char);if(count+size>LIMITS.textChunk)break;text+=char;offset+=char.length;count+=size;}return {text,next_offset:offset<capture.text.length?offset:null};
  }
  case 'CAPTURE_CLEAR':capture=null;return {};
  case 'PLAN':{
   for(const current of plans.values())current.confirmed=false;
   await requireSession();if(!targets.some(x=>x.id===message.space_id))requireError('TARGET_UNAVAILABLE','目标不在当前可写空间清单，请刷新。');
   const total=message.items.reduce((sum,item)=>sum+item.size_bytes,0);if(total>LIMITS.batch)requireError('BATCH_TOO_LARGE','本批总量最多100MiB。');
   for(const item of message.items)if(item.source_url)safeSourceUrl(item.source_url,origins);
   if(plans.size>=10)requireError('PLAN_LIMIT','本次会话计划过多，请在Web核对原任务后重新授权。');
   const body=planSchema.parse({space_id:message.space_id,items:message.items}),auth=await requireSession();
   const saved=await chrome.storage.local.get(['pending_plan']);
   const pending=saved.pending_plan as {profile_id:string;actor_id:string;tenant_id:string;body:unknown;key:string}|undefined;
   if(pending&&(pending.profile_id!==selected||pending.actor_id!==auth.actorId||pending.tenant_id!==auth.tenantId||!sameConfirmation(pending.body,body)))requireError('PLAN_RESULT_UNKNOWN','原计划创建结果未知，不可更换目标或幂等键重投；请在Web核对原任务。');
   const planKey=pending?.key??crypto.randomUUID();
   await chrome.storage.local.set({pending_plan:{profile_id:selected,actor_id:auth.actorId,tenant_id:auth.tenantId,body,key:planKey}});
   const plan=planDto.parse(await api('/api/v1/ingest-plans',{method:'POST',body,key:planKey}));
   plans.set(plan.id,{plan,confirmed:false,spaceId:message.space_id,keys:new Map()});await savePlans();await chrome.storage.local.remove('pending_plan');return plan;
  }
  case 'CONFIRM_PLAN':{
   const current=plans.get(message.plan_id);if(current)current.confirmed=false;
   if(!current||current.plan.revision!==message.snapshot_revision||!sameConfirmation(message.summary,confirmationForPlan(current.plan)))requireError('SNAPSHOT_CHANGED','计划、原文件/基础版本或来源摘要不一致，请重新核对。');
   current.confirmed=true;return {confirmed:true};
  }
  case 'INVALIDATE_PLAN':{const current=plans.get(message.plan_id);if(current)current.confirmed=false;return {invalidated:true};}
  case 'UPLOAD_CREATE':{
   const plan=confirmedPlan(message.plan_id);const item=plan.plan.items.find(x=>x.id===message.item_id);if(!item)requireError('ITEM_NOT_IN_PLAN','条目不属于当前确认计划。');
   if([...activeUploads.values()].filter(x=>x.planId===message.plan_id).length>=LIMITS.files)requireError('UPLOAD_LIMIT','上传数量超限。');
   const createKey=keyFor(message.plan_id,'create:'+item.id);keyFor(message.plan_id,'complete:'+item.id);keyFor(message.plan_id,'commit');await savePlans();const upload=uploadDto.parse(await api('/api/v1/uploads',{method:'POST',body:{plan_id:message.plan_id,item_id:item.id,part_size:LIMITS.part},key:createKey}));
   if(upload.plan_id!==plan.plan.id||upload.item_id!==item.id||upload.plan_revision!==plan.plan.revision||upload.plan_digest!==plan.plan.payload_digest||!Number.isFinite(Date.parse(upload.expires_at))||Date.parse(upload.expires_at)<=Date.now())requireError('RECOVERY_MISMATCH','服务端租约不匹配已确认原计划，不传输正文。');
   const auth=await requireSession();const record:Recovery={profile_id:selected,actor_id:auth.actorId,tenant_id:auth.tenantId,plan_id:plan.plan.id,space_id:plan.plan.space_id,plan_digest:plan.plan.payload_digest,item_id:item.id,snapshot_revision:plan.plan.revision,upload_id:upload.id,client_item_id:item.client_item_id,file_name:item.file_name,size_bytes:item.size_bytes,sha256:item.sha256,part_size:LIMITS.part,lease_expires_at:upload.expires_at,create_key:createKey,complete_key:keyFor(plan.plan.id,'complete:'+item.id),commit_key:keyFor(plan.plan.id,'commit')};
   activeUploads.set(upload.id,{planId:plan.plan.id,item,record});recovering=recovering.filter(x=>x.upload_id!==upload.id);recovering.push(record);await saveRecovery();return upload;
  }
  case 'PLAN_READ':{
   await requireSession();const current=plans.get(message.plan_id);if(!current)requireError('RECOVERY_NOT_FOUND','没有原主体的计划定位，请在Web查询。');
   current.confirmed=false;const plan=planDto.parse(await api('/api/v1/ingest-plans/'+message.plan_id));
   if(!sameConfirmation(confirmationForPlan(plan),confirmationForPlan(current.plan)))requireError('RECOVERY_MISMATCH','原计划摘要或修订已变化，不可将旧租约转投新计划。');
   return plan;
  }
  case 'UPLOAD_READ':{
   const auth=await requireSession();const record=recovering.find(r=>r.upload_id===message.upload_id&&r.profile_id===selected&&r.actor_id===auth.actorId&&r.tenant_id===auth.tenantId);if(!record)requireError('RECOVERY_NOT_FOUND','无当前主体可恢复的定位，请在Web核对任务。');
   const upload=uploadDto.parse(await api('/api/v1/uploads/'+message.upload_id));const plan=planDto.parse(await api('/api/v1/ingest-plans/'+upload.plan_id));
   const item=plan.items.find(x=>x.client_item_id===record.client_item_id);
   if(!item||upload.plan_id!==record.plan_id||upload.item_id!==record.item_id||item.id!==record.item_id||plan.id!==record.plan_id||plan.space_id!==record.space_id||plan.payload_digest!==record.plan_digest||plan.revision!==record.snapshot_revision||upload.plan_revision!==plan.revision||upload.plan_digest!==plan.payload_digest||item.file_name!==record.file_name||item.sha256!==record.sha256||item.size_bytes!==record.size_bytes||Date.parse(upload.expires_at)<=Date.now())requireError('RECOVERY_MISMATCH','租约/内容/修订已变化或过期。保留原件并在Web处理，不自动重投。');
   const keys=new Map<string,string>(plans.get(plan.id)?.keys);keys.set('create:'+item.id,record.create_key);keys.set('complete:'+item.id,record.complete_key);keys.set('commit',record.commit_key);
   plans.set(plan.id,{plan,confirmed:false,keys});await savePlans();activeUploads.set(upload.id,{planId:plan.id,item,record});return {upload,plan};
  }
  case 'UPLOAD_CHUNK':{
   const upload=activeUploads.get(message.upload_id);if(!upload)requireError('UPLOAD_NOT_ACTIVE','先查询合法租约并确认计划。');confirmedPlan(upload.planId);
   if(Date.parse(upload.record.lease_expires_at)<=Date.now())requireError('LEASE_EXPIRED','上传租约已过期。');
   const key=message.upload_id+':'+message.part_number;if(partInFlight.has(key))requireError('UPLOAD_BUSY','该分片仍在发送，请先查询原状态。');let assembly=assemblies.get(key);
   if(message.chunk_index===0){if(assemblies.size>=LIMITS.concurrency&&!assembly)requireError('UPLOAD_BUSY','同时最多处理两个分片。');assembly={uploadId:message.upload_id,partNumber:message.part_number,next:0,chunks:[],size:0};assemblies.set(key,assembly);}
   if(!assembly||assembly.next!==message.chunk_index)requireError('UPLOAD_SEQUENCE','分块顺序错误，请重新发送当前分片。');
   const binary=Uint8Array.from(atob(message.data),x=>x.charCodeAt(0));if(binary.length>LIMITS.textChunk||!binary.length||assembly.size+binary.length>LIMITS.part)requireError('UPLOAD_TOO_LARGE','分块或分片超限。');assembly.chunks.push(binary);assembly.size+=binary.length;assembly.next++;return {received:assembly.size};
  }
  case 'UPLOAD_PART':{
   const upload=activeUploads.get(message.upload_id);if(!upload)requireError('UPLOAD_NOT_ACTIVE','请先恢复上传。');confirmedPlan(upload.planId);
   const key=message.upload_id+':'+message.part_number;const assembly=assemblies.get(key);if(!assembly)requireError('PART_MISSING','缺少当前分片内容。');
   if(partInFlight.has(key)||partInFlight.size>=LIMITS.concurrency)requireError('UPLOAD_BUSY','同时最多上传两个分片。');
   const expected=Math.min(LIMITS.part,upload.item.size_bytes-(message.part_number-1)*LIMITS.part);if(expected<=0||assembly.size!==expected)requireError('PART_SIZE_MISMATCH','分片长度与已确认文件不一致。');
   const binary=new Uint8Array(assembly.size);let offset=0;for(const chunk of assembly.chunks){binary.set(chunk,offset);offset+=chunk.length;}
   if(await sha256(binary)!==message.sha256)requireError('PART_HASH_MISMATCH','分片校验失败，请重新选择原文件。');
   partInFlight.add(key);try{await api('/api/v1/uploads/'+message.upload_id+'/parts/'+message.part_number,{method:'PUT',binary,key:upload.record.create_key+'_part'+message.part_number+'_'+message.sha256.slice(0,24)});assemblies.delete(key);return {part_number:message.part_number};}finally{partInFlight.delete(key);}
  }
  case 'UPLOAD_COMPLETE':{
   const upload=activeUploads.get(message.upload_id);if(!upload)requireError('UPLOAD_NOT_ACTIVE','请先恢复上传。');confirmedPlan(upload.planId);return api('/api/v1/uploads/'+message.upload_id+'/complete',{method:'POST',body:{},key:upload.record.complete_key});
  }
  case 'COMMIT':{
   confirmedPlan(message.plan_id,message.snapshot_revision);const result=await api('/api/v1/ingest-plans/'+message.plan_id+'/commit',{method:'POST',body:{snapshot_revision:message.snapshot_revision},ifMatch:message.snapshot_revision,key:keyFor(message.plan_id,'commit')});recovering=recovering.filter(r=>r.plan_id!==message.plan_id);await saveRecovery();plans.delete(message.plan_id);await savePlans();capture=null;return result;
  }
  case 'SUBMISSION_STATUS':{const response=z.object({id:uuid,state:z.string().max(100),created_at:z.string().optional(),items:z.array(z.object({id:uuid,state:z.string().max(100),security_state:z.string().max(100).optional(),processing_state:z.string().max(100).optional(),storage_state:z.string().max(100).optional(),snapshot_revision:z.number().optional()})).max(10).optional()}).parse(await api('/api/v1/ingest-submissions/'+message.submission_id));return response;}
  case 'TASKS':{const response=z.object({items:z.array(z.object({kind:z.string().max(80).optional(),id:uuid,state:z.string().max(100),created_at:z.string().optional(),updated_at:z.string().optional(),error_code:z.string().max(100).nullable().optional(),items:z.array(z.object({id:uuid,state:z.string().max(100),security_state:z.string().max(100).optional(),processing_state:z.string().max(100).optional(),storage_state:z.string().max(100).optional(),snapshot_revision:z.number().optional()})).max(10).optional()})).max(50),next_offset:z.number().nullable().optional()}).parse(await api('/api/v1/tasks'));return response;}
  case 'OPEN_WEB':{
   const paths={workspace:'/app',tasks:'/app/tasks',connections:'/app/connections'};await chrome.tabs.create({url:profile().publicBase+paths[message.destination]});return {};
  }
  case 'OPEN_CITATION':await chrome.tabs.create({url:controlledUri(message.uri,profile().publicBase)});return {};
  case 'RESOLVE_CITATION':{
   const uri=controlledUri(message.uri,profile().publicBase);const data=z.object({valid:z.literal(true),citation:z.object({uri:z.string().max(4096)})}).parse(await api('/api/v1/citations/resolve',{method:'POST',body:{uri},key:crypto.randomUUID()}));controlledUri(data.citation.uri,profile().publicBase);return {valid:true,citation:{uri}};
  }
 }
}
async function dispatch(message:unknown,sender:ChromeSender){
 checkSize(message);
 if(typeof message==='object'&&message!==null&&'type'in message&&['CAPTURE_READY','CAPTURE_CHUNK','CAPTURE_END'].includes(String(message.type))&&sender.tab){
  await init();const raw=message as {injection_id?:string};const binding=raw.injection_id?pendingCaptures.get(raw.injection_id):undefined;if(!binding||binding.generation!==generation)requireError('NO_PENDING_CAPTURE','没有本次主动采集授权。');
  const result=receiveCapture(binding,message,sender,chrome.runtime.id,origins,randomNonce);if(result.capture)capture=result.capture;return result.nonce?{nonce:result.nonce}:{};
 }
 return handleUi(message,sender);
}
chrome.runtime.onMessage.addListener((message,sender,respond)=>{
 void dispatch(message,sender).then(data=>{checkSize(data);respond({ok:true,data});}).catch((error:unknown)=>{
  const known=error instanceof BrokerError;const code=known?error.code:error instanceof z.ZodError?'INVALID_MESSAGE':error instanceof Error&&/^[A-Z_]{3,70}$/.test(error.message)?error.message:'OPERATION_FAILED';
  const messages:Record<string,string>={CAPTURE_FORBIDDEN:'不能采集平台自身、localhost或特权页面。请使用已有受控引用。',NO_SELECTION:'请先在网页选择正文（非输入框），然后重新点击采集。',CAPTURE_EMPTY:'没有可读取的正文。',OPERATION_FAILED:'操作未完成。请检查连接、授权或当前页面后重试。',INVALID_MESSAGE:'消息字段或大小不符合契约。'};
  respond({ok:false,error:{code,message:known?error.message:messages[code]??'操作已被安全检查拒绝，请重新同步连接或查看Web状态。',...(known&&error.request_id?{request_id:error.request_id}:{})}});
 });return true;
});
const portEnvelope=z.object({id:z.string().uuid(),message:z.unknown()}).strict();
// Browser-owned Port identity isolates native panels even when Chromium supplies no documentId.
chrome.runtime.onConnect?.addListener(port=>{
 const sender=port.sender;
 if(port.name!==UI_PORT_NAME||!sender||!isUiPortSender(sender,chrome.runtime.id,chrome.runtime.getURL(''))||uiPorts.size>=12){port.disconnect();return;}
 const key=Symbol('ui-port');uiPorts.set(key,{port,sender});let closed=false;const inFlight=new Set<string>();
 const finish=()=>{if(closed)return;closed=true;peers.delete(key);uiPorts.delete(key);inFlight.clear();port.onMessage.removeListener(receive);port.onDisconnect.removeListener(finish);};
 const receive=(raw:unknown)=>{if(closed)return;let input:z.infer<typeof portEnvelope>;try{checkSize(raw);input=portEnvelope.parse(raw);}catch{finish();port.disconnect();return;}
  if(inFlight.size>=8||inFlight.has(input.id)){finish();port.disconnect();return;}inFlight.add(input.id);
  const reply=(value:unknown)=>{inFlight.delete(input.id);if(closed)return;try{checkSize(value);port.postMessage({id:input.id,reply:value});}catch{finish();port.disconnect();}};
  void handleUi(input.message,sender,key).then(data=>reply({ok:true,data})).catch((error:unknown)=>{const known=error instanceof BrokerError;const code=known?error.code:error instanceof z.ZodError?'INVALID_MESSAGE':error instanceof Error&&/^[A-Z_]{3,70}$/.test(error.message)?error.message:'OPERATION_FAILED';reply({ok:false,error:{code,message:known?error.message:'操作已被安全检查拒绝，请重新同步连接或查看Web状态。',...(known&&error.request_id?{request_id:error.request_id}:{})}});});
 };
 port.onMessage.addListener(receive);port.onDisconnect.addListener(finish);
});
chrome.action.onClicked.addListener(tab=>{
 // Do not await storage/network before open(): the browser's user activation must still be alive.
 void chrome.sidePanel.open({windowId:tab.windowId}).then(()=>init()).catch(()=>{});
});
chrome.runtime.onInstalled.addListener(()=>{void init();});
chrome.runtime.onStartup.addListener(()=>{void init();});
