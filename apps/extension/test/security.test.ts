import test from 'node:test';
import assert from 'node:assert/strict';
import { receiveCapture, type CaptureBinding } from '../src/capture-guard';
import { bytes, checkSize, controlledUri, helloSchema, isUiSender, LIMITS, safeSourceUrl, uiMessageSchema } from '../src/schema';
import { issuerEndpoint, validateCallback } from '../src/auth';
import { content, extensionId, id, nonce, platform, root, sender, sourceUrl, ui, version } from './fixtures';
const binding=():CaptureBinding=>({injectionId:id,tabId:3,sourceUrl,generation:7,mode:'selection',expiresAt:Date.now()+10000,next:0,bytes:0,chunks:[]});
const ready=(b:CaptureBinding)=>receiveCapture(b,{...content,type:'CAPTURE_READY'},sender,extensionId,platform,()=>nonce);
const chunk={...content,type:'CAPTURE_CHUNK',nonce,sequence:0,text:'用户主动选择的合成正文'};
const end={...content,type:'CAPTURE_END',nonce,sequence:1,title:'示例资料',source_url:sourceUrl,partial:true};
test('hello has no payload and cannot inject a subject or token',()=>{
 assert.equal(helloSchema.safeParse({v:1,type:'UI_HELLO'}).success,true);
 for(const extra of ['token','tenant_id','user_id','url'])assert.equal(helloSchema.safeParse({v:1,type:'UI_HELLO',[extra]:'injected'}).success,false);
});
test('UI schema rejects arbitrary fetch, actor injection and zero-based parts',()=>{
 assert.equal(uiMessageSchema.safeParse({...ui,type:'FETCH',url:'https://evil.invalid'}).success,false);
 assert.equal(uiMessageSchema.safeParse({...ui,type:'SEARCH',query:'demo',tenant_id:id}).success,false);
 assert.equal(uiMessageSchema.safeParse({...ui,type:'UPLOAD_PART',upload_id:id,part_number:0,sha256:'a'.repeat(64)}).success,false);
 assert.equal(uiMessageSchema.safeParse({...ui,type:'COMMIT',plan_id:id,confirmed:true}).success,false);
 assert.equal(uiMessageSchema.safeParse({...ui,type:'COMMIT',plan_id:id,snapshot_revision:1}).success,true);
});
test('exact extension UI sender and native document ID are required',()=>{
 assert.equal(isUiSender({id:extensionId,url:root+'sidepanel.html',documentId:'d'},extensionId,root),true);
 for(const bad of [{id:extensionId,url:sourceUrl,documentId:'d'},{id:'other',url:root+'sidepanel.html',documentId:'d'},{id:extensionId,url:root+'sidepanel.html'},{id:extensionId,url:root+'sidepanel.html?x',documentId:'d'}])assert.equal(isUiSender(bad,extensionId,root),false);
});
test('capture refuses platform origin, localhost application and privileged page',()=>{
 for(const url of ['https://knowledge.example.invalid/app/files/'+id,'http://127.0.0.1:3000/app','http://localhost:3000/','chrome://settings/','file:///secret','https://user:password@docs.example.invalid/'])assert.throws(()=>safeSourceUrl(url,platform));
 assert.equal(safeSourceUrl(sourceUrl+'#section',platform),sourceUrl);
});
test('capture text has a registered sender/document/nonce/generation and sequence binding',()=>{
 const b=binding();assert.deepEqual(ready(b),{nonce});
 assert.deepEqual(receiveCapture(b,chunk,sender,extensionId,platform,()=>nonce),{});
 const result=receiveCapture(b,end,sender,extensionId,platform,()=>nonce);
 assert.equal(result.capture?.text,chunk.text);assert.equal(result.capture?.partial,true);assert.equal(result.capture?.byte_length,bytes(chunk.text));
});
test('READY carries no body and cannot be replayed',()=>{
 const b=binding();assert.throws(()=>receiveCapture(b,{...content,type:'CAPTURE_READY',text:'hidden payload'},sender,extensionId,platform,()=>nonce));ready(b);assert.throws(()=>ready(b),/CAPTURE_REPLAY/);
});
test('a nonce is not a portable capability across tabs, frames or documents',()=>{
 for(const change of [{id:'other'},{tab:{id:4}},{frameId:1},{documentId:'other-document'},{url:sourceUrl+'?changed'}]){const b=binding();ready(b);assert.throws(()=>receiveCapture(b,chunk,{...sender,...change},extensionId,platform,()=>nonce));}
});
test('stale generation, invalid nonce, duplicate and reordered chunks are refused',()=>{
 const b=binding();ready(b);
 for(const patch of [{generation:8},{nonce:'B'.repeat(43)},{sequence:1}])assert.throws(()=>receiveCapture(b,{...chunk,...patch},sender,extensionId,platform,()=>nonce));
 receiveCapture(b,chunk,sender,extensionId,platform,()=>nonce);assert.throws(()=>receiveCapture(b,chunk,sender,extensionId,platform,()=>nonce),/CAPTURE_SEQUENCE/);
});
test('untrusted source metadata and expired pending injections are refused',()=>{
 const b=binding();ready(b);receiveCapture(b,chunk,sender,extensionId,platform,()=>nonce);
 assert.throws(()=>receiveCapture(b,{...end,source_url:'https://other.invalid/'},sender,extensionId,platform,()=>nonce));
 const expired=binding();expired.expiresAt=1;assert.throws(()=>ready(expired));
});
test('UTF-8 chunk, total body and envelope byte budgets are enforced',()=>{
 const b=binding();ready(b);assert.throws(()=>receiveCapture(b,{...chunk,text:'中'.repeat(11000)},sender,extensionId,platform,()=>nonce));
 b.bytes=LIMITS.textBody;assert.throws(()=>receiveCapture(b,chunk,sender,extensionId,platform,()=>nonce),/CAPTURE_TOO_LARGE/);
 assert.throws(()=>checkSize({text:'x'.repeat(LIMITS.message)}),/MESSAGE_TOO_LARGE/);
 assert.throws(()=>checkSize({text:'中'.repeat(LIMITS.message/2)}),/MESSAGE_TOO_LARGE/);
});
test('only an exact same-instance versioned resource reference may be opened or copied',()=>{
 const valid=platform[0]+'/app/files/'+id+'?version='+version+'#chunk-0';assert.equal(controlledUri(valid,platform[0]!),valid);
 for(const uri of ['https://evil.invalid/app/files/'+id+'?version='+version,platform[0]+'/app/admin?version='+version,platform[0]+'/app/files/'+id,platform[0]+'/app/files/'+id+'?version='+version+'&redirect=evil',valid+'%0A'])assert.throws(()=>controlledUri(uri,platform[0]!));
});
test('OAuth callback requires exact Chrome redirect, state and a single code',()=>{
 const callback='https://'+extensionId+'.chromiumapp.org/oauth2';assert.equal(validateCallback(callback+'?code=synthetic_code&state='+nonce,callback,nonce),'synthetic_code');
 for(const url of [callback+'/extra?code=c&state='+nonce,callback+'?code=c&state=wrong',callback+'?code=c&code=d&state='+nonce,callback+'?code=c&state='+nonce+'#fragment','https://evil.invalid/oauth2?code=c&state='+nonce,callback+'?error=denied&state='+nonce])assert.throws(()=>validateCallback(url,callback,nonce));
});
test('discovery cannot turn the broker into a cross-origin token sender',()=>{
 const profile={id:'synthetic',label:'Synthetic',publicBase:platform[0]!,clientId:'ekg-extension'};
 assert.equal(issuerEndpoint(platform[0]+'/oidc/token',profile),platform[0]+'/oidc/token');
 for(const url of ['https://evil.invalid/oidc/token',platform[0]+'/api/fetch',platform[0]+'/oidc/token?forward=evil',platform[0]+'/oidc/token#fragment'])assert.throws(()=>issuerEndpoint(url,profile));
});
