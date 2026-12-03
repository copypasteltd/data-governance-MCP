import test from 'node:test';
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { registerMcp, MCP_PROTOCOL_VERSION, MCP_RESPONSE_BUDGET, encodeMcpCursor, decodeMcpCursor, mcpResult, mcpResponseBytes, mcpToolSchemas } from '../src/mcp.js';
import { fixture, TENANT_A, TENANT_B, SUBJECT, FILE, VERSION } from './identity-fixture.test.js';
import { ApiError } from '../src/types.js';

async function setup(content?:any){
  const f=await fixture(false);f.ctx.identity=f.identity;
  const refs={resource_type:'file',resource_id:FILE,version_id:VERSION,chunk_id:'c1',locator:{type:'line',start:1,end:1},uri:f.ctx.config.publicUrl+'/app/files/'+FILE+'?version='+VERSION};
  f.ctx.content=content??{
    getContext:async()=>({tenant_id:TENANT_A,account_id:SUBJECT,channel:'external',spaces:[],capabilities:{keyword_search:true,semantic_search:false,draft_preview:false,original_download:false},limits:{search:50,excerpt_chars:12000,chunks:6}}),
    search:async(_actor:any,input:any)=>({items:[{resource_type:'file',id:FILE,file_id:FILE,version_id:VERSION,title:'已放行合成资料',snippet:'合成正文 '+input.offset,citation:refs}],retrieval_mode:'keyword',next_cursor:null,next_offset:null,truncated:false}),
    getKnowledge:async()=>({id:FILE,version_id:VERSION,revision:1,title:'合成条目',sections:[{id:'s1',text:'合成知识',locator:{type:'section',section:'1'}}],citations:[refs],validity:'current',next_cursor:null,truncated:false,owner_id:SUBJECT}),
    excerpt:async()=>({file_id:FILE,version_id:VERSION,chunks:[{id:'c1',text:'合成片段',locator:refs.locator,citation:refs,text_range:{start:0,end:4},start:0,end:4}],citations:[refs],processing_state:'complete',truncated:false,next_cursor:null}),
    requestAccess:async(_actor:any,input:any,key:string)=>({id:FILE,version_id:input.version_id,actions:input.actions,channel:'web',state:'pending_review',revision:1,requested_until:null,created_at:new Date().toISOString(),idempotency_key:key}),
    getStatus:async(_actor:any,input:any)=>({...input,state:'queued',created_at:new Date().toISOString(),attempts:0}),
    revalidateDisclosure:async()=>undefined,
  };
  await registerMcp(f.ctx);await f.ctx.app.listen({host:'127.0.0.1',port:Number(new URL(f.ctx.config.publicUrl).port)});
  const signed=await f.sign();
  const headers=(token=signed.token,session?:string)=>({authorization:'Bearer '+token,accept:'application/json, text/event-stream','content-type':'application/json','mcp-protocol-version':MCP_PROTOCOL_VERSION,...(session?{'mcp-session-id':session}:{})});
  const post=(body:any,session?:string,token=signed.token,extra={})=>fetch(f.identity.resources.mcp,{method:'POST',headers:{...headers(token,session),...extra},body:JSON.stringify(body)});
  const init=async(sse=false)=>{
    const response=await post({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:MCP_PROTOCOL_VERSION,capabilities:{},clientInfo:{name:'synthetic',version:'1'}}},undefined,signed.token,sse?{accept:'text/event-stream, application/json'}:{});
    assert.equal(response.status,200);const session=response.headers.get('mcp-session-id')!;assert.ok(session);
    const text=await response.text();const body=sse?JSON.parse(text.split('data: ')[1]!.split(String.fromCharCode(10))[0]!):JSON.parse(text);assert.equal(body.result.protocolVersion,MCP_PROTOCOL_VERSION);assert.deepEqual(body.result.capabilities,{tools:{}});
    assert.equal((await post({jsonrpc:'2.0',method:'notifications/initialized'},session)).status,202);
    return session;
  };
  return{...f,signed,headers,post,init,refs};
}

test('protected resource, bearer challenge, exact origin and preflight; cookie/session-only never authenticate',async()=>{
  const f=await setup();try{
    const metadata=await fetch(f.ctx.config.publicUrl+'/.well-known/oauth-protected-resource/mcp');assert.equal(metadata.status,200);assert.deepEqual((await metadata.json() as any).authorization_servers,[f.identity.issuer]);
    const unauthorized=await fetch(f.identity.resources.mcp,{method:'POST',headers:{'content-type':'application/json'},body:'{}'});assert.equal(unauthorized.status,401);assert.match(unauthorized.headers.get('www-authenticate')!,/resource_metadata=/);
    const cookie=await f.post({},undefined,f.signed.token,{cookie:'synthetic_web=1'});assert.equal(cookie.status,401);
    const foreign=await f.post({},undefined,f.signed.token,{origin:'https://evil.example.invalid'});assert.equal(foreign.status,403);
    const preflight=await fetch(f.identity.resources.mcp,{method:'OPTIONS',headers:{origin:'https://trusted.example.invalid','access-control-request-headers':'authorization,mcp-session-id','access-control-request-method':'POST'}});assert.equal(preflight.status,204);assert.equal(preflight.headers.get('access-control-allow-origin'),'https://trusted.example.invalid');assert.notEqual(preflight.headers.get('access-control-allow-origin'),'*');
    const get=await fetch(f.identity.resources.mcp);assert.equal(get.status,405);
    const api=await f.sign(TENANT_A,f.identity.resources.api);assert.equal((await f.post({},undefined,api.token)).status,401);
  }finally{await f.close();}
});
test('official SDK client initializes, pages six strict tool schemas, calls six real dispatches and closes DELETE204',async()=>{
  const f=await setup();const client=new Client({name:'official-client',version:'1'});const transport=new StreamableHTTPClientTransport(new URL(f.identity.resources.mcp),{requestInit:{headers:{authorization:'Bearer '+f.signed.token}}});
  try{
    await client.connect(transport);let listed=await client.listTools();const names=listed.tools.map(t=>t.name);assert.ok(listed.nextCursor);listed=await client.listTools({cursor:listed.nextCursor});names.push(...listed.tools.map(t=>t.name));assert.equal(names.length,6);assert.ok(!names.some(n=>n.includes('release')));
    for(const tool of listed.tools){assert.equal(tool.inputSchema.additionalProperties,false);assert.equal(tool.outputSchema?.additionalProperties,false);}
    const inputs:Record<string,any>={get_my_access_context:{},search_knowledge:{query:'合成'},get_knowledge_entry:{entry_id:FILE},read_document_excerpt:{file_id:FILE,version_id:VERSION,max_chars:12000},request_file_access:{version_id:VERSION,actions:['download_original'],reason:'合成申请测试',channel:'web',idempotency_key:'synthetic-key-123456'},get_request_status:{kind:'task',id:FILE}};
    for(const [name,args] of Object.entries(inputs)){
      const result=await client.callTool({name,arguments:args});assert.equal(result.isError,false,JSON.stringify(result));assert.deepEqual(JSON.parse((result.content as any)[0].text),result.structuredContent);assert.ok(mcpResponseBytes(result as any,1)<MCP_RESPONSE_BUDGET);
    }
    assert.ok(f.db.events.some(e=>e.action==='mcp.disclosure.start'&&e.detail.refs.length));assert.ok(f.db.events.some(e=>e.action==='mcp.tool.complete'));
    const sid=transport.sessionId!;const closed=await fetch(f.identity.resources.mcp,{method:'DELETE',headers:f.headers(f.signed.token,sid)});assert.equal(closed.status,204);
    const after=await f.post({jsonrpc:'2.0',id:9,method:'ping'},sid);assert.equal(after.status,404);
  }finally{await client.close();await f.close();}
});
test('MCP session is fixed to subject/client/grant/tenant; requires initialized/version; JSON-RPC errors distinct from business errors',async()=>{
  const f=await setup();try{
    const initialized=await f.post({jsonrpc:'2.0',id:1,method:'initialize',params:{protocolVersion:MCP_PROTOCOL_VERSION,capabilities:{},clientInfo:{name:'s',version:'1'}}});const sid=initialized.headers.get('mcp-session-id')!;await initialized.text();
    const early=await f.post({jsonrpc:'2.0',id:2,method:'tools/list'},sid);assert.equal(early.status,400);
    await f.post({jsonrpc:'2.0',method:'notifications/initialized'},sid);
    const b=await f.sign(TENANT_B);assert.equal((await f.post({jsonrpc:'2.0',id:3,method:'tools/list'},sid,b.token)).status,404);
    const badVersion=await f.post({jsonrpc:'2.0',id:4,method:'tools/list'},sid,f.signed.token,{'mcp-protocol-version':'2024-11-05'});assert.equal(badVersion.status,400);
    const invalid=await f.post({jsonrpc:'2.0',id:5,method:'tools/call',params:{name:'search_knowledge',arguments:{query:'a',tenant_id:TENANT_B}}},sid);const invalidJson=await invalid.json() as any;assert.equal(invalidJson.error.code,-32602);
    f.ctx.content.search=async()=>{throw new ApiError(404,'NOT_FOUND','资料不存在或不可访问');};const business=await f.post({jsonrpc:'2.0',id:6,method:'tools/call',params:{name:'search_knowledge',arguments:{query:'a'}}},sid);const result=(await business.json() as any).result;assert.equal(result.isError,true);assert.equal(result.structuredContent.data.error.code,'NOT_FOUND');
    f.ctx.content=undefined;const unavailable=await f.post({jsonrpc:'2.0',id:7,method:'tools/call',params:{name:'get_my_access_context',arguments:{}}},sid);assert.equal((await unavailable.json() as any).result.structuredContent.data.error.code,'CONTENT_NOT_READY');
    f.db.bindings.get(f.signed.bindingId).revoked_at=new Date();assert.equal((await f.post({jsonrpc:'2.0',id:8,method:'ping'},sid)).status,401);
  }finally{await f.close();}
});
test('POST SSE and JSON parse errors use official transport; missing scope is HTTP403',async()=>{
  const f=await setup();try{
    const sid=await f.init(true);const response=await f.post({jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'search_knowledge',arguments:{query:'a'}}},sid);assert.match(response.headers.get('content-type')!,new RegExp('text/event-stream'));const text=await response.text();assert.ok(text.includes('event: message'));assert.ok(text.includes('合成正文'));assert.ok(Buffer.byteLength(text)<=MCP_RESPONSE_BUDGET);
    const invalid=await fetch(f.identity.resources.mcp,{method:'POST',headers:f.headers(),body:'{invalid'});assert.equal(invalid.status,400);assert.equal((await invalid.json() as any).error.code,-32700);
    const limited=await f.sign(TENANT_A,f.identity.resources.mcp,{scope:'knowledge:search'});const insufficient=await f.post({jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'read_document_excerpt',arguments:{file_id:FILE,version_id:VERSION}}},undefined,limited.token);assert.equal(insufficient.status,400);
    const initLimited=await f.post({jsonrpc:'2.0',id:4,method:'initialize',params:{protocolVersion:MCP_PROTOCOL_VERSION,capabilities:{},clientInfo:{name:'limited',version:'1'}}},undefined,limited.token);const limitedSession=initLimited.headers.get('mcp-session-id')!;await initLimited.text();await f.post({jsonrpc:'2.0',method:'notifications/initialized'},limitedSession,limited.token);
    const denied=await f.post({jsonrpc:'2.0',id:5,method:'tools/call',params:{name:'read_document_excerpt',arguments:{file_id:FILE,version_id:VERSION}}},limitedSession,limited.token);assert.equal(denied.status,403);assert.match(denied.headers.get('www-authenticate')!,/insufficient_scope/);
  }finally{await f.close();}
});
test('dual-carrier response budget and signed cursors bind subject tenant query epoch and preserve JSON',async()=>{
  const f=await setup();try{
    const actor=await f.identity.verifyAccessToken(f.signed.token,f.identity.resources.mcp);const cursor=encodeMcpCursor(f.ctx,actor,'search_knowledge',{query:'a'},{offset:8},1);assert.equal(decodeMcpCursor(f.ctx,actor,'search_knowledge',{query:'a'},cursor,1).offset,8);
    for(const change of [()=>decodeMcpCursor(f.ctx,{...actor,tenant_id:TENANT_B},'search_knowledge',{query:'a'},cursor,1),()=>decodeMcpCursor(f.ctx,actor,'search_knowledge',{query:'b'},cursor,1),()=>decodeMcpCursor(f.ctx,actor,'search_knowledge',{query:'a'},cursor,2),()=>decodeMcpCursor(f.ctx,actor,'search_knowledge',{query:'a'},cursor+'x',1)])assert.throws(change);
    f.ctx.content.search=async(_actor:any,input:any)=>({items:Array.from({length:input.limit},(_,index)=>({resource_type:'file',id:FILE,version_id:VERSION,title:'合成',snippet:String.fromCharCode(34,92).repeat(3000),citation:f.refs})),retrieval_mode:'keyword',next_cursor:null,truncated:true});
    const sid=await f.init();const response=await f.post({jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'search_knowledge',arguments:{query:'a',limit:50}}},sid);const text=await response.text();assert.ok(Buffer.byteLength(text)<=MCP_RESPONSE_BUDGET);const result=JSON.parse(text).result;assert.equal(result.isError,false,text);assert.ok(result.structuredContent.data.items.length<8);assert.ok(result.structuredContent.data.next_cursor);assert.deepEqual(JSON.parse(result.content[0].text),result.structuredContent);
    assert.equal(mcpToolSchemas.read_document_excerpt.safeParse({file_id:FILE,version_id:VERSION,max_chars:12001}).success,false);
    assert.equal(mcpToolSchemas.read_document_excerpt.safeParse({file_id:FILE,version_id:VERSION,locator:{type:'url',url:'http://127.0.0.1'}}).success,false);
    assert.ok(mcpResponseBytes(mcpResult('s',{text:'"'.repeat(16000)}),1)>MCP_RESPONSE_BUDGET);
  }finally{await f.close();}
});
test('audit failure blocks content execution and redacts dependency errors; current references stop a later flush',async()=>{
  const f=await setup();try{
    const sid=await f.init();let called=0;const savedSearch=f.ctx.content.search,savedAudit=f.ctx.audit;
    f.ctx.content.search=async(...args:any[])=>{called++;return savedSearch(...args);};
    f.ctx.audit=async()=>{throw new Error('synthetic-internal-db-secret-do-not-disclose');};
    let faultText='',auditBlocked=false;try{const denied=await f.post({jsonrpc:'2.0',id:2,method:'tools/call',params:{name:'search_knowledge',arguments:{query:'a'}}},sid);faultText=await denied.text();}catch{auditBlocked=true;}assert.equal(called,0);assert.ok(!faultText.includes('synthetic-internal-db-secret'));assert.ok(auditBlocked||faultText.includes('Audit unavailable'));f.ctx.audit=savedAudit;
    let checks=0;f.ctx.content.revalidateDisclosure=async()=>{checks++;if(checks>=3)throw new ApiError(403,'REVOKED','reference revoked');};
    f.ctx.content.search=async()=>({items:Array.from({length:4},()=>({resource_type:'file',id:FILE,version_id:VERSION,title:'synthetic',snippet:'x'.repeat(3000),citation:f.refs})),retrieval_mode:'keyword',next_cursor:null,truncated:false});
    let interrupted=false;try{const response=await f.post({jsonrpc:'2.0',id:3,method:'tools/call',params:{name:'search_knowledge',arguments:{query:'a'}}},sid);await response.text();}catch{interrupted=true;}
    assert.equal(interrupted,true);assert.ok(checks>=3);assert.ok(f.db.events.some(event=>event.action==='mcp.tool.interrupted'&&event.detail.bytes>0));
    assert.ok(!f.db.events.some(event=>event.action==='mcp.tool.complete'&&event.detail.attempt_id===f.db.events.find(event=>event.action==='mcp.tool.interrupted')?.detail.attempt_id));
  }finally{await f.close();}
});
