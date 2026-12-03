import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import pg from 'pg';
import { importJWK, SignJWT } from 'jose';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { MCP_EFFECTIVE_LIMITS, mcpInputJsonSchema } from '@ekg/contracts/mcp';
import { buildApp } from '../src/app.js';
import { encodeMcpCursor, decodeMcpCursor, MCP_RESPONSE_BUDGET, mcpResponseBytes } from '../src/mcp.js';

const enabled=!!(process.env.TEST_DATABASE_URL&&process.env.TEST_ADMIN_DATABASE_URL);

test('PE02/03 native PG RLS + official SDK discovers shared schemas, pages bounded data and requests a recipient invitation', {skip:!enabled,timeout:90000},async()=>{
 const admin=new pg.Pool({connectionString:process.env.TEST_ADMIN_DATABASE_URL,max:2});
 const tenant=randomUUID(),subject=randomUUID(),owner=randomUUID(),space=randomUUID(),file=randomUUID(),version=randomUUID(),invitation=randomUUID();
 const clients=['repair-mcp-'+randomUUID(),'repair-other-'+randomUUID()],grants:string[]=[];
 const dir=await mkdtemp(join(tmpdir(),'ekg-repair-mcp-'));
 const port=await new Promise<number>((resolve,reject)=>{const server=createServer();server.on('error',reject);server.listen(0,'127.0.0.1',()=>{const port=(server.address() as any).port;server.close(()=>resolve(port));});});
 const publicUrl='http://127.0.0.1:'+port;
 const prior=process.env.LOG_LEVEL;let built:Awaited<ReturnType<typeof buildApp>>|undefined;const opened:Client[]=[];
 try{
  process.env.LOG_LEVEL='silent';built=await buildApp({host:'127.0.0.1',port,publicUrl,databaseUrl:process.env.TEST_DATABASE_URL!,dataDir:dir,sessionKey:randomBytes(32).toString('base64url'),storageKey:randomBytes(32),production:false,trustedProxy:[],allowedOrigins:[publicUrl],jobEnabled:false});
  const {app,ctx}=built;
  const role=(await ctx.pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);
  await admin.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4)',[tenant,'Synthetic MCP repair','repair-'+tenant,{ai_enabled:true,require_ai_client_approval:true,approved_ai_clients:clients}]);
  for(const id of [subject,owner]){await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[id,id+'@example.invalid','Synthetic protocol subject','not-a-login-password']);await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),tenant,id,['employee']]);}
  for(const client of clients)await admin.query('INSERT INTO oauth_clients(client_id,metadata)VALUES($1,$2)',[client,{client_id:client,redirect_uris:['http://127.0.0.1/callback'],response_types:['code'],grant_types:['authorization_code'],token_endpoint_auth_method:'none'}]);
  await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)',[space,tenant,'Synthetic read scope',owner,{allow_users:[subject,owner],actions:['read','write','download','discover'],ai_allowed:true}]);
  const text='protocol-marker '+('original excerpt '.repeat(400));
  const addFile=async(f:string,v:string,hidden=false)=>{
   await admin.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5,$6)',[f,tenant,space,hidden?'hidden-original.txt':'protocol-marker.txt',owner,hidden?{allow_users:[owner],actions:['read','download','discover'],ai_allowed:true}:{}]);
   await admin.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,state,security_state,processing_state,storage_state,source)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)',[v,tenant,f,space,owner,hidden?'hidden-original.txt':'protocol-marker.txt',Buffer.byteLength(text),createHash('sha256').update(text).digest('hex'),text,'released','passed','complete','local',{scan_state:'passed',extraction:{chunks:[{id:'chunk-0',start:0,end:text.length,locator:{type:'line',start:1,end:1}}]}}]);
   await admin.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[f,v]);
  };
  await addFile(file,version,true);const visible:{file:string;version:string}[]=[];
  for(let i=0;i<10;i++){const entry={file:randomUUID(),version:randomUUID()};visible.push(entry);await addFile(entry.file,entry.version);}
  await admin.query("INSERT INTO access_invitations(id,tenant_id,recipient_id,version_id,fields,reason,expires_at,created_by)VALUES($1,$2,$3,$4,$5,$6,now()+interval '1 hour',$7)",[invitation,tenant,subject,version,['file_name'],'recipient synthetic invitation',owner]);
  await app.listen({host:'127.0.0.1',port});
  const jwk=JSON.parse(await readFile(join(dir,'keys','oidc-jwks.json'),'utf8')).keys[0],signingKey=await importJWK(jwk,'ES256');
  const signed=async(clientId:string)=>{
   const grant='repair-grant-'+randomUUID();grants.push(grant);const scope=['knowledge:search','knowledge:read','files:read','access:request','tasks:read'];
   await admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes,credential_version)SELECT $1,$2,$3,$4,$5,$6,credential_version FROM accounts WHERE id=$2',[grant,subject,clientId,tenant,publicUrl+'/mcp',scope]);
   const now=Math.floor(Date.now()/1000);const token=await new SignJWT({sub:subject,client_id:clientId,grant_id:grant,tenant_id:tenant,scope:scope.join(' '),iss:publicUrl+'/oidc',aud:publicUrl+'/mcp',iat:now,exp:now+300,jti:randomUUID()}).setProtectedHeader({alg:'ES256',kid:jwk.kid,typ:'at+jwt'}).sign(signingKey);
   const client=new Client({name:'real-sdk-repair',version:'1'});opened.push(client);await client.connect(new StreamableHTTPClientTransport(new URL(publicUrl+'/mcp'),{requestInit:{headers:{authorization:'Bearer '+token}}}));return{client,actor:await ctx.identity.verifyAccessToken(token,publicUrl+'/mcp')};
  };
  const first=await signed(clients[0]!);let page=await first.client.listTools();const tools=[...page.tools];while(page.nextCursor){page=await first.client.listTools({cursor:page.nextCursor});tools.push(...page.tools);}assert.equal(tools.length,6);
  for(const tool of tools){assert.deepEqual(tool.inputSchema,mcpInputJsonSchema(tool.name as any));assert.equal(tool.outputSchema?.additionalProperties,false);}
  const inviteTool=tools.find(tool=>tool.name==='request_file_access')!;assert.equal(inviteTool.annotations?.readOnlyHint,false);assert.equal(inviteTool.annotations?.idempotentHint,true);assert.match(JSON.stringify(inviteTool.inputSchema),/invitation_id/);
  const call=async(client:Client,name:string,args:Record<string,unknown>)=>{const result=await client.callTool({name,arguments:args});assert.ok(mcpResponseBytes(result as any,1)<MCP_RESPONSE_BUDGET);return result as any;};
  const context=await call(first.client,'get_my_access_context',{});assert.equal(context.isError,false);assert.deepEqual(context.structuredContent.data.limits,{search:MCP_EFFECTIVE_LIMITS.search,excerpt_chars:MCP_EFFECTIVE_LIMITS.excerpt_chars,chunks:MCP_EFFECTIVE_LIMITS.chunks});
  const search=await call(first.client,'search_knowledge',{query:'protocol-marker',limit:50});assert.equal(search.isError,false);assert.equal(search.structuredContent.data.items.length,8);assert.ok(search.structuredContent.data.next_cursor);assert.ok(search.structuredContent.warnings.length);assert.ok(!JSON.stringify(search).includes('hidden-original'));
  const next=await call(first.client,'search_knowledge',{query:'protocol-marker',limit:50,cursor:search.structuredContent.data.next_cursor});assert.equal(next.isError,false);assert.equal(next.structuredContent.data.items.length,2);
  const excerpt=await call(first.client,'read_document_excerpt',{file_id:visible[0]!.file,version_id:visible[0]!.version,max_chars:12000});assert.equal(excerpt.isError,false);assert.equal(excerpt.structuredContent.data.chunks[0].text.length,3000);assert.ok(excerpt.structuredContent.data.next_cursor);assert.ok(excerpt.structuredContent.warnings.length);
  const webToken=randomBytes(32).toString('base64url'),csrf=randomBytes(32).toString('base64url'),webSession=randomUUID();
  await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval '1 hour')",[webSession,createHash('sha256').update(webToken).digest('hex'),subject,tenant,csrf]);
  const selectedItem={client_item_id:randomUUID(),file_name:'exact-update.txt',size_bytes:6,sha256:'a'.repeat(64),intent:'update',file_id:visible[0]!.file,base_version_id:visible[0]!.version,source_url:'https://docs.example.invalid/exact-original',tag_ids:[],owner_id:subject};
  const planned=await app.inject({method:'POST',url:'/api/v1/ingest-plans',headers:{cookie:'ekg_session='+webToken,'x-csrf-token':csrf,origin:publicUrl,'idempotency-key':randomUUID()},payload:{space_id:space,items:[selectedItem]}});assert.equal(planned.statusCode,200,planned.body);
  const {planDto,confirmationForPlan}=await import('../../extension/src/schema.js');const exact=planDto.parse(planned.json().data);assert.deepEqual(exact.items[0],{...selectedItem,id:selectedItem.client_item_id});assert.equal(confirmationForPlan(exact).items[0]!.base_version_id,selectedItem.base_version_id);
  const resumedPlan=await app.inject({method:'GET',url:'/api/v1/ingest-plans/'+exact.id,headers:{cookie:'ekg_session='+webToken}});assert.equal(resumedPlan.statusCode,200);assert.deepEqual(planDto.parse(resumedPlan.json().data),exact);
  const args={invitation_id:invitation,actions:['read_content'],channel:'web',reason:'Use exact recipient invitation',idempotency_key:'repair-exact-invite-key-123'};
  const requested=await call(first.client,'request_file_access',args);assert.equal(requested.isError,false);assert.equal(requested.structuredContent.data.version_id,version);assert.equal(requested.structuredContent.data.channel,'web');assert.equal(requested.structuredContent.data.state,'pending_review');assert.ok(!JSON.stringify(requested).includes('original excerpt'));
  const repeated=await call(first.client,'request_file_access',args);assert.equal(repeated.structuredContent.data.id,requested.structuredContent.data.id);
  const event=await admin.query('SELECT 1 FROM audit_events WHERE tenant_id=$1 AND actor_id=$2 AND action=$3',[tenant,subject,'access.request.from_invitation']);assert.equal(event.rowCount,1);
  const second=await signed(clients[0]!);const third=await signed(clients[1]!);
  for(const other of [second,third]){const denied=await call(other.client,'search_knowledge',{query:'protocol-marker',limit:50,cursor:search.structuredContent.data.next_cursor});assert.equal(denied.isError,true);assert.equal(denied.structuredContent.data.error.code,'CURSOR_INVALID');}
  const epoch=Number((await ctx.pool.query('SELECT authz_epoch FROM tenants WHERE id=$1',[tenant])).rows[0].authz_epoch),cursor=encodeMcpCursor(ctx,first.actor,'tools/list',{}, {offset:3},epoch);
  for(const actor of [second.actor,third.actor,{...first.actor,tenant_id:randomUUID()}])assert.throws(()=>decodeMcpCursor(ctx,actor,'tools/list',{},cursor,epoch));
  await admin.query('UPDATE access_invitations SET revoked_at=now() WHERE tenant_id=$1 AND id=$2',[tenant,invitation]);
  const revoked=await call(first.client,'request_file_access',args);assert.equal(revoked.isError,true);assert.equal(revoked.structuredContent.data.error.code,'NOT_FOUND');assert.ok(!JSON.stringify(revoked).includes('hidden-original'));
 }finally{
  for(const client of opened)await client.close();if(built)await built.app.close();if(prior===undefined)delete process.env.LOG_LEVEL;else process.env.LOG_LEVEL=prior;
  try{
   await admin.query('UPDATE files SET released_version_id=NULL WHERE tenant_id=$1',[tenant]);
   for(const table of ['access_requests','access_invitations','idempotency_keys','audit_events','jobs','ingest_plans','file_versions','files','spaces','grant_bindings','memberships'])await admin.query('DELETE FROM '+table+' WHERE tenant_id=$1',[tenant]);
   await admin.query('DELETE FROM oauth_clients WHERE client_id=ANY($1::text[])',[clients]);await admin.query('DELETE FROM sessions WHERE account_id=ANY($1::uuid[])',[[subject,owner]]);await admin.query('DELETE FROM accounts WHERE id=ANY($1::uuid[])',[[subject,owner]]);await admin.query('DELETE FROM tenants WHERE id=$1',[tenant]);
  }finally{await admin.end();await rm(dir,{recursive:true,force:true});}
 }
});
