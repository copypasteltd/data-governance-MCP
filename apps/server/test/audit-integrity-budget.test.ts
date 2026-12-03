import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context, Queryable } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { AUDIT_GENESIS_HASH, auditEventHash, registerAuditIntegrity } from '../src/audit-integrity.js';
async function fixture(size:number){
 const actor:Actor={id:randomUUID(),tenant_id:randomUUID(),session_id:randomUUID(),name:'Synthetic',email:'synthetic@test.invalid',kind:'web',roles:['auditor'],group_ids:[],scopes:[],platform_admin:false};
 const rows:any[]=[];let hash=AUDIT_GENESIS_HASH;const time=new Date().toISOString();
 for(let i=1;i<=size;i++){const row={id:randomUUID(),tenant_id:actor.tenant_id,actor_id:actor.id,action:'synthetic',resource_id:null,detail:{},occurred_at:time,chain_seq:String(i),previous_hash:hash};hash=auditEventHash(row);rows.push({...row,event_hash:hash});}
 let pages=0,largest=0;const db={query:async(sql:string,p:any[]=[])=>{let result:any[]=[];if(sql.startsWith('SELECT m.roles'))result=[{roles:['auditor']}];else if(sql.includes('FROM audit_chain_heads'))result=[{sequence:String(size),head_hash:hash}];else if(sql.includes('legacy_unsealed'))result=[{legacy_unsealed:'0'}];else if(sql.includes('FROM audit_events')){if(sql.includes('chain_seq=$2'))result=[rows[Number(p[1])-1]].filter(Boolean);else{pages++;largest=Math.max(largest,p[2]);result=rows.slice(Number(p[1]),Number(p[1])+p[2]);}}return{rows:result,rowCount:result.length};}} as unknown as Queryable;
 const app=Fastify();app.setErrorHandler((e:any,_q,r)=>r.code(e instanceof ApiError?e.status:500).send({error:{code:e.code}}));registerAuditIntegrity({app,authenticate:async()=>({...actor}),tx:async(_a:any,fn:any)=>fn(db)} as unknown as Context);
 return{app,stats:()=>({pages,largest})};
}
test('full HTTP verification stops at 10k rows without a fictional global pass',async()=>{
 const f=await fixture(10001);try{const response=await f.app.inject({url:'/api/v1/audit-integrity?full=true'});assert.equal(response.statusCode,200);const result=response.json().data;assert.equal(result.checked,10000);assert.equal(result.status,'unknown');assert.equal(result.valid,null);assert.equal(result.full_chain_verified,false);assert.equal(result.coverage,'page');assert.ok(result.next_cursor);assert.equal(result.issues[0].code,'HTTP_ROW_BUDGET_REACHED');assert.deepEqual(f.stats(),{pages:20,largest:500});}finally{await f.app.close();}
});
test('small requested pages cannot cause unbounded HTTP query loops',async()=>{
 const f=await fixture(501);try{const response=await f.app.inject({url:'/api/v1/audit-integrity?full=true&limit=1'});const result=response.json().data;assert.equal(result.checked,500);assert.equal(result.status,'unknown');assert.equal(result.full_chain_verified,false);assert.equal(result.issues[0].code,'HTTP_PAGE_BUDGET_REACHED');assert.equal(f.stats().pages,500);}finally{await f.app.close();}
});
