import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context, Queryable } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { transaction } from '../src/db.js';
import { AUDIT_GENESIS_HASH, auditEventHash, recordAudit, registerAuditIntegrity, verifyAuditChain } from '../src/audit-integrity.js';
function actor(): Actor { return { id: randomUUID(), tenant_id: randomUUID(), session_id: randomUUID(), kind: 'web', roles: ['tenant_admin'], group_ids: [], scopes: [], platform_admin: false, name: 'Synthetic', email: 'synthetic@test.invalid' }; }
function memory(a: Actor) {
  const rows: any[] = [], calls: string[] = []; let head = { sequence: '0', head_hash: AUDIT_GENESIS_HASH }; let retention: any;
  const db = { query: async (sql: string, p: any[] = []) => {
    calls.push(sql); let data: any[] = [];
    if (sql.startsWith('SELECT m.roles')) data = [{ roles: a.roles }];
    else if (sql.includes('FROM audit_chain_heads')) data = [head];
    else if (sql.startsWith('INSERT INTO audit_events')) { rows.push(Object.fromEntries(['id','tenant_id','actor_id','action','resource_id','detail','occurred_at','chain_seq','previous_hash','event_hash'].map((k,i) => [k,p[i]]))); }
    else if (sql.startsWith('UPDATE audit_chain_heads')) { head = { sequence: p[1], head_hash: p[2] }; data = [{ tenant_key: p[0] }]; }
    else if (sql.includes('legacy_unsealed')) data = [{ legacy_unsealed: String(rows.filter(r=>r.tenant_id===p[0]&&r.chain_seq==null).length) }];
    else if (sql.includes('FROM audit_events')) { data = rows.filter(r=>r.tenant_id===p[0]&&r.chain_seq!=null); if (sql.includes('chain_seq=$2')) data=data.filter(r=>r.chain_seq===p[1]); else data=data.filter(r=>BigInt(r.chain_seq)>BigInt(p[1])).sort((x,y)=>Number(BigInt(x.chain_seq)-BigInt(y.chain_seq))).slice(0,p[2]); }
    else if (sql.startsWith('SELECT retention_days')) data=retention?[retention]:[];
    else if (sql.startsWith('INSERT INTO audit_retention')) { retention={retention_days:p[1],legal_hold:p[2],reason:p[3],revision:(retention?.revision??0)+1,updated_at:new Date().toISOString()};data=[retention]; }
    return { rows: structuredClone(data), rowCount: sql.startsWith('INSERT INTO audit_events') ? 1 : data.length };
  } } as unknown as Queryable;
  return { db, rows, calls, getHead:()=>head };
}
test('audit write preserves UUID, serializes head and hashes only sanitized immutable metadata', async()=>{
 const a=actor(), m=memory(a), id=await recordAudit(m.db,a,'synthetic.saved',null,{z:1,nested:{password:'never',ok:true},token:'never'});
 assert.match(id,/^[a-f0-9-]{36}$/);assert.equal(m.rows[0].id,id);assert.equal(m.rows[0].event_hash,auditEventHash(m.rows[0]));assert.equal(m.rows[0].detail.nested.password,'[redacted]');assert.doesNotMatch(JSON.stringify(m.rows),/never/);
 assert.match(m.calls[0]!,/pg_advisory_xact_lock/);assert.ok(m.calls.some(c=>c.includes('FOR UPDATE')));const checked=await verifyAuditChain(m.db,a);assert.equal(checked.full_chain_verified,true);assert.equal(checked.head.sequence,'1');assert.doesNotMatch(JSON.stringify(checked),/nested|synthetic.saved/);
});
test('bounded cursor checks gaps between pages, rejects tenant forgery and never claims cross-request full check',async()=>{
 const a=actor(),m=memory(a);for(let i=0;i<4;i++)await recordAudit(m.db,a,'synthetic');
 const first=await verifyAuditChain(m.db,a,{limit:2});assert.equal(first.coverage,'page');assert.equal(first.full_chain_verified,false);assert.ok(first.next_cursor);
 const last=await verifyAuditChain(m.db,a,{limit:2,cursor:first.next_cursor!});assert.equal(last.status,'valid');assert.equal(last.full_chain_verified,false);
 await assert.rejects(verifyAuditChain(m.db,{...a,tenant_id:randomUUID()},{cursor:first.next_cursor!}),e=>(e as ApiError).code==='AUDIT_CURSOR_INVALID');
 await assert.rejects(verifyAuditChain(m.db,a,{cursor:first.next_cursor!+'x'}));
 m.rows.splice(2,1);const broken=await verifyAuditChain(m.db,a,{cursor:first.next_cursor!});assert.equal(broken.status,'invalid');assert.ok(broken.issues.some(x=>x.code==='SEQUENCE_GAP'));
 await assert.rejects(verifyAuditChain(m.db,a,{limit:501}));
});
test('legacy unsealed history is explicitly unknown and changed head forces restart',async()=>{
 const a=actor(),m=memory(a);m.rows.push({tenant_id:a.tenant_id,chain_seq:null});assert.equal((await verifyAuditChain(m.db,a)).status,'unknown');
 for(let i=0;i<3;i++)await recordAudit(m.db,a,'synthetic');const page=await verifyAuditChain(m.db,a,{limit:1});await recordAudit(m.db,a,'synthetic');const changed=await verifyAuditChain(m.db,a,{cursor:page.next_cursor!});assert.equal(changed.status,'unknown');assert.equal(changed.full_chain_verified,false);assert.equal(changed.legacy_unsealed,1);
});
test('content tamper and tail deletion fail, canonical key order and bigint remain stable',async()=>{
 const a=actor(),m=memory(a);await recordAudit(m.db,a,'synthetic',null,{b:2,a:{z:1,a:2}});const row=m.rows[0];assert.equal(row.event_hash,auditEventHash({...row,detail:{a:{a:2,z:1},b:2}}));assert.notEqual(auditEventHash({...row,chain_seq:'9007199254740993'}),auditEventHash({...row,chain_seq:'9007199254740992'}));row.detail.b=3;assert.equal((await verifyAuditChain(m.db,a)).status,'invalid');m.rows.length=0;assert.equal((await verifyAuditChain(m.db,a)).status,'invalid');
});
test('routes enforce current Web roles, If-Match, reason and confirmation; retention never touches content/history',async()=>{
 const a=actor(),m=memory(a),app=Fastify();app.setErrorHandler((e:any,_r,r)=>r.code(e instanceof ApiError?e.status:e.name==='ZodError'?422:500).send({error:{code:e.code}}));
 const ctx={app,authenticate:async()=>({...a}),tx:async(_a:any,fn:any)=>fn(m.db),audit:recordAudit} as unknown as Context;registerAuditIntegrity(ctx);
 try{const get=await app.inject({url:'/api/v1/audit-retention'});assert.equal(get.json().data.revision,0);
 const payload={retention_days:90,legal_hold:true,reason:'Synthetic legal freeze',confirm:true};const patch=(body:any,match?:string)=>app.inject({method:'PATCH',url:'/api/v1/audit-retention',payload:body,headers:match?{'if-match':match}:{}});
 assert.equal((await patch(payload)).statusCode,428);assert.equal((await patch({...payload,confirm:false},'0')).statusCode,422);assert.equal((await patch({...payload,reason:' '},'0')).statusCode,422);assert.equal((await patch(payload,'0')).statusCode,200);assert.equal((await patch(payload,'0')).statusCode,412);assert.equal(m.rows.length,1);assert.equal(m.rows[0].action,'audit.retention.changed');
 a.roles=['auditor'];assert.equal((await app.inject({url:'/api/v1/audit-integrity'})).statusCode,200);assert.equal((await patch(payload,'1')).statusCode,403);a.roles=['employee'];assert.equal((await app.inject({url:'/api/v1/audit-integrity'})).statusCode,403);a.kind='bearer';assert.equal((await app.inject({url:'/api/v1/audit-retention'})).statusCode,403);
 assert.ok(m.calls.every(c=>!/(FROM|UPDATE|DELETE FROM) (files|file_versions|knowledge_entries|collections|retention_holds)\b/.test(c)));
 }finally{await app.close();}
});
test('unknown COMMIT rejects outer transaction rather than returning pending audit ID',async()=>{
 const a=actor(),m=memory(a);const client={query:async(sql:string,p?:any[])=>{if(sql==='COMMIT')throw new Error('Synthetic unknown commit');return(m.db.query as any)(sql,p);},release(){}};
 const tx=transaction({connect:async()=>client} as any);await assert.rejects(tx(a,db=>recordAudit(db,a,'synthetic')),/unknown commit/);
});
