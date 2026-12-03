import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import { collectPolicyImpact, collectDirectoryImpact } from '../src/policy-impact.js';
import { ApiError, type Queryable } from '../src/types.js';
const actor={id:randomUUID(),tenant_id:randomUUID()} as Actor;
const fileId=randomUUID(),derivedFileId=randomUUID(),ids=new Map<string,string>();
const idFor=(name:string)=>{if(!ids.has(name))ids.set(name,randomUUID());return ids.get(name)!;};
const row=(id:string,file_id=fileId)=>({id:idFor(id),file_id,state:'released',snapshot_revision:1,sha256:'a'.repeat(64)});
function graph(roots:any[],edges:Record<string,string[]>,directories?:Record<string,string[]>){
 const queries:string[]=[],sources=new Map<string,string[]>(),nextById=new Map<string,string[]>();
 for(const [source,children]of Object.entries(edges)){const sourceId=idFor(source);nextById.set(sourceId,children.map(idFor));for(const child of children){const childId=idFor(child);sources.set(childId,[...new Set([...(sources.get(childId)||[]),sourceId])]);}}
 const version=(value:ReturnType<typeof row>)=>({...value,source_version_ids:sources.get(value.id)||[]});
 const db={query:async(sql:string,values:any[])=>{queries.push(sql);if(/WITH RECURSIVE/i.test(sql))throw new Error('Unbounded recursive expansion is forbidden');
 if(sql.includes('FROM knowledge_entries'))return{rows:[]};
 if(sql.includes('FROM directories')){const parents=Array.isArray(values[2])?values[2]:[];return{rows:(parents.length?parents.flatMap((p:string)=>directories?.[p]||[]):['directory']).map(id=>({id,parent_id:null,revision:1,policy:{},state:'active'})).slice(0,sql.includes('parent_id=ANY')?Number(values.at(-1)):1)};}
 if(sql.includes('FROM files '))return{rows:[]};
 if(sql.includes('file_id=ANY'))return{rows:roots.map(version).slice(0,Number(values.at(-1)))};
 const frontier=values[1] as string[],seen=values[2] as string[];return{rows:[...new Set(frontier.flatMap(id=>nextById.get(id)||[]))].filter(id=>!seen.includes(id)).map(id=>version({id,file_id:derivedFileId,state:'released',snapshot_revision:1,sha256:'a'.repeat(64)})).slice(0,Number(values.at(-1)))};
 }} as unknown as Queryable;return{db,queries};
}
const tooLarge=(fn:()=>Promise<unknown>)=>assert.rejects(fn,e=>e instanceof ApiError&&e.code==='IMPACT_SCOPE_TOO_LARGE');
test('impact traverses deduplicated derived graph without recursive SQL and exposes only metadata',async()=>{
 const {db,queries}=graph([row('old'),row('latest')],{old:['a','shared'],latest:['shared'],a:['b'],shared:['b']});
 const result=await collectPolicyImpact(db,actor,[fileId]);assert.equal(result.complete,true);assert.deepEqual(result.versions.map(v=>v.id),['old','latest'].map(idFor));assert.deepEqual(result.derived_versions.map(v=>v.id).sort(),['a','b','shared'].map(idFor).sort());assert.ok(queries.every(q=>!q.includes('WITH RECURSIVE')));
 for(const version of [...result.versions,...result.derived_versions])assert.deepEqual(Object.keys(version).sort(),['file_id','id','sha256','snapshot_revision','source_version_ids','state']);
});
test('impact rejects aggregate historical plus derived version count above 500',async()=>{const {db}=graph(Array.from({length:500},(_,i)=>row('r'+i)),{r0:['overflow']});await tooLarge(()=>collectPolicyImpact(db,actor,[fileId]));});
test('impact fails closed at derived depth 30, never reports truncated complete',async()=>{const edges:Record<string,string[]>={};for(let i=0;i<30;i++)edges['v'+i]=['v'+(i+1)];const {db}=graph([row('v0')],edges);await tooLarge(()=>collectPolicyImpact(db,actor,[fileId]));});
test('impact accepts exactly 500 aggregate items with acyclic shared ancestry',async()=>{const roots=Array.from({length:498},(_,i)=>row('r'+i)),{db}=graph(roots,{r0:['last'],r1:['last']});const result=await collectPolicyImpact(db,actor,[fileId]);assert.equal(result.versions.length+result.derived_versions.length,499);assert.equal(Object.values(result.counts).reduce((sum,n)=>sum+n,0),500);assert.equal(result.derived_versions.filter(v=>v.id===idFor('last')).length,1);assert.equal(result.complete,true);});
test('impact rejects 501 aggregate items even without any derived expansion',async()=>{const {db}=graph(Array.from({length:500},(_,i)=>row('limit'+i)),{});await tooLarge(()=>collectPolicyImpact(db,actor,[fileId]));});
test('impact refuses cyclic shared ancestry instead of calling a deduplicated cycle complete',async()=>{const {db}=graph([row('cycle-root')],{'cycle-root':['cycle-derived'],'cycle-derived':['cycle-root']});await assert.rejects(()=>collectPolicyImpact(db,actor,[fileId]),e=>e instanceof ApiError&&e.code==='IMPACT_SOURCE_GRAPH_INVALID');});
test('directory traversal is bounded before descendant materialization',async()=>{const children=Array.from({length:501},(_,i)=>'d'+i),{db}=graph([],{}, {directory:children});await tooLarge(()=>collectDirectoryImpact(db,actor,'directory','space'));});
