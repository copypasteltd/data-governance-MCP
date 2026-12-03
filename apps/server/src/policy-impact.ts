import { randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import { fail, type Queryable } from './types.js';
const MAXIMUM = 500, MAX_DEPTH = 30;
const versionMetadata = "id,file_id,space_id,state,snapshot_revision,sha256,tag_ids,security_state,storage_state,md5(source::text) AS source_digest,CASE WHEN source ? 'source_version_ids' THEN source->'source_version_ids' ELSE '[]'::jsonb END AS source_version_ids";
function oversized(): never { fail(409, 'IMPACT_SCOPE_TOO_LARGE', '影响范围超过500项或深度达到30，请缩小范围分批变更'); }
/** Breadth-first frontier reads bound materialized rows before expansion. No recursive
 * CTE/path multiplication, body, source credentials or storage locators enter manifests. */
export async function collectPolicyImpact(db: Queryable, actor: Actor, fileIds: string[]) {
 const ids = [...new Set(fileIds)].sort(); if (ids.length > MAXIMUM) oversized();
 const versions = (await db.query('SELECT '+versionMetadata+' FROM file_versions WHERE tenant_id=$1 AND file_id=ANY($2::uuid[]) ORDER BY id LIMIT $3', [actor.tenant_id, ids, MAXIMUM+1])).rows;
 if (versions.length > MAXIMUM) oversized();
 const seen = new Set<string>(versions.map(v=>v.id)), derived: typeof versions = [];
 let frontier = [...seen], depth = 0;
 while (frontier.length) {
  const remaining = MAXIMUM-seen.size;
  const next = (await db.query("SELECT "+versionMetadata+" FROM file_versions WHERE tenant_id=$1 AND NOT(id=ANY($3::uuid[])) AND CASE WHEN jsonb_typeof(source->'source_version_ids')='array' THEN source->'source_version_ids' ELSE '[]'::jsonb END ?| $2::text[] ORDER BY id LIMIT $4", [actor.tenant_id, frontier, [...seen], remaining+1])).rows;
  if (next.length > remaining || next.length && depth+1 >= MAX_DEPTH) oversized();
  frontier = [];
  for (const row of next) if (!seen.has(row.id)) { seen.add(row.id); frontier.push(row.id); derived.push(row); }
  depth++;
 }
 const knowledge = (await db.query('SELECT id,parent_id,space_id,revision,state,source_version_ids FROM knowledge_entries WHERE tenant_id=$1 AND source_version_ids&&$2::uuid[] ORDER BY id LIMIT $3', [actor.tenant_id, [...seen], MAXIMUM+1])).rows;
 const knowledgeIds=new Set<string>(knowledge.map(k=>k.id));let knowledgeFrontier=[...knowledgeIds],knowledgeDepth=0;
 while(knowledgeFrontier.length){const remaining=MAXIMUM-ids.length-seen.size-knowledgeIds.size;if(remaining<0)oversized();const next=(await db.query('SELECT id,parent_id,space_id,revision,state,source_version_ids FROM knowledge_entries WHERE tenant_id=$1 AND parent_id=ANY($2::uuid[]) AND NOT(id=ANY($3::uuid[])) ORDER BY id LIMIT $4',[actor.tenant_id,knowledgeFrontier,[...knowledgeIds],remaining+1])).rows;if(next.length>remaining||next.length&&++knowledgeDepth>=MAX_DEPTH)oversized();knowledgeFrontier=[];for(const k of next)if(!knowledgeIds.has(k.id)){knowledgeIds.add(k.id);knowledgeFrontier.push(k.id);knowledge.push(k);}}
 knowledge.sort((a,b)=>String(a.id).localeCompare(String(b.id)));
 if (ids.length+seen.size+knowledge.length > MAXIMUM) oversized();
 // Validate the retained induced graph even when all cycle/depth nodes were initial
 // file history seeds (a frontier-only depth counter cannot detect that case).
 const graph=new Map([...versions,...derived].map(v=>[v.id,v])),memo=new Map<string,number>();
 const invalid=():never=>fail(409,'IMPACT_SOURCE_GRAPH_INVALID','来源图存在循环、无效关系或深度过限，拒绝部分影响确认');
 function height(id:string,path:Set<string>):number{if(path.has(id))return invalid();const known=memo.get(id);if(known!==undefined)return known;const node=graph.get(id);if(!node)return 0;const sources=node.source_version_ids??[];if(!Array.isArray(sources)||sources.length>MAXIMUM||sources.some((s:unknown)=>typeof s!=='string'||!/^[0-9a-f-]{36}$/i.test(s)))return invalid();const next=new Set(path);next.add(id);if(next.size>=MAX_DEPTH)return invalid();let depth=1;for(const source of sources)depth=Math.max(depth,1+height(source,next));if(depth>=MAX_DEPTH)return invalid();memo.set(id,depth);return depth;}
 for(const id of graph.keys())height(id,new Set());
 derived.sort((a,b)=>String(a.id).localeCompare(String(b.id)));
 return {file_ids:ids,versions,derived_versions:derived,knowledge_versions:knowledge,counts:{files:ids.length,versions:versions.length,derived_versions:derived.length,knowledge_versions:knowledge.length},complete:true};
}
export async function collectDirectoryImpact(db: Queryable, actor: Actor, id: string, spaceId: string) {
 const directories = (await db.query('SELECT id,parent_id,revision,policy,state FROM directories WHERE tenant_id=$1 AND id=$2 AND space_id=$3', [actor.tenant_id,id,spaceId])).rows.map(d=>({...d,depth:0}));
 const seen = new Set<string>(directories.map(d=>d.id)); let frontier=[...seen],depth=0;
 while(frontier.length) {
  const remaining=MAXIMUM-seen.size;
  const next=(await db.query('SELECT id,parent_id,revision,policy,state FROM directories WHERE tenant_id=$1 AND space_id=$2 AND parent_id=ANY($3::uuid[]) ORDER BY id LIMIT $4',[actor.tenant_id,spaceId,frontier,remaining+1])).rows;
  if(next.length>remaining||next.length&&depth+1>=MAX_DEPTH||next.some(d=>seen.has(d.id)))oversized();
  frontier=[];for(const d of next){seen.add(d.id);frontier.push(d.id);directories.push({...d,depth:depth+1});}depth++;
 }
 directories.sort((a,b)=>String(a.id).localeCompare(String(b.id)));
 const files=(await db.query('SELECT id,revision,directory_id,policy FROM files WHERE tenant_id=$1 AND space_id=$2 AND directory_id=ANY($3::uuid[]) ORDER BY id LIMIT $4',[actor.tenant_id,spaceId,[...seen],MAXIMUM+1])).rows;
 if(files.length>MAXIMUM)oversized();
 return {...await collectPolicyImpact(db,actor,files.map(f=>f.id)),directories,files};
}
export async function recordPolicyRevision(db:Queryable,actor:Actor,targetType:'file'|'directory',id:string,revision:number,before:unknown,after:unknown,digest:string,manifest:unknown){
 const epoch=(await db.query('SELECT authz_epoch FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0].authz_epoch;
 await db.query('INSERT INTO policy_revisions(id,tenant_id,target_type,target_id,revision,actor_id,before_policy,after_policy,impact_digest,impact_manifest,authz_epoch) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',[randomUUID(),actor.tenant_id,targetType,id,revision,actor.id,before,after,digest,JSON.stringify(manifest),epoch]);
}
