import type { Actor } from '@ekg/contracts';
import type { PoolClient } from 'pg';
import type { Row } from './model.js';

/** Preserve every record and audit; never infer deletion or re-publish on recovery. */
export async function blockSource(db:PoolClient,actor:Actor,connectionId:string,key:string,reason:string,identity?:{version_id?:string;etag?:string}) {
  const result=await db.query("UPDATE file_versions SET storage_state=$4,source=source || jsonb_build_object('storage_source_state',$5::text,'requires_source_review',true) WHERE tenant_id=$1 AND ((locator->>'connection_id'=$2 AND locator->>'key'=$3 AND ($6::text IS NULL OR coalesce(locator->>'provider_version_id','')=$6)) OR EXISTS(SELECT 1 FROM jsonb_array_elements(coalesce(locator->'source_constraints','[]'::jsonb)) sc WHERE sc->>'connection_id'=$2 AND sc->>'key'=$3 AND ($6::text IS NULL OR coalesce(sc->>'provider_version_id','')=$6))) RETURNING id",[actor.tenant_id,connectionId,key,reason==='integrity_mismatch'?'integrity_mismatch':'unavailable',reason,identity?.version_id??null]);
  const ids=result.rows.map(row=>row.id);if(!ids.length)return ids;
  await db.query("UPDATE knowledge_entries SET state='needs_review',revision=revision+1,updated_at=now() WHERE tenant_id=$1 AND source_version_ids && $2::uuid[] AND state<>'needs_review'",[actor.tenant_id,ids]);
  // Imported copies/transfers retain source IDs. Close their dependent candidate chain without changing released pointers.
  const dependents=await db.query("WITH RECURSIVE affected(id,depth) AS (SELECT unnest($2::uuid[]),0 UNION SELECT v.id,a.depth+1 FROM affected a JOIN file_versions v ON v.tenant_id=$1 AND v.source->'source_version_ids' ? a.id::text WHERE a.depth<30) UPDATE file_versions v SET storage_state='unavailable',source=v.source || jsonb_build_object('requires_source_review',true) WHERE v.tenant_id=$1 AND v.id IN(SELECT id FROM affected WHERE depth>0) RETURNING v.id",[actor.tenant_id,ids]);
  if(dependents.rows.length)await db.query("UPDATE knowledge_entries SET state='needs_review',revision=revision+1,updated_at=now() WHERE tenant_id=$1 AND source_version_ids && $2::uuid[] AND state<>'needs_review'",[actor.tenant_id,dependents.rows.map(row=>row.id)]);
  return [...ids,...dependents.rows.map(row=>row.id)];
}
