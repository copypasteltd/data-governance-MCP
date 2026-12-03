import type {Actor} from '@ekg/contracts';
import type {Queryable} from './types.js';
import {fail} from './types.js';
import {assertEmergencyAccess} from './emergency-deny.js';
type OriginVersion={id:string;tenant_id:string;sha256:string;source?:Record<string,any>};
/** Metadata-only lineage gate. It never returns the origin's text, locator or original bytes.
 * A pending original need not be "released" to constrain an independently reviewed extraction.
 * The derived version still requires its ordinary PDP, review and content-grant checks. */
export async function assertExtractionOriginConstraints(db:Queryable,actor:Actor,version:OriginVersion,action:string,seen=new Set<string>()):Promise<void>{
 const originId=version.source?.extracted_from_version_id;if(!originId)return;
 if(typeof originId!=='string'||!/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(originId)||seen.has(originId)||seen.size>=30||originId===version.id)fail(409,'EXTRACTION_ORIGIN_CONSTRAINT','提取原件关系无效');
 const ancestry=new Set(seen);ancestry.add(version.id);
 const origin=(await db.query('SELECT v.id,v.tenant_id,v.file_id,v.space_id,v.sha256,v.state,v.security_state,v.storage_state,v.tag_ids,v.source,v.locator,f.state file_state,f.directory_id,f.policy file_policy,s.state space_state,s.policy space_policy,s.kind space_kind,s.owner_id space_owner_id FROM file_versions v JOIN files f ON f.tenant_id=v.tenant_id AND f.id=v.file_id JOIN spaces s ON s.tenant_id=v.tenant_id AND s.id=v.space_id WHERE v.tenant_id=$1 AND v.id=$2 FOR SHARE OF v,f,s',[actor.tenant_id,originId])).rows[0];
 if(!origin||origin.sha256!==version.sha256||!['staged','pending','queued_review','returned','released'].includes(origin.state)||origin.security_state!=='passed'||!['local','ready'].includes(origin.storage_state)||origin.file_state!=='active'||origin.space_state!=='active'||origin.source?.requires_source_review)fail(404,'RESOURCE_UNAVAILABLE','机器提取原件当前不可用');
 const settings=(await db.query('SELECT settings FROM tenants WHERE id=$1',[actor.tenant_id])).rows[0]?.settings||{};
 if((settings.require_scan||settings.mandatory_scan||settings.malware_scan_required||settings.security?.mandatory_scan)&&origin.source?.scan_state!=='passed')fail(409,'MANDATORY_SCANNER_UNAVAILABLE','提取原件的强制扫描失效');
 await assertEmergencyAccess(db,actor,{space_id:origin.space_id,file_id:origin.file_id,version_id:origin.id,directory_id:origin.directory_id});
 const {hardPolicyConstraints,checkTagAccess,assertLocatorAvailable,assertVersion}=await import('./authz.js');
 if(origin.space_kind==='personal'&&origin.space_owner_id!==actor.id)fail(404,'RESOURCE_UNAVAILABLE','原件个人空间当前不可用');
 const sourceAction=['draft','internal_write'].includes(action)?'write':action;
 if(action==='ai'&&(settings.ai_enabled!==true||origin.space_policy?.ai_allowed!==true))fail(403,'AI_EGRESS_DENIED','提取原件不允许AI渠道');
 await hardPolicyConstraints(db,actor,{policy:origin.space_policy,tag_ids:origin.tag_ids},sourceAction);
 if(Object.keys(origin.file_policy||{}).length)await hardPolicyConstraints(db,actor,{policy:origin.file_policy,tag_ids:origin.tag_ids},sourceAction);
 const directories=new Set<string>();let directory=origin.directory_id;while(directory){if(directories.has(directory)||directories.size>=30)fail(409,'DIRECTORY_CONSTRAINT','原件目录关系无效');directories.add(directory);const d=(await db.query('SELECT id,parent_id,space_id,state,policy FROM directories WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,directory])).rows[0];if(!d||d.state!=='active'||d.space_id!==origin.space_id)fail(404,'RESOURCE_UNAVAILABLE','原件目录当前不可用');await assertEmergencyAccess(db,actor,{directory_id:d.id});if(Object.keys(d.policy||{}).length)await hardPolicyConstraints(db,actor,{policy:d.policy,tag_ids:origin.tag_ids},sourceAction);directory=d.parent_id;}
 if(!await checkTagAccess(db,actor,origin.tag_ids))fail(404,'RESOURCE_UNAVAILABLE','原件安全标签当前不可用');await assertLocatorAvailable(db,actor,origin.locator);
 const children=origin.source?.source_version_ids||[];if(!Array.isArray(children)||children.length>30)fail(409,'SOURCE_CONSTRAINT','原件来源关系无效');for(const id of children)await assertVersion(db,actor,id,['draft','review_content','internal_write'].includes(action)?'read':action,ancestry);
 if(version.source?.extraction?.machine_unverified){const p=(await db.query("SELECT enabled,revision FROM processing_providers WHERE tenant_id=$1 AND kind='ocr' FOR SHARE",[actor.tenant_id])).rows[0];if(!p?.enabled||p.revision!==version.source.extraction.provider_revision)fail(409,'PROCESSOR_CHANGED','提取处理器修订改变，需重新审核');}
 await assertExtractionOriginConstraints(db,actor,origin,action,ancestry);
}
