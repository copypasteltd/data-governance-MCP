import type {Actor,Policy} from '@ekg/contracts';
import type {Queryable} from './types.js';
import {fail} from './types.js';
import{assertApprovedChannel}from'./channels.js';
import{hasDelegatedReview}from'./organization-final.js';
import { noteAuthorizationEvidence } from './audit-context.js';
import { canonical } from './db.js';
import { assertEmergencyAccess } from './emergency-deny.js';
import{validateIdentityProvenance}from'./enterprise-identity.js';
const trustedJobActors=new WeakSet<object>();

export async function freshActor(db:Queryable,actor:Actor):Promise<Actor>{
 if(!actor.tenant_id)fail(403,'TENANT_REQUIRED','请选择企业');
 const x=(await db.query("SELECT a.disabled,t.state tenant_state,m.state member_state,m.roles FROM accounts a JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$2 JOIN tenants t ON t.id=m.tenant_id WHERE a.id=$1",[actor.id,actor.tenant_id])).rows[0];
 if(!x||x.disabled||x.tenant_state!=='active'||x.member_state!=='active')fail(403,'ACCESS_REVOKED','企业或成员访问已暂停');
 const session=trustedJobActors.has(actor)?{rowCount:1}:actor.kind==='web'
  ?await db.query('SELECT 1 FROM sessions WHERE id=$1 AND account_id=$2 AND tenant_id=$3 AND revoked_at IS NULL AND expires_at>now()',[actor.session_id,actor.id,actor.tenant_id])
  :await db.query('SELECT 1 FROM grant_bindings WHERE id=$1 AND subject_id=$2 AND tenant_id=$3 AND revoked_at IS NULL',[actor.session_id,actor.id,actor.tenant_id]);
 if(!session.rowCount)fail(401,'SESSION_EXPIRED','会话或授权已失效');
 if(!trustedJobActors.has(actor))await validateIdentityProvenance(db,actor);
 const groups=await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2',[actor.tenant_id,actor.id]);
 Object.assign(actor,{roles:x.roles,group_ids:groups.rows.map(g=>g.group_id)});return actor;
}
export function explicitDeny(policy:Policy,actor:Pick<Actor,'id'|'group_ids'>){return Boolean(policy.deny_users?.includes(actor.id)||policy.deny_groups?.some(g=>actor.group_ids.includes(g)));}
export function policyAllows(policy:Policy,actor:Pick<Actor,'id'|'group_ids'>,action:string,conditionsSatisfied=false):{allowed:boolean;reason:string}{
 if(explicitDeny(policy,actor))return{allowed:false,reason:'explicit_deny'};
 const now=Date.now();if(policy.valid_from&&(!Number.isFinite(Date.parse(policy.valid_from))||Date.parse(policy.valid_from)>now)||policy.expires_at&&(!Number.isFinite(Date.parse(policy.expires_at))||Date.parse(policy.expires_at)<=now))return{allowed:false,reason:'outside_policy_window'};
 if(policy.actions&&!policy.actions.includes(action)&&!policy.actions.includes('*'))return{allowed:false,reason:'action_not_allowed'};
 if(!Object.hasOwn(policy,'allow_users')&&!Object.hasOwn(policy,'allow_groups'))return{allowed:false,reason:'no_allow_rule'};
 if(policy.tag_conditions?.length&&!conditionsSatisfied)return{allowed:false,reason:'tag_conditions_require_evaluation'};
 const allowed=Boolean(policy.allow_users?.includes(actor.id)||policy.allow_groups?.some(g=>actor.group_ids.includes(g)));
 return{allowed,reason:allowed?'explicit_allow':'audience_not_allowed'};
}
export async function checkPolicyConditions(db:Queryable,actor:Actor,policy:Policy,resourceTags?:string[],waiveMembership=false):Promise<boolean>{
 for(const condition of policy.tag_conditions||[]){
  if(!['ANY','ALL'].includes(condition.operator)||!condition.value_ids.length)return false;
  const found=(await db.query('SELECT t.*,d.kind,d.state dimension_state FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id WHERE t.tenant_id=$1 AND t.dimension_id=$2 AND t.id=ANY($3::uuid[])',[actor.tenant_id,condition.dimension_id,condition.value_ids])).rows;
  if(found.length!==new Set(condition.value_ids).size||found.some(t=>t.kind!=='security'||t.state==='closed'||t.dimension_state==='closed'))return false;
  if(found.some(t=>t.deny_groups?.some((g:string)=>actor.group_ids.includes(g))))return false;
  const accessible=found.filter(t=>waiveMembership||t.allow_groups?.some((g:string)=>actor.group_ids.includes(g)));
  if(condition.operator==='ALL'?accessible.length!==found.length:!accessible.length)return false;
  if(resourceTags){const matched=found.filter(t=>resourceTags.includes(t.id));if(condition.operator==='ALL'?matched.length!==found.length:!matched.some(t=>accessible.some(a=>a.id===t.id)))return false;}
 }
 return true;
}
export async function assertSpace(db:Queryable,actor:Actor,id:string,action:string){
 let s:any;
 try {
 await freshActor(db,actor);
 s=(await db.query('SELECT * FROM spaces WHERE id=$1 AND tenant_id=$2',[id,actor.tenant_id])).rows[0];
 if(!s||s.state!=='active')fail(404,'RESOURCE_UNAVAILABLE','资源当前不可用');
 if(!['manage','review'].includes(action))await assertEmergencyAccess(db,actor,{space_id:id});
 const permitted=()=>{noteAuthorizationEvidence({space_id:id,space_revision:s.revision,action,decision:'allowed'});return s;};
 const policy:Policy=s.policy||{};
 if(explicitDeny(policy,actor))fail(404,'RESOURCE_UNAVAILABLE','资源当前不可用');
 if(!policyWindowAllows(policy))fail(404,'RESOURCE_UNAVAILABLE','权限条件不在有效时段');
 if(action==='manage'){
  if(actor.kind!=='web'||!(actor.roles.includes('tenant_admin')||actor.roles.includes('space_manager')&&s.owner_id===actor.id))fail(403,'FORBIDDEN','没有空间管理权限');
  return permitted();
 }
 if(action==='review'){
  if(actor.kind!=='web'||!actor.roles.some(r=>['tenant_admin','operator','publisher'].includes(r)))fail(403,'FORBIDDEN','没有审核权限');
  const explicit=Boolean(policy.review_users?.includes(actor.id)||policy.review_groups?.some(g=>actor.group_ids.includes(g)));
  const audience=policyAllows({...policy,actions:undefined},actor,'read',await checkPolicyConditions(db,actor,policy)).allowed;
  if(s.kind==='personal'&&!explicit)fail(403,'REVIEW_SCOPE_REQUIRED','个人资料审核需要明确授予的审核范围');
  if(!explicit&&!audience&&!(actor.roles.includes('tenant_admin')&&s.kind!=='personal')&&!await hasDelegatedReview(db,actor,s.id))fail(403,'REVIEW_SCOPE_REQUIRED','不属于获授权审核空间');
  return permitted();
 }
 if(s.kind==='personal'&&s.owner_id!==actor.id)fail(404,'RESOURCE_UNAVAILABLE','资源当前不可用');
 if(!policyAllows(policy,actor,action,await checkPolicyConditions(db,actor,policy)).allowed)fail(404,'RESOURCE_UNAVAILABLE','资源当前不可用');
 if(action==='write'&&!actor.roles.some(r=>['tenant_admin','operator','space_manager','maintainer','employee','publisher'].includes(r)))fail(403,'FORBIDDEN','没有写入权限');
 return permitted();
 } catch(error) {noteAuthorizationEvidence({space_id:id,space_revision:s?.revision,action,decision:'denied',reason:error instanceof Error&&'code'in error?String(error.code):'UNAVAILABLE'});throw error;}
}
export async function checkTagAccess(db:Queryable,actor:Actor,ids:string[],waiveMembership=false):Promise<boolean>{
 if(!ids?.length)return true;
 const rows=(await db.query('SELECT t.*,d.kind,d.operator,d.state dimension_state FROM tags t JOIN tag_dimensions d ON d.id=t.dimension_id AND d.tenant_id=t.tenant_id WHERE t.tenant_id=$1 AND t.id=ANY($2::uuid[])',[actor.tenant_id,ids])).rows;
 if(rows.length!==new Set(ids).size)return false;
 const groups=new Map<string,any[]>();for(const t of rows){if(t.kind!=='security')continue;if(t.state==='closed'||t.dimension_state==='closed')return false;if(t.deny_groups?.some((g:string)=>actor.group_ids.includes(g)))return false;groups.set(t.dimension_id,[...(groups.get(t.dimension_id)||[]),t]);}
 for(const values of groups.values()){if(!['ANY','ALL'].includes(values[0].operator))return false;const matched=values.map(t=>waiveMembership||Boolean(t.allow_groups?.some((g:string)=>actor.group_ids.includes(g))));if(values[0].operator==='ANY'?!matched.some(Boolean):!matched.every(Boolean))return false;}
 return true;
}
type PolicyWaivers = { audience?: boolean; tagMembership?: boolean };
type PolicyResource = { policy?: Policy; tag_ids?: string[]; state?: string };
function policyWindowAllows(policy: Policy): boolean {
 const now = Date.now();
 return !(policy.valid_from !== undefined && (!Number.isFinite(Date.parse(policy.valid_from)) || Date.parse(policy.valid_from) > now) ||
  policy.expires_at !== undefined && (!Number.isFinite(Date.parse(policy.expires_at)) || Date.parse(policy.expires_at) <= now));
}
function policyAction(action: string): string {
 return ['ai', 'review_content', 'request_access', 'discover', 'excerpt', 'preview'].includes(action) ? 'read' :
  ['draft', 'internal_write'].includes(action) ? 'write' : action;
}
/** Audience waivers never remove deny, time, action, tag identity or AI restrictions.
 * Caller is responsible for independently establishing a review/invitation/waiver capability. */
export async function hardPolicyConstraints(db: Queryable, actor: Actor, resource: PolicyResource, action: string, waivers: PolicyWaivers = {}): Promise<void> {
 const policy = resource.policy || {};
 if (resource.state !== undefined && resource.state !== 'active') fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
 if (explicitDeny(policy, actor) || !policyWindowAllows(policy)) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
 if (action === 'ai' && policy.ai_allowed === false) fail(403, 'AI_EGRESS_DENIED', '当前策略禁止外部AI输出');
 const effectiveAction = policyAction(action);
 if (policy.actions && !policy.actions.includes(effectiveAction) && !policy.actions.includes('*')) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
 if (!await checkPolicyConditions(db, actor, policy, resource.tag_ids, waivers.tagMembership)) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
 if (!waivers.audience && !policyAllows(policy, actor, effectiveAction, true).allowed) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
}
async function directoryGate(db: Queryable, actor: Actor, id: string | null, action: string, tagIds: string[], waivers: PolicyWaivers = {}, spaceId?: string) {
 const seen = new Set<string>();
 while (id) {
  if (seen.has(id) || seen.size >= 30) fail(403, 'DIRECTORY_CONSTRAINT', '目录继承不可用');
  seen.add(id);
  const d = (await db.query('SELECT * FROM directories WHERE id=$1 AND tenant_id=$2', [id, actor.tenant_id])).rows[0];
  if (!d || d.state !== 'active' || spaceId && d.space_id !== spaceId) fail(404, 'RESOURCE_UNAVAILABLE', '目录不可用');
  await assertEmergencyAccess(db, actor, { directory_id: d.id });
  if (Object.keys(d.policy || {}).length) await hardPolicyConstraints(db, actor, { ...d, tag_ids: tagIds }, action, waivers);
  id = d.parent_id;
 }
}
export async function assertLocatorAvailable(db:Queryable,actor:Pick<Actor,'tenant_id'>,locator:any,depth=0):Promise<void>{
 if(!locator)return;if(depth>30||typeof locator!=='object')fail(409,'SOURCE_CONSTRAINT','存储来源关系不可用');
 if(locator.tenant_id&&locator.tenant_id!==actor.tenant_id)fail(404,'RESOURCE_UNAVAILABLE','资源当前不可用');
 if(locator.source_constraints!==undefined&&!Array.isArray(locator.source_constraints))fail(409,'SOURCE_CONSTRAINT','存储来源关系不可用');
 for(const source of locator.source_constraints||[])await assertLocatorAvailable(db,actor,source,depth+1);
 if(locator.stability_mode==='local'&&!locator.connection_id)return;
 if(!locator.connection_id)return;
 const c=(await db.query('SELECT id,state,namespace_id,bucket FROM storage_connections WHERE id=$1 AND tenant_id=$2',[locator.connection_id,actor.tenant_id])).rows[0];
 if(!c||!['ready','ready_readonly','ready_readwrite'].includes(c.state)||locator.namespace_id&&locator.namespace_id!==c.namespace_id||locator.bucket&&locator.bucket!==c.bucket)fail(503,'STORAGE_UNAVAILABLE','存储连接或来源已不可用',true);
 if(locator.binding_id){const b=(await db.query('SELECT id,connection_id,state,revision,prefix,space_id FROM storage_bindings WHERE id=$1 AND tenant_id=$2',[locator.binding_id,actor.tenant_id])).rows[0];if(!b||b.state!=='active'||b.connection_id!==c.id||locator.binding_revision!==undefined&&Number(locator.binding_revision)!==Number(b.revision)||locator.space_id&&locator.space_id!==b.space_id||locator.key&&!locator.key.startsWith(b.prefix))fail(503,'STORAGE_UNAVAILABLE','存储绑定或来源已不可用',true);}
}

async function loadVersion(db: Queryable, actor: Actor, id: string) {
 await db.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))',['storage-reference:'+actor.tenant_id]);
 return (await db.query(
  'SELECT v.*,f.state file_state,f.owner_id file_owner_id,f.revision file_revision,f.released_version_id,f.directory_id,f.policy file_policy,s.name space_name,s.state space_state,s.revision space_revision,s.policy space_policy,s.kind space_kind,s.owner_id space_owner_id FROM file_versions v JOIN files f ON f.id=v.file_id AND f.tenant_id=v.tenant_id JOIN spaces s ON s.id=v.space_id AND s.tenant_id=v.tenant_id WHERE v.id=$1 AND v.tenant_id=$2 FOR SHARE OF v,f',
  [id, actor.tenant_id])).rows[0];
}
function sourceVersions(version: any): string[] {
 const source = version.source || {};
 if (source.source_constraints !== undefined || source.source_version_ids !== undefined && !Array.isArray(source.source_version_ids)) fail(409, 'SOURCE_CONSTRAINT', '来源关系不可用');
 const ids = source.source_version_ids || [];
 if (ids.length > 30 || ids.some((id: unknown) => typeof id !== 'string' || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(id as string))) fail(409, 'SOURCE_CONSTRAINT', '来源关系不可用');
 return ids;
}
async function versionPolicies(db: Queryable, actor: Actor, v: any, action: string, waivers: PolicyWaivers = {}) {
 await hardPolicyConstraints(db, actor, { policy: v.space_policy, tag_ids: v.tag_ids, state: v.space_state }, action, waivers);
 if (Object.keys(v.file_policy || {}).length) await hardPolicyConstraints(db, actor, { policy: v.file_policy, tag_ids: v.tag_ids }, action, waivers);
 await directoryGate(db, actor, v.directory_id, action, v.tag_ids, waivers, v.space_id);
 if (!await checkTagAccess(db, actor, v.tag_ids, waivers.tagMembership)) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
}
async function physicalVersion(db: Queryable, actor: Actor, v: any, settings: any, action: string, relocated = false) {
 if (v) await assertEmergencyAccess(db, actor, { space_id: v.space_id, file_id: v.file_id, version_id: v.id });
 if (!v || v.file_state !== 'active' && !(relocated && v.file_state === 'relocated') || v.space_state !== 'active') fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
 const mandatory = settings.require_scan || settings.mandatory_scan || settings.malware_scan_required || settings.security?.mandatory_scan;
 if (mandatory && v.source?.scan_state !== 'passed') fail(409, 'MANDATORY_SCANNER_UNAVAILABLE', '企业要求恶意软件检查，此版本尚未满足');
 if (v.source?.requires_source_review) fail(409, 'SOURCE_CONSTRAINT', '来源需要重新审核');
 await assertLocatorAvailable(db, actor, v.locator);
 if(v.source?.extracted_from_version_id){const{assertExtractionOriginConstraints}=await import('./processing-origin.js');await assertExtractionOriginConstraints(db,actor,v,action);}
 if (action === 'internal_write') {
  if (['revoked', 'rejected'].includes(v.state) || ['quarantined', 'failed'].includes(v.security_state)) fail(404, 'RESOURCE_UNAVAILABLE', '候选当前不可用');
 } else {
  if (v.security_state !== 'passed' || !['local', 'ready'].includes(v.storage_state)) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
  if (['draft', 'review_content'].includes(action) ? ['released', 'rejected', 'revoked'].includes(v.state) : v.state !== 'released') fail(404, 'RESOURCE_UNAVAILABLE', '资源尚未放行或不可预览');
 }
}
async function approvedWebAction(db: Queryable, actor: Actor, version: string, action: string): Promise<void> {
 if (actor.kind !== 'web') fail(403, 'ACCESS_APPROVAL_REQUIRED', '此取用动作需通过Web申请');
 const result = await db.query(
  "SELECT g.id,g.actions grant_actions,r.actor_id,r.version_id,r.actions,r.channel,r.requested_until,r.approval_snapshot FROM access_grants g JOIN access_requests r ON r.tenant_id=g.tenant_id AND r.id=g.request_id WHERE g.tenant_id=$1 AND g.actor_id=$2 AND g.version_id=$3 AND g.revoked_at IS NULL AND g.expires_at>now() AND $4=ANY(g.actions) AND $4=ANY(r.actions) AND r.actor_id=g.actor_id AND r.version_id=g.version_id AND r.channel='web' AND r.state='approved' AND (r.requested_until IS NULL OR r.requested_until>now())",
  [actor.tenant_id, actor.id, version, action]);
 for (const grant of result.rows) {
  const snapshot = grant.approval_snapshot;
  if (!snapshot || typeof snapshot !== 'object' || !snapshot.binding) continue;
  const binding = { tenant_id: actor.tenant_id, actor_id: actor.id, version_id: version, actions: [...grant.actions].sort(), channel: 'web', requested_until: grant.requested_until ? new Date(grant.requested_until).toISOString() : null };
  if (canonical(snapshot.binding) !== canonical(binding)) continue;
  const { binding: _binding, ...structure } = snapshot;
  if (canonical(structure) === canonical(await buildAccessApprovalSnapshot(db, actor, version))) return;
 }
 fail(403, 'ACCESS_APPROVAL_REQUIRED', '需要有效且与当前快照一致的限期取用批准');
}

/** review is metadata/governance only; only review_content may authorize pending text.
 * request_access/discover perform ordinary read PDP, without consuming a content grant. */
export async function assertVersion(db: Queryable, actor: Actor, id: string, action: string, seen = new Set<string>()): Promise<any> {
 let v: any;
 try {
  if (seen.has(id) || seen.size >= 30) fail(403, 'SOURCE_CONSTRAINT', '来源关系不可用');
  const ancestry = new Set(seen); ancestry.add(id);
  await freshActor(db, actor); v = await loadVersion(db, actor, id);
  if (!v || v.file_state !== 'active' && !(seen.size > 0 && v.file_state === 'relocated')) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
  const tenant = (await db.query('SELECT settings,authz_epoch FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0], settings = tenant?.settings || {};
  if (action === 'review') {
   // Retain the ability to reject/return unscanned or quarantined metadata. No text permit.
   await assertSpace(db, actor, v.space_id, 'review');
   if (explicitDeny(v.file_policy || {}, actor) || !policyWindowAllows(v.file_policy || {}) || !await checkPolicyConditions(db, actor, v.file_policy || {}, v.tag_ids) || !await checkTagAccess(db, actor, v.tag_ids)) fail(403, 'REVIEW_SCOPE_REQUIRED', '文件权限限制当前审核主体');
  } else {
   await physicalVersion(db, actor, v, settings, action, seen.size > 0);
   if (action === 'review_content') {
    await assertSpace(db, actor, v.space_id, 'review');
    await versionPolicies(db, actor, v, action, { audience: true });
   } else if (action === 'draft' || action === 'internal_write') {
    if (action === 'internal_write' && !trustedJobActors.has(actor)) fail(403, 'FORBIDDEN', '仅内部任务可执行');
    if (action === 'draft' && (actor.kind !== 'web' || v.uploaded_by !== actor.id || v.source?.external)) fail(404, 'RESOURCE_UNAVAILABLE', '待审资料当前不可预览');
    await assertSpace(db, actor, v.space_id, 'write'); await versionPolicies(db, actor, v, action);
   } else {
    await assertSpace(db, actor, v.space_id, policyAction(action)); await versionPolicies(db, actor, v, action);
   }
   if (action === 'ai') {
    await assertApprovedChannel(db, actor);
    if (settings.ai_enabled !== true || v.space_policy?.ai_allowed !== true) fail(403, 'AI_EGRESS_DENIED', '此资料未获准通过AI渠道输出');
   }
   if (['read', 'excerpt', 'preview'].includes(action) && settings.require_content_approval === true) await approvedWebAction(db, actor, v.id, 'read_content');
   if (action === 'download' && (settings.require_access_approval || settings.sensitive_download || v.source?.sensitive_download)) await approvedWebAction(db, actor, v.id, 'download_original');
   const sourceAction = ['draft', 'review_content', 'internal_write'].includes(action) ? 'read' : ['request_access', 'discover'].includes(action) ? 'request_access' : action;
   for (const source of sourceVersions(v)) await assertVersion(db, actor, source, sourceAction, ancestry);
  }
  noteAuthorizationEvidence({ resource_id: v.file_id, version_id: v.id, space_id: v.space_id, space_revision: v.space_revision, file_revision: v.file_revision, authz_epoch: tenant?.authz_epoch, action, decision: 'allowed' });
  return v;
 } catch (error) {
  noteAuthorizationEvidence({ resource_id: v?.file_id, version_id: id, space_id: v?.space_id, space_revision: v?.space_revision, file_revision: v?.file_revision, action, decision: 'denied', reason: error instanceof Error && 'code' in error ? String(error.code) : 'UNAVAILABLE' });
  throw error;
 }
}

/** Exact invitation capability authorizes only bounded metadata/application, not read.
 * Audience and positive tag-membership may be supplied by the invitation; hard denies remain. */
export async function assertInvitedVersion(db: Queryable, actor: Actor, id: string, seen = new Set<string>()): Promise<any> {
 if (seen.has(id) || seen.size >= 30) fail(409, 'SOURCE_CONSTRAINT', '来源关系不可用');
 const ancestry = new Set(seen); ancestry.add(id);
 const v = await loadVersion(db, actor, id), settings = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0]?.settings || {};
 await physicalVersion(db, actor, v, settings, 'discover', seen.size > 0);
 await versionPolicies(db, actor, v, 'discover', { audience: true, tagMembership: true });
 for (const source of sourceVersions(v)) await assertInvitedVersion(db, actor, source, ancestry);
 return v;
}

/** Structural approval snapshot only: callers must separately authorize the current
 * actor. No body, secret storage locator or synthetic session is included. */
export async function buildAccessApprovalSnapshot(db: Queryable, actor: Actor, versionId: string) {
 const nodes: any[] = [], visited = new Set<string>();
 async function visit(id: string, ancestry: Set<string>) {
  if (ancestry.has(id) || ancestry.size >= 30 || nodes.length >= 30) fail(409, 'SOURCE_CONSTRAINT', '来源关系不可用');
  if (visited.has(id)) return;
  const v = await loadVersion(db, actor, id); if (!v) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用');
  const next = new Set(ancestry); next.add(id);
  const directories: any[] = [], seen = new Set<string>(); let dir = v.directory_id;
  while (dir) {
   if (seen.has(dir) || seen.size >= 30) fail(409, 'DIRECTORY_CONSTRAINT', '目录继承不可用'); seen.add(dir);
   const row = (await db.query('SELECT id,parent_id,space_id,state,revision,policy FROM directories WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, dir])).rows[0];
   if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '资源当前不可用'); directories.push(row); dir = row.parent_id;
  }
  const policies = [v.space_policy || {}, v.file_policy || {}, ...directories.map(d => d.policy || {})];
  const tagIds = [...new Set([...(v.tag_ids || []), ...policies.flatMap(p => (p.tag_conditions || []).flatMap((c: any) => c.value_ids || []))])];
  const tags = tagIds.length ? (await db.query('SELECT t.id,t.dimension_id,t.revision,t.allow_groups,t.deny_groups,d.kind,d.operator,d.revision dimension_revision FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id WHERE t.tenant_id=$1 AND t.id=ANY($2::uuid[]) ORDER BY t.id', [actor.tenant_id, tagIds])).rows : [];
  nodes.push({ id: v.id, snapshot_revision: v.snapshot_revision, sha256: v.sha256, file_id: v.file_id, file_revision: v.file_revision, file_state: v.file_state,
   file_policy: v.file_policy, released_version_id: v.released_version_id, space_id: v.space_id, space_state: v.space_state, space_revision: v.space_revision,
   space_policy: v.space_policy, tag_ids: v.tag_ids, tags, directories, state: v.state, security_state: v.security_state, storage_state: v.storage_state,
   source_version_ids: sourceVersions(v), scan_state: v.source?.scan_state, requires_source_review: v.source?.requires_source_review });
  visited.add(id); for (const source of sourceVersions(v)) await visit(source, next);
 }
 await visit(versionId, new Set());
 const tenant = (await db.query('SELECT authz_epoch,settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0];
 // JSONB drops undefined keys; compare the same wire representation on readback.
 return JSON.parse(JSON.stringify({ version_id: versionId, authz_epoch: tenant?.authz_epoch, settings: tenant?.settings || {}, nodes: nodes.sort((a, b) => a.id.localeCompare(b.id)) }));
}

/** Trusted server-only diagnostic. It changes no state and never returns content.
 * The route must first authorize its administrator and select the subject from DB. */
export async function explainVersionDecision(db: Queryable, subject: Actor, id: string, action: 'read' | 'download' | 'ai' | 'review_content') {
 const internal = { ...subject, roles: [...subject.roles], group_ids: [...subject.group_ids] }; trustedJobActors.add(internal);
 try {
  const v = await assertVersion(db, internal, id, action);
  const tenant = (await db.query('SELECT authz_epoch FROM tenants WHERE id=$1', [subject.tenant_id])).rows[0];
  return { allowed: true, reason: 'current_pdp_allowed', versions: [{ version_id: v.id, snapshot_revision: v.snapshot_revision, file_revision: v.file_revision, space_revision: v.space_revision }], authz_epoch: tenant?.authz_epoch };
 } catch (error) {
  if (!(error instanceof Error) || !('code' in error)) throw error;
  return { allowed: false, reason: String(error.code), versions: [] };
 } finally { trustedJobActors.delete(internal); }
}

/** Only internal server jobs call this; no request-supplied flag can bypass sessions. */
export async function assertJobSpace(db:Queryable,actor:Actor,id:string,action:'read'|'write'|'manage'|'review'){const internal={...actor,roles:[...actor.roles],group_ids:[...actor.group_ids]};trustedJobActors.add(internal);try{return await assertSpace(db,internal,id,action);}finally{trustedJobActors.delete(internal);}}
export async function assertJobVersion(db:Queryable,actor:Actor,id:string,action:'read'|'write'|'request_access'){const internal={...actor,roles:[...actor.roles],group_ids:[...actor.group_ids]};trustedJobActors.add(internal);try{return await assertVersion(db,internal,id,action==='write'?'internal_write':action);}finally{trustedJobActors.delete(internal);}}
