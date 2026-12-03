import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import type { Actor } from '@ekg/contracts';
import type { Context, Queryable } from './types.js';
import { ApiError, fail, json, requireRole, requireTenant } from './types.js';
import { assertJobSpace, assertJobVersion, checkPolicyConditions, checkTagAccess, freshActor } from './authz.js';
import { idempotent } from './db.js';
import{assertApprovedPersonalTakeover}from'./takeover.js';
import {storageDigest} from './storage/manifest.js';
import {requireRecentAuthentication} from './auth.js';
import {assertScope} from './storage/config.js';
import {hashLocal} from './storage/local.js';

type Row = Record<string, any>;
type Kind = 'file' | 'knowledge' | 'plan' | 'task' | 'personal_space' | 'access_approval' | 'credential_revocation' | 'access_request';
type Item = { kind: Kind; id: string; allowed: boolean; reason?: string; task_kind?:string; reconciliation_required?:boolean };
const uuid = z.string().uuid();
const inputSchema = z.object({
  from_account_id: uuid, to_account_id: uuid, reason: z.string().trim().min(3).max(1000),
  include_personal: z.boolean().default(false), personal_space_ids: z.array(uuid).max(100).default([]),
}).strict();
const acceptSchema = z.object({ confirm: z.literal(true), confirm_on_behalf: z.boolean().default(false) }).strict();
const LIMIT = 500;
const activeTasks = ['queued', 'running', 'waiting_retry', 'failed', 'needs_attention', 'paused'];
export const HANDOFF_TASK_KINDS=['content.parse','content.cleanup','storage.scan','storage.reconcile','storage.import','storage.transfer','storage.write'] as const;
const LIVE_STORAGE=['ready','ready_readonly','ready_readwrite'];

function coalesceActor(job:Row){return job.run_as_account_id||job.created_by;}
function web(actor: Actor) { requireTenant(actor); if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '交接只允许Web会话'); }
async function participants(db: Queryable, tenant: string, from: string, to: string): Promise<Actor> {
  if (from === to) fail(422, 'INVALID_RECIPIENT', '交接双方不能相同');
  // Lock current identity facts for this transaction; historical actor data is never trusted.
  const rows = (await db.query('SELECT m.account_id,m.roles,m.state,a.disabled,a.email,a.name FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=ANY($2::uuid[]) ORDER BY m.account_id FOR SHARE OF m,a', [tenant, [from, to]])).rows;
  const source = rows.find(r => r.account_id === from), recipient = rows.find(r => r.account_id === to);
  if (!source || source.state !== 'disabled') fail(409, 'DISABLE_FIRST', '请先停用本企业的交出成员');
  if (!recipient || recipient.state !== 'active' || recipient.disabled) fail(422, 'INVALID_RECIPIENT', '接收人必须是本企业有效成员');
  const groups = (await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2', [tenant, to])).rows.map(r => r.group_id);
  return { id: to, tenant_id: tenant, roles: recipient.roles, group_ids: groups, email: recipient.email, name: recipient.name, kind: 'web', session_id: '', platform_admin: false, scopes: [] };
}
async function load(db: Queryable, actor: Actor, handoffId: string, lock = false) {
  const row = (await db.query('SELECT * FROM handoffs WHERE tenant_id=$1 AND id=$2' + (lock ? ' FOR UPDATE' : ''), [actor.tenant_id, handoffId])).rows[0];
  if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '交接不可用');
  if (row.to_account_id !== actor.id && !actor.roles.includes('tenant_admin')) fail(404, 'RESOURCE_UNAVAILABLE', '交接不可用');
  return row;
}
async function bounded(db: Queryable, sql: string, values: unknown[]) {
  const rows = (await db.query(sql, [...values, LIMIT + 1])).rows;
  if (rows.length > LIMIT) fail(409, 'HANDOFF_TOO_LARGE', '单次交接超过500项，请由管理员分批整理后接管');
  return rows;
}
function safeError(error: unknown) { if (!(error instanceof ApiError)) throw error; return error.code; }
async function probe(fn: () => Promise<unknown>) { try { await fn(); return undefined; } catch (error) { return safeError(error); } }
async function spaceWrite(db: Queryable, recipient: Actor, spaceId: string) {
  const space = await assertJobSpace(db, recipient, spaceId, 'write');
  if (space.kind === 'personal'&&!await assertApprovedPersonalTakeover(db,recipient,space)) fail(403, 'PERSONAL_TAKEOVER_REQUIRES_SEPARATE_APPROVAL', '个人空间需要单独接管批准');
  const binding = (await db.query('SELECT b.state,b.mode,c.state connection_state FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.space_id=$2', [recipient.tenant_id, spaceId])).rows[0];
  if (binding && (binding.state !== 'active' || binding.mode !== 'managed_readwrite' || !['ready', 'ready_readwrite'].includes(binding.connection_state))) fail(409, 'TARGET_NOT_WRITABLE', '接收空间当前不可写');
  return space;
}
async function fileAuthority(db: Queryable, recipient: Actor, file: Row) {
  await spaceWrite(db, recipient, file.space_id);
  const versions = await bounded(db, "SELECT id,state FROM file_versions WHERE tenant_id=$1 AND file_id=$2 AND state NOT IN('rejected','revoked') ORDER BY id LIMIT $3", [recipient.tenant_id, file.id]);
  for (const version of versions) await assertJobVersion(db, recipient, version.id, version.state === 'released' ? 'read' : 'write');
}
async function planAuthority(db: Queryable, recipient: Actor, plan: Row) {
  const space = await spaceWrite(db, recipient, plan.space_id);
  if (!['planned', 'uploading'].includes(plan.state) || new Date(plan.lease_expires_at || plan.expires_at).getTime() <= Date.now()) fail(409, 'PLAN_NOT_TRANSFERABLE', '计划已提交、取消或租约过期');
  for (const item of plan.items || []) {
    if (!await checkTagAccess(db, recipient, item.tag_ids || []) || !await checkPolicyConditions(db, recipient, space.policy || {}, item.tag_ids || [])) fail(403, 'RESOURCE_UNAVAILABLE', '接收人不满足计划安全条件');
    if (item.base_version_id) await assertJobVersion(db, recipient, item.base_version_id, 'read');
  }
}
async function storageScope(db:Queryable,recipient:Actor,connectionId:string,bindingId:string,writable=false,adminRequired=true){
 const b=(await db.query('SELECT b.*,c.config_revision,c.credential_revision,c.state connection_state,c.mode connection_mode,c.capabilities FROM storage_bindings b JOIN storage_connections c ON c.tenant_id=b.tenant_id AND c.id=b.connection_id WHERE b.tenant_id=$1 AND b.id=$2 AND c.id=$3 FOR SHARE OF b,c',[recipient.tenant_id,bindingId,connectionId])).rows[0];if(!b||b.state!=='active'||!LIVE_STORAGE.includes(b.connection_state))fail(409,'STORAGE_SCOPE_CHANGED','当前连接或绑定不可用');
 // Storage administrative tasks use the recipient's own current tenant admin role,
 // never an inherited source role or review-only delegation.
 if(adminRequired)requireRole(recipient,['tenant_admin']);const space=await assertJobSpace(db,recipient,b.space_id,adminRequired?'manage':'write');if(space.kind==='personal'&&!await assertApprovedPersonalTakeover(db,recipient,space))fail(403,'PERSONAL_TAKEOVER_REQUIRES_SEPARATE_APPROVAL','个人工作区需要独立接管批准');
 if(writable){await spaceWrite(db,recipient,b.space_id);if(b.mode!=='managed_readwrite'||b.connection_mode!=='managed_readwrite'||b.capabilities?.create_only!==true)fail(409,'TARGET_NOT_WRITABLE','目标当前没有受管只增写入能力');}return b;
}
async function storageWriteAuthority(db:Queryable,recipient:Actor,task:Row){
 const v=(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[recipient.tenant_id,task.payload?.version_id])).rows[0];if(!v)fail(404,'RESOURCE_UNAVAILABLE','写任务版本不可用');await spaceWrite(db,recipient,v.space_id);await assertJobVersion(db,recipient,v.id,'write');
 const locator=v.locator?.key?v.locator:task.payload?.locator;if(!locator?.key||!locator.binding_id||!locator.connection_id)fail(409,'OWNED_MANIFEST_REQUIRED','固定受管对象定位缺失');const b=await storageScope(db,recipient,locator.connection_id,locator.binding_id,true,false);if(v.space_id!==b.space_id)fail(409,'STORAGE_SCOPE_CHANGED','对象不属于当前目标空间');assertScope(b.prefix,locator.key);
 const owned=(await db.query('SELECT * FROM managed_objects WHERE tenant_id=$1 AND connection_id=$2 AND binding_id=$3 AND key=$4 FOR UPDATE',[recipient.tenant_id,b.connection_id,b.id,locator.key])).rows[0];if(!owned||owned.sha256!==v.sha256||Number(owned.size_bytes)!==Number(v.size_bytes))fail(409,'OWNED_MANIFEST_REQUIRED','受管清单不能证明当前对象所有权');
 const upload=(await db.query('SELECT state,config_revision,binding_revision FROM storage_upload_manifests WHERE tenant_id=$1 AND managed_object_id=$2 FOR SHARE',[recipient.tenant_id,owned.id])).rows[0];
 if(owned.state==='unknown'||upload&&['initiating','completing','unknown'].includes(upload.state)||task.state==='running'||/UNKNOWN|INTEGRITY|LEASE_LOST|RECONCILIATION/.test(task.error_code||''))fail(409,'STORAGE_RECONCILIATION_REQUIRED','远端写副作用未知，必须先核对原对象；交接不得直接重发');
 if(!['planned','ready'].includes(owned.state)||upload&&(upload.binding_revision!==b.revision||upload.config_revision!==b.config_revision))fail(409,'STORAGE_SCOPE_CHANGED','受管写入清单或修订已变化');
 if(upload&&!['prepared','uploading','ready'].includes(upload.state))fail(409,'STORAGE_RECONCILIATION_REQUIRED','原上传清单需要先对账');
}
async function storageRunAuthority(db:Queryable,recipient:Actor,task:Row){
 const run=(await db.query('SELECT * FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[recipient.tenant_id,task.payload?.run_id])).rows[0];if(!run||task.kind!=='storage.'+run.kind||!['queued','running','partial'].includes(run.state))fail(409,'STORAGE_RUN_NOT_TRANSFERABLE','存储任务与原有运行清单不匹配');
 if(task.payload?.connection_id&&task.payload.connection_id!==run.connection_id||task.payload?.binding_id&&task.payload.binding_id!==run.binding_id)fail(409,'STORAGE_SCOPE_CHANGED','存储任务作用域已变化');
 const b=await storageScope(db,recipient,run.connection_id,run.binding_id,run.kind==='transfer');if(run.cursor?.binding_revision!==b.revision||run.cursor?.config_revision!==b.config_revision)fail(409,'STORAGE_GENERATION_CHANGED','运行清单绑定修订已变化');
 if(!Array.isArray(run.manifest)||run.manifest.length>LIMIT)fail(409,'HANDOFF_TOO_LARGE','存储运行清单必须完整且不超过500项');
 if(run.kind==='import'){const space=await assertJobSpace(db,recipient,b.space_id,'write');if(space.kind==='personal'&&!await assertApprovedPersonalTakeover(db,recipient,space))fail(403,'PERSONAL_TAKEOVER_REQUIRES_SEPARATE_APPROVAL','个人来源导入需要独立接管批准');}
 if(['import','transfer'].includes(run.kind))for(const item of run.manifest){
  if(!['planned','candidate','failed'].includes(item.state)||/UNKNOWN|INTEGRITY|LEASE_LOST|RECONCILIATION/.test(item.error_code||''))fail(409,'STORAGE_RECONCILIATION_REQUIRED','清单含未知副作用，须先对账');
  if(run.kind==='import'){assertScope(b.prefix,item.key);const o=(await db.query('SELECT id,key,version_id,etag,size_bytes,state FROM storage_objects WHERE tenant_id=$1 AND id=$2 AND binding_id=$3 AND connection_id=$4 FOR SHARE',[recipient.tenant_id,item.object_id,b.id,b.connection_id])).rows[0];if(!o||o.key!==item.key||o.version_id!==(item.version_id||'')||o.etag!==item.etag||Number(o.size_bytes)!==Number(item.size_bytes)||!['discovered','candidate'].includes(o.state))fail(409,'STORAGE_SOURCE_CHANGED','导入来源不再匹配固定清单');}
  if(run.kind==='transfer'){const v=await assertJobVersion(db,recipient,item.version_id,'read');await assertJobSpace(db,recipient,v.space_id,'manage');if(v.space_id!==run.cursor?.source_space_id||v.sha256!==item.source_sha256||v.snapshot_revision!==item.source_snapshot_revision||storageDigest(v.locator)!==item.source_locator_digest||v.file_revision!==item.source_file_revision||v.released_version_id!==v.id)fail(409,'STORAGE_SOURCE_CHANGED','迁移来源不再匹配固定清单');const sourceBinding=(await db.query('SELECT b.id,b.connection_id FROM storage_bindings b WHERE b.tenant_id=$1 AND b.space_id=$2 FOR SHARE',[recipient.tenant_id,v.space_id])).rows[0];if(sourceBinding)await storageScope(db,recipient,sourceBinding.connection_id,sourceBinding.id);}
  if(item.candidate_id){const candidate=(await db.query('SELECT id,locator,sha256,size_bytes,storage_state FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[recipient.tenant_id,item.candidate_id])).rows[0];if(candidate){await assertJobVersion(db,recipient,candidate.id,'write');if(candidate.locator?.key){const owned=(await db.query('SELECT state FROM managed_objects WHERE tenant_id=$1 AND binding_id=$2 AND key=$3 FOR SHARE',[recipient.tenant_id,b.id,candidate.locator.key])).rows[0];if(!owned||owned.state!=='ready')fail(409,'STORAGE_RECONCILIATION_REQUIRED','候选已有受管对象需先对账，不能重复复制');}}}
 }
 if(['import','transfer'].includes(run.kind)&&(task.state==='running'||/UNKNOWN|LEASE_LOST|RECONCILIATION/.test(task.error_code||'')))fail(409,'STORAGE_RECONCILIATION_REQUIRED','任务执行结果未确认，请先核对原候选');
}
async function taskAuthority(db: Queryable, recipient: Actor, task: Row, from: string) {
 if(!HANDOFF_TASK_KINDS.includes(task.kind as any))fail(409,'MANUAL_TASK_TAKEOVER_REQUIRED','此类任务不支持自动交接');
 if(task.kind==='storage.write'){await storageWriteAuthority(db,recipient,task);return;}
 if(['storage.scan','storage.reconcile','storage.import','storage.transfer'].includes(task.kind)){await storageRunAuthority(db,recipient,task);return;}
  if (task.kind === 'content.parse') {
    const version = (await db.query('SELECT v.id,v.space_id,v.file_id FROM file_versions v WHERE v.tenant_id=$1 AND v.id=$2', [recipient.tenant_id, task.payload?.version_id])).rows[0];
    if (!version) fail(404, 'RESOURCE_UNAVAILABLE', '任务目标不可用');
    await spaceWrite(db, recipient, version.space_id);
    await assertJobVersion(db, recipient, version.id, 'write');
    return;
  }
  if (task.kind === 'content.cleanup' && task.payload?.plan_id) {
    const plan = (await db.query('SELECT * FROM ingest_plans WHERE tenant_id=$1 AND id=$2', [recipient.tenant_id, task.payload.plan_id])).rows[0];
    if (!plan || ![from, recipient.id].includes(plan.actor_id)) fail(404, 'RESOURCE_UNAVAILABLE', '任务计划不可用');
    const space = await assertJobSpace(db, recipient, plan.space_id, 'manage');
    if (space.kind === 'personal'&&!await assertApprovedPersonalTakeover(db,recipient,space)) fail(403, 'PERSONAL_TAKEOVER_REQUIRES_SEPARATE_APPROVAL', '个人空间清理需要单独接管批准');
    if (plan.state === 'committed' || plan.state !== 'cancelled' && new Date(plan.lease_expires_at || plan.expires_at).getTime() > Date.now()) fail(409, 'CLEANUP_NOT_ALLOWED', '计划仍有效，不能接管清理');
    return;
  }
  if (task.kind === 'content.cleanup' && task.payload?.file_id) {
    const file = (await db.query('SELECT space_id,state FROM files WHERE tenant_id=$1 AND id=$2', [recipient.tenant_id, task.payload.file_id])).rows[0];
    if (!file || !['purge_pending', 'purging'].includes(file.state)) fail(409, 'CLEANUP_NOT_ALLOWED', '文件不在清理状态');
    const space = await assertJobSpace(db, recipient, file.space_id, 'manage');
    if (space.kind === 'personal'&&!await assertApprovedPersonalTakeover(db,recipient,space)) fail(403, 'PERSONAL_TAKEOVER_REQUIRES_SEPARATE_APPROVAL', '个人空间清理需要单独接管批准');
    return;
  }
  fail(409, 'MANUAL_TASK_TAKEOVER_REQUIRED', '此类任务需要存储管理员单独协调，不自动重放');
}

async function inspect(db: Queryable, recipient: Actor, from: string, personalIds: string[] = []) {
  const tenant = requireTenant(recipient);
  const files = await bounded(db, "SELECT id,space_id FROM files WHERE tenant_id=$1 AND owner_id=$2 AND state<>'purged' ORDER BY id LIMIT $3 FOR UPDATE", [tenant, from]);
  const knowledge = await bounded(db, "SELECT id,space_id,source_version_ids FROM knowledge_entries WHERE tenant_id=$1 AND owner_id=$2 AND state NOT IN('rejected','withdrawn') ORDER BY id LIMIT $3 FOR UPDATE", [tenant, from]);
  const plans = await bounded(db, "SELECT * FROM ingest_plans WHERE tenant_id=$1 AND actor_id=$2 AND state IN('planned','uploading') ORDER BY id LIMIT $3 FOR UPDATE", [tenant, from]);
  const tasks = await bounded(db, 'SELECT * FROM jobs WHERE tenant_id=$1 AND coalesce(run_as_account_id,created_by)=$2 AND state=ANY($3::text[]) ORDER BY id LIMIT $4 FOR UPDATE', [tenant, from, activeTasks]);
  const personal = await bounded(db, "SELECT id FROM spaces WHERE tenant_id=$1 AND owner_id=$2 AND kind='personal' ORDER BY id LIMIT $3", [tenant, from]);
  const personalSet = new Set(personal.map(s => s.id));
  if (personalIds.some(id => !personalSet.has(id))) fail(422, 'INVALID_PERSONAL_SCOPE', '所选个人空间不属于交出成员');
  const items: Item[] = personal.map(s => ({ kind: 'personal_space', id: s.id, allowed: false, reason: 'PERSONAL_TAKEOVER_REQUIRES_SEPARATE_APPROVAL' }));
  for (const file of files) {
    const reason = await probe(() => fileAuthority(db, recipient, file));
    items.push({ kind: 'file', id: file.id, allowed: !reason, ...(reason ? { reason } : {}) });
  }
  for (const entry of knowledge) {
    const reason = await probe(async () => { await spaceWrite(db, recipient, entry.space_id); for (const source of entry.source_version_ids) await assertJobVersion(db, recipient, source, 'read'); });
    items.push({ kind: 'knowledge', id: entry.id, allowed: !reason, ...(reason ? { reason } : {}) });
  }
  for (const plan of plans) {
    const reason = await probe(() => planAuthority(db, recipient, plan));
    items.push({ kind: 'plan', id: plan.id, allowed: !reason, ...(reason ? { reason } : {}) });
  }
  for (const task of tasks) {
    const reason = await probe(() => taskAuthority(db, recipient, task, from));
    items.push({ kind: 'task', id: task.id, allowed: !reason, task_kind:task.kind, reconciliation_required:reason==='STORAGE_RECONCILIATION_REQUIRED', ...(reason ? { reason } : {}) });
  }
  const approvals=await bounded(db,"SELECT r.id,r.version_id,r.actor_id FROM access_requests r WHERE r.tenant_id=$1 AND r.state='pending_review' AND r.assigned_reviewer_id=$2 AND r.actor_id<>$2 ORDER BY r.id LIMIT $3 FOR UPDATE",[tenant,from]);
  for(const request of approvals){const reason=await probe(async()=>{if(request.actor_id===recipient.id)fail(403,'SELF_APPROVAL_DENIED','不能交接为申请人自审');if(!recipient.roles.some(r=>['tenant_admin','operator','publisher'].includes(r)))fail(403,'REVIEW_ROLE_REQUIRED','接收人没有审核职责');const version=await assertJobVersion(db,recipient,request.version_id,'read');await assertJobSpace(db,recipient,version.space_id,'review');});items.push({kind:'access_approval',id:request.id,allowed:!reason,...(reason?{reason}:{})});}
  // Credentials are revoked, never assigned to a replacement employee. Own pending
  // requests must be resubmitted by that employee; identity and historic decisions stay immutable.
  const requests=await bounded(db,"SELECT id FROM access_requests WHERE tenant_id=$1 AND actor_id=$2 AND state='pending_review' ORDER BY id LIMIT $3 FOR UPDATE",[tenant,from]);
  for(const request of requests)items.push({kind:'access_request',id:request.id,allowed:true});
  const credentials=await bounded(db,"SELECT id FROM sessions WHERE tenant_id=$1 AND account_id=$2 AND revoked_at IS NULL AND expires_at>now() ORDER BY id LIMIT $3 FOR UPDATE",[tenant,from]);
  const grants=await bounded(db,"SELECT id FROM grant_bindings WHERE tenant_id=$1 AND subject_id=$2 AND revoked_at IS NULL ORDER BY id LIMIT $3 FOR UPDATE",[tenant,from]);
  if(credentials.length||grants.length)items.push({kind:'credential_revocation',id:from,allowed:true});
  return items;
}
function resultDTO(row: Row, items: Item[], admin: boolean) {
  const counts = { eligible: items.filter(i => i.allowed).length, blocked: items.filter(i => !i.allowed).length };
  return { id: row.id, from_account_id: row.from_account_id, to_account_id: row.to_account_id, state: row.state, counts,
    items: items.map(item => ({ ...item, id: admin || item.allowed ? item.id : null })),
    personal_takeover_supported:true,personal_takeover_requires_independent_approval:true,task_kinds_supported:HANDOFF_TASK_KINDS,task_kind_coverage:"explicit_whitelist_only",unknown_storage_effects:"reconciliation_before_transfer" };
}

async function reconcileOriginalRun(ctx:Context,actor:Actor,handoffId:string,taskId:string){
 const initial=await ctx.tx(actor,async db=>{await freshActor(db,actor);const h=await load(db,actor,handoffId),recipient=await participants(db,requireTenant(actor),h.from_account_id,h.to_account_id);const job=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 AND coalesce(run_as_account_id,created_by)=$3 FOR UPDATE',[actor.tenant_id,taskId,h.from_account_id])).rows[0];if(!job||!['storage.import','storage.transfer'].includes(job.kind))fail(409,'TASK_RECONCILIATION_UNSUPPORTED','此入口只读核对原导入或迁移清单');if(job.state==='running'&&new Date(job.leased_until).getTime()>Date.now())fail(409,'TASK_LEASE_ACTIVE','执行者租约尚有效，请先等待或明确暂停');const run=(await db.query('SELECT * FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,job.payload?.run_id])).rows[0];if(!run||!Array.isArray(run.manifest)||!run.manifest.length||run.manifest.length>LIMIT)fail(409,'STORAGE_RUN_NOT_TRANSFERABLE','原存储清单不可用');await storageScope(db,recipient,run.connection_id,run.binding_id,job.kind==='storage.transfer');await storageScope(db,actor,run.connection_id,run.binding_id,job.kind==='storage.transfer');return{h,recipient,job,run,digest:storageDigest(run.manifest)};});
 const updated:Row[]=[];for(const original of initial.run.manifest){const item={...original};if(!item.candidate_id)fail(409,'STORAGE_RECONCILIATION_REQUIRED','原清单没有固定候选编号，不能重投');const candidate=await ctx.tx(actor,async db=>{await assertJobVersion(db,initial.recipient,item.candidate_id,'write');return(await db.query('SELECT * FROM file_versions WHERE tenant_id=$1 AND id=$2 FOR SHARE',[actor.tenant_id,item.candidate_id])).rows[0];});if(!candidate||candidate.file_id!==item.file_id||candidate.source?.run_id!==initial.run.id||Number(candidate.size_bytes)!==Number(item.size_bytes)||initial.job.kind==='storage.import'&&candidate.source?.storage_object_id!==item.object_id||initial.job.kind==='storage.transfer'&&(candidate.sha256!==item.source_sha256||candidate.source?.source_version_ids?.length!==1||candidate.source.source_version_ids[0]!==item.version_id))fail(409,'STORAGE_RECONCILIATION_REQUIRED','原候选尚未持久化或与清单不匹配；拒绝重投复制');
  if(candidate.locator?.key){if(!ctx.storage?.reconcileOwnedForHandoff)fail(503,'FEATURE_NOT_CONFIGURED','受管固定对象只读对账未配置');await ctx.storage.reconcileOwnedForHandoff(actor,candidate.id);}
  else{if(!candidate.local_path)fail(409,'STORAGE_RECONCILIATION_REQUIRED','原候选固定字节不可读');const verified=await hashLocal(ctx.config.dataDir,candidate.local_path,200*1024*1024);if(verified.sha256!==candidate.sha256||verified.size_bytes!==Number(candidate.size_bytes))fail(409,'INTEGRITY_MISMATCH','原候选固定字节与SHA-256不匹配');}
  item.state='candidate';delete item.error_code;item.sha256=candidate.sha256;updated.push(item);
 }
 return ctx.tx(actor,async db=>{await freshActor(db,actor);const h=await load(db,actor,handoffId),job=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,taskId])).rows[0],run=(await db.query('SELECT * FROM storage_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,initial.run.id])).rows[0];if(!job||coalesceActor(job)!==h.from_account_id||String(job.lease_token)!==String(initial.job.lease_token)||storageDigest(run?.manifest)!==initial.digest)fail(409,'LEASE_LOST','对账期间任务租约、责任或清单已变化');await db.query("UPDATE storage_runs SET manifest=$3,state='partial',updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,run.id,JSON.stringify(updated)]);const recipient=await participants(db,requireTenant(actor),h.from_account_id,h.to_account_id);await storageRunAuthority(db,recipient,{...job,state:'needs_attention',error_code:null});await db.query("UPDATE jobs SET state='needs_attention',lease_token=lease_token+1,leased_until=NULL,error_code=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,job.id]);await ctx.audit(db,actor,'handoff.run.reconciled',job.id,{handoff_id:h.id,run_id:run.id,candidate_ids:updated.map(x=>x.candidate_id),manifest_digest:storageDigest(updated),replayed:false,requeued:false,requires_acceptance:true});return{task_id:job.id,run_id:run.id,state:'needs_attention',reconciled:true,requeued:false,requires_acceptance:true};});
}
export async function registerHandoff(ctx: Context) {
  ctx.app.post('/api/v1/handoffs/:id/tasks/:task/reconcile-run',async req=>{const a=await requireRecentAuthentication(ctx,req);web(a);requireRole(a,['tenant_admin']);z.object({}).strict().parse(req.body||{});return json(req,await reconcileOriginalRun(ctx,a,uuid.parse((req.params as Row).id),uuid.parse((req.params as Row).task)));});
  ctx.app.post('/api/v1/handoffs/:id/tasks/:task/reconcile',async request=>{
   const actor=await requireRecentAuthentication(ctx,request);web(actor);requireRole(actor,['tenant_admin']);const handoffId=uuid.parse((request.params as Row).id),taskId=uuid.parse((request.params as Row).task);z.object({}).strict().parse(request.body||{});
   const original=await ctx.tx(actor,async db=>{await freshActor(db,actor);const h=await load(db,actor,handoffId);const recipient=await participants(db,requireTenant(actor),h.from_account_id,h.to_account_id);const job=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 AND coalesce(run_as_account_id,created_by)=$3 FOR UPDATE',[actor.tenant_id,taskId,h.from_account_id])).rows[0];if(!job||job.kind!=='storage.write')fail(409,'TASK_RECONCILIATION_UNSUPPORTED','此入口只核对原受管写任务，不重放导入、迁移或删除');await assertJobVersion(db,recipient,job.payload?.version_id,'write');const target=(await db.query('SELECT space_id FROM file_versions WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,job.payload.version_id])).rows[0];await assertJobSpace(db,actor,target.space_id,'manage');if(job.state==='running'&&new Date(job.leased_until).getTime()>Date.now())fail(409,'TASK_LEASE_ACTIVE','执行者租约尚有效，请先等待其结束或明确暂停');return{h,job,recipient};});
   if(!ctx.storage?.reconcileOwnedForHandoff)fail(503,'FEATURE_NOT_CONFIGURED','存储原对象只读对账能力未配置');await ctx.storage.reconcileOwnedForHandoff(actor,original.job.payload.version_id);
   return json(request,await ctx.tx(actor,async db=>{await freshActor(db,actor);const h=await load(db,actor,handoffId),job=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[actor.tenant_id,taskId])).rows[0];if(!job||h.from_account_id!==original.h.from_account_id||String(job.lease_token)!==String(original.job.lease_token)||coalesceActor(job)!==h.from_account_id)fail(409,'LEASE_LOST','只读对账期间任务责任或租约已变化');const recipient=await participants(db,requireTenant(actor),h.from_account_id,h.to_account_id);await db.query("UPDATE jobs SET state='needs_attention',lease_token=lease_token+1,leased_until=NULL,error_code=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,job.id]);await storageWriteAuthority(db,recipient,{...job,state:'needs_attention',error_code:null});await ctx.audit(db,actor,'handoff.task.reconciled',job.id,{handoff_id:h.id,version_id:job.payload.version_id,replayed:false,requeued:false,requires_acceptance:true,old_lease_token:String(job.lease_token)});return{task_id:job.id,state:'needs_attention',reconciled:true,requeued:false,requires_acceptance:true};}));
  });
  ctx.app.post('/api/v1/handoffs', async request => {
    const actor = await ctx.authenticate(request); web(actor); const input = inputSchema.parse(request.body);
    return ctx.tx(actor, async db => {
      await freshActor(db, actor); requireRole(actor, ['tenant_admin']);
      return idempotent(db, actor, 'handoff.create', request.headers['idempotency-key'], input, async () => {
        await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [actor.tenant_id + ':handoff:' + input.from_account_id]);
        const recipient = await participants(db, requireTenant(actor), input.from_account_id, input.to_account_id);
        const items = await inspect(db, recipient, input.from_account_id, input.personal_space_ids);
        const id = randomUUID();
        const row = (await db.query('INSERT INTO handoffs(id,tenant_id,from_account_id,to_account_id,reason,created_by) VALUES($1,$2,$3,$4,$5,$6) RETURNING *', [id, actor.tenant_id, input.from_account_id, input.to_account_id, input.reason, actor.id])).rows[0];
        await ctx.audit(db, actor, 'handoff.created', id, { from_account_id: input.from_account_id, to_account_id: input.to_account_id, reason: input.reason, include_personal: input.include_personal, personal_space_ids: input.personal_space_ids, items, state: 'pending' });
        return json(request, resultDTO(row, items, true));
      });
    });
  });
  ctx.app.get('/api/v1/handoffs/:id', async request => {
    const actor = await ctx.authenticate(request); web(actor); const handoffId = uuid.parse((request.params as Row).id);
    return ctx.tx(actor, async db => {
      await freshActor(db, actor); const row = await load(db, actor, handoffId);
      const recipient = await participants(db, requireTenant(actor), row.from_account_id, row.to_account_id);
      const items = await inspect(db, recipient, row.from_account_id);
      await ctx.audit(db, actor, 'handoff.viewed', row.id, { state: row.state });
      return json(request, resultDTO(row, items, actor.roles.includes('tenant_admin')));
    });
  });
  ctx.app.post('/api/v1/handoffs/:id/accept', async request => {
    const actor = await ctx.authenticate(request); web(actor); const handoffId = uuid.parse((request.params as Row).id), input = acceptSchema.parse(request.body);
    return ctx.tx(actor, async db => {
      await freshActor(db, actor); const row = await load(db, actor, handoffId, true);
      if (actor.id !== row.to_account_id && (!actor.roles.includes('tenant_admin') || !input.confirm_on_behalf)) fail(403, 'RECIPIENT_CONFIRMATION_REQUIRED', '需要接收人确认或管理员明确代确认');
      await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))', [actor.tenant_id + ':handoff:' + row.from_account_id]);
      const recipient = await participants(db, requireTenant(actor), row.from_account_id, row.to_account_id);
      if (row.state === 'completed') {
        const previous = (await db.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='handoff.accepted' ORDER BY occurred_at DESC,id DESC LIMIT 1", [actor.tenant_id, row.id])).rows[0];
        return json(request, { id: row.id, state: row.state, counts: { transferred: previous?.detail?.transferred?.length || 0, blocked: 0 }, transferred: actor.roles.includes('tenant_admin') ? previous?.detail?.transferred || [] : [], blocked: [], replayed: true });
      }
      const items = await inspect(db, recipient, row.from_account_id), transferred = items.filter(i => i.allowed), blocked = items.filter(i => !i.allowed);
      for (const item of transferred) {
        if(item.kind==='access_approval')await db.query("UPDATE access_requests SET assigned_reviewer_id=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND assigned_reviewer_id=$3 AND state='pending_review'",[actor.tenant_id,item.id,row.from_account_id,recipient.id]);
        if(item.kind==='access_request')await db.query("UPDATE access_requests SET state='withdrawn',decision_reason='requester_disabled_handoff',revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND actor_id=$3 AND state='pending_review'",[actor.tenant_id,item.id,row.from_account_id]);
        if(item.kind==='credential_revocation'){
          await db.query('UPDATE sessions SET revoked_at=now() WHERE tenant_id=$1 AND account_id=$2 AND revoked_at IS NULL',[actor.tenant_id,row.from_account_id]);
          const grants=(await db.query('UPDATE grant_bindings SET revoked_at=now() WHERE tenant_id=$1 AND subject_id=$2 AND revoked_at IS NULL RETURNING id',[actor.tenant_id,row.from_account_id])).rows;
          if(grants.length)await db.query('DELETE FROM oidc_artifacts WHERE grant_id=ANY($1::text[])',[grants.map(g=>g.id)]);
        }
        if (item.kind === 'file') await db.query('UPDATE files SET owner_id=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND owner_id=$3', [actor.tenant_id, item.id, row.from_account_id, recipient.id]);
        if (item.kind === 'knowledge') await db.query('UPDATE knowledge_entries SET owner_id=$4,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND owner_id=$3', [actor.tenant_id, item.id, row.from_account_id, recipient.id]);
        if (item.kind === 'plan') {
          await db.query('UPDATE ingest_plans SET actor_id=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 AND actor_id=$3', [actor.tenant_id, item.id, row.from_account_id, recipient.id]);
          await db.query('UPDATE uploads SET actor_id=$4 WHERE tenant_id=$1 AND plan_id=$2 AND actor_id=$3', [actor.tenant_id, item.id, row.from_account_id, recipient.id]);
        }
        if (item.kind === 'task') {
          const old=(await db.query('SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 AND coalesce(run_as_account_id,created_by)=$3 FOR UPDATE',[actor.tenant_id,item.id,row.from_account_id])).rows[0];if(!old)fail(409,'HANDOFF_TASK_CHANGED','任务执行责任已变化');await taskAuthority(db,recipient,old,row.from_account_id);
          if(['storage.scan','storage.reconcile','storage.import','storage.transfer'].includes(old.kind))await db.query("UPDATE storage_runs SET state='queued',updated_at=clock_timestamp() WHERE tenant_id=$1 AND id=$2 AND state='partial'",[actor.tenant_id,old.payload.run_id]);
          const changed=(await db.query("UPDATE jobs SET run_as_account_id=$4,state='queued',lease_token=lease_token+1,leased_until=NULL,attempts=0,run_after=now(),error_code=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND coalesce(run_as_account_id,created_by)=$3 AND lease_token=$5 RETURNING lease_token", [actor.tenant_id, item.id, row.from_account_id, recipient.id,String(old.lease_token)])).rows[0];if(!changed)fail(409,'LEASE_LOST','原任务租约已变化');
          await db.query('INSERT INTO task_handoff_events(id,tenant_id,handoff_id,job_id,kind,original_created_by,previous_run_as_account_id,next_run_as_account_id,previous_lease_token,next_lease_token,scope_digest,actor_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',[randomUUID(),actor.tenant_id,row.id,item.id,old.kind,old.created_by,old.run_as_account_id,recipient.id,String(old.lease_token),String(changed.lease_token),storageDigest({kind:old.kind,payload:old.payload}),actor.id]);
        }
      }
      const state = blocked.length ? transferred.length ? 'partial' : 'needs_attention' : 'completed';
      await db.query('UPDATE handoffs SET state=$3 WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, row.id, state]);
      await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]);
      await ctx.audit(db, actor, 'handoff.accepted', row.id, { from_account_id: row.from_account_id, to_account_id: recipient.id, confirmed_by: actor.id, on_behalf: actor.id !== recipient.id, transferred, blocked, state, historical_creators_preserved: true });
      return json(request, { id: row.id, state, transferred, blocked: blocked.map(item => ({ ...item, id: actor.roles.includes('tenant_admin') ? item.id : null })), counts: { transferred: transferred.length, blocked: blocked.length } });
    });
  });
}
