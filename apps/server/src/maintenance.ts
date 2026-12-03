import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import { uuid } from '@ekg/contracts';
import type { Context, Queryable } from './types.js';
import { ApiError, fail, json, requireRole, requireTenant } from './types.js';
import { freshActor } from './authz.js';
import { boundedPath } from './content.js';
import { queueJob } from './db.js';
import{withBatchArtifacts}from'./batch-artifacts.js';

type Row = Record<string, any>;
export type MaintenanceResult = {
  tenant_id: string; state: 'completed' | 'disabled' | 'busy'; considered: number;
  batches_cleaned: number; batches_unknown: number; plans_queued: number; plans_manual: number;
  idempotency_deleted: number; sessions_deleted: number; bytes_unlinked: number;
};
const MAX_OBJECTS = 25;
const automationCursor = new WeakMap<Context, string>();
function empty(tenant: string): MaintenanceResult { return { tenant_id: tenant, state: 'completed', considered: 0, batches_cleaned: 0, batches_unknown: 0, plans_queued: 0, plans_manual: 0, idempotency_deleted: 0, sessions_deleted: 0, bytes_unlinked: 0 }; }
/** Automatic mode is private and never accepted from an HTTP parameter. Its
 * actor has no content-reading capability: only expired, DB-owned metadata is
 * selected, and membership/admin/tenant state is checked at every commit. */
async function enabled(db: Queryable, actor: Actor, manual: boolean) {
  if (manual) { await freshActor(db, actor); requireRole(actor, ['tenant_admin']); if (actor.kind !== 'web') fail(403, 'WEB_ADMIN_REQUIRED', '维护只允许企业Web管理员操作'); }
  const row = (await db.query('SELECT t.settings FROM tenants t JOIN memberships m ON m.tenant_id=t.id AND m.account_id=$2 JOIN accounts a ON a.id=m.account_id WHERE t.id=$1 AND t.state=\'active\' AND m.state=\'active\' AND NOT a.disabled AND \'tenant_admin\'=ANY(m.roles)', [requireTenant(actor), actor.id])).rows[0];
  if (!row) fail(403, 'MAINTENANCE_ACTOR_REVOKED', '维护责任主体或企业已停用');
  return row.settings?.maintenance_enabled !== false;
}
/** Check all path components, including an existing final link, before unlink.
 * No file discovery or user filename participates in cleanup. */
async function ownedPath(ctx: Context, tenant: string, basename: string) {
  const target = await boundedPath(ctx.config.dataDir, 'exports', uuid.parse(tenant), basename);
  try {
    const info = await fs.lstat(target);
    if (info.isSymbolicLink() || !info.isFile()) fail(409, 'UNSAFE_MAINTENANCE_PATH', '过期清理对象不是受控普通文件');
    const actual = await fs.realpath(target);
    if (actual !== target) fail(409, 'UNSAFE_MAINTENANCE_PATH', '过期清理路径不允许符号链接');
    return { path: target, size: info.size, exists: true };
  } catch (error: any) { if (error.code === 'ENOENT') return { path: target, size: 0, exists: false }; throw error; }
}
async function batchFiles(ctx: Context, actor: Actor, row: Row) {
  const batchId = uuid.parse(row.id), tenant = requireTenant(actor), versions = row.version_ids as unknown;
  if (!Array.isArray(versions) || versions.length > 20) fail(409, 'BATCH_MANIFEST_INVALID', '批量包清理清单无效');
  const paths = [await ownedPath(ctx, tenant, batchId + '.zip'), await ownedPath(ctx, tenant, batchId + '.part')];
  // local_path is only a consistency check. It is never an authority to unlink
  // an arbitrary path, even when that path happens to be inside dataDir.
  if (row.local_path && path.resolve(row.local_path) !== paths[0]!.path) fail(409, 'BATCH_PATH_MISMATCH', '批量包记录与自有路径不一致');
  for (const version of versions) paths.push(await ownedPath(ctx, tenant, batchId + '.' + uuid.parse(version) + '.source'));
  return paths;
}
async function cleanBatch(ctx:Context,actor:Actor,row:Row,manual:boolean,result:MaintenanceResult){
  const locked=await withBatchArtifacts(ctx,actor,row.id,'cleanup',check=>cleanBatchFiles(ctx,actor,row,manual,result,check));
  if(!locked.acquired){result.batches_unknown++;await ctx.tx(actor,async db=>{await db.query("UPDATE download_batches SET state='unknown' WHERE tenant_id=$1 AND id=$2 AND state='cleaning'",[actor.tenant_id,row.id]);await ctx.audit(db,actor,'maintenance.batch.busy',row.id,{state:'unknown',capacity_released:false,writer_active:true});});}
}
async function cleanBatchFiles(ctx: Context, actor: Actor, row: Row, manual: boolean, result: MaintenanceResult,checkArtifactLock:()=>Promise<void>) {
  try {
    await ctx.tx(actor,async db=>{if(!await enabled(db,actor,manual))fail(409,'MAINTENANCE_DISABLED','维护已暂停');const live=(await db.query("SELECT 1 FROM download_batches WHERE tenant_id=$1 AND id=$2 AND state='cleaning' AND expires_at<=clock_timestamp()",[actor.tenant_id,row.id])).rowCount;if(!live)fail(409,'BATCH_STATE_CHANGED','清理状态已变化');});
    const files = await batchFiles(ctx, actor, row); let removed = 0, bytes = 0;
    for (const file of files) {
      const current = await ownedPath(ctx, requireTenant(actor), path.basename(file.path));
      await checkArtifactLock();if (current.exists) { await fs.unlink(current.path); removed++; bytes += current.size; }
    }
    await ctx.tx(actor, async db => {
      if (!await enabled(db, actor, manual)) fail(409, 'MAINTENANCE_DISABLED', '维护已暂停');
      const state = await db.query('UPDATE download_batches SET state=\'cleaned\',local_path=NULL WHERE tenant_id=$1 AND id=$2 AND state=\'cleaning\' AND expires_at<=clock_timestamp() RETURNING id', [actor.tenant_id, row.id]);
      if (!state.rowCount) fail(409, 'BATCH_STATE_CHANGED', '过期清理对象状态已改变');
      await db.query('UPDATE storage_disk_reservations SET state=\'released\',bytes_reserved=0,bytes_actual=0,updated_at=now() WHERE tenant_id=$1 AND kind=\'temporary\' AND connection_id IS NULL AND reference_id=ANY($2::text[])', [actor.tenant_id, ['batch-sources:' + row.id, 'batch-output:' + row.id]]);
      await ctx.audit(db, actor, 'maintenance.batch.end', row.id, { state: 'cleaned', files_unlinked: removed, bytes_unlinked: bytes, retained_audit: true });
    });
    result.batches_cleaned++; result.bytes_unlinked += bytes;
  } catch (error) {
    result.batches_unknown++;
    await ctx.tx(actor, async db => {
      await db.query('UPDATE download_batches SET state=\'unknown\' WHERE tenant_id=$1 AND id=$2 AND state=\'cleaning\'', [actor.tenant_id, row.id]);
      await ctx.audit(db, actor, 'maintenance.batch.end', row.id, { state: 'unknown', capacity_released: false, error_code: error instanceof ApiError ? error.code : 'LOCAL_CLEANUP_FAILED' });
    }).catch(() => {}); // Missing end evidence remains unknown, never success.
  }
}
async function expiredPlans(ctx: Context, actor: Actor, manual: boolean, limit: number, result: MaintenanceResult) {
  if (limit <= 0) return;
  await ctx.tx(actor, async db => {
    if (!await enabled(db, actor, manual)) return;
    const plans = (await db.query('SELECT * FROM ingest_plans WHERE tenant_id=$1 AND state IN(\'planned\',\'uploading\',\'cancelled\') AND coalesce(lease_expires_at,expires_at)<=clock_timestamp() ORDER BY coalesce(lease_expires_at,expires_at),id LIMIT $2 FOR UPDATE SKIP LOCKED', [actor.tenant_id, limit])).rows;
    for (const plan of plans) {
      result.considered++;
      const uploads = (await db.query('SELECT id,candidate_id FROM uploads WHERE tenant_id=$1 AND plan_id=$2 FOR UPDATE', [actor.tenant_id, plan.id])).rows;
      const ids = uploads.map(row => row.candidate_id).filter(Boolean);
      const candidates = ids.length ? (await db.query('SELECT id,file_id,state,storage_state,locator FROM file_versions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) FOR UPDATE', [actor.tenant_id, ids])).rows : [];
      const submissions = await db.query('SELECT 1 FROM ingest_submissions WHERE tenant_id=$1 AND (plan_id=$2 OR candidate_ids&&$3::uuid[]) LIMIT 1', [actor.tenant_id, plan.id, ids]);
      const holds = ids.length ? await db.query('SELECT 1 FROM retention_holds WHERE tenant_id=$1 AND released_at IS NULL AND resource_id=ANY($2::uuid[]) LIMIT 1', [actor.tenant_id, [...ids, ...candidates.map(row => row.file_id)]]) : { rowCount: 0 };
      const references = ids.length ? await db.query('SELECT 1 FROM knowledge_entries WHERE tenant_id=$1 AND source_version_ids&&$2::uuid[] AND state NOT IN(\'rejected\',\'withdrawn\') LIMIT 1', [actor.tenant_id, ids]) : { rowCount: 0 };
      const lineage = ids.length ? await db.query("SELECT 1 FROM file_versions WHERE tenant_id=$1 AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(source->'source_version_ids')='array' THEN source->'source_version_ids' ELSE '[]'::jsonb END) ref WHERE ref.value=ANY($2::text[])) LIMIT 1", [actor.tenant_id, ids]) : { rowCount: 0 };
      const managedBinding = await db.query('SELECT 1 FROM storage_bindings WHERE tenant_id=$1 AND space_id=$2 AND mode=\'managed_readwrite\' LIMIT 1', [actor.tenant_id, plan.space_id]);
      const remote = candidates.some(row => row.locator?.connection_id || row.locator?.binding_id || row.storage_state === 'writing') || !!managedBinding.rowCount;
      const unsafe = submissions.rowCount || holds.rowCount || references.rowCount || lineage.rowCount || remote || candidates.length !== ids.length || candidates.some(row => row.state !== 'staged');
      if (unsafe) {
        await db.query('UPDATE ingest_plans SET state=\'cleanup_manual\' WHERE tenant_id=$1 AND id=$2 AND state<>\'committed\'', [actor.tenant_id, plan.id]);
        await ctx.audit(db, actor, 'maintenance.plan.manual', plan.id, { state: 'cleanup_manual', reason: remote ? 'MANAGED_OWNERSHIP_REQUIRES_RECONCILIATION' : 'SUBMISSION_HOLD_OR_REFERENCE', assets_preserved: true, capacity_released: false }); result.plans_manual++; continue;
      }
      const existing = await db.query('SELECT id FROM jobs WHERE tenant_id=$1 AND kind=\'content.cleanup\' AND payload->>\'plan_id\'=$2 AND state<>\'cancelled\' ORDER BY created_at DESC LIMIT 1', [actor.tenant_id, plan.id]);
      if (existing.rowCount) continue;
      await db.query('UPDATE ingest_plans SET state=\'cancelled\' WHERE tenant_id=$1 AND id=$2 AND state<>\'committed\'', [actor.tenant_id, plan.id]);
      await db.query('UPDATE uploads SET state=\'cancelled\' WHERE tenant_id=$1 AND plan_id=$2', [actor.tenant_id, plan.id]);
      if (ids.length) await db.query('UPDATE jobs SET state=\'cancelled\',lease_token=lease_token+1,leased_until=NULL,updated_at=now() WHERE tenant_id=$1 AND kind=\'content.parse\' AND payload->>\'version_id\'=ANY($2::text[]) AND state IN(\'queued\',\'running\',\'waiting_retry\')', [actor.tenant_id, ids]);
      const job = await queueJob(db, actor, 'content.cleanup', { plan_id: plan.id });
      await ctx.audit(db, actor, 'maintenance.plan.cleanup.queued', plan.id, { cleanup_job_id: job, candidate_ids: ids, state: 'cancelled', bytes_deleted: false }); result.plans_queued++;
    }
  });
}
async function pruneMetadata(ctx: Context, actor: Actor, manual: boolean, result: MaintenanceResult) {
  let remaining = MAX_OBJECTS - result.considered; if (remaining <= 0) return;
  await ctx.tx(actor, async db => {
    if (!await enabled(db, actor, manual)) return;
    const keys = await db.query('WITH expired AS(SELECT tenant_id,actor_id,operation,key FROM idempotency_keys WHERE tenant_id=$1 AND result IS NOT NULL AND created_at<now()-interval \'7 days\' ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED) DELETE FROM idempotency_keys k USING expired e WHERE k.tenant_id=e.tenant_id AND k.actor_id=e.actor_id AND k.operation=e.operation AND k.key=e.key RETURNING k.operation', [actor.tenant_id, remaining]);
    result.idempotency_deleted += keys.rowCount || 0; result.considered += keys.rowCount || 0; remaining -= keys.rowCount || 0;
    if (remaining > 0) { const sessions = await db.query('WITH expired AS(SELECT id FROM sessions WHERE tenant_id=$1 AND expires_at<now()-interval \'1 day\' ORDER BY expires_at LIMIT $2 FOR UPDATE SKIP LOCKED) DELETE FROM sessions s USING expired e WHERE s.id=e.id AND s.tenant_id=$1 RETURNING s.id', [actor.tenant_id, remaining]); result.sessions_deleted += sessions.rowCount || 0; result.considered += sessions.rowCount || 0; }
    if (result.idempotency_deleted || result.sessions_deleted) await ctx.audit(db, actor, 'maintenance.metadata.pruned', undefined, { idempotency_count: result.idempotency_deleted, sessions_count: result.sessions_deleted, audit_deleted: false, unresolved_idempotency_preserved: true });
  });
}
async function sweep(ctx: Context, actor: Actor, manual: boolean): Promise<MaintenanceResult> {
  const tenant = requireTenant(actor), result = empty(tenant);
  if (!await ctx.tx(actor, db => enabled(db, actor, manual))) { result.state = 'disabled'; return result; }
  const lease = await ctx.pool.connect(); let locked = false;
  try {
    locked = (await lease.query('SELECT pg_try_advisory_lock(hashtextextended($1,0)) locked', ['maintenance:' + tenant])).rows[0]?.locked === true;
    if (!locked) { result.state = 'busy'; return result; }
    const batches = await ctx.tx(actor, async db => {
      if (!await enabled(db, actor, manual)) return [];
      const rows = (await db.query('SELECT * FROM download_batches WHERE tenant_id=$1 AND expires_at<=clock_timestamp() AND state IN(\'ready\',\'failed\',\'unknown\',\'generating\',\'cleaning\') ORDER BY expires_at,id LIMIT $2 FOR UPDATE SKIP LOCKED', [tenant, MAX_OBJECTS])).rows;
      for (const row of rows) { await db.query('UPDATE download_batches SET state=\'cleaning\' WHERE tenant_id=$1 AND id=$2', [tenant, row.id]); await ctx.audit(db, actor, 'maintenance.batch.start', row.id, { previous_state: row.state, state: 'cleaning', owned_manifest: 'download_batch', automatic: !manual }); }
      return rows;
    });
    for (const row of batches) { result.considered++; await cleanBatch(ctx, actor, row, manual, result); }
    await expiredPlans(ctx, actor, manual, MAX_OBJECTS - result.considered, result);
    await pruneMetadata(ctx, actor, manual, result);
    return result;
  } finally { let destroy = false; if (locked) try { await lease.query('SELECT pg_advisory_unlock(hashtextextended($1,0))', ['maintenance:' + tenant]); } catch { destroy = true; } lease.release(destroy); }
}
/** Public manual entry: no optional internal/force flag. */
export async function sweepTenant(ctx: Context, actor: Actor): Promise<MaintenanceResult> { return sweep(ctx, actor, true); }
export async function registerMaintenance(ctx: Context) {
  ctx.app.post('/api/v1/maintenance/sweep', async req => {
    const actor = await ctx.authenticate(req); requireTenant(actor);
    if (actor.kind !== 'web') fail(403, 'WEB_ADMIN_REQUIRED', '维护只允许企业Web管理员操作');
    const body = req.body as unknown; if (body != null && (typeof body !== 'object' || Array.isArray(body) || Object.keys(body).length)) fail(422, 'INVALID_MAINTENANCE_INPUT', '维护不接受强制标志、企业或路径参数');
    return json(req, await sweepTenant(ctx, actor));
  });
}
/** Called by the root application's existing timer, not a new service/job kind.
 * At most 10 tenants per pass, with a round-robin UUID cursor; every tenant's
 * processing remains bounded to 25 owned expired records. */
export async function runMaintenance(ctx: Context): Promise<void> {
  const after = automationCursor.get(ctx) || '';
  let tenants = (await ctx.pool.query('SELECT id FROM tenants WHERE state=\'active\' AND coalesce(settings->>\'maintenance_enabled\',\'true\')<>\'false\' AND id::text>$1 ORDER BY id LIMIT 10', [after])).rows;
  if (!tenants.length && after) { automationCursor.delete(ctx); tenants = (await ctx.pool.query('SELECT id FROM tenants WHERE state=\'active\' AND coalesce(settings->>\'maintenance_enabled\',\'true\')<>\'false\' ORDER BY id LIMIT 10')).rows; }
  for (const tenant of tenants) {
    automationCursor.set(ctx, tenant.id);
    const scope = { id: '00000000-0000-4000-8000-000000000000', tenant_id: tenant.id } as Actor;
    const admin = await ctx.tx(scope, async db => (await db.query('SELECT m.account_id FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.state=\'active\' AND NOT a.disabled AND \'tenant_admin\'=ANY(m.roles) ORDER BY m.account_id LIMIT 1', [tenant.id])).rows[0]);
    if (!admin) continue;
    const actor: Actor = { id: admin.account_id, tenant_id: tenant.id, name: 'maintenance', email: '', platform_admin: false, roles: ['tenant_admin'], group_ids: [], kind: 'web', session_id: 'maintenance:' + randomUUID(), scopes: [] };
    try { await sweep(ctx, actor, false); } catch (error) { ctx.app.log.warn({ tenant_id: tenant.id, code: error instanceof ApiError ? error.code : 'MAINTENANCE_FAILED' }, 'bounded tenant maintenance incomplete'); }
  }
}
export const scheduleMaintenance = runMaintenance;
