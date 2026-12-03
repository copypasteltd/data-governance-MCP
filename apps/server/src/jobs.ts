import type { Context } from './types.js';
import { runMaintenance } from './maintenance.js';
import type { Actor } from '@ekg/contracts';
import { json, fail, requireTenant } from './types.js';
import { runWithAuditContext } from './audit-context.js';
import{hasJobHandler,dispatchExtensionJob,runPeriodicWork,type ExtensionJob}from'./job-registry.js';
import { z } from 'zod';

type Job = Record<string, any>;
export type JobClass = 'cpu' | 'io' | 'any';
export type SchedulerOptions = { cpu?: number; io?: number; intervalMs?: number; tenantId?: string; accountId?: string; periodic?: boolean; /** Internal lifecycle only; never accepted from an HTTP payload. */ internalAbortSignal?: AbortSignal };
const RETRY_BUDGET = 3;
const blockedCodes = new Set(['STORAGE_PAUSED','STORAGE_RUN_STOPPED','BLOCKED_CREDENTIALS','CREDENTIAL_EXPIRED','INSUFFICIENT_STORAGE_SCOPE','STORAGE_BUDGET_EXCEEDED','STORAGE_DAILY_BUDGET_EXCEEDED','STORAGE_RUN_BUDGET_EXCEEDED','STORAGE_DISK_BUDGET_EXCEEDED','STORAGE_ACTOR_REVOKED','STORAGE_GENERATION_CHANGED','STORAGE_WRITE_REVOKED','READONLY_STORAGE','SNAPSHOT_CONFIRMATION_REQUIRED','RESTORE_REQUIRED']);
const transientCodes = new Set(['STORAGE_UNREACHABLE','ETIMEDOUT','ECONNRESET','ECONNREFUSED','EAI_AGAIN','ENOTFOUND','PARSE_TIMEOUT','40001','40P01','53300','57P01']);
const permanentCodes = new Set(['LEASE_LOST','STORAGE_NOT_READY','CONTENT_NOT_READY','UNKNOWN_JOB_KIND','UNKNOWN_CONTENT_JOB','UNKNOWN_STORAGE_JOB','STORAGE_OPERATION_FAILED','STORAGE_INVALID_RESPONSE','STORAGE_REDIRECT_REJECTED','SOURCE_CHANGED','SOURCE_MISSING','EXACT_IDENTITY_REQUIRED','INTEGRITY_MISMATCH','OWNED_MANIFEST_REQUIRED','MANUAL_PURGE_REQUIRED','PARSE_PROCESS_FAILED','PARSE_OUTPUT_LIMIT','PARSE_OUTPUT_INVALID','PARSE_INPUT_CHANGED','PARSE_INPUT_INVALID','PARSE_ARGUMENT_INVALID','CANDIDATE_NOT_FOUND','VERSION_NOT_FOUND','REVISION_MISMATCH','RESOURCE_UNAVAILABLE','FORBIDDEN','FILE_NOT_FOUND','JOB_LEASE_LOST','JOB_ACTOR_REVOKED','RETENTION_HOLD','RETENTION_PERIOD_ACTIVE','RESOURCE_REFERENCED','DERIVATIVE_BATCH_RETAINED','OWNED_STORAGE_PURGE_REQUIRED','UNSAFE_STORAGE_PATH','LOCAL_PURGE_TARGET_CHANGED','CLEANUP_NOT_ALLOWED','CLEANUP_MANUAL_REQUIRED','CLEANUP_INCOMPLETE']);

/** Only stable application codes are stored; never cloud message/URL/headers. */
export function jobFailure(error: unknown, attempts: number) {
  const raw = typeof (error as any)?.code === 'string' ? (error as any).code as string : '';
  const code = blockedCodes.has(raw) || transientCodes.has(raw) || permanentCodes.has(raw) ? raw : 'JOB_FAILED';
  const state = blockedCodes.has(code) ? 'blocked' : transientCodes.has(code) && attempts < RETRY_BUDGET ? 'waiting_retry' : 'needs_attention';
  return { code, state, delaySeconds: Math.min(300, 2 ** Math.min(attempts, 8) * 5) };
}
export function jobActor(job: Job): Actor {
  return { id: job.run_as_account_id || job.created_by, email: '', name: 'task', platform_admin: false, tenant_id: job.tenant_id, roles: [], group_ids: [], session_id: '', kind: 'web', scopes: [] };
}
function capacity(options: SchedulerOptions) {
  const cpu = options.cpu ?? 1, io = options.io ?? 2;
  if (!Number.isInteger(cpu) || cpu < 1 || cpu > 2 || !Number.isInteger(io) || io < 1 || io > 2) throw new Error('SCHEDULER_CAPACITY_INVALID');
  return { cpu, io };
}
async function claim(ctx: Context, kind: JobClass, options: SchedulerOptions) {
  const { cpu, io } = capacity(options);
  // Explicit tenant scope is used for focused tests/tenant workers. Production
  // admission returns metadata only, followed by a tenant-bound RLS body read.
  if (options.tenantId) {
    if (!options.accountId) throw new Error('SCHEDULER_SCOPE_REQUIRED');
    return ctx.tx(jobActor({tenant_id:options.tenantId,created_by:options.accountId}), async db =>
      (await db.query('SELECT * FROM ekg_claim_job_limited($1,$2,$3)', [kind,cpu,io])).rows[0]);
  }
  return (await ctx.pool.query('SELECT * FROM ekg_claim_job_limited($1,$2,$3)', [kind,cpu,io])).rows[0];
}
export async function runOne(ctx: Context, kind: JobClass = 'any', options: SchedulerOptions = {}) {
  if (options.internalAbortSignal?.aborted) return false;
  const metadata = await claim(ctx, kind, options); if (!metadata) return false;
  const actor = jobActor(metadata);
  // A claim may have been queued on a PG connection/advisory lock when stop was
  // called. Admission alone is not execution: return that slot without spending
  // a retry, and advance its fence so no old continuation can commit.
  const returnIfStopped = async () => {
    if (!options.internalAbortSignal?.aborted) return false;
    await ctx.tx(actor, db => db.query("UPDATE jobs SET state='queued',attempts=GREATEST(attempts-1,0),lease_token=lease_token+1,leased_until=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now()", [actor.tenant_id,metadata.id,metadata.lease_token]));
    return true;
  };
  if (await returnIfStopped()) return true;
  const body = await ctx.tx(actor, async db => (await db.query("SELECT * FROM jobs WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now()", [actor.tenant_id,metadata.id,metadata.lease_token])).rows[0]);
  if (!body) return true;
  if (await returnIfStopped()) return true;
  const job = { ...body, original_created_by: body.created_by, created_by: body.run_as_account_id || body.created_by };
  let heartbeatWork: Promise<unknown> | undefined;
  const heartbeat = setInterval(() => {
    if (heartbeatWork) return;
    heartbeatWork = ctx.tx(actor, db => db.query("UPDATE jobs SET leased_until=now()+interval '90 seconds' WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now()", [actor.tenant_id,job.id,job.lease_token]))
      .catch(() => {}).finally(() => { heartbeatWork = undefined; });
  }, 15_000); heartbeat.unref();
  try {
    await runWithAuditContext({ channel:'job', request_id:job.id, job_id:job.id, logical_operation_id:job.id }, async () => {
      if (options.internalAbortSignal?.aborted) { await returnIfStopped(); return; }
      try {
        if(hasJobHandler(ctx,job.kind))await dispatchExtensionJob(ctx,job as ExtensionJob);
        else if (job.kind.startsWith('storage.')) { if (!ctx.storage) throw Object.assign(new Error(),{code:'STORAGE_NOT_READY'}); await ctx.storage.runJob(job); }
        else if (job.kind.startsWith('content.')) { if (!ctx.content?.runJob) throw Object.assign(new Error(),{code:'CONTENT_NOT_READY'}); await ctx.content.runJob(job); }
        else throw Object.assign(new Error(),{code:'UNKNOWN_JOB_KIND'});
        await ctx.tx(actor, db => db.query("UPDATE jobs SET state='succeeded',leased_until=NULL,error_code=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now()", [actor.tenant_id,job.id,job.lease_token]));
      } catch (error) {
        const failure = jobFailure(error, job.attempts);
        // Lost/cancelled leases cannot change state or emit an authoritative audit.
        if (failure.code === 'LEASE_LOST') return;
        await ctx.tx(actor, async db => {
          const changed = await db.query("UPDATE jobs SET state=$4,error_code=$5,run_after=now()+($6*interval '1 second'),leased_until=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2 AND lease_token=$3 AND state='running' AND leased_until>now() RETURNING id", [actor.tenant_id,job.id,job.lease_token,failure.state,failure.code,failure.delaySeconds]);
          if (changed.rowCount) await ctx.audit(db,actor,'task.failed',job.id,{code:failure.code,state:failure.state,original_created_by:job.original_created_by});
        });
      }
    });
  } finally { clearInterval(heartbeat); await heartbeatWork; }
  return true;
}

/** Local slots bound this process; PG advisory admission is the global authority. */
export function startJobs(ctx: Context, options: SchedulerOptions = {}) {
  const { cpu, io } = capacity(options), intervalMs = options.intervalMs ?? 1000;
  const inflight = new Set<Promise<unknown>>(), slots = {cpu:0,io:0};
  const abort = new AbortController();
  const internalAbortSignal = options.internalAbortSignal ? AbortSignal.any([abort.signal, options.internalAbortSignal]) : abort.signal;
  let stopped = false, periodic: Promise<unknown> | undefined, lastPeriodic = 0;
  const launch = (kind: 'cpu'|'io') => {
    slots[kind]++;
    const work = runOne(ctx,kind,{...options,internalAbortSignal}).catch(error => ctx.app.log.error({code:jobFailure(error,RETRY_BUDGET).code},'job runner failed'))
      .finally(() => { slots[kind]--; inflight.delete(work); });
    inflight.add(work);
  };
  const tick = () => {
    if (stopped || internalAbortSignal.aborted) return;
    while (slots.cpu < cpu) launch('cpu');
    while (slots.io < io) launch('io');
    if (options.periodic !== false && !options.tenantId && !periodic && Date.now()-lastPeriodic>=60_000) {
      lastPeriodic=Date.now();
      periodic=Promise.resolve().then(()=>ctx.storage?.schedulePeriodic?.()).then(()=>runMaintenance(ctx)).then(()=>runPeriodicWork(ctx,internalAbortSignal,{cpu,io}))
        .catch(()=>ctx.app.log.warn({code:'PERIODIC_SCHEDULE_FAILED'},'periodic scheduling failed')).finally(()=>{periodic=undefined;});
    }
  };
  const timer = setInterval(tick,intervalMs); timer.unref(); tick();
  return async () => { stopped = true; abort.abort(); clearInterval(timer); await Promise.allSettled([...inflight, ...(periodic?[periodic]:[])]); };
}

export function taskView(job: Job) {
  const state = job.state as string;
  const allowed_actions = ['failed','needs_attention','waiting_retry','blocked'].includes(state) ? ['retry','cancel'] : ['queued','running'].includes(state) ? ['cancel'] : [];
  const result: Job = { task_kind:job.kind, allowed_actions };
  for (const key of ['id','kind','state','attempts','error_code','created_at','updated_at','created_by']) if (job[key] !== undefined) result[key]=job[key];
  return result;
}
const TASK_COLUMNS = 'id,kind,state,attempts,error_code,created_at,updated_at,created_by';
function ownsTask(actor: Actor, job: Job) { return job.created_by===actor.id || actor.kind==='web' && actor.roles.includes('tenant_admin'); }
export async function registerJobs(ctx: Context) {
  ctx.app.get('/api/v1/tasks',async req=>{
    const actor=await ctx.authenticate(req), query=z.object({limit:z.coerce.number().int().min(1).max(50).default(20),offset:z.coerce.number().int().min(0).max(100000).default(0)}).parse(req.query);
    return ctx.tx(actor,async db=>{
      const result=await db.query('SELECT '+TASK_COLUMNS+' FROM jobs WHERE tenant_id=$1 AND ($2::boolean OR created_by=$3) ORDER BY created_at DESC LIMIT $4 OFFSET $5',[requireTenant(actor),actor.kind==='web'&&actor.roles.includes('tenant_admin'),actor.id,query.limit,query.offset]);
      return json(req,result.rows.map(taskView));
    });
  });
  ctx.app.get('/api/v1/tasks/:id',async req=>{
    const actor=await ctx.authenticate(req);
    return ctx.tx(actor,async db=>{
      const job=(await db.query('SELECT '+TASK_COLUMNS+' FROM jobs WHERE id=$1 AND tenant_id=$2',[(req.params as any).id,requireTenant(actor)])).rows[0];
      if(!job||!ownsTask(actor,job))fail(404,'RESOURCE_UNAVAILABLE','任务不可用');
      return json(req,taskView(job));
    });
  });
  for(const action of ['cancel','retry'] as const) ctx.app.post('/api/v1/tasks/:id/'+action,async req=>{
    const actor=await ctx.authenticate(req);
    return ctx.tx(actor,async db=>{
      const job=(await db.query('SELECT * FROM jobs WHERE id=$1 AND tenant_id=$2 FOR UPDATE',[(req.params as any).id,requireTenant(actor)])).rows[0];
      if(!job||!ownsTask(actor,job))fail(404,'RESOURCE_UNAVAILABLE','任务不可用');
      if(!taskView(job).allowed_actions.includes(action))fail(409,action==='retry'?'TASK_NOT_RETRYABLE':'TASK_NOT_CANCELLABLE','任务当前不能执行此操作');
      if(action==='cancel') await db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,job.id]);
      else await db.query("UPDATE jobs SET state='queued',attempts=0,lease_token=lease_token+1,leased_until=NULL,run_after=now(),error_code=NULL,updated_at=now() WHERE tenant_id=$1 AND id=$2",[actor.tenant_id,job.id]);
      await ctx.audit(db,actor,'task.'+action,job.id);
      return json(req,{id:job.id,state:action==='cancel'?'cancelled':'queued'});
    });
  });
}
