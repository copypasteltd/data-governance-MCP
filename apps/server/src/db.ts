import pg from 'pg';
import { randomUUID, createHash } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { Context, Queryable } from './types.js';
import { fail } from './types.js';
import{currentAuditContext,noteLogicalOperation}from'./audit-context.js';
import{bindTransactionRecovery,finishTransactionRecovery}from'./transaction-hooks.js';
export function createPool(url: string) { return new pg.Pool({ connectionString: url, max: 10, connectionTimeoutMillis: 5000, idleTimeoutMillis: 30000, statement_timeout: 10000 }); }
export function transaction(pool: pg.Pool) { return async <T>(actor: Actor, fn: (db: pg.PoolClient) => Promise<T>): Promise<T> => { const db = await pool.connect(); try {
    await db.query('BEGIN');
    await db.query("SELECT set_config('ekg.tenant_id',$1,true),set_config('ekg.account_id',$2,true),set_config('ekg.platform',$3,true)", [actor.tenant_id || '', actor.id, actor.platform_admin && !actor.tenant_id ? 'true' : 'false']);
    bindTransactionRecovery(db,pool);
    const result = await fn(db);
    await finishTransactionRecovery(db,pool,actor,result);
    await db.query('COMMIT');
    return result;
}
catch (e) {
    await db.query('ROLLBACK').catch(() => { });
    throw e;
}
finally {
    db.release();
} }; }
export async function audit(db:Queryable,actor:Actor,action:string,resource?:string|null,detail:Record<string,unknown>={}){const{recordAudit,sanitizeAuditDetail}=await import('./audit-integrity.js');const context=currentAuditContext(actor);const {_context:ignored,...supplied}=detail;const safe=sanitizeAuditDetail({...supplied,...(context?{_context:context}:{})});const id=await recordAudit(db,actor,action,resource,safe);const{notifyForEvent}=await import('./events.js');await notifyForEvent(db,actor,action,resource,safe);return id;}
export function canonical(value: any): string { if (value === null || typeof value !== 'object')
    return JSON.stringify(value); if (Array.isArray(value))
    return '[' + value.map(canonical).join(',') + ']'; return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}'; }
export async function idempotent<T>(db:Queryable,actor:Actor,operation:string,key:unknown,payload:unknown,fn:()=>Promise<T>):Promise<T>{
 if(typeof key!=='string'||!/^[A-Za-z0-9_-]{16,80}$/.test(key))fail(422,'IDEMPOTENCY_KEY_REQUIRED','请提供16—80字符幂等键');
 noteLogicalOperation(actor,operation,key);const digest=createHash('sha256').update(canonical(payload)).digest('hex');
 await db.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[actor.tenant_id+actor.id+operation+key]);
 const old=(await db.query('SELECT payload_digest,result FROM idempotency_keys WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND key=$4',[actor.tenant_id,actor.id,operation,key])).rows[0];
 if(old){if(old.payload_digest!==digest)fail(409,'IDEMPOTENCY_CONFLICT','同一幂等键不能提交不同内容');if(old.result!==null){const {assertMetadataReplay}=await import('./operation-recovery.js');await assertMetadataReplay(db,actor,operation,key,payload,digest);return old.result as T;}}
 const metadata=await import('./operation-recovery.js');const responsibility=await metadata.beginMetadataOperation(db,actor,operation,key,payload,digest);
 if(!old)await db.query('INSERT INTO idempotency_keys(tenant_id,actor_id,operation,key,payload_digest)VALUES($1,$2,$3,$4,$5)',[actor.tenant_id,actor.id,operation,key,digest]);
 const result=await fn();await db.query('UPDATE idempotency_keys SET result=$5 WHERE tenant_id=$1 AND actor_id=$2 AND operation=$3 AND key=$4',[actor.tenant_id,actor.id,operation,key,JSON.stringify(result)]);
 if(responsibility)await metadata.finishMetadataOperation(db,actor,responsibility,operation,payload,result);return result;
}
export async function queueJob(db: Queryable, actor: Actor, kind: string, payload: unknown) { const id = randomUUID(); await db.query('INSERT INTO jobs(id,tenant_id,kind,payload,created_by)VALUES($1,$2,$3,$4,$5)', [id, actor.tenant_id, kind, JSON.stringify(payload), actor.id]); return id; }
