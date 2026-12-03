import type{Actor}from'@ekg/contracts';import type{Queryable}from'./types.js';
/** Internal, pool-bound recovery hooks. Ordinary transactions never load optional recovery/identity graphs. */
type RecoveryHooks={bind:(db:Queryable,pool:object)=>void;finish:(db:Queryable,actor:Actor,result:unknown)=>Promise<void>};
const hooks=new WeakMap<object,RecoveryHooks>();
export function registerTransactionRecoveryHooks(pool:object,value:RecoveryHooks):void{hooks.set(pool,value);}
export function bindTransactionRecovery(db:Queryable,pool:object):void{hooks.get(pool)?.bind(db,pool);}
export async function finishTransactionRecovery(db:Queryable,pool:object,actor:Actor,result:unknown):Promise<void>{await hooks.get(pool)?.finish(db,actor,result);}
