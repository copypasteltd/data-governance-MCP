import type{Context}from'./types.js';
import{fail}from'./types.js';
export const extensionJobClasses={
 'mail.delivery':'io','processing.index':'io','processing.ocr':'io','processing.scan':'io','processing.classify':'io',
 'automation.archive':'io','automation.alerts':'io',
}as const;
export type ExtensionJobKind=keyof typeof extensionJobClasses;
export type ExtensionJob={id:string;tenant_id:string;kind:string;lease_token:string|number;created_by:string;run_as_account_id?:string;original_created_by?:string;attempts:number;payload:Record<string,unknown>;[key:string]:unknown};
type Handler=(job:ExtensionJob)=>Promise<unknown>;
type Periodic=(signal:AbortSignal|undefined,limits:{cpu:number;io:number})=>Promise<unknown>;
type Registry={handlers:Map<ExtensionJobKind,Handler>;periodic:Map<string,Periodic>};
const registries=new WeakMap<Context,Registry>();
function registry(ctx:Context){let value=registries.get(ctx);if(!value){value={handlers:new Map(),periodic:new Map()};registries.set(ctx,value);}return value;}
export function registerJobHandler(ctx:Context,kind:ExtensionJobKind,handler:Handler){
 if(!Object.hasOwn(extensionJobClasses,kind)||typeof handler!=='function')fail(500,'INVALID_INTERNAL_JOB_HANDLER','后台能力注册无效');
 const value=registry(ctx);if(value.handlers.has(kind))fail(500,'DUPLICATE_INTERNAL_JOB_HANDLER','后台能力重复注册');value.handlers.set(kind,handler);
}
export function hasJobHandler(ctx:Context,kind:string):boolean{return Object.hasOwn(extensionJobClasses,kind)&&Boolean(registries.get(ctx)?.handlers.has(kind as ExtensionJobKind));}
export async function dispatchExtensionJob(ctx:Context,job:ExtensionJob){
 const handler=Object.hasOwn(extensionJobClasses,job.kind)?registries.get(ctx)?.handlers.get(job.kind as ExtensionJobKind):undefined;
 if(!handler)fail(409,'FEATURE_NOT_CONFIGURED','后台能力尚未配置');return handler(job);
}
export function registerPeriodicWork(ctx:Context,id:string,work:Periodic){
 if(!/^[a-z][a-z0-9_.-]{2,79}$/.test(id)||typeof work!=='function')fail(500,'INVALID_PERIODIC_HANDLER','后台周期能力无效');
 const value=registry(ctx);if(value.periodic.has(id)||value.periodic.size>=16)fail(500,'DUPLICATE_PERIODIC_HANDLER','后台周期能力超限或重复');value.periodic.set(id,work);
}
export async function runPeriodicWork(ctx:Context,signal?:AbortSignal,limits={cpu:1,io:2}){
 const results:Array<{id:string;state:'completed'|'failed'|'cancelled'}>=[];
 for(const[id,work]of registries.get(ctx)?.periodic||[]){if(signal?.aborted){results.push({id,state:'cancelled'});continue;}try{await work(signal,limits);results.push({id,state:'completed'});}catch{ctx.app.log.warn({code:'OPTIONAL_SCHEDULE_FAILED',handler:id},'optional background scheduling failed');results.push({id,state:'failed'});}}
 return results;
}
