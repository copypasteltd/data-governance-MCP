import{AsyncLocalStorage}from'node:async_hooks';
import{createHash,randomUUID}from'node:crypto';
import type{FastifyInstance,FastifyRequest}from'fastify';
import type{Actor}from'@ekg/contracts';

export type AuthorizationEvidence={resource_id?:string;version_id?:string;space_id?:string;space_revision?:number;file_revision?:number;knowledge_revision?:number;authz_epoch?:number;action?:string;decision?:'allowed'|'denied';reason?:string};
type AuditExecution={request_id:string;channel?:'web'|'bearer'|'mcp'|'job';method?:string;route?:string;job_id?:string;logical_operation_id?:string;operation?:string;request?:FastifyRequest;authorization:Map<string,AuthorizationEvidence>;authorization_omitted:number};
const executions=new AsyncLocalStorage<AuditExecution>();
const bounded=(value:unknown,maximum=200)=>typeof value==='string'?value.slice(0,maximum):undefined;
export function runWithAuditContext<T>(input:{request_id?:string;channel?:AuditExecution['channel'];method?:string;route?:string;job_id?:string;logical_operation_id?:string},fn:()=>T):T{
 return executions.run({request_id:bounded(input.request_id)||randomUUID(),channel:input.channel,method:bounded(input.method,12),route:bounded(input.route),job_id:bounded(input.job_id),logical_operation_id:bounded(input.logical_operation_id),authorization:new Map(),authorization_omitted:0},fn);
}
export function registerAuditContext(app:FastifyInstance){
 app.addHook('onRequest',(request,_reply,done)=>{
  executions.run({request_id:String(request.id),method:request.method.slice(0,12),request,authorization:new Map(),authorization_omitted:0},done);
 });
}
export function noteAuthorizationEvidence(input:AuthorizationEvidence){
 const context=executions.getStore();if(!context)return;
 const evidence:AuthorizationEvidence={};for(const key of['resource_id','version_id','space_id','action','reason']as const){const value=bounded(input[key],key==='reason'?120:200);if(value!==undefined)evidence[key]=value;}
 for(const key of['space_revision','file_revision','knowledge_revision','authz_epoch']as const)if(Number.isSafeInteger(input[key])&&Number(input[key])>=0)evidence[key]=input[key];
 if(input.decision==='allowed'||input.decision==='denied')evidence.decision=input.decision;
 const key=[evidence.resource_id,evidence.version_id,evidence.space_id,evidence.action,evidence.decision].join(':');
 if(!context.authorization.has(key)&&context.authorization.size>=64){context.authorization_omitted++;return;}context.authorization.set(key,evidence);
}
export function noteLogicalOperation(actor:Actor,operation:string,key:string){const context=executions.getStore();if(!context)return;context.operation=operation.slice(0,160);context.logical_operation_id=createHash('sha256').update(JSON.stringify([actor.tenant_id,actor.id,operation,key])).digest('hex');}
export function currentAuditContext(actor:Actor){
 const context=executions.getStore();if(!context)return undefined;
 const request=context.request,verified=request?.actor;
 // Principal/client/grant are supplied only by trusted authentication, never request fields.
 const principal=verified?.id===actor.id&&verified.tenant_id===actor.tenant_id?verified:actor;
 const bound=principal as Actor&{client_id?:string;grant_id?:string};
 const route=request?bounded(request.routeOptions?.url||'[unmatched]'):context.route;
 const channel=context.channel||((request?.url||'').split('?')[0]==='/mcp'?'mcp':principal.kind);
 return{request_id:context.request_id,method:context.method,route,channel,
  ...(bound.client_id?{client_id:bounded(bound.client_id)}:{}),...(principal.kind==='bearer'?{grant_id:bounded(bound.grant_id||principal.session_id)}:{}),
  ...(context.job_id?{job_id:context.job_id}:{}),...(context.logical_operation_id?{logical_operation_id:context.logical_operation_id,operation:context.operation}:{}),
  authorization:[...context.authorization.values()],authorization_omitted:context.authorization_omitted};
}
