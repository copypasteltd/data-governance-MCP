import type{Actor}from'@ekg/contracts';
import type{Context}from'./types.js';
import{fail}from'./types.js';
import{createHash}from'node:crypto';
export type ReadOperation='search'|'excerpt'|'knowledge';
type Window={expires:number;used:number};
type ReadBudgetActor=Actor&{client_id?:string};
export function createReadLimiter(options:{now?:()=>number;windowMs?:number;maxEntries?:number;user?:number;tenant?:number;client?:number}={}){
 const windows=new Map<string,Window>(),now=options.now||Date.now,windowMs=options.windowMs||60000,maxEntries=options.maxEntries||15000;
 const caps={user:options.user??60,tenant:options.tenant??300,client:options.client??60};let sweepAfter=0;
 return{limits:{window_ms:windowMs,...caps},size:()=>windows.size,check(actor:ReadBudgetActor,operation:ReadOperation){
  if(!actor.tenant_id)fail(403,'TENANT_REQUIRED','请选择企业');const time=now();if(time>=sweepAfter){for(const[k,w]of windows)if(w.expires<=time)windows.delete(k);sweepAfter=time+Math.min(5000,windowMs);}
  const bound=actor as Actor&{client_id?:string};const client=actor.kind==='web'?'web':bound.client_id||'grant:'+actor.session_id;
  const keys=[{id:['user',actor.tenant_id,actor.id,operation],cap:caps.user},{id:['tenant',actor.tenant_id,operation],cap:caps.tenant},{id:['client',actor.tenant_id,client,operation],cap:caps.client}].map(v=>({...v,key:createHash('sha256').update(JSON.stringify(v.id)).digest('hex')}));
  const missing=keys.filter(v=>!windows.has(v.key)).length;if(windows.size+missing>maxEntries)fail(429,'READ_RATE_CAPACITY','检索请求暂时繁忙，请稍后重试',true);
  for(const key of keys){const w=windows.get(key.key);if(w&&w.expires>time&&w.used>=key.cap)fail(429,'READ_RATE_LIMIT','检索或片段取用过于频繁，请稍后重试',true);if(key.cap<1)fail(429,'READ_RATE_LIMIT','当前操作额度已关闭',true);}
  for(const key of keys){let w=windows.get(key.key);if(!w||w.expires<=time){w={expires:time+windowMs,used:0};windows.set(key.key,w);}w.used++;}
 }};
}
const instances=new WeakMap<Context,ReturnType<typeof createReadLimiter>>();
export function enforceReadBudget(ctx:Context,actor:Actor,operation:ReadOperation){let limiter=instances.get(ctx);if(!limiter){limiter=createReadLimiter();instances.set(ctx,limiter);}limiter.check(actor,operation);}
export function registerReadBudgets(ctx:Context){ctx.app.addHook('preHandler',async(req,reply)=>{const route=req.routeOptions.url;let operation:ReadOperation|undefined;
 if(req.method==='POST'&&route==='/api/v1/search')operation='search';
 else if(req.method==='POST'&&route==='/api/v1/citations/resolve'&&(req.body as {include_excerpt?:unknown}|null)?.include_excerpt===true)operation='excerpt';
 else if(req.method==='GET'&&typeof route==='string'&&route.startsWith('/api/v1/files/')&&(route.endsWith('/excerpt')||route.endsWith('/preview')||route.endsWith('/draft-preview')))operation='excerpt';
 else if(req.method==='GET'&&route==='/api/v1/knowledge-entries/:id')operation='knowledge';
 if(!operation)return;const actor=await ctx.authenticate(req);try{enforceReadBudget(ctx,actor,operation);}catch(error){reply.header('Retry-After','60');throw error;}});}
