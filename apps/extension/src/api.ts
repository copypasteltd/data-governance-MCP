import { z } from 'zod';
import type { Profile } from './types';
export class BrokerError extends Error {constructor(public code:string,message:string,public request_id?:string){super(message);}}
export async function requestApi<T>(profile:Profile,token:string,path:string,options:{method?:'GET'|'POST'|'PUT';body?:unknown;binary?:Uint8Array;key?:string;ifMatch?:number;signal?:AbortSignal}={}):Promise<T>{
 if(!path.startsWith('/api/v1/')||path.includes('..')||path.includes('?')||path.includes('#'))throw new BrokerError('INVALID_API_PATH','不允许的API路径');
 const method=options.method??'GET';const headers:Record<string,string>={Authorization:'Bearer '+token,Accept:'application/json'};
 if(method!=='GET'){if(!options.key||!/^[-_A-Za-z0-9]{16,80}$/.test(options.key))throw new BrokerError('IDEMPOTENCY_REQUIRED','写入缺少幂等键');headers['Idempotency-Key']=options.key;headers['Content-Type']=options.binary?'application/octet-stream':'application/json';}
 if(options.ifMatch!==undefined)headers['If-Match']=String(options.ifMatch);
 let response:Response;try{response=await fetch(profile.publicBase+path,{method,headers,credentials:'omit',redirect:'error',cache:'no-store',signal:options.signal??AbortSignal.timeout(30000),...(method==='GET'?{}:{body:options.binary?options.binary as BodyInit:JSON.stringify(options.body??{})})});}catch{throw new BrokerError('NETWORK_UNKNOWN','网络中断，结果可能未知。请先查询原任务/上传，不要换幂等键重提。');}
 const declared=Number(response.headers.get('Content-Length')??0);if(declared>512*1024)throw new BrokerError('RESPONSE_TOO_LARGE','响应过大，请在Web查看');
 const reader=response.body?.getReader();if(!reader)throw new BrokerError('INVALID_RESPONSE','响应内容为空');const decoder=new TextDecoder();let text='',received=0;try{while(true){const {value,done}=await reader.read();if(done)break;received+=value.byteLength;if(received>512*1024){await reader.cancel();throw new BrokerError('RESPONSE_TOO_LARGE','响应过大，请在Web查看');}text+=decoder.decode(value,{stream:true});}text+=decoder.decode();}finally{reader.releaseLock();}
 let parsed:unknown;try{parsed=JSON.parse(text);}catch{throw new BrokerError('INVALID_RESPONSE','服务器未返回有效JSON');}
 const envelope=z.object({request_id:z.string().max(200),data:z.unknown().optional(),error:z.object({code:z.string().max(100),message:z.string().max(1500),retryable:z.boolean().optional()}).optional()}).parse(parsed);
 if(!response.ok||envelope.error)throw new BrokerError(envelope.error?.code??'HTTP_'+response.status,envelope.error?.message??'请求未成功',envelope.request_id);
 return envelope.data as T;
}
