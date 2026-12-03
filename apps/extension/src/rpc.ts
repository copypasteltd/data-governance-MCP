import type { BrokerReply, Profile } from './types';
import {checkSize,UI_PORT_NAME} from './schema';
export class RpcError extends Error{constructor(public code:string,message:string,public requestId?:string){super(message);}}
export type Hello={nonce:string;generation:number;profiles:Profile[];buildKind:string;redirectUri:string};
export class BrokerClient {
 private hello:Hello|null=null;
 private handshakeEpoch=0;
 private flight:Promise<Hello>|null=null;
 private port:ChromePort|null=null;
 private retire:((port:ChromePort)=>void)|null=null;
 private pending=new Map<string,{resolve:(reply:BrokerReply<unknown>)=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout>}>();
 constructor(private onInvalid:()=>void){}
 private transport():ChromePort{
  if(this.port)return this.port;
  const port=chrome.runtime.connect({name:UI_PORT_NAME});this.port=port;
  const invalidate=()=>{if(this.port!==port)return;this.port=null;this.invalidate();for(const value of this.pending.values()){clearTimeout(value.timer);value.reject(new RpcError('CONTEXT_CHANGED','侧栏连接已断开，结果可能未知；请同步后查询原操作。'));}this.pending.clear();this.onInvalid();};
  this.retire=current=>{if(current!==port)return;invalidate();try{port.disconnect();}catch{}};
  port.onDisconnect.addListener(invalidate);
  port.onMessage.addListener((raw:unknown)=>{if(this.port!==port)return;try{checkSize(raw);if(!raw||typeof raw!=='object'||!('id'in raw)||typeof raw.id!=='string'||!('reply'in raw))throw Error('INVALID_REPLY');const value=this.pending.get(raw.id);if(!value)return;const reply=raw.reply as BrokerReply<unknown>;if(!reply||typeof reply!=='object'||typeof reply.ok!=='boolean'||!reply.ok&&(!reply.error||typeof reply.error.code!=='string'||typeof reply.error.message!=='string'))throw Error('INVALID_REPLY');clearTimeout(value.timer);this.pending.delete(raw.id);value.resolve(reply);}catch{invalidate();port.disconnect();}});
  return port;
 }
 private request<T>(message:unknown):Promise<BrokerReply<T>>{
  checkSize(message);if(this.pending.size>=8)return Promise.reject(new RpcError('UI_BUSY','侧栏请求过多，请等待当前操作。'));
  const port=this.transport(),id=crypto.randomUUID();return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{this.pending.delete(id);reject(new RpcError('RESULT_UNKNOWN','操作响应未确认，请先查询原回执，不要换键重提。'));},typeof message==='object'&&message!==null&&'type'in message&&message.type==='LOGIN'?120000:40000);this.pending.set(id,{resolve:reply=>resolve(reply as BrokerReply<T>),reject,timer});try{port.postMessage({id,message});}catch{this.retire?.(port);}});
 }
 async connect():Promise<Hello>{
  if(!this.flight){const epoch=this.handshakeEpoch;const flight=this.request<Hello>({v:1,type:'UI_HELLO'}).then(response=>{if(epoch!==this.handshakeEpoch)throw new RpcError('CONTEXT_CHANGED','旧握手已失效，请重新同步连接。');if(!response.ok)throw new RpcError(response.error.code,response.error.message,response.error.request_id);this.hello=response.data;return response.data;});this.flight=flight;void flight.finally(()=>{if(this.flight===flight)this.flight=null;}).catch(()=>{});}
  return this.flight;
 }
 async send<T>(type:string,payload:Record<string,unknown>={}):Promise<T>{
  if(!this.hello)await this.connect();if(!this.hello||!this.port)throw new RpcError('CONTEXT_CHANGED','侧栏上下文已失效，请重新同步。');const {nonce,generation}=this.hello;
  const response=await this.request<T>({v:1,type,nonce,generation,...payload});
  if(!response.ok){if(['CONTEXT_CHANGED','TOKEN_EXPIRED','LOGIN_REQUIRED','AUTH_REQUIRED','HTTP_401','UNAUTHENTICATED','INVALID_TOKEN'].includes(response.error.code)){this.invalidate();this.onInvalid();}throw new RpcError(response.error.code,response.error.message,response.error.request_id);}
  return response.data;
 }
 invalidate(){this.handshakeEpoch++;this.hello=null;this.flight=null;}
}
