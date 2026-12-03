import { bytes, contentMessageSchema, LIMITS, safeSourceUrl } from './schema';
import type { Capture } from './types';
export type CaptureBinding={injectionId:string;tabId:number;sourceUrl:string;generation:number;mode:'selection'|'page';expiresAt:number;documentId?:string;nonce?:string;next:number;bytes:number;chunks:string[]};
export type Sender={id?:string;tab?:{id?:number};frameId?:number;documentId?:string;url?:string};
export function receiveCapture(binding:CaptureBinding,message:unknown,sender:Sender,extensionId:string,platformOrigins:readonly string[],newNonce:()=>string,now=Date.now()):{nonce?:string;capture?:Capture} {
 const m=contentMessageSchema.parse(message);
 if(sender.id!==extensionId||sender.tab?.id!==binding.tabId||sender.frameId!==0||!sender.documentId||now>binding.expiresAt||m.injection_id!==binding.injectionId||m.generation!==binding.generation)throw new Error('UNTRUSTED_CAPTURE');
 if(safeSourceUrl(sender.url??'',platformOrigins)!==binding.sourceUrl)throw new Error('CAPTURE_NAVIGATED');
 if(m.type==='CAPTURE_READY'){
  if(binding.documentId||binding.nonce)throw new Error('CAPTURE_REPLAY');
  binding.documentId=sender.documentId;binding.nonce=newNonce();return {nonce:binding.nonce};
 }
 if(sender.documentId!==binding.documentId||m.nonce!==binding.nonce)throw new Error('CAPTURE_BINDING_MISMATCH');
 if(m.sequence!==binding.next)throw new Error('CAPTURE_SEQUENCE');
 if(m.type==='CAPTURE_CHUNK'){
  const count=bytes(m.text);if(binding.bytes+count>LIMITS.textBody)throw new Error('CAPTURE_TOO_LARGE');binding.bytes+=count;binding.chunks.push(m.text);binding.next++;return {};
 }
 if(safeSourceUrl(m.source_url,platformOrigins)!==binding.sourceUrl)throw new Error('CAPTURE_NAVIGATED');
 const text=binding.chunks.join('');if(!text.trim())throw new Error('CAPTURE_EMPTY');
 return {capture:{id:binding.injectionId,title:m.title,source_url:binding.sourceUrl,mode:binding.mode,byte_length:binding.bytes,partial:m.partial,text}};
}
