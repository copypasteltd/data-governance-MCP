import { LIMITS, confirmationForPlan } from './schema';
export const planConfirmation = confirmationForPlan;
import { sha256 } from './auth';
import type { BrokerClient } from './rpc';
import type { Plan, Upload } from './types';
export type SelectedFile={id:string;file:File;hash:string;sourceUrl?:string;partial?:boolean};
export async function inspectFiles(files:File[],sourceUrl?:string,partial?:boolean):Promise<SelectedFile[]>{
 if(!files.length||files.length>LIMITS.files)throw new Error('请选择1至10个文件。');let total=0;
 for(const file of files){if(!(file instanceof File)||!file.size||file.size>LIMITS.file||file.name.length>255)throw new Error('文件为空、名称过长或超过100MiB。');total+=file.size;}
 if(total>LIMITS.batch)throw new Error('本批总量超过100MiB，请减少文件。');
 const selected:SelectedFile[]=[];
 for(const file of files){const hash=await sha256(new Uint8Array(await file.arrayBuffer()));selected.push({id:crypto.randomUUID(),file,hash,...(sourceUrl?{sourceUrl}:{}),...(partial?{partial}:{})});}return selected;
}
export function planItems(files:SelectedFile[],update?:{fileId:string;baseVersionId:string}){return files.map(item=>({client_item_id:item.id,file_name:item.file.name,size_bytes:item.file.size,sha256:item.hash,intent:update?'update':'create',tag_ids:[],...(update?{file_id:update.fileId,base_version_id:update.baseVersionId}:{}),...(item.sourceUrl?{source_url:item.sourceUrl}:{})}));}
export async function transferFile(client:BrokerClient,upload:Upload,selected:SelectedFile,progress:(value:number)=>void,stopped:()=>boolean){
 const received=new Map(upload.parts.map(part=>[part.part_number,part]));let completed=0;
 const count=Math.ceil(selected.file.size/LIMITS.part);
 for(let part=1;part<=count;part++){
  if(stopped())throw new Error('上传已暂停。已发请求可能已落地，恢复前先查询服务端租约。');
  const binary=new Uint8Array(await selected.file.slice((part-1)*LIMITS.part,part*LIMITS.part).arrayBuffer());const digest=await sha256(binary);const old=received.get(part);
  if(old){if(old.sha256!==digest||old.size_bytes!==binary.length)throw new Error('服务端已有分片与原文件不同，请保留双方并在Web处理冲突。');}
  else{
   for(let offset=0,index=0;offset<binary.length;offset+=LIMITS.textChunk,index++){
    if(stopped())throw new Error('上传已暂停，请先查询服务端再恢复。');
    const block=binary.subarray(offset,offset+LIMITS.textChunk);const base64=btoa(String.fromCharCode(...block));
    await client.send('UPLOAD_CHUNK',{upload_id:upload.id,part_number:part,chunk_index:index,data:base64});
   }
   await client.send('UPLOAD_PART',{upload_id:upload.id,part_number:part,sha256:digest});
  }
  completed+=binary.length;progress(completed/selected.file.size);
 }
 await client.send('UPLOAD_COMPLETE',{upload_id:upload.id});
}
export async function submitFiles(client:BrokerClient,plan:Plan,files:SelectedFile[],progress:(id:string,value:number)=>void,stopped:()=>boolean){
 let next=0;let failure:unknown;
 async function worker(){while(next<files.length&&!failure){const selected=files[next++]!;const item=plan.items.find(x=>x.client_item_id===selected.id);if(!item)throw new Error('计划未包含已选文件，请重新预览。');try{const upload=await client.send<Upload>('UPLOAD_CREATE',{plan_id:plan.id,item_id:item.id});await transferFile(client,upload,selected,value=>progress(selected.id,value),()=>stopped()||!!failure);}catch(error){failure=error;}}}
 await Promise.all(Array.from({length:Math.min(LIMITS.concurrency,files.length)},worker));if(failure)throw failure;if(stopped())throw new Error('提交已暂停，请先查询上传状态。');
 return client.send<{id:string;state:string}>('COMMIT',{plan_id:plan.id,snapshot_revision:plan.revision});
}
