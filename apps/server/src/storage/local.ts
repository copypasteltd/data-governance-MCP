import { createReadStream, createWriteStream } from 'node:fs';
import { mkdir, realpath, stat, open, link, unlink } from 'node:fs/promises';
import { resolve, relative, isAbsolute, join } from 'node:path';
import { Readable, Transform } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { createHash, randomUUID } from 'node:crypto';
import { fail } from '../types.js';
import { MAX_FILE_BYTES } from './model.js';

export async function confinedPath(dataDir:string,path:string) {
  const root=await realpath(dataDir),actual=await realpath(path),rel=relative(root,actual);
  if(!rel||rel==='..'||rel.startsWith('..'+(process.platform==='win32'?'\\':'/'))||isAbsolute(rel)) fail(409,'INVALID_STORAGE_PATH','Local storage path is outside the data directory');
  const info=await stat(actual); if(!info.isFile()) fail(409,'INVALID_STORAGE_PATH','Local storage object is not a regular file'); return actual;
}
export async function hashLocal(dataDir:string,path:string,max=MAX_FILE_BYTES) {
  const actual=await confinedPath(dataDir,path);const hash=createHash('sha256');let size=0;
  for await(const chunk of createReadStream(actual,{highWaterMark:256*1024})) {size+=chunk.length;if(size>max) fail(409,'STORAGE_BUDGET_EXCEEDED','Object exceeds the byte budget');hash.update(chunk);}
  return {path:actual,sha256:hash.digest('hex'),size_bytes:size};
}
export async function materialize(dataDir:string,tenant:string,id:string,stream:Readable,max:number,expected?:{sha256?:string;size_bytes?:number},check?:()=>Promise<void>) {
  if(!/^[a-f0-9-]{36}$/i.test(tenant)||!/^[a-f0-9-]{36}$/i.test(id)) fail(400,'INVALID_STORAGE_PATH','Invalid local object identity');
  const base=resolve(dataDir); await mkdir(base,{recursive:true,mode:0o700}); const root=await realpath(base);
  const directory=join(root,'storage',tenant);await mkdir(directory,{recursive:true,mode:0o700});
  const realDirectory=await realpath(directory); if(relative(root,realDirectory)!==join('storage',tenant)) fail(409,'INVALID_STORAGE_PATH','Local storage directory cannot be a symbolic link');
  const temporary=join(directory,id+'.'+randomUUID()+'.partial'),destination=join(directory,id+'.bin');let size=0;const hash=createHash('sha256');
  const guard=new Transform({transform(chunk:Buffer,_encoding,callback){size+=chunk.length;if(size>max||size>MAX_FILE_BYTES){callback(new Error('STORAGE_BUDGET_EXCEEDED'));return;}hash.update(chunk);callback(null,chunk);}});
  try {
    await pipeline(stream,guard,createWriteStream(temporary,{flags:'wx',mode:0o600}),{signal:AbortSignal.timeout(60000)});
    const digest=hash.digest('hex');if(expected?.sha256&&expected.sha256!==digest || expected?.size_bytes!==undefined&&expected.size_bytes!==size) fail(409,'INTEGRITY_MISMATCH','Stored bytes do not match the immutable version');
    if(check) await check();const handle=await open(temporary,'r+');try{await handle.sync();}finally{await handle.close();}
    try{await link(temporary,destination);}catch(e){if((e as NodeJS.ErrnoException).code!=='EEXIST')throw e; const existing=await hashLocal(root,destination,max);if(existing.sha256!==digest||existing.size_bytes!==size) fail(409,'INTEGRITY_MISMATCH','Immutable local object collision');}
    await unlink(temporary);return {path:destination,sha256:digest,size_bytes:size};
  }catch(error){stream.destroy();await unlink(temporary).catch(()=>{});if((error as Error).message==='STORAGE_BUDGET_EXCEEDED') fail(409,'STORAGE_BUDGET_EXCEEDED','Object exceeds the byte budget');throw error;}
}
export function checkedStream(path:string,check:()=>Promise<void>) {
  return Readable.from((async function*(){const input=createReadStream(path,{highWaterMark:256*1024});try{for await(const chunk of input){await check();yield chunk;}}finally{input.destroy();}})());
}
