import fs from 'node:fs/promises';
import path from 'node:path';
import {createReadStream} from 'node:fs';
import {createHash} from 'node:crypto';
import {fail} from './types.js';
export type LocalPurgeVersion={id:string;tenant_id:string;file_id:string;local_path:string|null;sha256:string;size_bytes:number|string};
export type LocalPurgePart={tenant_id:string;upload_id:string;part_number:number;local_path:string;sha256:string;size_bytes:number|string};
type LocalPurgeTarget=LocalPurgeVersion|LocalPurgePart;
export type LocalPurgePath={path:string;missing:boolean;identity?:{dev:number;ino:number;size:number;mtimeMs:number}};
const id=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i;
/** Only the exact per-version local blob may be unlinked; dataDir containment alone is not ownership. */
async function target(dataDir:string,row:LocalPurgeTarget){
 const part='upload_id' in row;if(!(part?[row.tenant_id,row.upload_id]:[row.tenant_id,row.file_id,row.id]).every(v=>id.test(v))||!row.local_path||part&&(!Number.isInteger(row.part_number)||row.part_number<1||row.part_number>800))fail(409,'UNSAFE_STORAGE_PATH','本地清理目标身份无效');
 const base=await fs.realpath(path.resolve(dataDir)),expected=part?path.join(base,'staging',row.tenant_id,row.upload_id,row.part_number+'.part'):path.join(base,'blobs',row.tenant_id,row.file_id,row.id+'.blob');
 if(path.resolve(row.local_path)!==expected)fail(409,'UNSAFE_STORAGE_PATH','本地清理路径不属于该准确版本');
 let current=base;for(const part of path.relative(base,expected).split(path.sep)){current=path.join(current,part);try{if((await fs.lstat(current)).isSymbolicLink())fail(409,'UNSAFE_STORAGE_PATH','本地清理路径含符号链接');}catch(error:any){if(error.code!=='ENOENT')throw error;}}
 return expected;
}
export async function prepareLocalPurgePath(dataDir:string,row:LocalPurgeTarget):Promise<LocalPurgePath>{
 const expected=await target(dataDir,row);
 try{
  const real=await fs.realpath(expected),stat=await fs.lstat(expected);if(real!==expected||!stat.isFile()||stat.isSymbolicLink())fail(409,'UNSAFE_STORAGE_PATH','本地清理目标不是准确普通文件');
  if(stat.size!==Number(row.size_bytes))fail(409,'INTEGRITY_MISMATCH','本地清理版本大小已变化');
  const digest=createHash('sha256');for await(const bytes of createReadStream(expected))digest.update(bytes);
  if(digest.digest('hex')!==row.sha256)fail(409,'INTEGRITY_MISMATCH','本地清理版本内容已变化');
  return{path:expected,missing:false,identity:{dev:stat.dev,ino:stat.ino,size:stat.size,mtimeMs:stat.mtimeMs}};
 }catch(error:any){if(error.code==='ENOENT')return{path:expected,missing:true};throw error;}
}
/** Repeat path and file identity checks under the current deletion fence; no content is returned. */
export async function verifyLocalPurgePath(dataDir:string,row:LocalPurgeTarget,prepared:LocalPurgePath){
 const expected=await target(dataDir,row);if(expected!==prepared.path)fail(409,'LOCAL_PURGE_TARGET_CHANGED','本地清理目标已变化');
 try{const real=await fs.realpath(expected),stat=await fs.lstat(expected);if(prepared.missing||real!==expected||!stat.isFile()||stat.isSymbolicLink()||!prepared.identity||stat.dev!==prepared.identity.dev||stat.ino!==prepared.identity.ino||stat.size!==prepared.identity.size||stat.mtimeMs!==prepared.identity.mtimeMs)fail(409,'LOCAL_PURGE_TARGET_CHANGED','本地清理字节身份已变化');return true;}catch(error:any){if(error.code==='ENOENT')return false;throw error;}
}
