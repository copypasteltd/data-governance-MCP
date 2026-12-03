import { Readable } from 'node:stream';
import { fail, ApiError } from '../types.js';
import {parseRestoreHeader} from './restore.js';
import { assertScope, assertOwned, assertCredentials, safeHttpsAgent, targetFromRow } from './config.js';
import type { Credentials, Row, Target, StorageAdapter, ExactObject, OwnedObject, ObjectInfo, ListPage, ReadResult } from './model.js';

export function normalizedStorageError(error:unknown):ApiError {
  if(error instanceof ApiError) return error;
  const e=error as any, code=String(e?.name??e?.code??''), status=Number(e?.$metadata?.httpStatusCode??e?.status??e?.statusCode);
  if(status===401||/InvalidAccessKey|SignatureDoesNotMatch|ExpiredToken|InvalidToken/.test(code)) return new ApiError(409,'BLOCKED_CREDENTIALS','Storage credentials were rejected');
  if(status===403||/AccessDenied|Forbidden/.test(code)) return new ApiError(409,'INSUFFICIENT_STORAGE_SCOPE','Storage permission is insufficient');
  if(status===412||/PreconditionFailed|FileAlreadyExists|ObjectAlreadyExists/.test(code)) return new ApiError(409,'SOURCE_CHANGED','Storage object identity changed');
  if(status===404&&/NoSuchKey|NoSuchVersion|NotFound/.test(code)) return new ApiError(409,'SOURCE_MISSING','The exact storage object is unavailable');
  if(status>=300&&status<400) return new ApiError(409,'STORAGE_REDIRECT_REJECTED','Storage target requires a configuration correction');
  if(status===429||status>=500||/Timeout|Abort|ECONN|ENOTFOUND|SlowDown/.test(code)) return new ApiError(503,'STORAGE_UNREACHABLE','Storage operation did not complete',true);
  return new ApiError(502,'STORAGE_OPERATION_FAILED','Storage operation failed');
}
function validateMultipartParts(parts:import('./model.js').MultipartPart[],size:number){if(!parts.length||parts.length>1000||parts.some((p,i)=>p.number!==i+1||!p.etag||!Number.isSafeInteger(p.size_bytes)||p.size_bytes<0||i<parts.length-1&&p.size_bytes<5*1024*1024)||parts.reduce((n,p)=>n+p.size_bytes,0)!==size)fail(409,'INVALID_MULTIPART_MANIFEST','Provider parts do not match the owned bytes');}
function streamOf(body:any):Readable {
  if(body instanceof Readable) return body;
  if(body?.getReader) return Readable.fromWeb(body);
  if(body?.[Symbol.asyncIterator]) return Readable.from(body);
  fail(502,'STORAGE_INVALID_RESPONSE','Storage returned an invalid response');
}
function sizeOf(value:unknown):number { const n=Number(value); if(!Number.isSafeInteger(n)||n<0) fail(502,'STORAGE_INVALID_RESPONSE','Storage returned an invalid size'); return n; }
function exactGuard(target:Target,o:ExactObject) { assertScope(target.prefix,o.key); if(!o.version_id&&!o.etag) fail(409,'EXACT_IDENTITY_REQUIRED','An exact version or conditional identity is required'); if(target.provider==='r2'&&o.version_id) fail(409,'VERSION_UNSUPPORTED','R2 exact version reads are not supported'); }
function sameIdentity(o:ExactObject,info:ObjectInfo) { if(o.version_id&&o.version_id!==info.version_id || o.etag&&o.etag!==info.etag || o.size_bytes!==undefined&&o.size_bytes!==info.size_bytes) fail(409,'SOURCE_CHANGED','Storage object identity changed'); }
export class S3Adapter implements StorageAdapter {
  constructor(readonly target:Target,private client:any,private sdk:any) {}
  private async call(name:string,input:Row):Promise<any> { try {return await this.client.send(new this.sdk[name]({...input,Bucket:this.target.bucket}),{abortSignal:AbortSignal.timeout(30000)});} catch(e) {throw normalizedStorageError(e);} }
  private info(key:string,r:any):ObjectInfo {return {key,size_bytes:sizeOf(r.ContentLength??r.Size??0),etag:r.ETag,version_id:this.target.provider!=='r2'&&r.VersionId&&r.VersionId!=='null'?r.VersionId:undefined,last_modified:r.LastModified?.toISOString?.(),storage_class:r.StorageClass,metadata:r.Metadata};}
  async listPage(prefix:string,cursor?:string,limit=500):Promise<ListPage> {
    if(!prefix.startsWith(this.target.prefix)||limit<1||limit>500) fail(400,'STORAGE_SCOPE_VIOLATION','Invalid list range');
    const r=await this.call('ListObjectsV2Command',{Prefix:prefix,ContinuationToken:cursor,MaxKeys:limit});
    const objects=(r.Contents??[]).map((v:any)=>{assertScope(prefix,v.Key); const info=this.info(v.Key,v); info.kind=v.Key.endsWith('/')?'directory':'object'; return info;});
    if(objects.length>limit||r.IsTruncated&&!r.NextContinuationToken) fail(502,'STORAGE_INVALID_RESPONSE','Invalid storage pagination');
    return {objects,next_cursor:r.IsTruncated?r.NextContinuationToken:undefined};
  }
  async head(o:ExactObject) {assertScope(this.target.prefix,o.key); const r=await this.call('HeadObjectCommand',{Key:o.key,VersionId:o.version_id,IfMatch:o.etag}); const info=this.info(o.key,r); sameIdentity(o,info); return info;}
  async openReadExact(o:ExactObject):Promise<ReadResult> {exactGuard(this.target,o); const r=await this.call('GetObjectCommand',{Key:o.key,VersionId:o.version_id,IfMatch:o.etag}); const info=this.info(o.key,r),stream=streamOf(r.Body); try{sameIdentity(o,info);}catch(e){stream.destroy();throw e;} return {...info,stream};}
  async putNew(o:OwnedObject,body:Readable|Buffer,size:number) {
    if(this.target.mode!=='managed_readwrite') fail(409,'READONLY_STORAGE','This source is read-only'); if(o.binding_prefix!==undefined&&!o.binding_prefix.startsWith(this.target.prefix))fail(400,'STORAGE_SCOPE_VIOLATION','Invalid binding prefix');assertOwned(o.binding_prefix??this.target.prefix,o.binding_id,o.key);
    const r=await this.call('PutObjectCommand',{Key:o.key,Body:body,ContentLength:size,IfNoneMatch:'*',Metadata:{'ekg-sha256':o.sha256,'ekg-binding':o.binding_id}});
    return {...this.info(o.key,{...r,ContentLength:size}),size_bytes:size};
  }
  async deleteOwned(o:OwnedObject) {if(o.binding_prefix!==undefined&&!o.binding_prefix.startsWith(this.target.prefix))fail(400,'STORAGE_SCOPE_VIOLATION','Invalid binding prefix');assertOwned(o.binding_prefix??this.target.prefix,o.binding_id,o.key); if(!o.version_id||this.target.provider==='r2') fail(409,'SAFE_DELETE_UNSUPPORTED','Automatic purge requires an exact provider version'); await this.call('DeleteObjectCommand',{Key:o.key,VersionId:o.version_id});}
  get multipartCreateOnly(){return this.target.provider==='s3'&&!this.target.endpoint_profile_id;}
  private multipartGuard(o:OwnedObject,uploadId?:string){if(!this.multipartCreateOnly)fail(409,'MULTIPART_UNSUPPORTED','This provider cannot guarantee create-only multipart completion');if(this.target.mode!=='managed_readwrite')fail(409,'READONLY_STORAGE','Read-only storage cannot upload');if(o.binding_prefix!==undefined&&!o.binding_prefix.startsWith(this.target.prefix))fail(400,'STORAGE_SCOPE_VIOLATION','Invalid binding prefix');assertOwned(o.binding_prefix??this.target.prefix,o.binding_id,o.key);if(uploadId!==undefined&&(!uploadId||uploadId.length>2048))fail(409,'INVALID_UPLOAD_ID','An exact owned upload ID is required');}
  async beginMultipart(o:OwnedObject){this.multipartGuard(o);const r=await this.call('CreateMultipartUploadCommand',{Key:o.key,Metadata:{'ekg-sha256':o.sha256,'ekg-binding':o.binding_id}});if(!r.UploadId)fail(502,'STORAGE_INVALID_RESPONSE','Provider did not return an upload ID');return r.UploadId as string;}
  async uploadMultipartPart(o:OwnedObject,uploadId:string,number:number,body:Buffer){this.multipartGuard(o,uploadId);const r=await this.call('UploadPartCommand',{Key:o.key,UploadId:uploadId,PartNumber:number,Body:body,ContentLength:body.length});if(!r.ETag)fail(502,'STORAGE_INVALID_RESPONSE','Part identity is unavailable');return {number,etag:r.ETag as string,size_bytes:body.length};}
  async completeMultipart(o:OwnedObject,uploadId:string,parts:import('./model.js').MultipartPart[],size:number){this.multipartGuard(o,uploadId);validateMultipartParts(parts,size);const r=await this.call('CompleteMultipartUploadCommand',{Key:o.key,UploadId:uploadId,IfNoneMatch:'*',MultipartUpload:{Parts:parts.map(p=>({PartNumber:p.number,ETag:p.etag}))}});return {...this.info(o.key,{...r,ContentLength:size}),size_bytes:size};}
  async abortMultipart(o:OwnedObject,uploadId:string){this.multipartGuard(o,uploadId);await this.call('AbortMultipartUploadCommand',{Key:o.key,UploadId:uploadId});}
  async listMultipartParts(o:OwnedObject,uploadId:string){this.multipartGuard(o,uploadId);const r=await this.call('ListPartsCommand',{Key:o.key,UploadId:uploadId,MaxParts:1000});if(r.IsTruncated)fail(409,'MULTIPART_PART_LIMIT','Part list exceeds the bounded manifest');return (r.Parts??[]).map((p:any)=>({number:p.PartNumber,etag:p.ETag,size_bytes:sizeOf(p.Size)}));}
  async requestRestore(o:ExactObject,days:number,tier:'Standard'|'Bulk',_storageClass:string){if(this.target.provider==='r2'||this.target.endpoint_profile_id)fail(409,'RESTORE_UNSUPPORTED','This provider cannot restore archived versions');if(!o.version_id)fail(409,'EXACT_VERSION_REQUIRED','An exact provider version is required');exactGuard(this.target,o);await this.call('RestoreObjectCommand',{Key:o.key,VersionId:o.version_id,RestoreRequest:{Days:days,GlacierJobParameters:{Tier:tier}}});}
  async restoreStatus(o:ExactObject){if(this.target.provider==='r2'||this.target.endpoint_profile_id)fail(409,'RESTORE_UNSUPPORTED','This provider cannot restore archived versions');if(!o.version_id)fail(409,'EXACT_VERSION_REQUIRED','An exact provider version is required');exactGuard(this.target,o);const r=await this.call('HeadObjectCommand',{Key:o.key,VersionId:o.version_id,IfMatch:o.etag});if(r.VersionId!==o.version_id)fail(409,'SOURCE_CHANGED','Restoration returned another version');return parseRestoreHeader(r.Restore);}
  close(){this.client.destroy();}
}
export class OssAdapter implements StorageAdapter {
  constructor(readonly target:Target,private client:any,private agent?:{destroy():void}) {}
  private async call(name:string,...args:any[]):Promise<any> {try{return await this.client[name](...args);}catch(e){throw normalizedStorageError(e);}}
  private info(key:string,r:any):ObjectInfo {const h=r.res?.headers??r.headers??{}; return {key,size_bytes:sizeOf(h['content-length']??r.size??0),etag:h.etag??r.etag,version_id:h['x-oss-version-id']&&h['x-oss-version-id']!=='null'?h['x-oss-version-id']:r.versionId,last_modified:h['last-modified']??r.lastModified,storage_class:h['x-oss-storage-class']??r.storageClass,kind:(h['x-oss-object-type']==='Symlink'||r.type==='Symlink')?'symlink':key.endsWith('/')?'directory':'object',metadata:{'ekg-sha256':h['x-oss-meta-ekg-sha256'],'ekg-binding':h['x-oss-meta-ekg-binding']}};}
  async listPage(prefix:string,cursor?:string,limit=500):Promise<ListPage> {if(!prefix.startsWith(this.target.prefix)||limit<1||limit>500) fail(400,'STORAGE_SCOPE_VIOLATION','Invalid list range'); const r=await this.call('listV2',{prefix,'continuation-token':cursor,'max-keys':limit},{timeout:30000}); const objects=(r.objects??[]).map((o:any)=>{assertScope(prefix,o.name);return this.info(o.name,o);}); if(objects.length>limit||r.isTruncated&&!r.nextContinuationToken) fail(502,'STORAGE_INVALID_RESPONSE','Invalid storage pagination'); return {objects,next_cursor:r.isTruncated?r.nextContinuationToken:undefined};}
  async head(o:ExactObject) {assertScope(this.target.prefix,o.key); const r=await this.call('head',o.key,{versionId:o.version_id,subres:o.version_id?{versionId:o.version_id}:{},headers:o.etag?{'If-Match':o.etag}:{},timeout:30000});const info=this.info(o.key,r);if(info.kind==='symlink') fail(409,'SPECIAL_OBJECT_UNSUPPORTED','OSS symlink objects are not imported');sameIdentity(o,info);return info;}
  async openReadExact(o:ExactObject):Promise<ReadResult> {exactGuard(this.target,o);await this.head(o);const r=await this.call('getStream',o.key,{versionId:o.version_id,subres:o.version_id?{versionId:o.version_id}:{},headers:o.etag?{'If-Match':o.etag}:{},timeout:30000});const info=this.info(o.key,r),stream=streamOf(r.stream);try{sameIdentity(o,info);}catch(e){stream.destroy();throw e;}return {...info,stream};}
  async putNew(o:OwnedObject,body:Readable|Buffer,size:number) {if(this.target.mode!=='managed_readwrite') fail(409,'READONLY_STORAGE','This source is read-only');if(o.binding_prefix!==undefined&&!o.binding_prefix.startsWith(this.target.prefix))fail(400,'STORAGE_SCOPE_VIOLATION','Invalid binding prefix');assertOwned(o.binding_prefix??this.target.prefix,o.binding_id,o.key);const r=await this.call('put',o.key,body,{timeout:30000,contentLength:size,headers:{'x-oss-forbid-overwrite':'true','x-oss-meta-ekg-sha256':o.sha256,'x-oss-meta-ekg-binding':o.binding_id}});return {...this.info(o.key,r),size_bytes:size};}
  async deleteOwned(o:OwnedObject) {if(o.binding_prefix!==undefined&&!o.binding_prefix.startsWith(this.target.prefix))fail(400,'STORAGE_SCOPE_VIOLATION','Invalid binding prefix');assertOwned(o.binding_prefix??this.target.prefix,o.binding_id,o.key);if(!o.version_id) fail(409,'SAFE_DELETE_UNSUPPORTED','Automatic purge requires an exact provider version');await this.call('delete',o.key,{versionId:o.version_id,timeout:30000});}
  get multipartCreateOnly(){return !this.target.endpoint_profile_id;}
  private multipartGuard(o:OwnedObject,uploadId?:string){if(!this.multipartCreateOnly)fail(409,'MULTIPART_UNSUPPORTED','Custom endpoint multipart is not verified');if(this.target.mode!=='managed_readwrite')fail(409,'READONLY_STORAGE','Read-only storage cannot upload');if(o.binding_prefix!==undefined&&!o.binding_prefix.startsWith(this.target.prefix))fail(400,'STORAGE_SCOPE_VIOLATION','Invalid binding prefix');assertOwned(o.binding_prefix??this.target.prefix,o.binding_id,o.key);if(uploadId!==undefined&&(!uploadId||uploadId.length>2048))fail(409,'INVALID_UPLOAD_ID','An exact owned upload ID is required');}
  async beginMultipart(o:OwnedObject){this.multipartGuard(o);const r=await this.call('initMultipartUpload',o.key,{headers:{'x-oss-meta-ekg-sha256':o.sha256,'x-oss-meta-ekg-binding':o.binding_id},timeout:30000});if(!r.uploadId)fail(502,'STORAGE_INVALID_RESPONSE','Provider did not return an upload ID');return r.uploadId as string;}
  async uploadMultipartPart(o:OwnedObject,uploadId:string,number:number,body:Buffer){this.multipartGuard(o,uploadId);const r=await this.call('_uploadPart',o.key,uploadId,number,{stream:Readable.from(body),size:body.length},{timeout:30000});if(!r.etag)fail(502,'STORAGE_INVALID_RESPONSE','Part identity unavailable');return {number,etag:r.etag as string,size_bytes:body.length};}
  async completeMultipart(o:OwnedObject,uploadId:string,parts:import('./model.js').MultipartPart[],size:number){this.multipartGuard(o,uploadId);validateMultipartParts(parts,size);const r=await this.call('completeMultipartUpload',o.key,uploadId,parts.map(p=>({number:p.number,etag:p.etag})),{headers:{'x-oss-forbid-overwrite':'true'},timeout:30000});return {...this.info(o.key,r),size_bytes:size};}
  async abortMultipart(o:OwnedObject,uploadId:string){this.multipartGuard(o,uploadId);await this.call('abortMultipartUpload',o.key,uploadId,{timeout:30000});}
  async listMultipartParts(o:OwnedObject,uploadId:string){this.multipartGuard(o,uploadId);const r=await this.call('listParts',o.key,uploadId,{'max-parts':1000},{timeout:30000});if(r.isTruncated)fail(409,'MULTIPART_PART_LIMIT','Part list exceeds the bounded manifest');return (r.parts??[]).map((p:any)=>({number:Number(p.PartNumber??p.number),etag:p.ETag??p.etag,size_bytes:sizeOf(p.Size??p.size)}));}
  async requestRestore(o:ExactObject,days:number,tier:'Standard'|'Bulk',storageClass:string){if(!o.version_id)fail(409,'EXACT_VERSION_REQUIRED','An exact provider version is required');exactGuard(this.target,o);await this.call('restore',o.key,{versionId:o.version_id,Days:days,type:storageClass,JobParameters:tier,timeout:30000});}
  async restoreStatus(o:ExactObject){if(!o.version_id)fail(409,'EXACT_VERSION_REQUIRED','An exact provider version is required');exactGuard(this.target,o);const r=await this.call('head',o.key,{versionId:o.version_id,subres:{versionId:o.version_id},headers:o.etag?{'If-Match':o.etag}:{},timeout:30000});const h=r.res?.headers??{};if(h['x-oss-version-id']!==o.version_id)fail(409,'SOURCE_CHANGED','Restoration returned another version');return parseRestoreHeader(h['x-oss-restore']);}
  close(){this.agent?.destroy();}
}
export async function createAdapter(connection:Row,credentials:Credentials,profiles:import("./endpoint-policy.js").StorageEndpointProfile[]=[]):Promise<StorageAdapter> {
  assertCredentials(credentials); const target=targetFromRow(connection,profiles);
  if(connection.endpoint&&connection.endpoint!==target.endpoint || connection.namespace_id&&connection.namespace_id!==target.namespace_id) fail(409,'INVALID_STORAGE_TARGET','Stored storage identity does not match the official endpoint');
  const agent=safeHttpsAgent(profiles.find(p=>p.id===target.endpoint_profile_id));
  if(target.provider==='oss') {
    // ali-oss/urllib DEBUG tracing contains signed request headers. Fail closed instead of leaking credentials.
    if(process.env.DEBUG?.trim()) {agent.destroy();fail(503,'STORAGE_DEBUG_FORBIDDEN','Disable SDK DEBUG tracing before using cloud credentials');}
    const sdk=await import('ali-oss'); const Client=sdk.default as any;
    const client=new Client({region:target.region,bucket:target.bucket,endpoint:target.endpoint,accessKeyId:credentials.access_key_id,accessKeySecret:credentials.secret_access_key,stsToken:credentials.session_token,authorizationV4:true,secure:true,timeout:30000,maxRetries:0,agent,httpsAgent:agent,followRedirect:false,enableProxy:false});
    // The native SDK strips leading slashes by default. Object identities are not local paths.
    client._objectName=(name:string)=>name;
    return new OssAdapter(target,client,agent);
  }
  const [sdk,smithy]=await Promise.all([import('@aws-sdk/client-s3'),import('@smithy/node-http-handler')]);
  const client=new sdk.S3Client({region:target.region,endpoint:target.endpoint,forcePathStyle:true,followRegionRedirects:false,maxAttempts:1,requestHandler:new smithy.NodeHttpHandler({httpsAgent:agent,connectionTimeout:5000,requestTimeout:30000}),credentials:{accessKeyId:credentials.access_key_id,secretAccessKey:credentials.secret_access_key,sessionToken:credentials.session_token},logger:{debug(){},info(){},warn(){},error(){}}});
  return new S3Adapter(target,client,sdk);
}
