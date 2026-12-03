import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { Readable } from 'node:stream';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { normalizeTarget, prefixesOverlap, assertScope, isPublicAddress } from '../src/storage/config.js';
import { encryptCredentials,decryptCredentials,publicConnection } from '../src/storage/credentials.js';
import { S3Adapter, OssAdapter,normalizedStorageError } from '../src/storage/adapters.js';
import { materialize,hashLocal } from '../src/storage/local.js';
import { assertJob } from '../src/storage/repository.js';
import type { Row, StorageJob } from '../src/storage/model.js';
const bindingId=randomUUID();
const credentials={access_key_id:'FAKEACCESS',secret_access_key:'not-a-real-cloud-secret',session_token:'fake-token'};
const target=(provider:'s3'|'r2'|'oss'='s3',mode:'source_readonly'|'managed_readwrite'='source_readonly')=>normalizeTarget({provider,bucket:'test-bucket',region:provider==='oss'?'oss-cn-hangzhou':provider==='r2'?'auto':'us-east-1',account_id:provider==='r2'?'a'.repeat(32):undefined,prefix:'docs/',mode});
const sha=(b:Buffer|string)=>createHash('sha256').update(b).digest('hex');
function code(value:string){return (e:any)=>e?.code===value;}
class Command { constructor(readonly input:Row){} }
class ListObjectsV2Command extends Command{} class HeadObjectCommand extends Command{} class GetObjectCommand extends Command{} class PutObjectCommand extends Command{} class DeleteObjectCommand extends Command{}
const sdk={ListObjectsV2Command,HeadObjectCommand,GetObjectCommand,PutObjectCommand,DeleteObjectCommand};
class FakeS3 {
  calls:Command[]=[]; objects=new Map<string,{bytes:Buffer;version?:string;etag:string}>(); closed=false;
  async send(command:Command) {this.calls.push(command);const i=command.input;
    if(command instanceof ListObjectsV2Command)return {Contents:[...this.objects].filter(([key])=>key.startsWith(i.Prefix)).slice(0,i.MaxKeys).map(([Key,o])=>({Key,Size:o.bytes.length,ETag:o.etag}))};
    const found=this.objects.get(i.Key);
    if(command instanceof PutObjectCommand){if(i.IfNoneMatch==='*'&&found)throw {name:'PreconditionFailed',$metadata:{httpStatusCode:412}};let bytes:Buffer;if(Buffer.isBuffer(i.Body))bytes=i.Body;else{const chunks=[];for await(const c of i.Body)chunks.push(c);bytes=Buffer.concat(chunks);}const o={bytes,version:'v1',etag:'"opaque"'};this.objects.set(i.Key,o);return {VersionId:o.version,ETag:o.etag};}
    if(!found)throw {name:'NoSuchKey',$metadata:{httpStatusCode:404}};
    if(i.IfMatch&&i.IfMatch!==found.etag||i.VersionId&&i.VersionId!==found.version)throw {name:'PreconditionFailed',$metadata:{httpStatusCode:412}};
    if(command instanceof DeleteObjectCommand){this.objects.delete(i.Key);return {};}
    const info={ContentLength:found.bytes.length,VersionId:found.version,ETag:found.etag};return command instanceof GetObjectCommand?{...info,Body:Readable.from(found.bytes)}:info;
  }
  destroy(){this.closed=true;}
}
test('official endpoint identity, partitions and R2 jurisdiction are generated',()=>{
  assert.equal(target().endpoint,'https://s3.us-east-1.amazonaws.com');assert.equal(target().namespace_id,'s3:aws:test-bucket');assert.equal(target('oss').namespace_id,'oss:aliyun:test-bucket');
  const r2=normalizeTarget({provider:'r2',bucket:'test-bucket',account_id:'f'.repeat(32),jurisdiction:'eu',prefix:'',mode:'source_readonly'});assert.equal(r2.endpoint,'https://'+'f'.repeat(32)+'.eu.r2.cloudflarestorage.com');
  const cn=normalizeTarget({provider:'s3',bucket:'test-bucket',region:'cn-north-1',prefix:'',mode:'source_readonly'});assert.equal(cn.namespace_id,'s3:aws-cn:test-bucket');
  assert.throws(()=>normalizeTarget({...target(),endpoint:'http://169.254.169.254'}));assert.throws(()=>normalizeTarget({provider:'s3',bucket:'127.0.0.1',region:'us-east-1',prefix:'',mode:'source_readonly'}));assert.throws(()=>normalizeTarget({provider:'r2',bucket:'test-bucket',account_id:'user@127.0.0.1',prefix:'',mode:'source_readonly'}));
});
test('prefix rules preserve exact keys and distinguish a/ from ab/',()=>{
  assert.equal(prefixesOverlap('a/','a/hr/'),true);assert.equal(prefixesOverlap('','a/'),true);assert.equal(prefixesOverlap('a/','ab/'),false);assert.throws(()=>normalizeTarget({provider:'s3',bucket:'test-bucket',region:'us-east-1',prefix:'a',mode:'source_readonly'}));assert.doesNotThrow(()=>assertScope('docs/','docs/../not-normalized'));assert.throws(()=>assertScope('docs/','docs-other/x'),code('STORAGE_SCOPE_VIOLATION'));
});
test('private, metadata, loopback and mapped IPs are rejected',()=>{for(const ip of ['127.0.0.1','10.2.3.4','169.254.169.254','172.16.0.1','192.168.1.1','100.64.0.1','::1','fc00::1','fe80::1','::ffff:127.0.0.1'])assert.equal(isPublicAddress(ip),false,ip);assert.equal(isPublicAddress('8.8.8.8'),true);assert.equal(isPublicAddress('2606:4700:4700::1111'),true);});
test('AES-256-GCM binds tenant, connection and revision; no secret in public DTO',()=>{
  const key=randomBytes(32),tenant=randomUUID(),id=randomUUID(),encrypted=encryptCredentials(key,tenant,id,1,credentials);const row={tenant_id:tenant,id,credential_revision:1,encrypted_credentials:encrypted};assert.deepEqual(decryptCredentials(key,row),credentials);
  for(const change of [{tenant_id:randomUUID()},{id:randomUUID()},{credential_revision:2},{encrypted_credentials:{...encrypted,tag:randomBytes(16).toString('base64')}}])assert.throws(()=>decryptCredentials(key,{...row,...change}),code('BLOCKED_CREDENTIALS'));
  const dto=JSON.stringify(publicConnection(row));for(const secret of [credentials.access_key_id,credentials.secret_access_key,credentials.session_token,encrypted.ciphertext])assert.ok(!dto.includes(secret));
});
test('S3 and R2 metadata discovery never Get or Put',async()=>{for(const provider of ['s3','r2'] as const){const fake=new FakeS3();fake.objects.set('docs/a.txt',{bytes:Buffer.from('data'),etag:'"a"'});const adapter=new S3Adapter(target(provider),fake,sdk);const page=await adapter.listPage('docs/',undefined,500);assert.equal(page.objects[0]?.size_bytes,4);assert.equal(fake.calls.length,1);assert.ok(fake.calls[0] instanceof ListObjectsV2Command);assert.equal(fake.calls[0]?.input.MaxKeys,500);await assert.rejects(adapter.listPage('outside/',undefined,1),code('STORAGE_SCOPE_VIOLATION'));}});
test('conditional exact read, immutable create and exact-version-only deletion',async()=>{
  const fake=new FakeS3(),adapter=new S3Adapter(target('s3','managed_readwrite'),fake,sdk);const body=Buffer.from('immutable'),owned={key:'docs/_ekg/'+bindingId+'/objects/one',binding_id:bindingId,sha256:sha(body)};const info=await adapter.putNew(owned,body,body.length);assert.equal(fake.calls[0]?.input.IfNoneMatch,'*');await assert.rejects(adapter.putNew(owned,body,body.length),code('SOURCE_CHANGED'));
  await assert.rejects(adapter.openReadExact({key:owned.key}),code('EXACT_IDENTITY_REQUIRED'));const read=await adapter.openReadExact({key:owned.key,version_id:info.version_id,etag:info.etag,size_bytes:body.length});const chunks=[];for await(const c of read.stream)chunks.push(c);assert.equal(Buffer.concat(chunks).toString(),'immutable');const before=fake.calls.length;await assert.rejects(adapter.deleteOwned({...owned,etag:info.etag}),code('SAFE_DELETE_UNSUPPORTED'));assert.equal(fake.calls.length,before);await adapter.deleteOwned({...owned,version_id:info.version_id});assert.equal(fake.calls.at(-1)?.input.VersionId,'v1');await assert.rejects(adapter.putNew({...owned,key:'docs/external-source'},body,body.length),code('STORAGE_SCOPE_VIOLATION'));
});
test('R2 does not pretend versioning or safe unversioned Delete',async()=>{const fake=new FakeS3(),adapter=new S3Adapter(target('r2','managed_readwrite'),fake,sdk);await assert.rejects(adapter.openReadExact({key:'docs/a',version_id:'v1'}),code('VERSION_UNSUPPORTED'));await assert.rejects(adapter.deleteOwned({key:'docs/_ekg/'+bindingId+'/objects/a',binding_id:bindingId,sha256:'a',version_id:'v1'}),code('SAFE_DELETE_UNSUPPORTED'));assert.equal(fake.calls.length,0);});
test('OSS uses native method API, forbid-overwrite and exact version',async()=>{
  const calls:Row[]=[];const adapter=new OssAdapter(target('oss','managed_readwrite'),{async listV2(...args:any[]){calls.push({method:'listV2',args});return {objects:[{name:'docs/a',size:4,etag:'etag'}]};},async put(...args:any[]){calls.push({method:'put',args});return {res:{headers:{etag:'etag','x-oss-version-id':'version'}}};},async delete(...args:any[]){calls.push({method:'delete',args});return {};}});await adapter.listPage('docs/',undefined,500);const owned={key:'docs/_ekg/'+bindingId+'/probes/a',binding_id:bindingId,sha256:'sha'};await adapter.putNew(owned,Buffer.from('test'),4);assert.equal(calls[1]?.args[2].headers['x-oss-forbid-overwrite'],'true');await assert.rejects(adapter.deleteOwned(owned),code('SAFE_DELETE_UNSUPPORTED'));await adapter.deleteOwned({...owned,version_id:'version'});assert.equal(calls[2]?.args[1].versionId,'version');assert.equal(calls[0]?.method,'listV2');
});
test('provider errors do not expose secrets; 403 is not missing',()=>{assert.equal(normalizedStorageError({name:'AccessDenied',status:403,message:credentials.secret_access_key}).code,'INSUFFICIENT_STORAGE_SCOPE');assert.ok(!normalizedStorageError(new Error(credentials.secret_access_key)).message.includes(credentials.secret_access_key));assert.equal(normalizedStorageError({name:'NoSuchKey',status:404}).code,'SOURCE_MISSING');});
test('snapshot hash verified before output, bounded, immutable and path confined',async()=>{
  const root=await mkdtemp(join(tmpdir(),'ekg-storage-test-'));try{const tenant=randomUUID(),id=randomUUID(),bytes=Buffer.from('test bytes');const copy=await materialize(root,tenant,id,Readable.from(bytes),100,{sha256:sha(bytes),size_bytes:bytes.length});assert.equal((await hashLocal(root,copy.path)).sha256,sha(bytes));await assert.rejects(materialize(root,tenant,randomUUID(),Readable.from('bad'),100,{sha256:sha(bytes)}),code('INTEGRITY_MISMATCH'));await assert.rejects(materialize(root,tenant,randomUUID(),Readable.from(bytes),2),code('STORAGE_BUDGET_EXCEEDED'));await assert.rejects(materialize(root,tenant,id,Readable.from('changed'),100),code('INTEGRITY_MISMATCH'));await assert.rejects(hashLocal(root,join(root,'..','outside')));}finally{await rm(root,{recursive:true,force:true});}
});
test('lease fencing locks current running token and live deadline',async()=>{let sql='',params:any;const db={async query(q:string,p:any){sql=q;params=p;return {rows:[]};}};await assert.rejects(assertJob(db as any,{id:randomUUID(),tenant_id:randomUUID(),lease_token:'9'} as StorageJob),code('LEASE_LOST'));assert.ok(sql.includes('lease_token=$3'));assert.ok(sql.includes('leased_until>clock_timestamp()'));assert.ok(sql.includes('FOR UPDATE'));assert.equal(params[2],'9');});
test('managed sub-prefixes remain inside their exact binding owned region',async()=>{const fake=new FakeS3(),adapter=new S3Adapter(target('s3','managed_readwrite'),fake,sdk),body=Buffer.from('nested');const object={key:'docs/hr/_ekg/'+bindingId+'/objects/a',binding_id:bindingId,binding_prefix:'docs/hr/',sha256:sha(body)};await adapter.putNew(object,body,body.length);assert.equal(fake.calls[0]?.input.Key,object.key);await assert.rejects(adapter.putNew({...object,binding_prefix:'outside/'},body,body.length),code('STORAGE_SCOPE_VIOLATION'));});
