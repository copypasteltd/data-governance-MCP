import { z } from 'zod';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { lookup } from 'node:dns';
import { Agent } from 'node:https';
import { fail } from '../types.js';
import type { Target, Credentials } from './model.js';
import {resolveEndpointProfile,addressAllowed,type StorageEndpointProfile} from './endpoint-policy.js';

export const prefixSchema = z.string().max(1024).refine(v => v === '' || (v.endsWith('/') && !/[\u0000-\u001f\u007f]/.test(v)), 'Prefix must be empty or end in /');
export const credentialsSchema = z.object({access_key_id:z.string().min(3).max(256),secret_access_key:z.string().min(8).max(512),session_token:z.string().max(4096).optional(),expires_at:z.string().datetime().optional()}).strict();
export const targetSchema = z.object({provider:z.enum(['s3','r2','oss']),bucket:z.string().min(3).max(63),region:z.string().max(80).optional(),account_id:z.string().max(128).optional(),jurisdiction:z.enum(['default','eu','fedramp']).default('default'),prefix:prefixSchema.default(''),mode:z.enum(['source_readonly','managed_readwrite']),endpoint_profile_id:z.string().regex(/^[a-z0-9][a-z0-9-]{2,63}$/).optional()}).strict();
export function normalizeTarget(input: unknown,profiles:StorageEndpointProfile[]=[]): Target & {endpoint:string;namespace_id:string} {
  const t = targetSchema.parse(input);
  // No CNAME, arbitrary endpoint, ARN/access-point, directory bucket or dotted/IP bucket.
  if(!/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(t.bucket) || t.bucket.includes('--x-s3')) fail(400,'INVALID_STORAGE_TARGET','Only general-purpose DNS-safe bucket names are supported');
  let endpoint: string, namespace_id: string;
  if(t.provider==='s3') {
    if(!t.region || !/^(?:us|eu|ap|sa|ca|me|af|il|mx|cn)-(?:[a-z]+-)?[a-z]+-\d$/.test(t.region)) fail(400,'INVALID_STORAGE_REGION','An official AWS region is required');
    if(t.account_id || t.jurisdiction!=='default') fail(400,'INVALID_STORAGE_TARGET','Account or jurisdiction is not accepted for S3');
    const partition = t.region.startsWith('cn-') ? 'aws-cn' : t.region.startsWith('us-gov-') ? 'aws-us-gov' : 'aws';
    endpoint = 'https://s3.'+t.region+(partition==='aws-cn'?'.amazonaws.com.cn':'.amazonaws.com');
    namespace_id = 's3:'+partition+':'+t.bucket;
  } else if(t.provider==='r2') {
    if(!t.account_id || !/^[a-f0-9]{32}$/.test(t.account_id) || (t.region && t.region!=='auto')) fail(400,'INVALID_STORAGE_TARGET','An exact R2 account ID and auto region are required');
    endpoint='https://'+t.account_id+(t.jurisdiction==='default'?'':'.'+t.jurisdiction)+'.r2.cloudflarestorage.com';
    namespace_id='r2:'+t.account_id+':'+t.jurisdiction+':'+t.bucket;
    t.region='auto';
  } else {
    if(!t.region || !/^oss-(?:cn|ap|eu|us|me)-[a-z]+(?:-[a-z]+)?-?\d?$/.test(t.region) || t.account_id || t.jurisdiction!=='default') fail(400,'INVALID_STORAGE_TARGET','An official OSS region is required');
    endpoint='https://'+t.region+'.aliyuncs.com';
    namespace_id='oss:aliyun:'+t.bucket;
  }
  if(t.endpoint_profile_id){const selected=resolveEndpointProfile(t.endpoint_profile_id,profiles,t);endpoint=selected.endpoint;namespace_id=selected.namespace_id;}
  return {...t,endpoint,namespace_id};
}
export function targetFromRow(row: Record<string,any>,profiles:StorageEndpointProfile[] = []) { return normalizeTarget({provider:row.provider,bucket:row.bucket,region:row.region??undefined,account_id:row.account_id??undefined,jurisdiction:row.jurisdiction??'default',prefix:row.prefix,mode:row.mode,endpoint_profile_id:row.endpoint_profile_id??undefined},profiles); }
export function prefixesOverlap(a: string, b: string) { return a.startsWith(b) || b.startsWith(a); }
export function assertScope(prefix:string,key:string) { if(!key || Buffer.byteLength(key)>1024 || key.includes('\0') || !key.startsWith(prefix)) fail(400,'STORAGE_SCOPE_VIOLATION','Object is outside the reserved scope'); }
export function ownedPrefix(prefix:string,bindingId:string) { if(!z.string().uuid().safeParse(bindingId).success) fail(400,'INVALID_BINDING','Invalid binding'); return prefix+'_ekg/'+bindingId+'/'; }
export function assertOwned(prefix:string,bindingId:string,key:string) { assertScope(ownedPrefix(prefix,bindingId),key); if(!/^(?:objects|snapshots|staging|probes)\//.test(key.slice(ownedPrefix(prefix,bindingId).length))) fail(400,'NOT_OWNED','Only manifest-owned immutable objects may be mutated'); }
export function assertCredentials(credentials: Credentials) { credentialsSchema.parse(credentials); if(credentials.expires_at && Date.parse(credentials.expires_at)<=Date.now()+30000) fail(409,'BLOCKED_CREDENTIALS','Storage credentials have expired'); }
export function fingerprint(value: string) {return createHash('sha256').update(value).digest('hex').slice(0,12);}
export function isPublicAddress(address:string):boolean {
  if(isIP(address)===4) { const p=address.split('.').map(Number); return !(p[0]===0||p[0]===10||p[0]===127||p[0]!>=224||(p[0]===169&&p[1]===254)||(p[0]===172&&p[1]!>=16&&p[1]!<=31)||(p[0]===192&&(p[1]===168||p[1]===0))||(p[0]===100&&p[1]!>=64&&p[1]!<=127)||(p[0]===198&&(p[1]===18||p[1]===19))); }
  const a=address.toLowerCase(); if(a.startsWith('::ffff:')) return isPublicAddress(a.slice(7));
  return isIP(a)===6 && /^[23][0-9a-f]{0,3}:/.test(a) && !/^2001:(?:0:|db8:)/.test(a) && !a.startsWith('2002:') && !a.startsWith('3fff:');
}
export function safeHttpsAgent(profile?:StorageEndpointProfile) {
  return new Agent({keepAlive:true,maxSockets:2,maxTotalSockets:2,timeout:30000,lookup:(hostname,options,callback)=>{
    lookup(hostname,{all:true,verbatim:true},(error,addresses)=>{
      if(error) return callback(error,'',0);
      if(profile&&hostname!==new URL(profile.endpoint).hostname)return callback(new Error('STORAGE_ADDRESS_REJECTED'),'',0);
      if(!addresses.length || addresses.some(a=>profile?!addressAllowed(a.address,profile):!isPublicAddress(a.address))) return callback(new Error('STORAGE_ADDRESS_REJECTED'),'',0);
      const family=typeof options==='number'?options:options.family;
      const selected=addresses.find(a=>!family || a.family===family)??addresses[0]!;
      if(typeof options==='object' && options.all) return (callback as any)(null,addresses);
      callback(null,selected.address,selected.family);
    });
  }});
}
