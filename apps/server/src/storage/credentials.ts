import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { fail } from '../types.js';
import { assertCredentials, credentialsSchema, fingerprint } from './config.js';
import type { Credentials, Row } from './model.js';
export interface EncryptedCredentials { algorithm:'aes-256-gcm'; key_id:string; nonce:string; tag:string; ciphertext:string; fingerprint:string }
function aad(tenant:string, connection:string, revision:number) { return Buffer.from(JSON.stringify(['ekg-storage-v1',tenant,connection,revision]),'utf8'); }
function keyCheck(key:Buffer) { if(!Buffer.isBuffer(key)||key.length!==32) fail(503,'STORAGE_KEY_UNAVAILABLE','Storage encryption key is unavailable'); }
export function encryptCredentials(key:Buffer,tenant:string,connection:string,revision:number,credentials:Credentials):EncryptedCredentials {
  keyCheck(key); assertCredentials(credentials);
  const nonce=randomBytes(12), cipher=createCipheriv('aes-256-gcm',key,nonce); cipher.setAAD(aad(tenant,connection,revision));
  const plaintext=Buffer.from(JSON.stringify(credentials));
  try { const ciphertext=Buffer.concat([cipher.update(plaintext),cipher.final()]); return {algorithm:'aes-256-gcm',key_id:'storage-v1',nonce:nonce.toString('base64'),tag:cipher.getAuthTag().toString('base64'),ciphertext:ciphertext.toString('base64'),fingerprint:fingerprint(credentials.access_key_id)}; } finally {plaintext.fill(0);}
}
export function decryptCredentials(key:Buffer,row:Row):Credentials {
  keyCheck(key);
  try { const value=row.encrypted_credentials as EncryptedCredentials; if(value.algorithm!=='aes-256-gcm'||value.key_id!=='storage-v1') throw new Error('format');
    const nonce=Buffer.from(value.nonce,'base64'),tag=Buffer.from(value.tag,'base64'); if(nonce.length!==12||tag.length!==16) throw new Error('format');
    const cipher=createDecipheriv('aes-256-gcm',key,nonce); cipher.setAAD(aad(row.tenant_id,row.id,row.credential_revision)); cipher.setAuthTag(tag);
    const plaintext=Buffer.concat([cipher.update(Buffer.from(value.ciphertext,'base64')),cipher.final()]);
    try {const credentials=credentialsSchema.parse(JSON.parse(plaintext.toString())); assertCredentials(credentials); return credentials;} finally {plaintext.fill(0);}
  } catch { return fail(409,'BLOCKED_CREDENTIALS','Storage credentials are invalid, unavailable or expired'); }
}
export function publicCapabilities(value:Row={}) {return {list:!!value.list,head:!!value.head,get_exact_version:!!value.get_exact_version,conditional_get:!!value.conditional_get,create_only:!!value.create_only,multipart:!!value.multipart,delete_owned:!!value.delete_owned,version_support:value.version_support??'unverified',tested_at:value.tested_at??null,probe:value.probe?{id:value.probe.id,state:value.probe.state}:null};}
export function publicConnection(row:Row) {
  return {id:row.id,name:row.name,endpoint_profile_id:row.endpoint_profile_id??null,provider:row.provider,bucket:row.bucket,region:row.region,account_id:row.account_id,jurisdiction:row.jurisdiction,prefix:row.prefix,mode:row.mode,state:row.state,config_revision:row.config_revision,credential_revision:row.credential_revision,credentials_set:!!row.encrypted_credentials?.ciphertext,credential_fingerprint:row.encrypted_credentials?.fingerprint??null,capabilities:publicCapabilities(row.capabilities??{}),created_at:row.created_at,updated_at:row.updated_at};
}
