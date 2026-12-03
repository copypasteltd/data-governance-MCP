import path from 'node:path';
import fs from 'node:fs/promises';
import {randomBytes,createHash}from'node:crypto';
import type{Config}from'./types.js';
import{loadEnhancementConfiguration,parseEnhancementConfiguration}from'./enhancement-config.js';
export async function loadConfig(overrides:Partial<Config>={}):Promise<Config>{
 const production=overrides.production??process.env.NODE_ENV==='production';
 const dataDir=path.resolve(overrides.dataDir||process.env.DATA_DIR||'.data');await fs.mkdir(dataDir,{recursive:true});
 const publicUrl=(overrides.publicUrl||process.env.PUBLIC_BASE_URL||'http://127.0.0.1:3000').replace(new RegExp('/$'),'');
 const origin=new URL(publicUrl);if(!['http:','https:'].includes(origin.protocol)||origin.username||origin.password||origin.pathname!=='/'||origin.search||origin.hash)throw new Error('PUBLIC_BASE_URL must be one exact HTTP(S) origin');
 if(production&&origin.protocol!=='https:')throw new Error('Production PUBLIC_BASE_URL must be HTTPS behind the external proxy');
 const keyFile=process.env.SESSION_KEY_FILE||path.join(dataDir,'session.key');let key=overrides.sessionKey;
 if(!key){try{key=(await fs.readFile(keyFile,'utf8')).trim();}catch(e:any){if(e.code!=='ENOENT')throw e;if(production)throw new Error('SESSION_KEY_FILE required in production');key=randomBytes(48).toString('hex');await fs.writeFile(keyFile,key,{mode:0o600,flag:'wx'});}}
 if(key.length<32)throw new Error('Session key must contain at least 32 random characters');
 let storageKey=overrides.storageKey;
 if(!storageKey){if(process.env.STORAGE_MASTER_KEY_FILE){const raw=(await fs.readFile(process.env.STORAGE_MASTER_KEY_FILE,'utf8')).trim();if(!/^[a-fA-F0-9]{64}$/.test(raw))throw new Error('STORAGE_MASTER_KEY_FILE must contain exactly 64 hex characters');storageKey=Buffer.from(raw,'hex');}else{if(production)throw new Error('STORAGE_MASTER_KEY_FILE required in production');storageKey=createHash('sha256').update(key+'storage-development').digest();}}
 const port=overrides.port??Number(process.env.PORT||3000);if(!Number.isInteger(port)||port<1||port>65535)throw new Error('Invalid PORT');
 const trustedProxy=overrides.trustedProxy??(process.env.TRUSTED_PROXY||'').split(',').map(v=>v.trim()).filter(Boolean);
 if(trustedProxy.some(v=>['true','*','0.0.0.0/0','::/0'].includes(v)))throw new Error('TRUSTED_PROXY must identify immediate proxy addresses, not all clients');
 const allowedOrigins=overrides.allowedOrigins??[publicUrl,...(process.env.ALLOWED_ORIGINS||'').split(',').filter(Boolean)];
 for(const value of allowedOrigins){const url=new URL(value);if(value==='*'||url.username||url.password||url.search||url.hash||!['http:','https:'].includes(url.protocol)||url.origin!==value)throw new Error('ALLOWED_ORIGINS must contain exact HTTP(S) origins');}
 const enhancements=overrides.enhancements?parseEnhancementConfiguration(overrides.enhancements):await loadEnhancementConfiguration(process.env.ENHANCEMENT_CONFIG_FILE,production);
 if(production&&enhancements.parserIsolation.mode!=='native-strict')throw new Error('ENHANCEMENT_PRODUCTION_NATIVE_ISOLATION_REQUIRED');
 return{enhancements,storageEndpointProfiles:overrides.storageEndpointProfiles??enhancements.storage.endpointProfiles,port,host:overrides.host||process.env.HOST||'127.0.0.1',publicUrl,databaseUrl:overrides.databaseUrl||process.env.DATABASE_URL||'postgres://ekg_app@127.0.0.1:55432/ekg',dataDir,sessionKey:key,storageKey,production,trustedProxy,allowedOrigins,jobEnabled:overrides.jobEnabled??process.env.JOBS_ENABLED!=='false'};
}
