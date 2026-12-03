import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { pathToFileURL } from 'node:url';
const ops=await import(pathToFileURL(path.resolve('scripts/preflight.mjs')).href);
const backup=await import(pathToFileURL(path.resolve('scripts/backup.mjs')).href);
async function fixture(fn:(directory:string)=>Promise<void>){const d=await fs.mkdtemp(path.join(os.tmpdir(),'ekg-restore-path-'));try{await fn(d);}finally{await fs.rm(d,{recursive:true,force:true});}}
test('restore gate rejects linked parent/marker, missing phase evidence, and copied data-directory identity',()=>fixture(async directory=>{
 const dataDir=path.join(directory,'data');await fs.mkdir(dataDir);const storageKey=randomBytes(32),databaseUrl='postgres://synthetic@127.0.0.1:5432/'+randomUUID(),config={dataDir,storageKey,databaseUrl};
 const required=await ops.beginRestoration({...config,backup_manifest_sha256:'a'.repeat(64),database_dump_sha256:'b'.repeat(64),plan_sha256:'c'.repeat(64)});
 await fs.unlink(path.join(dataDir,ops.RESTORE_RECOVERY));await assert.rejects(ops.assertRestorationReady(config),/RESTORATION_NOT_READY/);
 const link=path.join(directory,'linked-data');await fs.symlink(dataDir,link,'junction');await assert.rejects(ops.assertRestorationReady({...config,dataDir:link}),/RESTORATION_NOT_READY/);
 const copied=path.join(directory,'copied');await fs.mkdir(copied);await fs.copyFile(path.join(dataDir,ops.RESTORE_REQUIRED),path.join(copied,ops.RESTORE_REQUIRED));await fs.writeFile(path.join(copied,ops.RESTORE_RECOVERY),'accepted');await assert.rejects(ops.assertRestorationReady({...config,dataDir:copied}),/RESTORATION_NOT_READY/);
 assert.equal(required.phase,'restoring');
}));
test('backup hash refuses a pathname rebound while its original descriptor is read',()=>fixture(async directory=>{
 const input=path.join(directory,'input'),moved=path.join(directory,'original'),replacement=path.join(directory,'replacement');
 await fs.writeFile(input,Buffer.alloc(32*1024*1024,65));await fs.writeFile(replacement,Buffer.alloc(32*1024*1024,66));
 const digesting=backup.hashFile(input,64*1024*1024);await new Promise<void>(resolve=>setTimeout(resolve,10));await fs.rename(input,moved);await fs.rename(replacement,input);
 await assert.rejects(digesting,/changed|identity|rebound/);
}));
test('copy verification refuses a prepreviewed file changed in place',()=>fixture(async directory=>{
 const input=path.join(directory,'input'),destination=path.join(directory,'output'),bytes=Buffer.from('previewed bytes');await fs.writeFile(input,bytes);
 const expected={size_bytes:bytes.length,sha256:createHash('sha256').update(bytes).digest('hex')};await fs.writeFile(input,Buffer.from('different bytes'));
 await assert.rejects(backup.copyVerified(input,destination,expected),/integrity|previewed/);
}));
