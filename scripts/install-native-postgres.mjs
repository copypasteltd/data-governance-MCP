import fs from 'node:fs/promises';import path from 'node:path';import https from 'node:https';import {pipeline}from'node:stream/promises';import {createWriteStream}from'node:fs';import {execFile}from'node:child_process';import{promisify}from'node:util';
const root=process.cwd(),dir=path.join(root,'.runtime','postgres');await fs.mkdir(dir,{recursive:true});
const registry='https://registry.npmjs.org/@embedded-postgres/windows-x64/17.12.0-beta.19';
const meta=await fetch(registry).then(r=>{if(!r.ok)throw new Error('registry '+r.status);return r.json()});const archive=path.join(dir,'postgres.tgz');
await promisify(execFile)('C:/Windows/System32/curl.exe',['-4','--fail','--location','--retry','5','--retry-all-errors','--connect-timeout','20','--max-time','600',meta.dist.tarball,'-o',archive],{timeout:650000,maxBuffer:200000});
const {createHash}=await import('node:crypto');const bytes=await fs.readFile(archive);const digest=createHash('sha512').update(bytes).digest('base64');if(meta.dist.integrity!=='sha512-'+digest)throw new Error('integrity mismatch');
await promisify(execFile)('C:/Windows/System32/tar.exe',['-xzf','postgres.tgz'],{cwd:dir,timeout:120000,maxBuffer:200000});console.log(JSON.stringify({dir,version:'17.12',integrity:meta.dist.integrity},null,2));
