#!/usr/bin/env node
/** Explicit compiled-production mode. Build first; PG admin is confined to random temporary fixture DBs. */
import {spawn} from 'node:child_process';
import {access} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
for(const name of ['db','jobs','storage/service','storage/config','storage/credentials']){
 try{await access(path.join(root,'apps/server/dist/apps/server/src',name+'.js'));}catch{console.error('Build production artifacts before running process acceptance.');process.exit(1);}
}
const child=spawn(process.execPath,['--test','--test-concurrency=1','scripts/acceptance-storage-process-harness.test.mjs','scripts/acceptance-storage-process.test.mjs'],{cwd:root,env:{...process.env,EKG_ACCEPTANCE_COMPILED:'1'},stdio:'inherit',windowsHide:true});
// Production worker children use their own environment allowlist and runtime-only IPC, not this inherited owner environment.
child.once('error',()=>{console.error('Could not launch process acceptance runner.');process.exitCode=1;});
child.once('exit',(code,signal)=>{process.exitCode=signal?1:code??1;});
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>child.kill(signal));
