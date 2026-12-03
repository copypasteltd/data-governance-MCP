#!/usr/bin/env node
import{spawn}from'node:child_process';import{access}from'node:fs/promises';import path from'node:path';import{fileURLToPath}from'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
for(const file of['batch-artifacts.js','db.js'])try{await access(path.join(root,'apps/server/dist/apps/server/src',file));}catch{console.error('Build current server modules before same-module batch lifetime acceptance.');process.exit(1);}
const child=spawn(process.execPath,['--test','--test-concurrency=1','scripts/acceptance-batch-lifetime.test.mjs'],{cwd:root,env:{...process.env,EKG_ACCEPTANCE_COMPILED:'1',BATCH_LIFETIME_SOURCE:'0'},stdio:'inherit',windowsHide:true});child.once('error',()=>{console.error('Batch lifetime acceptance runner could not start.');process.exitCode=1;});child.once('exit',(code,signal)=>{process.exitCode=signal?1:code??1;});for(const signal of['SIGINT','SIGTERM'])process.on(signal,()=>child.kill(signal));
