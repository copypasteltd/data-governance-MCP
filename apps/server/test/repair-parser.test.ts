import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile, rm, mkdir, readFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { parseInChild, parserChildEnvironment, parserChildSpec, runParserChild } from '../src/parser-runner.js';

test('parser environment is an allowlist and child has filesystem/process restrictions',async()=>{
 const root=await mkdtemp(join(tmpdir(),'ekg-parser-permissions-'));try{
  const file=join(root,'input.blob');await writeFile(file,'Exact inert input.');
  const env=parserChildEnvironment(root,{DATABASE_URL:'secret',SESSION_KEY:'secret',STORAGE_KEY:'secret',TOKEN:'secret',HTTP_PROXY:'secret',NODE_OPTIONS:'--inspect',SystemRoot:process.env.SystemRoot});
  for(const key of ['DATABASE_URL','SESSION_KEY','STORAGE_KEY','TOKEN','HTTP_PROXY','NODE_OPTIONS'])assert.equal(env[key],undefined);
  const spec=await parserChildSpec(file,'../metadata.txt',root);assert.ok(spec.args.includes('--permission'));assert.ok(!spec.args.includes('--allow-child-process'));assert.ok(!spec.args.includes('--allow-worker'));assert.ok(!spec.args.some(v=>v==='--allow-fs-read=*'));
  const result=await parseInChild(file,'../metadata.txt',{expectedSha256:createHash('sha256').update('Exact inert input.').digest('hex')});assert.equal(result.text,'Exact inert input.');
  await assert.rejects(parseInChild(file,'metadata.txt',{expectedSha256:'0'.repeat(64)}),{code:'PARSE_INPUT_CHANGED'});
 }finally{await rm(root,{recursive:true,force:true});}
});

function execute(args:string[],cwd:string,env:NodeJS.ProcessEnv) {
 return new Promise<{code:number|null,stdout:string,stderr:string}>((resolve,reject)=>{
  const child=spawn(process.execPath,args,{cwd,env,shell:false,windowsHide:true,stdio:['ignore','pipe','pipe']});let stdout='',stderr='';
  const timer=setTimeout(()=>{child.kill();reject(new Error('Test child timed out'));},5000);
  child.stdout.on('data',chunk=>{stdout+=chunk;if(stdout.length>100000)child.kill();});child.stderr.on('data',chunk=>{stderr+=chunk;if(stderr.length>100000)child.kill();});
  child.once('error',reject);child.once('close',code=>{clearTimeout(timer);resolve({code,stdout,stderr});});
 });
}
test('real Node24 boundary denies service-key read, outside write, child process and worker thread',async()=>{
 const root=await mkdtemp(join(tmpdir(),'ekg-parser-denial-'));try{
  const temporary=join(root,'child-temp');await mkdir(temporary);
  const input=join(root,'input.blob'),privateKey=join(root,'service-key.secret'),outside=join(root,'outside.txt');
  await writeFile(input,'Only declared input.');await writeFile(privateKey,'SYNTHETIC_PRIVATE_KEY_DO_NOT_READ');
  const spec=await parserChildSpec(input,'note.txt',temporary),entry=spec.args.findIndex(value=>value==='--extract')-1;
  const script=[
   "const fs=require('node:fs');const{spawnSync}=require('node:child_process');const{Worker}=require('node:worker_threads');",
   "const result={input:fs.readFileSync(process.argv[1],'utf8')};",
   "for(const[name,fn]of Object.entries({read:()=>fs.readFileSync(process.argv[2]),write:()=>fs.writeFileSync(process.argv[3],'unsafe'),spawn:()=>spawnSync(process.execPath,['-e','process.exit(0)']),worker:()=>new Worker('0',{eval:true})})){try{fn();result[name]='ALLOWED';}catch(error){result[name]=error.code;}}",
   "fs.writeFileSync(process.argv[4],'safe-temp');process.stdout.write(JSON.stringify(result));"
  ].join('');
  const result=await execute([...spec.args.slice(0,entry),'-e',script,input,privateKey,outside,join(temporary,'owned.txt')],temporary,spec.env);
  assert.equal(result.code,0,result.stderr);assert.deepEqual(JSON.parse(result.stdout),{input:'Only declared input.',read:'ERR_ACCESS_DENIED',write:'ERR_ACCESS_DENIED',spawn:'ERR_ACCESS_DENIED',worker:'ERR_ACCESS_DENIED'});
  assert.equal(await readFile(join(temporary,'owned.txt'),'utf8'),'safe-temp');
 }finally{await rm(root,{recursive:true,force:true});}
});
test('production child enforces a real wall-clock timeout with stable error',async()=>{
 const root=await mkdtemp(join(tmpdir(),'ekg-parser-timeout-'));try{
  const file=join(root,'input.blob');await writeFile(file,'Input is never logged.');
  await assert.rejects(parseInChild(file,'safe.txt',{timeoutMs:1}),{code:'PARSE_TIMEOUT'});
 }finally{await rm(root,{recursive:true,force:true});}
});

test('real child output caps stdout and stderr at 4MiB without surfacing diagnostics',async()=>{
 const root=await mkdtemp(join(tmpdir(),'ekg-parser-output-'));try{
  const temporary=join(root,'child-temp');await mkdir(temporary);const file=join(root,'input.blob');await writeFile(file,'Inert.');
  const spec=await parserChildSpec(file,'note.txt',temporary),entry=spec.args.findIndex(value=>value==='--extract')-1;
  for(const channel of ['stdout','stderr']){
   const script="process."+channel+".write(Buffer.alloc(4*1024*1024+65536,65));setInterval(()=>{},1000)";
   await assert.rejects(runParserChild({...spec,args:[...spec.args.slice(0,entry),'-e',script]},5000),error=>(error as any).code==='PARSE_OUTPUT_LIMIT'&&(error as Error).message==='PARSE_OUTPUT_LIMIT');
  }
  const script="const names=['DATABASE_URL','SESSION_KEY','STORAGE_KEY','TOKEN','HTTP_PROXY','NODE_OPTIONS'];process.stdout.write(JSON.stringify(names.filter(name=>name in process.env)))";
  const env=parserChildEnvironment(temporary,{DATABASE_URL:'synthetic-secret',SESSION_KEY:'synthetic-secret',STORAGE_KEY:'synthetic-secret',TOKEN:'synthetic-secret',HTTP_PROXY:'synthetic-secret',NODE_OPTIONS:'--inspect'});
  const result=await execute([...spec.args.slice(0,entry),'-e',script],temporary,env);assert.equal(result.code,0);assert.equal(result.stdout,'[]');
 }finally{await rm(root,{recursive:true,force:true});}
});
