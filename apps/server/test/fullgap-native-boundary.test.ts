import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import {runNativeIsolated} from '../src/native-isolation.js';
const nativeEvidence:any[]=[];test.after(async()=>{await fs.mkdir('artifacts/full-gap-20261202/native',{recursive:true});await fs.writeFile('artifacts/full-gap-20261202/native/boundary-evidence.json',JSON.stringify({schema:'ekg-native-boundary/v1',cases:nativeEvidence},null,2));});
async function fixture(fn:(root:string,spec:any)=>Promise<void>){const root=await fs.mkdtemp(path.join(os.tmpdir(),'ekg-native-adversarial-'));try{const code=path.join(root,'code'),inputDir=path.join(root,'input'),temp=path.join(root,'tmp'),controlDir=path.join(root,'control');for(const d of[code,inputDir,temp,controlDir])await fs.mkdir(d);const node=path.join(code,'node.exe');await fs.copyFile(process.execPath,node);await fn(root,{code,inputDir,temp,controlDir,node,args:[]});}finally{await fs.rm(root,{recursive:true,force:true,maxRetries:10,retryDelay:200});}}
test('G13 actual AppContainer socket is denied and external private file read/write denied without Node FS permissions',{skip:process.platform!=='win32',timeout:30000},()=>fixture(async(root,spec)=>{
 const secret=path.join(root,'private.secret'),outside=path.join(root,'outside.txt');await fs.writeFile(secret,'SYNTHETIC_DO_NOT_DISCLOSE');
 const listener=net.createServer(s=>{s.destroy();});await new Promise<void>(r=>listener.listen(0,'127.0.0.1',r));let accepted=0;listener.on('connection',()=>accepted++);
 try{const port=(listener.address() as net.AddressInfo).port;
 await new Promise<void>((resolve,reject)=>{const control=net.connect({host:'127.0.0.1',port});control.once('connect',()=>{control.destroy();resolve();});control.once('error',reject);});assert.equal(accepted,1);accepted=0;
 const js="const fs=require('node:fs'),net=require('node:net');const r={};for(const[k,f]of Object.entries({read:()=>fs.readFileSync("+JSON.stringify(secret)+"),write:()=>fs.writeFileSync("+JSON.stringify(outside)+",'unsafe')})){try{f();r[k]='ALLOWED'}catch(e){r[k]=e.code}}const s=net.connect({host:'127.0.0.1',port:"+port+"});s.setTimeout(1500);s.on('connect',()=>{r.socket='ALLOWED';s.destroy()});s.on('error',e=>{r.socket=e.code});s.on('timeout',()=>{r.socket='TIMEOUT';s.destroy()});s.on('close',()=>process.stdout.write(JSON.stringify(r)));";
 const result=await runNativeIsolated({...spec,args:['-e',js]},{mode:'native-strict',dataDir:root},5000);const observed=JSON.parse(result.stdout);
 assert.notEqual(observed.read,'ALLOWED',JSON.stringify(observed));assert.notEqual(observed.write,'ALLOWED',JSON.stringify(observed));assert.ok(['EACCES','EPERM','WSAEACCES','ETIMEDOUT'].includes(observed.socket),JSON.stringify(observed));assert.equal(accepted,0);assert.ok(result.metrics.peak_rss_bytes>0);nativeEvidence.push({case:'OS-filesystem-socket',observed,positive_listener_control:true,accepted,metrics:result.metrics});
 }finally{await new Promise<void>(r=>listener.close(()=>r()));}
}));
test('G13 actual native job wall timeout reports no parser success and measured RSS',{skip:process.platform!=='win32',timeout:30000},()=>fixture(async(root,spec)=>{
 let metrics:any;await assert.rejects(runNativeIsolated({...spec,args:['-e','setInterval(()=>{},1000)']},{mode:'native-strict',dataDir:root,onMetrics:m=>metrics=m},150),{code:'PARSE_TIMEOUT'});assert.ok(metrics.peak_rss_bytes>0);assert.equal(metrics.reason,'PARSE_TIMEOUT');
}));

test('G13 combined native runner denies spawn worker and service env without granting Node subprocess capabilities',{skip:process.platform!=='win32',timeout:30000},()=>fixture(async(root,spec)=>{
 const js="const{spawnSync}=require('node:child_process');const{Worker}=require('node:worker_threads');const r={};for(const[k,f]of Object.entries({spawn:()=>spawnSync(process.execPath,['-e','process.exit(0)']),worker:()=>new Worker('0',{eval:true})})){try{f();r[k]='ALLOWED'}catch(e){r[k]=e.code}}r.secretEnv=['DATABASE_URL','SESSION_KEY','STORAGE_KEY','TOKEN','HTTP_PROXY','NODE_OPTIONS'].filter(k=>k in process.env);process.stdout.write(JSON.stringify(r));";
 const result=await runNativeIsolated({...spec,args:['--permission','-e',js]},{mode:'native-strict',dataDir:root},5000);const observed=JSON.parse(result.stdout);assert.deepEqual(observed,{spawn:'ERR_ACCESS_DENIED',worker:'ERR_ACCESS_DENIED',secretEnv:[]});nativeEvidence.push({case:'combined-spawn-worker-env',observed,metrics:result.metrics});
}));
test('G13 native JobObject process explosion attempt is bounded and child code never executes',{skip:process.platform!=='win32',timeout:30000},()=>fixture(async(root,spec)=>{
 const marker=path.join(spec.temp,'child-executed.txt');const childCode="require('node:fs').writeFileSync("+JSON.stringify(marker)+",'executed')";const js="const{spawnSync}=require('node:child_process');spawnSync(process.execPath,['-e',"+JSON.stringify(childCode)+"],{timeout:1000,killSignal:'SIGKILL'});setInterval(()=>{},1000);";
 let metrics:any;await assert.rejects(runNativeIsolated({...spec,args:['-e',js]},{mode:'native-strict',dataDir:root,onMetrics:m=>metrics=m},2000),{code:'PARSE_TIMEOUT'});await assert.rejects(fs.stat(marker),{code:'ENOENT'});nativeEvidence.push({case:'OS-process-subtree-bounded-attempt',child_marker_absent:true,metrics});
}));
for(const resource of ['rss','commit','cpu','handles']as const)test('G13 actual native '+resource+' resource bound stops adversarial process',{skip:process.platform!=='win32',timeout:30000},()=>fixture(async(root,spec)=>{
 let metrics:any;const code=resource==='cpu'?'for(;;)Math.sqrt(Math.random())':resource==='handles'?"const fs=require('node:fs');const keep=[];for(;;)keep.push(fs.openSync(process.execPath,'r'));":"const keep=[];setInterval(()=>{keep.push(Buffer.alloc(8*1024*1024,123));},20);";
 const config={mode:'native-strict' as const,dataDir:root,rssMb:resource==='rss'?64:512,commitMb:resource==='commit'?96:768,cpuMs:resource==='cpu'?100:5000,maxHandles:resource==='handles'?256:1024,onMetrics:(m:any)=>metrics=m};
 await assert.rejects(runNativeIsolated({...spec,args:['--max-old-space-size=64','-e',code]},config,6000),(error:any)=>['PARSE_RSS_LIMIT','PARSE_HANDLE_LIMIT','PARSE_CPU_LIMIT','PARSE_PROCESS_FAILED'].includes(error.code));assert.ok(metrics.peak_rss_bytes>0);if(resource==='rss')assert.equal(metrics.reason,'PARSE_RSS_LIMIT');if(resource==='cpu')assert.equal(metrics.reason,'PARSE_CPU_LIMIT');if(resource==='handles')assert.equal(metrics.reason,'PARSE_HANDLE_LIMIT');if(resource==='commit'){assert.ok(metrics.peak_rss_bytes>32*1024**2,'must reach real workload not native initialization failure');assert.ok(metrics.peak_job_commit_bytes>64*1024**2);assert.ok(metrics.peak_job_commit_bytes<=96*1024**2);}if(resource==='cpu')assert.ok(metrics.cpu_user_ms>=90,'actual workload user CPU must be consumed');nativeEvidence.push({case:'resource-'+resource,metrics,configuration:{rssMb:config.rssMb,commitMb:config.commitMb,cpuMs:config.cpuMs,maxHandles:config.maxHandles}});
}));
