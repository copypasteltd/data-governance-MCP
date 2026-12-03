import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import type {LinuxNativeOptions,LinuxNativeMetrics}from'./native-linux-isolation.js';
const exec = promisify(execFile);
const error = (code: string) => Object.assign(new Error(code), { code });
export type NativeIsolationSelection = { mode: 'node-permission' } | { mode: 'native-strict'; dataDir?: string; rssMb?: number; commitMb?: number; cpuMs?: number; maxHandles?: number; linux?:LinuxNativeOptions; onLinuxMetrics?:(metrics:LinuxNativeMetrics)=>void; onMetrics?: (metrics: NativeMetrics) => void };
export type NativeMetrics = { schema: 'ekg-native-metrics/v1'; reason: string; peak_rss_bytes: number; peak_job_commit_bytes: number; peak_handle_count: number; cpu_user_ms?: number; cpu_kernel_ms?: number; wall_ms: number; network: string; rss_enforcement: string; commit_enforcement: string; subtree: string };
export async function probeNativeIsolation(dataDir: string,linux?:LinuxNativeOptions) {
  if(process.platform==='linux'){const{probeLinuxNativeIsolation}=await import('./native-linux-isolation.js');return probeLinuxNativeIsolation(dataDir,linux);}
  if(process.platform!=='win32')return {available:false,code:'NEEDS_NATIVE_ISOLATOR',platform:process.platform,requested:'native-strict',fallback:false};
  let prepared:Awaited<ReturnType<typeof prepareNativeLauncher>>|undefined;try{prepared=await prepareNativeLauncher(dataDir);return {available:true,platform:process.platform,requested:'native-strict',launcher_compiled:true,runtime_negative_tests:'required separately',capabilities:nativeIsolationCapabilities};}catch{return {available:false,code:'NEEDS_NATIVE_ISOLATOR',platform:process.platform,requested:'native-strict',fallback:false};}finally{if(prepared)await fs.rm(prepared.cache,{recursive:true,force:true});}
}
export const nativeIsolationCapabilities = { provider: 'windows-appcontainer-job/v1', operatingSystem: 'win32', noNetworkCapabilities: true, processLimit: 1, rss: 'working-set plus sampled termination; not commit', commit: 'hard job memory', worker: 'Node permission denied', requires: ['Windows AppContainer','native .NET Framework compiler'], fallback: false } as const;
const hash = (bytes: Buffer | string) => createHash('sha256').update(bytes).digest('hex');
async function fileHash(file: string) { return hash(await fs.readFile(file)); }
async function safeDir(dir: string) {
  if (!path.isAbsolute(dir)) throw error('NEEDS_NATIVE_ISOLATOR');
  for (let p = dir; path.dirname(p) !== p; p = path.dirname(p)) { try { if ((await fs.lstat(p)).isSymbolicLink()) throw error('NEEDS_NATIVE_ISOLATOR'); } catch (e: any) { if(e.code!=='ENOENT') throw e; } }
}
export async function prepareNativeLauncher(dataDir: string) {
  if(process.platform !== 'win32') throw error('NEEDS_NATIVE_ISOLATOR');
  await safeDir(dataDir);
  const require = createRequire(import.meta.url); let root = path.dirname(fileURLToPath(import.meta.url));
  for (;;) { try { if(JSON.parse(await fs.readFile(path.join(root,'package.json'),'utf8')).name==='enterprise-knowledge-platform') break; } catch {} if(path.dirname(root)===root) throw error('NEEDS_NATIVE_ISOLATOR'); root=path.dirname(root); }
  const source = path.join(root,'scripts/native-isolation/WindowsIsolator.cs'), digest = await fileHash(source);
  const cache = path.join(dataDir,'native-isolation-codecache',digest,randomUUID()); await fs.mkdir(cache,{recursive:true,mode:0o700});
  const launcher = path.join(cache,'WindowsIsolator.exe');
  try {
    const compiler = path.join(process.env.SystemRoot || 'C:/Windows','Microsoft.NET/Framework64/v4.0.30319/csc.exe');
    await exec(compiler,['/nologo','/platform:x64','/optimize+','/r:System.Web.Extensions.dll','/out:'+launcher,source],{timeout:15000,maxBuffer:16000,windowsHide:true});
    const launcherSha256=await fileHash(launcher); await fs.writeFile(path.join(cache,'manifest.json'),JSON.stringify({schema:'ekg-native-launcher/v1',source_sha256:digest,launcher_sha256:launcherSha256,flags:['/platform:x64','/optimize+','/r:System.Web.Extensions.dll']}),{flag:'wx',mode:0o600});
    return {launcher, launcherSha256,cache, root, require};
  } catch { await fs.rm(cache,{recursive:true,force:true}); throw error('NEEDS_NATIVE_ISOLATOR'); }
}
export async function runNativeIsolated(spec: {code: string; inputDir: string; temp: string; node: string; args: string[]; controlDir: string}, selection: Extract<NativeIsolationSelection,{mode:'native-strict'}>, timeoutMs: number): Promise<{stdout: string; metrics: NativeMetrics}> {
  if(!selection.dataDir || process.platform!=='win32') throw error('NEEDS_NATIVE_ISOLATOR');
  const checked=(value:number|undefined,fallback:number,min:number,max:number)=>{const n=value??fallback;if(!Number.isInteger(n)||n<min||n>max)throw error('PARSE_ARGUMENT_INVALID');return n;};
  const settings={rssBytes:checked(selection.rssMb,384,32,2048)*1024**2,commitBytes:checked(selection.commitMb,768,64,4096)*1024**2,cpuMs:checked(selection.cpuMs,30000,10,120000),handles:checked(selection.maxHandles,512,32,4096),wallMs:timeoutMs};
  const prepared=await prepareNativeLauncher(selection.dataDir), metricsFile=path.join(spec.controlDir,'native-metrics.json'),plan=path.join(spec.controlDir,'native-plan.json');
  try {
    if(await fileHash(prepared.launcher)!==prepared.launcherSha256)throw error('NEEDS_NATIVE_ISOLATOR');
    await fs.writeFile(plan,JSON.stringify({...spec,...settings,metrics:metricsFile}),{flag:'wx',mode:0o600});
    const result=await new Promise<{code:number|null;stdout:string;overflow:boolean}>((resolve,reject)=>{
      const child=spawn(prepared.launcher,[plan],{windowsHide:true,shell:false,stdio:['pipe','pipe','pipe'],env:{SystemRoot:process.env.SystemRoot||process.env.SYSTEMROOT||process.env.WINDIR||'C:/Windows',WINDIR:process.env.WINDIR||process.env.SYSTEMROOT||'C:/Windows',LOCALAPPDATA:process.env.LOCALAPPDATA,TEMP:spec.temp,TMP:spec.temp}}); child.stdin.end();
      const stdout:Buffer[]=[];let size=0,overflow=false;const timer=setTimeout(()=>{overflow=true;child.kill();},timeoutMs+7000);
      child.stdout.on('data',(bytes:Buffer)=>{size+=bytes.length;if(size>4*1024**2){overflow=true;child.kill();}else stdout.push(Buffer.from(bytes));});child.stderr.on('data',(bytes:Buffer)=>{size+=bytes.length;if(size>4*1024**2){overflow=true;child.kill();}});
      child.once('error',()=>{clearTimeout(timer);reject(error('NEEDS_NATIVE_ISOLATOR'));});child.once('close',code=>{clearTimeout(timer);resolve({code,stdout:Buffer.concat(stdout).toString('utf8'),overflow});});
    });
    let metrics: NativeMetrics;try{metrics=JSON.parse(await fs.readFile(metricsFile,'utf8'));}catch{throw error('NEEDS_NATIVE_ISOLATOR');}
    if(metrics.schema!=='ekg-native-metrics/v1'||![metrics.peak_rss_bytes,metrics.peak_job_commit_bytes,metrics.wall_ms].every(n=>Number.isFinite(n)&&n>=0))throw error('NEEDS_NATIVE_ISOLATOR');
    selection.onMetrics?.(metrics);
    if(result.overflow)throw error('PARSE_OUTPUT_LIMIT');
    if(result.code!==0||metrics.reason!=='complete')throw error(/^(PARSE_RSS_LIMIT|PARSE_HANDLE_LIMIT|PARSE_CPU_LIMIT|PARSE_TIMEOUT|PARSE_PROCESS_FAILED)$/.test(metrics.reason)?metrics.reason:'NEEDS_NATIVE_ISOLATOR');
    return {stdout:result.stdout,metrics};
  } finally { await fs.rm(prepared.cache,{recursive:true,force:true}); }
}
export async function stageNativeParser(file: string, name: string, parent: string, heapMb: number) {
  const code=path.join(parent,'code'),inputDir=path.join(parent,'input'),temp=path.join(parent,'tmp'),controlDir=path.join(parent,'control');
  for(const folder of [code,inputDir,temp,controlDir])await fs.mkdir(folder,{mode:0o700});
  const plain=['.txt','.md'].includes(path.extname(name).toLowerCase());
  const node=path.join(code,process.platform==='win32'?'node.exe':'node'),input=path.join(inputDir,'document.blob'),entry=path.join(code,plain?'parser.ts':'parser.mjs');
  await fs.copyFile(process.execPath,node);if(process.platform==='linux')await fs.chmod(node,0o500);await fs.copyFile(file,input);await fs.writeFile(path.join(code,'package.json'),JSON.stringify({type:'module'}),{flag:'wx'});
  const require=createRequire(import.meta.url);
  const parser=fileURLToPath(new URL('./parser'+(import.meta.url.endsWith('.ts')?'.ts':'.js'),import.meta.url));
  const common={bundle:true,platform:'node',target:'node24',format:'esm',logLevel:'silent',banner:{js:"import { createRequire as __createRequire } from 'node:module';const require = __createRequire(import.meta.url);"},external:['@napi-rs/canvas',...['csv-parse','mammoth','exceljs','pdfjs-dist/legacy/build/pdf.mjs'].filter(module=>module!==({'.csv':'csv-parse','.docx':'mammoth','.xlsx':'exceljs','.pdf':'pdfjs-dist/legacy/build/pdf.mjs'} as Record<string,string>)[path.extname(name).toLowerCase()]) ]};
  try {
    if(plain) await fs.copyFile(parser,entry);
    else { const esbuild=require('esbuild');
      await esbuild.build({...common,plugins:[{name:'bounded-parser-diagnostics',setup(build:any){build.onLoad({filter:/parser\.(ts|js)$/},async(args:any)=>({contents:(await fs.readFile(args.path,'utf8')).replace("const pdf = await import('pdfjs-dist/legacy/build/pdf.mjs');","(globalThis as any).pdfjsWorker = await import('pdfjs-dist/legacy/build/pdf.worker.mjs'); const pdf = await import('pdfjs-dist/legacy/build/pdf.mjs');").replace("error instanceof ExtractionError ? error.code : 'EXTRACTION_FAILED'","error instanceof ExtractionError ? error.code : (typeof (error as any)?.code === 'string' && /^[A-Z0-9_]{1,60}$/.test((error as any).code) ? (error as any).code : /DOMMatrix/.test(String(error)) ? 'NATIVE_DOMMATRIX_UNAVAILABLE' : /worker/i.test(String(error)) ? 'NATIVE_PDF_WORKER_FAILED' : /module|package/i.test(String(error)) ? 'NATIVE_MODULE_UNAVAILABLE' : /denied|permission/i.test(String(error)) ? 'NATIVE_PERMISSION_DENIED' : 'EXTRACTION_FAILED')"),loader:'ts'}));}}],entryPoints:[parser],outfile:entry});
      // PDF.js worker implementation is statically bundled into this same short-lived process; no worker-thread permission or dynamic external path is granted.
    }
  } catch { throw error('NEEDS_NATIVE_ISOLATOR'); }
  return {code,inputDir,temp,node,controlDir,args:['--preserve-symlinks-main','--permission','--disable-warning=ExperimentalWarning','--max-old-space-size='+heapMb,'--allow-fs-read='+code,'--allow-fs-read='+inputDir,'--allow-fs-write='+temp,entry,'--extract',input,path.basename(name)]};
}
