import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {chromium} from '@playwright/test';
const require=createRequire(import.meta.url);
test('real React DOM HTTP processing envelopes and tenant reset abort/clear',{timeout:60000},async()=>{
 const esbuild=await import(pathToFileURL(require.resolve('esbuild',{paths:[path.dirname(require.resolve('tsx'))]})).href);
 const bundled=await esbuild.build({stdin:{contents:"import React from 'react';import{createRoot}from'react-dom/client';import{MemoryRouter}from'react-router-dom';import Tools,{ProcessingSettings}from'./pages/processing-tools';import{api}from'./api';api.setCsrf('fixture');window.processingApi=api;createRoot(document.getElementById('root')).render(<MemoryRouter><ProcessingSettings/><Tools/></MemoryRouter>);",resolveDir:path.resolve('apps/web/src'),loader:'tsx'},bundle:true,write:false,outfile:'processing-component-fixture.js',platform:'browser',format:'esm',jsx:'automatic',loader:{'.css':'empty'},define:{'process.env.NODE_ENV':'"test"'},logLevel:'silent'});
 let pending:http.ServerResponse|undefined,answers=0;const server=http.createServer((req,res)=>{
  if(req.url==='/'){res.setHeader('content-type','text/html');res.end('<div id="root"></div><script type="module" src="/fixture.js"></script>');return;}
  if(req.url==='/fixture.js'){res.setHeader('content-type','application/javascript');res.end(bundled.outputFiles[0].contents);return;}
  if(req.url?.startsWith('/api/v1/processing/')){res.setHeader('content-type','application/json');const envelope=(data:unknown)=>res.end(JSON.stringify({request_id:'real-http-component-fixture',data}));
   if(req.url.endsWith('providers'))envelope({items:[{kind:'embedding',enabled:true,root_id:'approved-root',model:'fixture-model',dimensions:3,revision:2,purposes:['search','index'],data_classes:['internal','query']}],roots:[{id:'approved-root',protocol:'openai'}],virus_roots:[]});
   else if(req.url.endsWith('capabilities'))envelope({answers:true,semantic_search:true});else if(req.url.endsWith('history'))envelope({items:[{id:'history-one',kind:'answer',state:'available',question:'Prior question',response:{answer:'Current tenant private history'}}]});else if(req.url.endsWith('answers')){answers++;pending=res;}else envelope({});return;
  }res.statusCode=404;res.end();
 });
 await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));let browser:Awaited<ReturnType<typeof chromium.launch>>|undefined;
 try{browser=await chromium.launch({headless:true,channel:'chrome'});const page=await browser.newPage();page.on('pageerror',e=>console.log('fixture-page-error:',e.message));await page.goto('http://127.0.0.1:'+(server.address() as net.AddressInfo).port);await page.getByText('Current tenant private history',{exact:true}).waitFor({timeout:10000});assert.equal(await page.getByRole('option',{name:'approved-root',exact:true}).count(),1);assert.equal(await page.getByLabel('模型',{exact:true}).inputValue(),'fixture-model');
 const question=page.getByRole('textbox',{name:'问题',exact:true});await question.fill('Private question awaiting response');await page.getByRole('button',{name:'检索有权来源并回答'}).click();await page.waitForFunction(()=>document.body.textContent?.includes('正在处理'));assert.equal(answers,1);
 await page.evaluate(()=>{(window as any).processingApi.reset();});await page.waitForFunction(()=>Array.from(document.querySelectorAll('textarea')).every(e=>e.value===''));assert.equal(await question.inputValue(),'');assert.ok(!(await page.textContent('body'))!.includes('Current tenant private history'));pending?.end(JSON.stringify({request_id:'late-old-context',data:{answer:'STALE OLD TENANT RESPONSE',claims:[]}}));await page.waitForTimeout(100);assert.ok(!(await page.textContent('body'))!.includes('STALE OLD TENANT RESPONSE'));
 }finally{pending?.destroy();await browser?.close();server.closeAllConnections();await new Promise<void>(r=>server.close(()=>r()));}
});
