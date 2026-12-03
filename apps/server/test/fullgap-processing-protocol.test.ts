import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { cosineSimilarity, validateGroundedAnswer } from '../src/semantic.js';
import { sealProcessorSecret, openProcessorSecret, createProcessingGateway, scanClamAv } from '../src/processing-gateway.js';

test('O02 cosine validates dimensions, finite values and nonzero norms; symmetric deterministic bounds', () => {
  for (const a of [[], [0,0], [NaN,1], [Infinity,1]]) assert.throws(()=>cosineSimilarity(a,[1,0]));
  assert.throws(()=>cosineSimilarity([1],[1,2]));
  for(let i=1;i<=100;i++) { const a=[i,-i/3,1],b=[2,i/5,-1]; const x=cosineSimilarity(a,b); assert.ok(Number.isFinite(x)&&x>=-1&&x<=1); assert.equal(x,cosineSimilarity(b,a)); assert.ok(Math.abs(cosineSimilarity(a,a)-1)<1e-12); }
  assert.equal(cosineSimilarity([1e300,1e300],[1e300,-1e300]),0);
});
test('O03 exact source version locator quote allowset rejects invented citations',()=>{
 const refs=[{source_id:'s1',version_id:'v1',locator:{type:'page',page:1},text:'Grounded source quote.'}];
 const valid={claims:[{quote:'Grounded source quote.',source_id:'s1',version_id:'v1',locator:{type:'page',page:1}}]};
 assert.deepEqual(validateGroundedAnswer(valid,refs).claims,valid.claims);
 for(const claim of [{...valid.claims[0],quote:'Invented'},{...valid.claims[0],version_id:'v2'},{...valid.claims[0],locator:{type:'page',page:9}},{...valid.claims[0],source_id:'unknown'}]) assert.throws(()=>validateGroundedAnswer({claims:[claim]},refs));
 assert.equal(validateGroundedAnswer({claims:[]},refs).answer,'无足够依据，无法作答。');
});
test('processor AEAD binds tenant, kind, revision and never emits plaintext',()=>{
 const key=randomBytes(32),bind={tenant_id:'t',kind:'chat',revision:1};const v=sealProcessorSecret(key,bind,'protocol-test-key');assert.ok(!v.includes('protocol-test-key'));assert.equal(openProcessorSecret(key,bind,v),'protocol-test-key');
 for(const b of [{...bind,tenant_id:'u'},{...bind,kind:'ocr'},{...bind,revision:2}])assert.throws(()=>openProcessorSecret(key,b,v));
});
test('O02/O03 real local HTTP protocol counterpart: no write before authorization, dimension checks, no redirect',async()=>{
 let received=0;const server=http.createServer(async(req,res)=>{let body='';for await(const b of req)body+=b;received++;const x=JSON.parse(body);res.setHeader('content-type','application/json');if(req.url==='/v1/embeddings')res.end(JSON.stringify({data:x.input.map((_:string,index:number)=>({index,embedding:[1,0,0]}))}));else res.end(JSON.stringify({choices:[{message:{content:JSON.stringify({claims:[]})}}]}));});
 await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));const port=(server.address() as net.AddressInfo).port;
 const gateway=createProcessingGateway({openai:{base_url:'http://127.0.0.1:'+port+'/v1/',protocol:'openai'}},{allowLoopbackHttp:true});
 try{await assert.rejects(()=>gateway.embed({root_id:'openai',model:'test',secret:'test',dimensions:3},['private'],async()=>{throw new Error('deny');}));assert.equal(received,0);
 assert.deepEqual(await gateway.embed({root_id:'openai',model:'test',secret:'test',dimensions:3},['private'],async()=>{}),[[1,0,0]]);assert.equal(received,1);
 await assert.rejects(()=>gateway.embed({root_id:'openai',model:'test',secret:'test',dimensions:2},['private'],async()=>{}));
 assert.deepEqual(await gateway.chat({root_id:'openai',model:'test',secret:'test'},'question',[],async()=>{}),{claims:[]});
 }finally{await new Promise<void>(r=>server.close(()=>r()));}
});
test('O10 real native TCP INSTREAM counterpart distinguishes clean infected error and authorization denial',async()=>{
 let mode='OK',received=0;const server=net.createServer(s=>{let data=Buffer.alloc(0);s.on('data',b=>{data=Buffer.concat([data,b]);const prefix=Buffer.from('zINSTREAM\0');if(data.length<prefix.length||!data.subarray(0,prefix.length).equals(prefix))return;let at=prefix.length;while(at+4<=data.length){const n=data.readUInt32BE(at);at+=4;if(n===0){received++;s.end('stream: '+mode+'\0');return;}if(at+n>data.length)return;at+=n;}});});await new Promise<void>(r=>server.listen(0,'127.0.0.1',r));
 try{const endpoint={host:'127.0.0.1',port:(server.address() as net.AddressInfo).port};
 await assert.rejects(()=>scanClamAv(endpoint,Buffer.from('bytes'),async()=>{throw new Error('denied');}));assert.equal(received,0);
 assert.equal((await scanClamAv(endpoint,Buffer.from('bytes'),async()=>{})).scan_state,'passed');
 mode='Eicar-Test-Signature FOUND';assert.equal((await scanClamAv(endpoint,Buffer.from('EICAR protocol fixture'),async()=>{})).scan_state,'infected');
 mode='engine failure ERROR';await assert.rejects(()=>scanClamAv(endpoint,Buffer.from('bytes'),async()=>{}));
 mode='OK';let checks=0;await assert.rejects(()=>scanClamAv(endpoint,Buffer.alloc(256*1024,65),async()=>{if(++checks>=6)throw new Error('JOB_LEASE_LOST');}));
 }finally{await new Promise<void>(r=>server.close(()=>r()));}
});
