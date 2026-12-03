import test from 'node:test';import assert from 'node:assert/strict';import http from 'node:http';import https from 'node:https';import dns from 'node:dns/promises';
import {secureIdpFetch,validateIdpPrivateAddresses} from '../src/enterprise-identity.js';
import {ApiError} from '../src/types.js';
const denied=(error:unknown)=>error instanceof ApiError&&error.code==='IDP_ADDRESS_DENIED';
test('IdP transport rejects nonHTTPS and reserved addresses even if explicit private allowlist names them',async()=>{
 for(const address of ['127.0.0.1','169.254.169.254','100.100.100.200','0.0.0.0','192.0.2.1','224.0.0.1','::1','::','fe80::1','fd00:ec2::254','::ffff:127.0.0.1','10.0.0.0/8','localhost'])assert.throws(()=>validateIdpPrivateAddresses([address]),denied,address);
 assert.doesNotThrow(()=>validateIdpPrivateAddresses(['10.1.2.3','172.16.0.2','192.168.1.2','fd12:3456::1']));
 await assert.rejects(()=>secureIdpFetch('http://127.0.0.1/token'),denied);
 await assert.rejects(()=>secureIdpFetch('https://127.0.0.1/token'),denied);
 for(const address of ['0.0.0.0','169.254.169.254','100.100.100.200','168.63.129.16','192.0.2.1','224.0.0.1'])await assert.rejects(()=>secureIdpFetch('https://'+address+'/token'),denied);
 for(const address of ['::1','::','fe80::1','fd00:ec2::254','::ffff:127.0.0.1','2001:1::1','2001:100::1','2001:db8::1','2002::1','3fff::1'])await assert.rejects(()=>secureIdpFetch('https://['+address+']/token'),denied);
 await assert.rejects(()=>secureIdpFetch('https://metadata.google.internal/token'),denied);
 await assert.rejects(()=>secureIdpFetch('https://user:secret@public.invalid/token'),denied);
});
test('IdP DNS all answers are checked each request; pinned connection cannot rebind after approval',async t=>{
 let lookups=0,requests=0;const resolver=t.mock.method(dns,'lookup',async()=>{lookups++;return lookups===1?[{address:'93.184.216.34',family:4}]:[{address:'127.0.0.1',family:4}];});
 const request=t.mock.method(https,'request',(_url:any,options:any,callback:any)=>{requests++;assert.equal(options.agent,false);assert.equal(options.rejectUnauthorized,true);const lookup=options.lookup;let pinned='';lookup('idp.example.invalid',{all:false},(err:any,address:string)=>{assert.equal(err,null);pinned=address;});assert.equal(pinned,'93.184.216.34');lookup('idp.example.invalid',{all:false},(_err:any,address:string)=>assert.equal(address,'93.184.216.34'));assert.equal(lookups,1,'socket lookup must not query DNS again');const req:any=new (requireEmitter())();req.destroy=()=>req;req.setTimeout=()=>req;req.end=()=>{queueMicrotask(()=>{const res:any=new (requireEmitter())();res.statusCode=200;res.headers={'content-type':'application/json'};res.destroy=()=>res;callback(res);res.emit('data',Buffer.from('{}'));res.emit('end');});return req;};return req;});
 try{await secureIdpFetch('https://idp.example.invalid/token');await assert.rejects(()=>secureIdpFetch('https://idp.example.invalid/token'),denied);assert.equal(lookups,2);assert.equal(requests,1);}finally{request.mock.restore();resolver.mock.restore();}
});
import {EventEmitter} from 'node:events';function requireEmitter(){return EventEmitter;}
test('real local HTTP IdP test transport never follows secret-bearing token redirect and enforces byte/time limits',async()=>{
 let received=0;const server=http.createServer((req,res)=>{if(req.url==='/stolen'){received++;res.end('{}');}else if(req.url==='/redirect'){res.writeHead(307,{location:'/stolen'});res.end();}else if(req.url==='/huge'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({data:'x'.repeat(70000)}));}else if(req.url==='/slow'){res.writeHead(200,{'content-type':'application/json'});res.write('{');}else{res.writeHead(200,{'content-type':'application/json'});res.end('{"ok":true}');}});await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));const root='http://127.0.0.1:'+(server.address()as any).port;
 try{assert.deepEqual(await secureIdpFetch(root+'/ok',{}, {allowLoopbackHttp:true}),{ok:true});await assert.rejects(()=>secureIdpFetch(root+'/redirect',{method:'POST',body:new URLSearchParams({client_secret:'synthetic-not-production'})},{allowLoopbackHttp:true}),error=>error instanceof ApiError&&error.code==='IDP_REDIRECT_DENIED');assert.equal(received,0);await assert.rejects(()=>secureIdpFetch(root+'/huge',{}, {allowLoopbackHttp:true}),error=>error instanceof ApiError&&error.code==='IDP_RESPONSE_LIMIT');const start=Date.now();await assert.rejects(()=>secureIdpFetch(root+'/slow',{}, {allowLoopbackHttp:true,timeoutMs:120}),error=>error instanceof ApiError&&error.code==='IDENTITY_PROVIDER_UNAVAILABLE');assert.ok(Date.now()-start<2000);}finally{server.closeAllConnections();await new Promise<void>(resolve=>server.close(()=>resolve()));}
});

test('IdP DNS mixed public/reserved answers reject before sending; exact private approval never widens to another private address',async t=>{
 let answers=[{address:'93.184.216.34',family:4},{address:'169.254.169.254',family:4}],requests=0;
 const resolver=t.mock.method(dns,'lookup',async()=>answers);
 const request=t.mock.method(https,'request',(_url:any,options:any,callback:any)=>{requests++;let pinned='';options.lookup('onprem.example.invalid',{all:false},(_err:any,address:string)=>{pinned=address;});assert.equal(pinned,'10.1.2.3');const req:any=new EventEmitter();req.destroy=()=>req;req.end=()=>{queueMicrotask(()=>{const res:any=new EventEmitter();res.statusCode=200;res.headers={};res.destroy=()=>res;callback(res);res.emit('data',Buffer.from('{"approved":true}'));res.emit('end');});};return req;});
 try{await assert.rejects(()=>secureIdpFetch('https://onprem.example.invalid/token'),denied);assert.equal(requests,0);answers=[{address:'10.1.2.3',family:4}];await assert.rejects(()=>secureIdpFetch('https://onprem.example.invalid/token'),denied);assert.equal(requests,0);assert.deepEqual(await secureIdpFetch('https://onprem.example.invalid/token',{}, {allow_private_addresses:['10.1.2.3']}),{approved:true});answers=[{address:'10.1.2.4',family:4}];await assert.rejects(()=>secureIdpFetch('https://onprem.example.invalid/token',{}, {allow_private_addresses:['10.1.2.3']}),denied);assert.equal(requests,1);}finally{request.mock.restore();resolver.mock.restore();}
});
test('IdP DNS wall deadline prevents a delayed resolver from sending token bytes after timeout',async t=>{
 let release:(value:any)=>void=()=>{};const pending=new Promise<any>(resolve=>{release=resolve;});let sent=0;
 const resolver=t.mock.method(dns,'lookup',()=>pending),request=t.mock.method(https,'request',()=>{sent++;throw new Error('must never dispatch after DNS deadline');});
 try{await assert.rejects(()=>secureIdpFetch('https://slow-dns.example.invalid/token',{method:'POST',body:new URLSearchParams({client_secret:'synthetic-secret'})},{timeoutMs:60}),error=>error instanceof ApiError&&error.code==='IDENTITY_PROVIDER_UNAVAILABLE');release([{address:'93.184.216.34',family:4}]);await new Promise<void>(resolve=>setImmediate(resolve));assert.equal(sent,0);}finally{release([]);resolver.mock.restore();request.mock.restore();}
});
