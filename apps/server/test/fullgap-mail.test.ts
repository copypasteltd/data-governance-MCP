import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer,type Socket} from 'node:net';
import {randomBytes,randomUUID} from 'node:crypto';
import {identityFixture} from './repair-identity-fixture.test.js';
import {configureMailDelivery,createLocalSmtpTestEndpoint,deliverLifecycleMail,registerMailDelivery,resolveSmtpEndpoint} from '../src/mail-delivery.js';
const skip=!process.env.TEST_DATABASE_URL||!process.env.TEST_ADMIN_DATABASE_URL;
const CRLF=String.fromCharCode(13,10);
async function smtp(ack=true){let sessions=0,dataCount=0,body='';const sockets=new Set<Socket>();
 const server=createServer(socket=>{sessions++;sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.write('220 local.test ESMTP'+CRLF);let pending='',inData=false;
 socket.on('data',chunk=>{pending+=chunk;for(;;){const n=pending.indexOf(CRLF);if(n<0)break;const line=pending.slice(0,n);pending=pending.slice(n+2);
 if(inData){if(line==='.'){dataCount++;inData=false;if(ack)socket.write('250 accepted'+CRLF);}else body+=line+CRLF;continue;}
 if(line.startsWith('EHLO'))socket.write('250-local.test'+CRLF+'250 SIZE 100000'+CRLF);
 else if(line.startsWith('MAIL FROM:')||line.startsWith('RCPT TO:'))socket.write('250 ok'+CRLF);
 else if(line==='DATA'){inData=true;socket.write('354 continue'+CRLF);}
 else if(line==='QUIT')socket.end('221 goodbye'+CRLF);else socket.write('250 ok'+CRLF);
 }});});await new Promise<void>(resolve=>server.listen(0,'127.0.0.1',resolve));const port=(server.address()as {port:number}).port;
 return{port,get sessions(){return sessions;},get dataCount(){return dataCount;},get body(){return body;},close:async()=>{for(const socket of sockets)socket.destroy();await new Promise<void>(resolve=>server.close(()=>resolve()));}};}
test('G04 real local SMTP socket: accepted != read; stable Message-ID, CRLF rejected, timeout unknown never auto resend',{skip},async()=>{const f=await identityFixture();f.ctx.config.storageKey=randomBytes(32);const accepted=await smtp(),uncertain=await smtp(false);
 try{const {registerAccountLifecycle}=await import('../src/account-lifecycle.js');await registerAccountLifecycle(f.ctx);const e=createLocalSmtpTestEndpoint('127.0.0.1',accepted.port,300);await registerMailDelivery(f.ctx,{endpoints:[e],instance:{enabled:true,endpointId:e.id,sender:'sender@example.invalid'}});const s=await f.session(f.tenant,false);const create=async(email='recipient-'+randomUUID()+'@example.invalid')=>f.app.inject({method:'POST',url:'/api/v1/member-invitations',headers:{cookie:s.cookie,'x-csrf-token':s.csrf,'idempotency-key':randomUUID()},payload:{email,roles:['employee']}});
 const first=await create();assert.equal(first.statusCode,201,first.body);const id=first.json().data.id;const result=await deliverLifecycleMail(f.ctx,id);assert.equal(result.state,'sent');assert.equal(result.provider_accepted,true);assert.equal(result.recipient_read,false);assert.equal(accepted.dataCount,1);assert.ok(accepted.body.toLowerCase().includes(('Message-ID: <lifecycle-'+id+'@ekg.invalid>').toLowerCase()));
 await deliverLifecycleMail(f.ctx,id);assert.equal(accepted.sessions,1,'confirmed sends are not replayed');
 assert.equal((await create('safe@example.invalid'+CRLF+'Bcc: stolen@example.invalid')).statusCode,422);
 const e2=createLocalSmtpTestEndpoint('127.0.0.1',uncertain.port,200);const ctx2={...f.ctx};configureMailDelivery(ctx2,{endpoints:[e2],instance:{enabled:true,endpointId:e2.id,sender:'sender@example.invalid'}});
 const second=await create();assert.equal(second.statusCode,201,second.body);const unknownId=second.json().data.id;const timeout=await deliverLifecycleMail(ctx2,unknownId);assert.equal(timeout.state,'unknown');assert.equal(uncertain.dataCount,1);await deliverLifecycleMail(ctx2,unknownId);assert.equal(uncertain.sessions,1,'unknown delivery must not resend');
 await assert.rejects(resolveSmtpEndpoint(f.ctx,{id:'bad',host:'127.0.0.1',port:25,secure:false}),(error:any)=>error.code==='SMTP_ENDPOINT_REJECTED');
 const status=await f.app.inject({url:'/api/v1/settings/mail-delivery',headers:{cookie:s.cookie}});assert.equal(status.body.includes('password'),false);assert.equal(status.body.includes('ciphertext'),false);
 }finally{await accepted.close();await uncertain.close();await f.admin.query('DELETE FROM idempotency_keys WHERE tenant_id=ANY($1::uuid[])',[[f.tenant,f.otherTenant]]);await f.close();}
});
