import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes,randomUUID } from 'node:crypto';
import { generate } from 'otplib';
import { identityFixture } from './repair-identity-fixture.test.js';
import { registerEnterpriseIdentity } from '../src/enterprise-identity.js';

test('PG real RLS MFA enrollment, CSRF-first, challenge-only, concurrent replay and recovery one-time',async()=>{
 const f=await identityFixture();f.ctx.config.storageKey=randomBytes(32);await registerEnterpriseIdentity(f.ctx,{mfaEnabled:true});
 try{
  const role=(await f.pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);
  const session=await f.session(f.tenant,false),headers={cookie:session.cookie,'x-csrf-token':session.csrf,origin:f.ctx.config.publicUrl};
  const invalid=await f.app.inject({method:'POST',url:'/auth/mfa/setup',headers:{cookie:session.cookie},payload:{current_password:'wrong'}});assert.equal(invalid.json().error.code,'CSRF_FAILED');
  const setup=await f.app.inject({method:'POST',url:'/auth/mfa/setup',headers,payload:{current_password:f.password}});assert.equal(setup.statusCode,200);const secret=setup.json().data.secret;assert.ok(secret);
  assert.equal((await f.pool.query('SELECT * FROM account_mfa WHERE account_id=$1',[f.subject])).rowCount,0,'RLS does not expose MFA secret without exact account');
  const stored=(await f.admin.query('SELECT secret_cipher FROM account_mfa WHERE account_id=$1',[f.subject])).rows[0].secret_cipher;assert.ok(!stored.includes(secret));
  const otp=await generate({secret});
  const bad=await f.app.inject({method:'POST',url:'/auth/mfa/confirm',headers,payload:{current_password:f.password,otp:'invalid'}});assert.equal(bad.statusCode,422);
  const confirm=await f.app.inject({method:'POST',url:'/auth/mfa/confirm',headers,payload:{current_password:f.password,otp}});assert.equal(confirm.statusCode,200);const recovery=confirm.json().data.recovery_codes;assert.equal(recovery.length,10);
  assert.equal((await f.app.inject({url:'/api/v1/me',headers:{cookie:session.cookie}})).statusCode,401);
  const login=async()=>f.app.inject({method:'POST',url:'/auth/login',payload:{email:f.email,password:f.password}});
  const first=await login();assert.equal(first.statusCode,200);assert.equal(first.json().data.mfa_required,true);assert.ok(!first.cookies.some(c=>c.name==='ekg_session'&&c.value));
  const cookie='ekg_mfa_challenge='+first.cookies.find(c=>c.name==='ekg_mfa_challenge')!.value,csrf=first.json().data.csrf_token;
  const denied=await f.app.inject({method:'POST',url:'/auth/mfa/complete',headers:{cookie},payload:{otp}});assert.equal(denied.json().error.code,'CSRF_FAILED');
  const complete=()=>f.app.inject({method:'POST',url:'/auth/mfa/complete',headers:{cookie,'x-csrf-token':csrf},payload:{recovery_code:recovery[0]}});
  const concurrent=await Promise.all([complete(),complete()]);assert.deepEqual(concurrent.map(r=>r.statusCode).sort(),[200,401]);
  const success=concurrent.find(r=>r.statusCode===200)!;const logged=success.cookies.find(c=>c.name==='ekg_session')!.value;assert.equal((await f.app.inject({url:'/api/v1/me',headers:{cookie:'ekg_session='+logged}})).statusCode,200);
  const second=await login(),again=await f.app.inject({method:'POST',url:'/auth/mfa/complete',headers:{cookie:'ekg_mfa_challenge='+second.cookies.find(c=>c.name==='ekg_mfa_challenge')!.value,'x-csrf-token':second.json().data.csrf_token},payload:{recovery_code:recovery[0]}});assert.equal(again.json().error.code,'MFA_INVALID');
  const hashes=(await f.admin.query('SELECT recovery_hashes FROM account_mfa WHERE account_id=$1',[f.subject])).rows[0].recovery_hashes;assert.equal(hashes.length,9);assert.ok(!hashes.includes(recovery[0]));
 }finally{await f.close();}
});
