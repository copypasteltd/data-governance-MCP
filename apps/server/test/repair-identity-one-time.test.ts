import test from 'node:test';
import assert from 'node:assert/strict';

test('ONE-TIME: real account lifecycle module must expose bounded private-delivery implementation', async () => {
  const path = '../src/account-lifecycle.js';
  const module = await import(path);
  assert.equal(typeof module.registerAccountLifecycle,'function');
  const delivery=await import('../src/mail-delivery.js');
  assert.equal(typeof delivery.readLifecycleDelivery,'function');
});

const skip=!process.env.TEST_DATABASE_URL||!process.env.TEST_ADMIN_DATABASE_URL;
test('ONE-TIME native PG: hash-only invite recipient binding, atomic consume, reset anti-enumeration and credential revocation', {skip},async()=>{
  const [{identityFixture},{registerAccountLifecycle},{readLifecycleDelivery},{randomUUID,randomBytes},{readFile,readdir},{join},{sha256,verifyPassword,secretToken}]=await Promise.all([
    import('./repair-identity-fixture.test.js'),import('../src/account-lifecycle.js'),import('../src/mail-delivery.js'),import('node:crypto'),import('node:fs/promises'),import('node:path'),import('../src/security.js'),
  ]);
  const f=await identityFixture();f.ctx.config.storageKey=randomBytes(32);
  const ip='127.'+(1+Math.floor(Math.random()*200))+'.'+Math.floor(Math.random()*256)+'.'+(1+Math.floor(Math.random()*200));
  const inject=(options:{method?:any;url:string;headers?:Record<string,string>;payload?:Record<string,unknown>})=>f.app.inject({...options,remoteAddress:ip});
  try{
    await registerAccountLifecycle(f.ctx);
    const session=await f.session(f.tenant,false),headers={cookie:session.cookie,'x-csrf-token':session.csrf};
    const recipient='invite-'+randomUUID()+'@example.invalid',originalInvitationKey='one-time-invite-'+randomUUID();
    const invitationHeaders={...headers,'idempotency-key':originalInvitationKey};
    const invitationInput={email:recipient,roles:['employee'],expires_in_seconds:600};
    const created=await inject({method:'POST',url:'/api/v1/member-invitations',headers:invitationHeaders,payload:invitationInput});
    assert.equal(created.statusCode,201,created.body);const metadata=created.json().data;
    assert.equal(metadata.delivery,'private_outbox');assert.equal(metadata.token_delivered,false);assert.equal('token' in metadata,false);
    const reused=await inject({method:'POST',url:'/api/v1/member-invitations',headers:invitationHeaders,payload:invitationInput});
    assert.equal(reused.statusCode,201,reused.body);assert.equal(reused.json().data.id,metadata.id,'same original request key reuses invitation responsibility');
    const delivery=await readLifecycleDelivery(f.ctx,metadata.id);
    const outbox=(await f.admin.query('SELECT envelope FROM lifecycle_mail_outbox WHERE id=$1',[metadata.id])).rows[0];
    assert.equal(JSON.stringify(outbox.envelope).includes(delivery.token),false);assert.equal(JSON.stringify(outbox.envelope).includes(recipient),false);
    const raw=await readFile(join(f.dir,'private','account-lifecycle-outbox',metadata.id+'.json'),'utf8');assert.equal(raw.includes(delivery.token),false);assert.equal(raw.includes(recipient),false);
    const record=(await f.admin.query('SELECT token_hash FROM account_lifecycle_tokens WHERE id=$1',[metadata.id])).rows[0];assert.equal(record.token_hash,sha256(delivery.token));assert.notEqual(record.token_hash,delivery.token);
    const naked=await f.pool.query('SELECT id FROM account_lifecycle_tokens');assert.equal(naked.rowCount,0,'nonsuper RLS has no public token listing');
    const claimedPassword='Claimed-password-'+randomUUID();
    const attempts=await Promise.all([1,2].map(()=>inject({method:'POST',url:'/auth/invitations/consume',payload:{token:delivery.token,password:claimedPassword,name:'Recipient'}})));
    assert.equal(attempts.filter(x=>x.statusCode===200).length,1,attempts.map(x=>x.statusCode).join(','));
    const joined=(await f.admin.query('SELECT id,password_hash FROM accounts WHERE email=$1',[recipient])).rows[0];f.seededAccounts.push(joined.id);
    assert.equal(await verifyPassword(claimedPassword,joined.password_hash),true);
    assert.equal((await f.admin.query('SELECT account_id FROM memberships WHERE tenant_id=$1 AND account_id=$2',[f.tenant,joined.id])).rowCount,1);
    assert.equal((await inject({method:'POST',url:'/auth/invitations/consume',payload:{token:delivery.token,password:claimedPassword}})).statusCode,400);
    await assert.rejects(readLifecycleDelivery(f.ctx,metadata.id),/Lifecycle delivery unavailable/,'consumed credentials cannot be re-read through PG private delivery');
    // A known existing email never authorizes password replacement or reactivation.
    const originalExistingKey='one-time-existing-'+randomUUID();
    const existing=await inject({method:'POST',url:'/api/v1/member-invitations',headers:{...headers,'idempotency-key':originalExistingKey},payload:{email:f.email,roles:['employee'],expires_in_seconds:600}});
    assert.equal(existing.statusCode,201,existing.body);const existingDelivery=await readLifecycleDelivery(f.ctx,existing.json().data.id);
    assert.equal((await inject({method:'POST',url:'/auth/invitations/consume',payload:{token:existingDelivery.token,password:'attacker-password-'+randomUUID()}})).statusCode,403);
    assert.equal(await verifyPassword(f.password,(await f.admin.query('SELECT password_hash FROM accounts WHERE id=$1',[f.subject])).rows[0].password_hash),true);
    // Anti-enumeration is identical to nonexistent accounts and never exposes a recovery token.
    const requested=await inject({method:'POST',url:'/auth/password-reset/request',payload:{email:f.email}});
    const absent=await inject({method:'POST',url:'/auth/password-reset/request',payload:{email:'missing-'+randomUUID()+'@example.invalid'}});
    assert.equal(requested.statusCode,202);assert.equal(absent.statusCode,202);assert.deepEqual(requested.json().data,absent.json().data);assert.equal('token' in requested.json().data,false);
    const reset=(await f.admin.query("SELECT id FROM account_lifecycle_tokens WHERE account_id=$1 AND purpose='password_reset' ORDER BY created_at DESC LIMIT 1",[f.subject])).rows[0];assert.ok(reset);
    const resetDelivery=await readLifecycleDelivery(f.ctx,reset.id);
    const oldSession=await f.session();const grant='repair-'+randomUUID();
    await f.admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes)VALUES($1,$2,$3,$4,$5,$6)',[grant,f.subject,'repair-client',f.tenant,'http://127.0.0.1/api',['files:read']]);
    await f.admin.query("INSERT INTO oidc_artifacts(model,id,payload,grant_id,expires_at)VALUES('RefreshToken',$1,$2,$3,now()+interval '1 hour')",['artifact-'+grant,{accountId:f.subject},grant]);
    const newPassword='Reset-password-'+randomUUID();
    const resets=await Promise.all([1,2].map(()=>inject({method:'POST',url:'/auth/password-reset/consume',payload:{token:resetDelivery.token,new_password:newPassword}})));
    assert.equal(resets.filter(x=>x.statusCode===200).length,1,resets.map(x=>x.statusCode).join(','));
    assert.equal((await inject({method:'GET',url:'/api/v1/me',headers:{cookie:oldSession.cookie}})).statusCode,401);
    const account=(await f.admin.query('SELECT password_hash,credential_version FROM accounts WHERE id=$1',[f.subject])).rows[0];assert.equal(account.credential_version,2);assert.equal(await verifyPassword(newPassword,account.password_hash),true);
    assert.ok((await f.admin.query('SELECT revoked_at FROM grant_bindings WHERE id=$1',[grant])).rows[0].revoked_at);
    assert.equal((await f.admin.query('SELECT id FROM oidc_artifacts WHERE grant_id=$1',[grant])).rowCount,0);
    await assert.rejects(readLifecycleDelivery(f.ctx,reset.id),/Lifecycle delivery unavailable/,'reset consumption must also close private PG delivery');
    // Expiry cannot be bypassed by a still-present private delivery envelope.
    const expired=secretToken(),expiredId=randomUUID();
    await f.admin.query("INSERT INTO account_lifecycle_tokens(id,purpose,token_hash,recipient_email,account_id,credential_version,created_at,expires_at)VALUES($1,'password_reset',$2,$3,$4,2,now()-interval '2 hours',now()-interval '1 hour')",[expiredId,sha256(expired),f.email,f.subject]);
    assert.equal((await inject({method:'POST',url:'/auth/password-reset/consume',payload:{token:expired,new_password:'Expired-password-'+randomUUID()}})).statusCode,400);
    assert.equal((await f.admin.query('SELECT credential_version FROM accounts WHERE id=$1',[f.subject])).rows[0].credential_version,2);
    const files=await readdir(join(f.dir,'private','account-lifecycle-outbox'));assert.equal(files.includes(reset.id+'.json'),false);
  }finally{await f.admin.query('DELETE FROM idempotency_keys WHERE tenant_id=ANY($1::uuid[]) AND actor_id=$2',[[f.tenant,f.otherTenant],f.subject]);await f.close();}
});
