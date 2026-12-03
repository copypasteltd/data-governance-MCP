import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { passwordHash } from '../src/security.js';
import { identityFixture } from './repair-identity-fixture.test.js';

const skip = !process.env.TEST_DATABASE_URL || !process.env.TEST_ADMIN_DATABASE_URL;
test('DEV-REAUTH native PG: old session/CSRF order, wrong password, cross session, tenant rotation and concurrent credential change', {skip}, async () => {
  const f = await identityFixture();
  try {
    const role = (await f.pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
    assert.equal(role.rolsuper,false); assert.equal(role.rolbypassrls,false);
    f.app.patch('/api/v1/settings/tenant',async request => ({id:(await f.ctx.authenticate(request)).id}));
    f.app.post('/api/v1/uploads',async request => ({id:(await f.ctx.authenticate(request)).id}));
    const first = await f.session(), second = await f.session();
    const headers = { cookie:first.cookie,'x-csrf-token':first.csrf };
    const stale = await f.app.inject({method:'PATCH',url:'/api/v1/settings/tenant',headers:{...headers,'x-reauthenticated-at':new Date().toISOString()},payload:{}});
    assert.equal(stale.statusCode,428); assert.equal(stale.json().error.code,'REAUTH_REQUIRED');
    const badCsrf = await f.app.inject({method:'PATCH',url:'/api/v1/settings/tenant',headers:{cookie:first.cookie},payload:{}});
    assert.equal(badCsrf.statusCode,403); assert.equal(badCsrf.json().error.code,'CSRF_FAILED');
    assert.equal((await f.app.inject({method:'POST',url:'/api/v1/uploads',headers,payload:{}})).statusCode,200);
    const before = (await f.admin.query('SELECT reauthenticated_at FROM sessions WHERE id=$1',[first.id])).rows[0].reauthenticated_at.toISOString();
    const wrong = await f.app.inject({method:'POST',url:'/auth/reauth',headers,payload:{current_password:'not-the-password'}});
    assert.equal(wrong.statusCode,403);
    assert.equal((await f.admin.query('SELECT reauthenticated_at FROM sessions WHERE id=$1',[first.id])).rows[0].reauthenticated_at.toISOString(),before);
    const fresh = await f.app.inject({method:'POST',url:'/auth/reauth',headers,payload:{current_password:f.password}});
    assert.equal(fresh.statusCode,200,fresh.body); const at = fresh.json().data.reauthenticated_at;
    assert.equal((await f.app.inject({method:'PATCH',url:'/api/v1/settings/tenant',headers,payload:{}})).statusCode,200);
    assert.equal((await f.app.inject({method:'PATCH',url:'/api/v1/settings/tenant',headers:{cookie:second.cookie,'x-csrf-token':second.csrf},payload:{}})).statusCode,428);
    const changed = await f.app.inject({method:'POST',url:'/auth/tenant',headers,payload:{tenant_id:f.otherTenant}});
    assert.equal(changed.statusCode,200); assert.equal(changed.json().data.reauthenticated_at,at);
    const bearer = await f.app.inject({method:'POST',url:'/auth/reauth',headers:{authorization:'Bearer invalid'},payload:{current_password:f.password}});
    assert.equal(bearer.statusCode,403);
    // Hold the account row, let real asynchronous scrypt complete, then replace the credential before CAS can update.
    const racer = await f.session(); const blocker = await f.admin.connect();
    try {
      await blocker.query('BEGIN'); await blocker.query('SELECT id FROM accounts WHERE id=$1 FOR UPDATE',[f.subject]);
      const inflight = f.app.inject({method:'POST',url:'/auth/reauth',headers:{cookie:racer.cookie,'x-csrf-token':racer.csrf},payload:{current_password:f.password}});
      await blocker.query('UPDATE accounts SET credential_version=credential_version+1,password_hash=$2 WHERE id=$1',[f.subject,await passwordHash('New-password-'+randomUUID())]);
      await blocker.query('COMMIT'); const raced = await inflight;
      assert.notEqual(raced.statusCode,200);
    } finally { await blocker.query('ROLLBACK'); blocker.release(); }
    assert.equal((await f.app.inject({method:'GET',url:'/api/v1/me',headers:{cookie:second.cookie}})).statusCode,401);
  } finally { await f.close(); }
});

test('native PG password change: all previous Web sessions and OIDC grants, including current, are revoked atomically', {skip},async()=>{
  const f=await identityFixture();
  try{
    const first=await f.session(),second=await f.session();const headers={cookie:first.cookie,'x-csrf-token':first.csrf},grant='password-'+randomUUID();
    await f.admin.query('INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes)VALUES($1,$2,$3,$4,$5,$6)',[grant,f.subject,'repair-client',f.tenant,'http://127.0.0.1/api',['files:read']]);
    const changed=await f.app.inject({method:'POST',url:'/auth/password',headers,payload:{current_password:f.password,new_password:'Changed-password-'+randomUUID()}});
    assert.equal(changed.statusCode,200,changed.body);assert.equal(changed.json().data.sign_in_required,true);assert.equal(changed.json().data.revoked_sessions,'all_including_current');
    for(const session of [first,second])assert.equal((await f.app.inject({method:'GET',url:'/api/v1/me',headers:{cookie:session.cookie}})).statusCode,401);
    assert.ok((await f.admin.query('SELECT revoked_at FROM grant_bindings WHERE id=$1',[grant])).rows[0].revoked_at);
    assert.equal((await f.admin.query('SELECT credential_version FROM accounts WHERE id=$1',[f.subject])).rows[0].credential_version,2);
  }finally{await f.close();}
});
