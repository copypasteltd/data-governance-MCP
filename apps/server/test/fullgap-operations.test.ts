import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,randomUUID} from 'node:crypto';
import {identityFixture} from './repair-identity-fixture.test.js';
import {registerOperationRecovery,registerOperationAdapter,operationDigest} from '../src/operation-recovery.js';
const skip=!process.env.TEST_DATABASE_URL||!process.env.TEST_ADMIN_DATABASE_URL;
test('G05 real PG: restart/session recovery metadata bounded; exact actor/tenant and changed authority block reconcile without replay',{skip},async()=>{const f=await identityFixture();f.ctx.config.storageKey=randomBytes(32);let probes=0;
 try{registerOperationAdapter(f.ctx,'member.invitation',{roles:['tenant_admin'],inspect:async()=>{probes++;return{found:false};}});await registerOperationRecovery(f.ctx);const s=await f.session(f.tenant,false),headers={cookie:s.cookie,'x-csrf-token':s.csrf};
 const prepared=await f.app.inject({method:'POST',url:'/api/v1/operations/prepare',headers,payload:{operation:'member.invitation',request_key:randomUUID(),payload_digest:operationDigest({roles:['employee']})}});assert.equal(prepared.statusCode,200,prepared.body);const row=prepared.json().data;assert.equal('body' in row,false);
 const later=await f.session(f.tenant,false),other=await f.session(f.otherTenant,false);const listed=await f.app.inject({url:'/api/v1/operations',headers:{cookie:later.cookie}});assert.equal(listed.json().data.items[0].id,row.id);
 assert.equal((await f.app.inject({url:'/api/v1/operations/'+row.id,headers:{cookie:other.cookie}})).statusCode,404);
 const observed=(await f.app.inject({url:'/api/v1/operations/'+row.id,headers:{cookie:later.cookie}})).json().data;assert.equal(observed.responsibility_allowed,true);
 const checked=await f.app.inject({method:'POST',url:'/api/v1/operations/'+row.id+'/reconcile',headers:{cookie:later.cookie,'x-csrf-token':later.csrf},payload:{confirm_operation_id:row.id,observed_context_digest:observed.current_context_digest}});assert.equal(checked.statusCode,200,checked.body);assert.equal(checked.json().data.mutation_replayed,false);assert.equal(probes,1);
 await f.admin.query("UPDATE memberships SET roles=ARRAY['employee']::text[] WHERE tenant_id=$1 AND account_id=$2",[f.tenant,f.subject]);
 const denied=await f.app.inject({method:'POST',url:'/api/v1/operations/'+row.id+'/reconcile',headers:{cookie:later.cookie,'x-csrf-token':later.csrf},payload:{confirm_operation_id:row.id,observed_context_digest:observed.current_context_digest}});assert.equal(denied.statusCode,403,denied.body);assert.equal(probes,1);
 const raw=(await f.admin.query('SELECT * FROM operation_recovery WHERE id=$1',[row.id])).rows[0];assert.equal(Object.keys(raw).some(k=>/password|token|body|payload$/.test(k)),false);
 }finally{await f.admin.query('DELETE FROM operation_recovery WHERE tenant_id=ANY($1::uuid[])',[[f.tenant,f.otherTenant]]);await f.close();}
});
