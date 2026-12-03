import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, randomBytes, createHash } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Actor, Role } from '@ekg/contracts';
import { ApiError, type Context } from '../src/types.js';
import { audit, transaction } from '../src/db.js';
import { authentication } from '../src/auth.js';
import { assertSpace, assertVersion } from '../src/authz.js';
import { assertEmergencyHardPolicyGate, registerEmergencyDenials } from '../src/emergency-deny.js';
import { assertDeclassifiedKnowledge, declassificationDigest, registerDeclassification } from '../src/declassification.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
type User = { token: string; csrf: string; actor: Actor };
test('native PG FRACL06: audit write failure commits deny; recovery fails closed; current PDP and tenant boundaries remain', { skip: !enabled, timeout: 60000 }, async t => {
 const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
 const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 5 });
 const tenant = randomUUID(), foreignTenant = randomUUID(), space = randomUUID(), parent = randomUUID(), child = randomUUID();
 const file = randomUUID(), version = randomUUID(), derivedFile = randomUUID(), derived = randomUUID();
 const app = Fastify({ logger: false }), users: Record<string, User> = {}; let auditFault: 'none' | 'all' | 'revoke' = 'none';
 const ctx: Context = { app, pool, config: { port:0,host:'127.0.0.1',publicUrl:'http://127.0.0.1:39876',allowedOrigins:['http://127.0.0.1:39876'],databaseUrl:process.env.TEST_DATABASE_URL!,dataDir:'.',sessionKey:randomBytes(32).toString('base64url'),storageKey:randomBytes(32),production:false,trustedProxy:[],jobEnabled:false }, tx: transaction(pool),
  authenticate: request => authentication(ctx)(request),
  audit: async (db, actor, action, resource, detail) => { if (auditFault === 'all' || auditFault === 'revoke' && action === 'emergency_denial.revoked') { await db.query('SELECT 1/0'); throw new Error('audit storage unavailable'); } return audit(db, actor, action, resource, detail); }
 };
 await app.register(cookie);
 app.setErrorHandler((error: any, _req, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 503).send({ error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'AUDIT_UNAVAILABLE' } }));
 const clone = (who = 'admin') => ({ ...users[who]!.actor, roles: [...users[who]!.actor.roles], group_ids: [] });
 const call = (method: 'GET' | 'POST', url: string, payload?: Record<string, unknown>, who = 'admin', key = randomUUID()) => app.inject({ method, url, ...(payload === undefined ? {} : { payload }), headers: { cookie: 'ekg_session=' + users[who]!.token, 'x-csrf-token': users[who]!.csrf, origin: ctx.config.publicUrl, 'idempotency-key': key, 'if-match':'1' } });
 const data = (response: any) => { assert.equal(response.statusCode, 200, response.body); return response.json().data; };
 const pdp = (action = 'read', who = 'reader', id = version) => { const actor = clone(who); return ctx.tx(actor, db => assertVersion(db, actor, id, action)); };
 const denied = (fn: () => Promise<unknown>) => assert.rejects(fn, e => e instanceof ApiError && [403,404].includes(e.status));
 const create = async (type: string, id: string, key = randomUUID(), reason = 'Incident containment') => data(await call('POST', '/api/v1/emergency-denials', { target_type: type, target_id: id, reason }, 'admin', key));
 const revoke = (id: string) => call('POST', '/api/v1/emergency-denials/' + id + '/revoke', { reason: 'Incident remediated and verified' });
 try {
  const role = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0]; assert.equal(role.rolsuper, false); assert.equal(role.rolbypassrls, false);
  await seed.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4),($5,$6,$7,$4)', [tenant, 'Emergency synthetic', 'emergency-' + tenant, { ai_enabled: true }, foreignTenant, 'Foreign synthetic', 'emergency-' + foreignTenant]);
  for (const [name, role, tid] of [['admin','tenant_admin',tenant],['reviewer','tenant_admin',tenant],['reader','employee',tenant],['outsider','employee',tenant],['foreign','tenant_admin',foreignTenant]] as const) {
   const id = randomUUID(), session = randomUUID(), token = randomBytes(32).toString('base64url'), csrf = randomUUID();
   await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-not-a-password']);
   await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(),tid,id,[role]]);
   await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,reauthenticated_at)VALUES($1,$2,$3,$4,$5,now()+interval '1 hour',now())", [session,createHash('sha256').update(token).digest('hex'),id,tid,csrf]);
   users[name] = { token, csrf, actor: { id, session_id:session, tenant_id:tid, email:id+'@test.invalid', name, kind:'web', platform_admin:false, roles:[role as Role], scopes:[], group_ids:[] } };
  }
  const policy = { allow_users:[users.admin!.actor.id, users.reviewer!.actor.id, users.reader!.actor.id], actions:['read','write','download'], ai_allowed:true };
  await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space,tenant,'Emergency source',users.admin!.actor.id,policy]);
  await seed.query('INSERT INTO directories(id,tenant_id,space_id,name)VALUES($1,$2,$3,$4)', [parent,tenant,space,'Ancestor']);
  await seed.query('INSERT INTO directories(id,tenant_id,space_id,parent_id,name)VALUES($1,$2,$3,$4,$5)', [child,tenant,space,parent,'Child']);
  for (const [fid,vid,source] of [[file,version,{scan_state:'passed'}],[derivedFile,derived,{scan_state:'passed',source_version_ids:[version]}]] as const) {
   await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id)VALUES($1,$2,$3,$4,$5,$6)', [fid,tenant,space,'Synthetic.txt',users.reader!.actor.id,child]);
   await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,state,security_state,processing_state,storage_state,source)VALUES($1,$2,$3,$4,$5,'Synthetic.txt',10,$6,'PRIVATE_MARKER','released','passed','complete','local',$7)", [vid,tenant,fid,space,users.reader!.actor.id,'e'.repeat(64),source]);
   await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1',[fid,vid]);
  }
  await registerEmergencyDenials(ctx); await registerDeclassification(ctx); await app.ready();
  await pdp(); await denied(() => pdp('read','outsider'));
  let first: any; const key = randomUUID(); const input = {target_type:'file',target_id:file,reason:'Incident containment'};
  await t.test('audit SQL failure commits block+epoch; no false audit; same key reuses and conflict is 409', async () => {
   auditFault = 'all'; const before=(await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1',[tenant])).rows[0].authz_epoch;
   first = await create('file',file,key); assert.equal(first.state,'blocked_audit_pending'); assert.equal(first.audit_pending,true); assert.equal(first.audit_id,null);
   const row=(await seed.query('SELECT * FROM emergency_denials WHERE tenant_id=$1 AND id=$2',[tenant,first.id])).rows[0]; assert.equal(row.revoked_at,null); assert.equal(row.audit_pending,true); assert.equal(row.key_hash,createHash('sha256').update(key).digest('hex'));
   assert.equal((await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1',[tenant])).rows[0].authz_epoch,before+1);
   assert.equal((await seed.query('SELECT count(*)::int n FROM audit_events WHERE tenant_id=$1 AND resource_id=$2',[tenant,first.id])).rows[0].n,0);
   assert.equal((await create('file',file,key)).id,first.id);
   assert.equal((await call('POST','/api/v1/emergency-denials',{...input,reason:'Different payload'},'admin',key)).statusCode,409);
   assert.equal((await seed.query('SELECT count(*)::int n FROM emergency_denials WHERE tenant_id=$1',[tenant])).rows[0].n,1);
   await denied(() => pdp()); await denied(() => pdp('read','reader',derived));
   const actor=clone(); await ctx.tx(actor,db=>assertVersion(db,actor,version,'review'));
  });
  await t.test('failed recovery and reconcile cannot clear pending or restore access; partial audit rolls back', async () => {
   assert.equal((await revoke(first.id)).statusCode,503);
   assert.equal((await call('POST','/api/v1/emergency-denials/'+first.id+'/reconcile-audit',{})).statusCode,503);
   auditFault='revoke'; assert.equal((await revoke(first.id)).statusCode,503);
   const row=(await seed.query('SELECT audit_pending,revoked_at FROM emergency_denials WHERE tenant_id=$1 AND id=$2',[tenant,first.id])).rows[0]; assert.equal(row.audit_pending,true); assert.equal(row.revoked_at,null);
   assert.equal((await seed.query('SELECT count(*)::int n FROM audit_events WHERE tenant_id=$1 AND resource_id=$2',[tenant,first.id])).rows[0].n,0);
   await denied(() => pdp());
  });
  await t.test('current admin explicitly reconciles; audited recovery restores only preexisting entitlement', async () => {
   auditFault='none'; const reconciled=data(await call('POST','/api/v1/emergency-denials/'+first.id+'/reconcile-audit',{})); assert.equal(reconciled.audit_pending,false); assert.equal(reconciled.state,'blocked'); assert.ok(reconciled.audit_id);
   await denied(() => pdp()); const recovered=data(await revoke(first.id)); assert.equal(recovered.state,'revoked'); assert.ok(recovered.revoke_audit_id);
   await pdp(); await denied(() => pdp('read','outsider')); assert.equal((await create('file',file,key)).state,'revoked');
  });
  await t.test('space/version/ancestor directory and recursive source gates deny while metadata governance remains available', async () => {
   for (const [type,id] of [['space',space],['version',version],['directory',parent]]) {
    const block=await create(type!,id!); assert.equal(block.state,'blocked'); await denied(()=>pdp()); await denied(()=>pdp('read','reader',derived));
    const actor=clone(); await ctx.tx(actor,db=>assertSpace(db,actor,space,'manage')); await ctx.tx(actor,db=>assertVersion(db,actor,version,'review'));
    if(type==='space')for(const action of ['read','write','draft','ai','review_content','request_access'])await denied(()=>ctx.tx(actor,db=>assertSpace(db,actor,space,action)));
    await denied(()=>ctx.tx(actor,db=>assertEmergencyHardPolicyGate(db,actor,{space_id:space,file_id:file,version_id:version,directory_id:child})));
    data(await revoke(block.id)); await pdp();
   }
  });
  await t.test('released sanitized artifact cannot waive file/version/ancestor emergency hard denies', async () => {
   const targetSpace=randomUUID();
   await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)',[targetSpace,tenant,'Sanitized target',users.admin!.actor.id,{...policy,allow_users:[...policy.allow_users,users.outsider!.actor.id]}]);
   const raw={target_space_id:targetSpace,source_version_ids:[version],title:'Sanitized artifact',body:'Public in tenant manual wording only',reason:'Independent exact manual review',source_approvals:[{source_version_id:version,released_conditions:['source_audience','source_tag_membership'] as ('source_audience'|'source_tag_membership')[]}]};
   const created=data(await call('POST','/api/v1/declassifications',{...raw,content_digest:declassificationDigest(raw)}));
   const released=data(await call('POST','/api/v1/declassifications/'+created.id+'/decisions',{decision:'release',reason:'Exact wording verified',snapshot_revision:1},'reviewer'));
   const read=()=>{const actor=clone('outsider');return ctx.tx(actor,async db=>{const row=(await db.query('SELECT * FROM knowledge_entries WHERE tenant_id=$1 AND id=$2',[tenant,released.published_entry_id])).rows[0];return assertDeclassifiedKnowledge(db,actor,row,'read');});};
   assert.equal((await read()).body,raw.body); await denied(()=>pdp('read','outsider'));
   for(const [type,id]of [['file',file],['version',version],['directory',parent],['space',space]]){
    const block=await create(type!,id!); await denied(read); data(await revoke(block.id)); assert.equal((await read()).body,raw.body);
   }
  });
  await t.test('body role/freshness/current admin/tenant and RLS checks never grant or broaden access', async () => {
   assert.equal((await call('POST','/api/v1/emergency-denials',{...input,roles:['tenant_admin']})).statusCode,422);
   assert.equal((await call('POST','/api/v1/emergency-denials',input,'outsider')).statusCode,403);
   assert.equal((await call('GET','/api/v1/emergency-denials',undefined,'reader')).statusCode,403);
   assert.equal((await call('GET','/api/v1/emergency-denials/'+first.id,undefined,'foreign')).statusCode,404);
   assert.equal((await call('POST','/api/v1/emergency-denials',input,'foreign')).statusCode,404);
   await seed.query("UPDATE sessions SET reauthenticated_at=now()-interval '6 minutes' WHERE id=$1",[users.admin!.actor.session_id]); assert.equal((await call('POST','/api/v1/emergency-denials',input)).statusCode,428);
   await seed.query('UPDATE sessions SET reauthenticated_at=now() WHERE id=$1',[users.admin!.actor.session_id]);
   await seed.query("UPDATE memberships SET roles='{employee}' WHERE tenant_id=$1 AND account_id=$2",[tenant,users.admin!.actor.id]); assert.equal((await call('GET','/api/v1/emergency-denials')).statusCode,403);
   await seed.query("UPDATE memberships SET roles='{tenant_admin}' WHERE tenant_id=$1 AND account_id=$2",[tenant,users.admin!.actor.id]);
   const foreign=clone('foreign'); const hidden=await ctx.tx(foreign,db=>db.query('SELECT id FROM emergency_denials WHERE tenant_id=$1',[tenant])); assert.equal(hidden.rowCount,0);
   const relation=(await seed.query("SELECT relrowsecurity,relforcerowsecurity FROM pg_class WHERE oid='emergency_denials'::regclass")).rows[0]; assert.equal(relation.relrowsecurity,true); assert.equal(relation.relforcerowsecurity,true);
   const actor=clone(); await assert.rejects(()=>ctx.tx(actor,db=>db.query('UPDATE emergency_denials SET reason=$3 WHERE tenant_id=$1 AND id=$2',[tenant,first.id,'Mutation forbidden'])));
   await assert.rejects(()=>ctx.tx(actor,db=>db.query('DELETE FROM emergency_denials WHERE tenant_id=$1 AND id=$2',[tenant,first.id])));
   assert.ok(!JSON.stringify(data(await call('GET','/api/v1/emergency-denials'))).includes('PRIVATE_MARKER'));
  });
 } finally { await app.close(); await pool.end(); await seed.end(); }
});
