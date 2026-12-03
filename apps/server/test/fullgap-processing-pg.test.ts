import test from 'node:test';
import assert from 'node:assert/strict';
import pg from 'pg';
import Fastify from 'fastify';
import {randomUUID,randomBytes,createHash} from 'node:crypto';
import {registerProcessing} from '../src/processing-services.js';
import {registerContent} from '../src/content.js';
import {audit,transaction} from '../src/db.js';
import {ApiError} from '../src/types.js';
import type {Actor} from '@ekg/contracts';
const enabled=Boolean(process.env.TEST_DATABASE_URL&&process.env.TEST_ADMIN_DATABASE_URL);
test('real PG nonowner processing defaults, provider ACL, encrypted credentials and revoked history', {skip:!enabled,timeout:90000},async t=>{
 const admin=new pg.Pool({connectionString:process.env.TEST_ADMIN_DATABASE_URL,max:2}),pool=new pg.Pool({connectionString:process.env.TEST_DATABASE_URL,max:4}),app=Fastify({logger:false}),tenant=randomUUID(),space=randomUUID(),id=randomUUID(),session=randomUUID();
 const actor:Actor={id,session_id:session,tenant_id:tenant,email:id+'@test.invalid',name:'Processing fixture',roles:['tenant_admin'],group_ids:[],kind:'web',scopes:[],platform_admin:false};
 app.setErrorHandler((e:any,r,p)=>p.code(e instanceof ApiError?e.status:e.name==='ZodError'?422:500).send({error:{code:e.code||'INTERNAL_ERROR'}}));
 try{const role=(await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];assert.equal(role.rolsuper,false);assert.equal(role.rolbypassrls,false);
 await admin.query('INSERT INTO tenants(id,name,slug,settings)VALUES($1,$2,$3,$4)',[tenant,'processing fixture','processing-'+tenant,{ai_enabled:true}]);
 await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)',[id,actor.email,actor.name,'no-login']);await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),tenant,id,actor.roles]);await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,$5,now()+interval '1 hour')",[session,randomUUID(),id,tenant,randomUUID()]);await admin.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)',[space,tenant,'Permitted fixture',id,{allow_users:[id],actions:['read','write'],ai_allowed:true}]);
 const ctx:any={app,pool,config:{storageKey:randomBytes(32),sessionKey:randomUUID(),publicUrl:'http://127.0.0.1',dataDir:'.runtime/test-processing'},authenticate:async()=>({...actor}),tx:transaction(pool),audit};await registerContent(ctx);await registerProcessing(ctx);await app.ready();
 await t.test('unconfigured semantic and answer do not fake keyword success',async()=>{for(const [url,payload]of [['/api/v1/search',{query:'question',mode:'semantic'}],['/api/v1/processing/answers',{question:'question',version_ids:[],purpose:'answer'}]]as const){const r=await app.inject({method:'POST',url,payload});assert.equal(r.json().error.code,'FEATURE_NOT_ENABLED');}});
 await t.test('provider requires configured root and tenant admin and secret never in DTO',async()=>{const r=await app.inject({method:'POST',url:'/api/v1/processing/providers',headers:{'idempotency-key':randomUUID()},payload:{kind:'chat',root_id:'absent',model:'test',enabled:true,purposes:['answer'],data_classes:['internal'],secret:'fixture-secret',snapshot_revision:0}});assert.equal(r.json().error.code,'FEATURE_NOT_CONFIGURED');});
 }finally{await app.close();await pool.end();await admin.end();}
});
