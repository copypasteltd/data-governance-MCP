import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID, randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import pg from 'pg';
import { ZodError } from 'zod';
import { authentication, registerAuth } from '../src/auth.js';
import { transaction, audit } from '../src/db.js';
import { passwordHash, secretToken, sha256 } from '../src/security.js';
import { ApiError, type Context } from '../src/types.js';

export async function identityFixture() {
  const admin = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 3 });
  const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 6 });
  const subject = randomUUID(), tenant = randomUUID(), otherTenant = randomUUID();
  const email = 'repair-identity-' + subject + '@example.invalid', password = 'Strong-test-' + randomUUID();
  const dir = await mkdtemp(join(tmpdir(), 'ekg-repair-identity-'));
  const app = Fastify({ logger: false }); await app.register(cookie);
  app.setErrorHandler((error, request, reply) => { return reply.code(error instanceof ApiError ? error.status : error instanceof ZodError ? 422 : 500).send({ request_id: request.id, error: { code: error instanceof ApiError ? error.code : error instanceof ZodError ? 'VALIDATION_ERROR' : 'INTERNAL_ERROR' } }); });
  const ctx = { app, pool, config: { publicUrl: 'http://127.0.0.1', dataDir: dir, sessionKey: secretToken(), production: false, allowedOrigins: ['http://127.0.0.1'], trustedProxy: [], jobEnabled: false }, tx: transaction(pool), audit } as unknown as Context;
  ctx.authenticate = authentication(ctx);
  await admin.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [subject,email,'Synthetic identity repair',await passwordHash(password)]);
  for (const id of [tenant,otherTenant]) {
    await admin.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)',[id,'Synthetic tenant','repair-'+id]);
    await admin.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)',[randomUUID(),id,subject,['tenant_admin']]);
  }
  await registerAuth(ctx);
  const seededAccounts = [subject];
  const session = async (selectedTenant: string|null = tenant, old: boolean = true) => {
    const id = randomUUID(), token = secretToken(), csrf = secretToken();
    await admin.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,reauthenticated_at,credential_version)SELECT $1,$2,id,$4,$5,now()+interval '1 hour',CASE WHEN $6 THEN now()-interval '1 hour' ELSE now() END,credential_version FROM accounts WHERE id=$3",[id,sha256(token),subject,selectedTenant,csrf,old]);
    return { id, token, csrf, cookie: 'ekg_session='+token };
  };
  return { app,ctx,pool,admin,subject,tenant,otherTenant,email,password,dir,session,seededAccounts, close: async () => {
    await app.close(); await pool.end();
    await admin.query('DELETE FROM account_lifecycle_tokens WHERE account_id=ANY($1::uuid[]) OR created_by=$2 OR tenant_id=ANY($3::uuid[])',[seededAccounts,subject,[tenant,otherTenant]]);
    await admin.query("DELETE FROM oidc_artifacts WHERE grant_id IN(SELECT id FROM grant_bindings WHERE subject_id=ANY($1::uuid[])) OR payload->>'accountId'=ANY($2::text[])",[seededAccounts,seededAccounts]);
    await admin.query('DELETE FROM grant_bindings WHERE subject_id=ANY($1::uuid[])',[seededAccounts]);
    await admin.query('DELETE FROM sessions WHERE account_id=ANY($1::uuid[])',[seededAccounts]);
    await admin.query('DELETE FROM memberships WHERE tenant_id=ANY($1::uuid[])',[[tenant,otherTenant]]);
    await admin.query('DELETE FROM notifications WHERE tenant_id=ANY($1::uuid[])',[[tenant,otherTenant]]);
    await admin.query('DELETE FROM audit_events WHERE tenant_id=ANY($1::uuid[])',[[tenant,otherTenant]]);
    await admin.query('DELETE FROM audit_chain_heads WHERE tenant_key=ANY($1::text[])',[[tenant,otherTenant]]);
    await admin.query('DELETE FROM accounts WHERE id=ANY($1::uuid[])',[seededAccounts]);
    await admin.query('DELETE FROM tenants WHERE id=ANY($1::uuid[])',[[tenant,otherTenant]]);
    await admin.end(); await rm(dir,{recursive:true,force:true});
  } };
}

