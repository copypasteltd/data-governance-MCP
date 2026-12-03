import fs from 'node:fs/promises';
import path from 'node:path';
import pg from 'pg';
import { randomUUID } from 'node:crypto';
import { passwordHash, validatePassword } from './security.js';
const command = process.argv[2];
const throughAt=process.argv.indexOf('--through');const through=throughAt<0?undefined:process.argv[throughAt+1];
if(through!==undefined&&!/^[0-9]{3}$/.test(through))throw new Error('--through requires a three-digit migration prefix');
const onlyAt=process.argv.indexOf('--only');const only=onlyAt<0?undefined:process.argv[onlyAt+1]?.split(',');if(only&&(!only.length||only.some(x=>!/^[0-9]{3}$/.test(x))))throw new Error('--only requires comma-separated three-digit migration prefixes');
const url = process.env.ADMIN_DATABASE_URL || process.env.DATABASE_URL;
if (!url)
    throw new Error('Set ADMIN_DATABASE_URL (migration owner)');
const pool = new pg.Pool({ connectionString: url, max: 1 });
try {
    if (command === 'migrate') {
        const db = await pool.connect();
        try {
            await db.query('SELECT pg_advisory_lock(8037001)');
            await db.query('CREATE TABLE IF NOT EXISTS schema_migrations(version text PRIMARY KEY,applied_at timestamptz NOT NULL DEFAULT now())');
            const dir = path.resolve('migrations');
            for (const file of (await fs.readdir(dir)).filter(x => /^\d+.*\.sql$/.test(x)&&(!through||x.slice(0,3)<=through)&&(!only||only.includes(x.slice(0,3)))).sort()) {
                if ((await db.query('SELECT 1 FROM schema_migrations WHERE version=$1', [file])).rowCount)
                    continue;
                const sql = await fs.readFile(path.join(dir, file), 'utf8');
                await db.query('BEGIN');
                try {
                    await db.query(sql);
                    await db.query('INSERT INTO schema_migrations(version)VALUES($1)', [file]);
                    await db.query('COMMIT');
                    console.log('Applied ' + file);
                }
                catch (e) {
                    await db.query('ROLLBACK');
                    throw e;
                }
            }
            const role = process.env.APP_DB_ROLE || 'ekg_app';
            if (!/^[a-z][a-z0-9_]{0,62}$/.test(role))
                throw new Error('Invalid APP_DB_ROLE');
            const account = (await db.query('SELECT 1 FROM pg_roles WHERE rolname=$1', [role])).rowCount;
            if (!account) {
                const pwd = process.env.APP_DB_PASSWORD;
                if (!pwd)
                    throw new Error('APP_DB_PASSWORD required when creating app role');
                await db.query('CREATE ROLE ' + role + ' LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD ' + "'" + pwd.replaceAll("'", "''") + "'");
            }
            await db.query('GRANT USAGE ON SCHEMA public TO ' + role);
            await db.query('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO ' + role);
            await db.query('REVOKE UPDATE,DELETE,TRUNCATE ON audit_events,security_events,group_membership_history,policy_revisions FROM ' + role);
            for (const fn of ['ekg_my_memberships(uuid)', 'ekg_reserve_storage(uuid,uuid,text,text,uuid,uuid)', 'ekg_claim_job()', 'ekg_claim_job(text)', 'ekg_claim_job_limited(text,integer,integer)'])
                await db.query('GRANT EXECUTE ON FUNCTION ' + fn + ' TO ' + role);
            for(const fn of ['ekg_scim_principal(text)','ekg_due_lifecycle_mail(integer)','ekg_stale_lifecycle_mail(integer)','ekg_enhancement_tenants(integer)','ekg_storage_reference_scan(uuid,uuid[],uuid,text,uuid)','ekg_due_notification_mail(integer)','ekg_stale_notification_mail(integer)','ekg_admit_global_reset_mail(text,uuid,integer,uuid)','ekg_admit_mail_endpoint(uuid,text,uuid,uuid,integer)'])if((await db.query('SELECT to_regprocedure($1) name',[fn])).rows[0]?.name)await db.query('GRANT EXECUTE ON FUNCTION '+fn+' TO '+role);
            for(const table of ['rule_revisions','rollback_reconciliations','task_handoff_events'])if((await db.query('SELECT to_regclass($1) name',[table])).rows[0]?.name)await db.query('REVOKE UPDATE,DELETE,TRUNCATE ON '+table+' FROM '+role);
            console.log('Runtime role grants applied; app must not use migration owner');
        }
        finally {
            await db.query('SELECT pg_advisory_unlock(8037001)').catch(() => { });
            db.release();
        }
    }
    else if (command === 'bootstrap') {
        const email = process.env.BOOTSTRAP_EMAIL, password = process.env.BOOTSTRAP_PASSWORD;
        if (!email || !password || !validatePassword(password))
            throw new Error('BOOTSTRAP_EMAIL and password >=12 chars required');
        if ((await pool.query('SELECT 1 FROM accounts WHERE platform_admin')).rowCount)
            throw new Error('Platform administrator already exists; refusing bootstrap');
        const id = randomUUID();
        await pool.query('INSERT INTO accounts(id,email,name,password_hash,platform_admin)VALUES($1,$2,$3,$4,true)', [id, email.toLowerCase(), process.env.BOOTSTRAP_NAME || '平台管理员', await passwordHash(password)]);
        console.log(JSON.stringify({ created: id, email, platform_admin: true }));
    }
    else if (command === 'register-client') {
        const clientId = process.env.OAUTH_CLIENT_ID, redirect = process.env.OAUTH_REDIRECT_URI;
        if (!clientId || !redirect)
            throw new Error('OAUTH_CLIENT_ID/OAUTH_REDIRECT_URI required');
        const u = new URL(redirect);
        if (!['https:', 'http:'].includes(u.protocol) || u.username || u.password || u.hash)
            throw new Error('Invalid redirect');
        await pool.query('INSERT INTO oauth_clients(client_id,metadata)VALUES($1,$2)ON CONFLICT(client_id)DO UPDATE SET metadata=EXCLUDED.metadata', [clientId, { client_id: clientId, client_name: process.env.OAUTH_CLIENT_NAME || clientId, redirect_uris: [redirect], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'none' }]);
        console.log('Registered ' + clientId);
    }
    else
        throw new Error('Commands: migrate | bootstrap | register-client');
}
finally {
    await pool.end();
}
