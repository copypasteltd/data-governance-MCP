import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { randomUUID, randomBytes } from 'node:crypto';
// Explicit compiled mode runs the same built production modules without the TypeScript loader.
const compiled=process.env.EKG_ACCEPTANCE_COMPILED==='1';
const {transaction,audit}=await import(compiled?'../apps/server/dist/apps/server/src/db.js':'../apps/server/src/db.ts');
const {encryptCredentials}=await import(compiled?'../apps/server/dist/apps/server/src/storage/credentials.js':'../apps/server/src/storage/credentials.ts');
const {normalizeTarget}=await import(compiled?'../apps/server/dist/apps/server/src/storage/config.js':'../apps/server/src/storage/config.ts');
const require = createRequire(path.resolve('apps/server/package.json')), pg = require('pg'), Fastify = require('fastify');
export const gate = () => { let resolve; const promise = new Promise(r => resolve = r); return { promise, resolve }; };
export async function fixture(options={}) {
    const preparationTimeout=options.preparationTimeoutMs??120000;if(!Number.isInteger(preparationTimeout)||preparationTimeout<120000||preparationTimeout>600000)throw Error('Invalid fixture preparation timeout');
    const io=options.boundedQueries?{statement_timeout:120000,query_timeout:130000,lock_timeout:20000}:{};
    const preparationIo=options.boundedQueries?{...io,statement_timeout:preparationTimeout,query_timeout:preparationTimeout+10000}:{};
    const ownerUrl = new URL(process.env.TEST_ADMIN_DATABASE_URL), runtimeUrl = new URL(process.env.TEST_DATABASE_URL);
    assert.ok(['127.0.0.1', 'localhost', '[::1]'].includes(ownerUrl.hostname));
    assert.equal(ownerUrl.host, runtimeUrl.host);
    const name = 'ekg_at58_' + randomUUID().replaceAll('-', '');
    assert.match(name, /^ekg_at58_[a-f0-9]{32}$/);
    const admin = new pg.Client({ connectionString: ownerUrl.href, connectionTimeoutMillis: 30000, ...preparationIo });
    let owner, pool, root, app, created = false, closed = false;
    const cleanup = async () => {
        if (closed) return;
        const errors = [];
        const attempt = async fn => { try { await fn(); } catch (error) { errors.push(error); } };
        await attempt(() => app?.close());
        await attempt(() => pool?.end());
        await attempt(() => owner?.end());
        if (created) await attempt(async () => {
            await admin.query('DROP DATABASE ' + name + ' WITH (FORCE)');
            assert.equal((await admin.query('SELECT 1 FROM pg_database WHERE datname=$1', [name])).rowCount, 0);
            created = false;
        });
        await attempt(() => admin.end());
        if (root) await attempt(async () => {
            assert.ok(root.startsWith(path.join(os.tmpdir(), 'ekg-at58-')));
            await fs.rm(root, { recursive: true, force: true });
        });
        if (errors.length) throw new AggregateError(errors, 'Isolated acceptance cleanup failed');
        closed = true;
    };
    try {
        options.onPhase?.('admin-connect');
        await admin.connect();
        options.onPhase?.('admin-connected');
        const role = decodeURIComponent(runtimeUrl.username);
        assert.match(role, /^[a-z][a-z0-9_]{0,62}$/);
        const flags = (await admin.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=$1', [role])).rows[0];
        assert.equal(flags.rolsuper, false);
        assert.equal(flags.rolbypassrls, false);
        options.onPhase?.('create-database');
        await admin.query('CREATE DATABASE ' + name);
        options.onPhase?.('database-created');
        created = true;
        ownerUrl.pathname = '/' + name;
        runtimeUrl.pathname = '/' + name;
        owner = new pg.Client({ connectionString: ownerUrl.href, connectionTimeoutMillis:30000, ...io });
        await owner.connect();
        const files = (await fs.readdir('migrations')).filter(x => /^[0-9]+.*[.]sql$/.test(x)).sort(), sql = [];
        assert.ok(files.length);
        assert.equal(new Set(files.map(x => Number(x.split('_')[0]))).size, files.length);
        for (const f of files)
            sql.push(await fs.readFile('migrations/' + f, 'utf8'));
        options.onPhase?.('apply-migrations');
        await owner.query('BEGIN;' + sql.join(String.fromCharCode(10)) + ';COMMIT;');
        options.onPhase?.('migrations-applied');
        await owner.query('GRANT USAGE ON SCHEMA public TO ' + role);
        await owner.query('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO ' + role);
        await owner.query('REVOKE UPDATE,DELETE,TRUNCATE ON audit_events,security_events FROM ' + role);
        await owner.query('GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO ' + role);
        pool = new pg.Pool({ connectionString: runtimeUrl.href, max: 8, connectionTimeoutMillis:15000,...(options.boundedQueries?{statement_timeout:15000,query_timeout:20000}:{} ) });
        root = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-at58-'));
        app = Fastify({ logger: false });
        const ctx = { pool, app, config: { dataDir: root, storageKey: randomBytes(32), production: false }, tx: transaction(pool), audit };
        const f = (await pool.query("SELECT current_user,(SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user) unsafe,(SELECT relforcerowsecurity FROM pg_class WHERE relname='jobs') forced,(SELECT tableowner=current_user FROM pg_tables WHERE schemaname='public' AND tablename='jobs') owner")).rows[0];
        assert.equal(f.unsafe, false);
        assert.equal(f.forced, true);
        assert.equal(f.owner, false);
        options.onPhase?.('fixture-ready');
        return { owner, pool, ctx, root, app, name, flags: f, migrations: files, runtimeUrl: runtimeUrl.href, ownerUrl: ownerUrl.href, async close() { ctx.storage?.close?.(); await cleanup(); } };
    }
    catch (error) {
        await cleanup();
        throw error;
    }
}
export async function tenant(f) { const tenant_id = randomUUID(), id = randomUUID(), space = randomUUID(), connection = randomUUID(), binding = randomUUID(), target = normalizeTarget({ provider: 's3', bucket: 'at58-' + randomUUID().slice(0, 8), region: 'us-east-1', prefix: 'fixture/', mode: 'source_readonly' }), actor = { id, tenant_id, email: '', name: 'Synthetic worker', kind: 'web', roles: ['tenant_admin'], group_ids: [], session_id: '', platform_admin: false, scopes: [] }; await f.owner.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@example.invalid', 'AT58 synthetic', 'unusable']); await f.owner.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)', [tenant_id, 'AT58 synthetic', 'at58-' + tenant_id]); await f.owner.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), tenant_id, id, ['tenant_admin']]); await f.owner.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy)VALUES($1,$2,$3,$4,$5)', [space, tenant_id, 'AT58 source', id, { allow_users: [id], actions: ['read', 'write', 'download'] }]); const cipher = encryptCredentials(f.ctx.config.storageKey, tenant_id, connection, 1, { access_key_id: 'synthetic-key', secret_access_key: 'synthetic-secret-not-real' }); await f.owner.query('INSERT INTO storage_connections(id,tenant_id,name,provider,bucket,region,endpoint,prefix,mode,state,encrypted_credentials,capabilities,namespace_id)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)', [connection, tenant_id, 'AT58 isolated', 's3', target.bucket, target.region, target.endpoint, target.prefix, target.mode, 'ready_readonly', cipher, { list: true, head: true, get_exact_version: true }, target.namespace_id]); await f.owner.query('INSERT INTO storage_bindings(id,tenant_id,space_id,connection_id,prefix,mode)VALUES($1,$2,$3,$4,$5,$6)', [binding, tenant_id, space, connection, target.prefix, target.mode]); return { actor, space, connection, binding, target }; }
export async function addJob(f, s, kind, payload) { const id = randomUUID(); await f.ctx.tx(s.actor, db => db.query('INSERT INTO jobs(id,tenant_id,kind,payload,created_by)VALUES($1,$2,$3,$4,$5)', [id, s.actor.tenant_id, kind, payload, s.actor.id])); return id; }
export function adapter(target, head) { return { target, listPage: async () => ({ objects: [] }), head, openReadExact: async () => { throw Error('Unexpected GET'); }, putNew: async () => { throw Error('Unexpected PUT'); }, deleteOwned: async () => { throw Error('Unexpected DELETE'); }, close() { } }; }
