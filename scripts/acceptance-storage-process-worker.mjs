import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const compiled=process.env.EKG_ACCEPTANCE_COMPILED==='1';
const {transaction,audit}=await import(compiled?'../apps/server/dist/apps/server/src/db.js':'../apps/server/src/db.ts');
const {startJobs}=await import(compiled?'../apps/server/dist/apps/server/src/jobs.js':'../apps/server/src/jobs.ts');
const {StorageEngine}=await import(compiled?'../apps/server/dist/apps/server/src/storage/service.js':'../apps/server/src/storage/service.ts');
const {targetFromRow}=await import(compiled?'../apps/server/dist/apps/server/src/storage/config.js':'../apps/server/src/storage/config.ts');
const require = createRequire(import.meta.url), pg = require('../apps/server/node_modules/pg'), Fastify = require('../apps/server/node_modules/fastify');
// Acceptance-only worker. No production entrypoint imports this file; credentials enter only over owned IPC.
const pending = new Map();
let sequence = 0, ctx, engine, stop, closing = false, initialized = false;
const send = value => { if (process.connected)
    try {
        process.send(value, error => { if (error) {
            process.exitCode = 1;
            void close();
        } });
    }
    catch {
        process.exitCode = 1;
        void close();
    } };
const initializationTimer = setTimeout(() => { process.exitCode = 1; void close(); }, 30000);
function page(c, prefix, cursor, limit) { return new Promise((resolve, reject) => { const id = ++sequence; const timer = setTimeout(() => { pending.delete(id); reject(Object.assign(Error('Controlled provider did not respond'), { code: 'STORAGE_UNREACHABLE' })); }, 180000); pending.set(id, { resolve, reject, timer }); send({ type: 'page', id, pid: process.pid, connection_id: c.id, tenant_id: c.tenant_id, prefix, cursor: cursor ?? null, limit }); }); }
async function close() { if (closing)
    return; closing = true; clearTimeout(initializationTimer); const hard = setTimeout(() => process.exit(1), 15000); const errors = []; const attempt = async (fn) => { try {
    await fn();
}
catch {
    errors.push(true);
} }; for (const p of pending.values()) {
    clearTimeout(p.timer);
    p.reject(Object.assign(Error('Acceptance worker stopping'), { code: 'STORAGE_UNREACHABLE' }));
} pending.clear(); await attempt(() => stop?.()); await attempt(() => engine?.close()); await attempt(() => ctx?.app.close()); await attempt(() => ctx?.pool.end()); if (errors.length)
    process.exitCode = 1; send({ type: 'closed', pid: process.pid, cleanup_errors: errors.length }); if (process.connected)
    process.disconnect(); clearTimeout(hard); }
process.on('message', async (message) => {
    try {
        if (message?.type === 'page-reply') {
            const p = pending.get(message.id);
            if (!p)
                return;
            pending.delete(message.id);
            clearTimeout(p.timer);
            if (message.error)
                p.reject(Object.assign(Error('Controlled provider failure'), { code: message.error }));
            else
                p.resolve(message.result);
            return;
        }
        if (message?.type === 'stop') {
            await close();
            return;
        }
        if (closing)
            return;
        if (message?.type !== 'init' || initialized)
            throw Error('Invalid acceptance initialization');
        initialized = true;
        clearTimeout(initializationTimer);
        const url = new URL(message.runtimeUrl);
        assert.ok(['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname));
        assert.equal(url.pathname[0], '/');
        assert.match(url.pathname.slice(1), /^ekg_at58_[a-f0-9]{32}$/);
        assert.match(message.storageKey, /^[a-f0-9]{64}$/);
        assert.equal(typeof message.dataDir, 'string');
        const pool = new pg.Pool({ connectionString: url.href, max: 6, connectionTimeoutMillis: 10000, statement_timeout: 15000, query_timeout: 20000 });
        ctx = { pool, app: Fastify({ logger: false }), config: { dataDir: message.dataDir, storageKey: Buffer.from(message.storageKey, 'hex'), production: false }, tx: transaction(pool), audit };
        const role = (await pool.query("SELECT current_user,(SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user) unsafe,(SELECT relforcerowsecurity FROM pg_class WHERE relname='jobs') forced,(SELECT tableowner=current_user FROM pg_tables WHERE schemaname='public' AND tablename='jobs') owner")).rows[0];
        assert.equal(role.unsafe, false);
        assert.equal(role.forced, true);
        assert.equal(role.owner, false);
        if (closing)
            return;
        engine = new StorageEngine(ctx, { adapterFactory: async (c) => ({ target: targetFromRow(c), listPage: (prefix, cursor, limit) => page(c, prefix, cursor, limit), head: async () => { throw Error('Unexpected HEAD'); }, openReadExact: async () => { throw Error('Unexpected GET'); }, putNew: async () => { throw Error('Unexpected PUT'); }, deleteOwned: async () => { throw Error('Unexpected DELETE'); }, close() { } }) });
        ctx.storage = { runJob: async (job) => { send({ type: 'job-start', pid: process.pid, id: job.id, tenant_id: job.tenant_id, kind: job.kind, lease_token: String(job.lease_token), attempts: job.attempts, run_id: job.payload.run_id }); return engine.runJob(job); } };
        // Only unrelated periodic maintenance is off; default CPU1/IO2, 1000ms tick,90s lease/15s heartbeat unchanged.
        stop = startJobs(ctx, { periodic: false });
        send({ type: 'ready', pid: process.pid, role, options: { periodic: false, default_cpu: 1, default_io: 2, default_tick_ms: 1000, compiled_production_modules:compiled } });
    }
    catch (error) {
        send({ type: 'worker-error', pid: process.pid, code: typeof error.code === 'string' ? error.code : 'ACCEPTANCE_WORKER_FAILED' });
        process.exitCode = 1;
        await close().catch(() => { });
    }
});
process.on('disconnect', () => { void close().catch(() => { process.exitCode = 1; }); });
