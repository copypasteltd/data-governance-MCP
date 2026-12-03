import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { runOne } from '../apps/server/src/jobs.ts';
import { StorageEngine } from '../apps/server/src/storage/service.ts';
import { reserveDisk, releaseDisk } from '../apps/server/src/storage/usage.ts';
import { ApiError } from '../apps/server/src/types.ts';
import { fixture, tenant, addJob, adapter, gate } from './acceptance-storage-fixture.mjs';
const observations = { schema: 'ekg-at58-budget-retry/v1', started_at: new Date().toISOString(), cases: [], scope: 'Actual native PG reservations and production scheduler. Controlled adapter invocation counts, not real SDK network/billing. Retry eligibility is explicitly advanced; does not measure elapsed backoff.' };
async function bounded(p) { let timer; try {
    return await Promise.race([p, new Promise((_, reject) => { timer = setTimeout(() => reject(Error('provider gate timeout')), 15000); })]);
}
finally {
    clearTimeout(timer);
} }
async function connection(f, s) { return (await f.ctx.tx(s.actor, db => db.query('SELECT * FROM storage_connections WHERE id=$1', [s.connection]))).rows[0]; }
async function limits(f, s, value) { await f.ctx.tx(s.actor, db => db.query('UPDATE tenants SET settings=$2 WHERE id=$1', [s.actor.tenant_id, { storage_limits: value }])); }
test('AT58 concurrent PG quotas and bounded retry', { timeout: 180000, skip: !process.env.TEST_ADMIN_DATABASE_URL || !process.env.TEST_DATABASE_URL }, async (t) => {
    const f = await fixture();
    observations.database = { name: f.name, role: f.flags, migrations: f.migrations };
    try {
        await t.test('concurrent daily request reservation rejects second call before provider invocation', async () => {
            const s = await tenant(f), entered = gate(), release = gate();
            await limits(f, s, { daily_requests: 1 });
            let calls = 0;
            const engine = new StorageEngine(f.ctx, { adapterFactory: async () => ({ ...adapter(s.target, async () => { throw Error('Unexpected HEAD'); }), listPage: async () => { calls++; entered.resolve(); await release.promise; return { objects: [] }; } }) });
            const meter = await engine.metered(await connection(f, s), s.actor), first = meter.listPage('fixture/');
            try {
                await bounded(entered.promise);
                await assert.rejects(meter.listPage('fixture/'), e => e.code === 'STORAGE_DAILY_BUDGET_EXCEEDED');
                assert.equal(calls, 1);
            }
            finally {
                release.resolve();
                await first;
                engine.close();
            }
            const usage = (await f.ctx.tx(s.actor, db => db.query('SELECT requests_actual,requests_reserved,bytes_actual,bytes_reserved FROM storage_usage_daily WHERE tenant_id=$1', [s.actor.tenant_id]))).rows[0];
            assert.equal(Number(usage.requests_actual), 1);
            assert.equal(Number(usage.requests_reserved), 0);
            observations.cases.push({ case: 'daily-request-concurrency', provider_calls: calls, usage });
        });
        await t.test('byte quota denies exact GET before provider call', async () => {
            const s = await tenant(f);
            await limits(f, s, { daily_bytes: 7 });
            let calls = 0;
            const engine = new StorageEngine(f.ctx, { adapterFactory: async () => ({ ...adapter(s.target, async () => { throw Error('Unexpected HEAD'); }), openReadExact: async () => { calls++; throw Error('Over-budget provider call'); } }) });
            try {
                const meter = await engine.metered(await connection(f, s), s.actor);
                await assert.rejects(meter.openReadExact({ key: 'fixture/large', size_bytes: 8 }), e => e.code === 'STORAGE_DAILY_BUDGET_EXCEEDED');
                assert.equal(calls, 0);
                assert.equal((await f.ctx.tx(s.actor, db => db.query('SELECT 1 FROM storage_usage_daily WHERE tenant_id=$1', [s.actor.tenant_id]))).rowCount, 0);
            }
            finally {
                engine.close();
            }
            observations.cases.push({ case: 'byte-budget-before-GET', requested_bytes: 8, limit_bytes: 7, provider_calls: calls });
        });
        await t.test('confirmed run budget competes atomically without second provider call', async () => {
            const s = await tenant(f), run = randomUUID(), entered = gate(), release = gate();
            let calls = 0;
            await f.ctx.tx(s.actor, db => db.query('INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,created_by)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [run, s.actor.tenant_id, s.connection, s.binding, 'scan', { binding_revision: 1, config_revision: 1 }, { requests: 1, bytes: 100 }, s.actor.id]));
            const engine = new StorageEngine(f.ctx, { adapterFactory: async () => ({ ...adapter(s.target, async () => { throw Error('Unexpected HEAD'); }), listPage: async () => { calls++; entered.resolve(); await release.promise; return { objects: [] }; } }) }), r = (await f.ctx.tx(s.actor, db => db.query('SELECT * FROM storage_runs WHERE id=$1', [run]))).rows[0], meter = await engine.metered(await connection(f, s), s.actor, undefined, r), first = meter.listPage('fixture/');
            try {
                await bounded(entered.promise);
                await assert.rejects(meter.listPage('fixture/'), e => e.code === 'STORAGE_RUN_BUDGET_EXCEEDED');
                assert.equal(calls, 1);
            }
            finally {
                release.resolve();
                await first;
                engine.close();
            }
            const stats = (await f.ctx.tx(s.actor, db => db.query('SELECT stats FROM storage_runs WHERE id=$1', [run]))).rows[0].stats;
            assert.equal(Number(stats.provider_requests), 1);
            observations.cases.push({ case: 'run-request-concurrency', provider_calls: calls, stats });
        });
        await t.test('concurrent disk reservations cannot exceed tenant snapshot cap', async () => {
            const s = await tenant(f);
            await limits(f, s, { snapshot_bytes: 10 });
            const values = await Promise.allSettled([reserveDisk(f.ctx, s.actor, 'first', 'snapshot', 6, s.connection), reserveDisk(f.ctx, s.actor, 'second', 'snapshot', 6, s.connection)]);
            assert.equal(values.filter(r => r.status === 'fulfilled').length, 1);
            const rejected = values.find(r => r.status === 'rejected');
            assert.equal(rejected.reason.code, 'STORAGE_DISK_BUDGET_EXCEEDED');
            const total = (await f.ctx.tx(s.actor, db => db.query("SELECT count(*)::int count,sum(bytes_reserved)::text total FROM storage_disk_reservations WHERE tenant_id=$1 AND state='reserved'", [s.actor.tenant_id]))).rows[0];
            assert.equal(total.count, 1);
            assert.equal(Number(total.total), 6);
            for (const r of values)
                if (r.status === 'fulfilled')
                    await releaseDisk(f.ctx, s.actor, r.value);
            observations.cases.push({ case: 'disk-concurrency', limit_bytes: 10, attempted_total: 12, actual_reserved: total });
        });
        await t.test('production runOne stops one-call adapter transient retries at attempt three', async () => {
            const s = await tenant(f), run = randomUUID();
            let calls = 0;
            await f.ctx.tx(s.actor, db => db.query('INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,created_by)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [run, s.actor.tenant_id, s.connection, s.binding, 'scan', { binding_revision: 1, config_revision: 1 }, { requests: 20, objects: 100, bytes: 1000, seconds: 120 }, s.actor.id]));
            const engine = new StorageEngine(f.ctx, { adapterFactory: async () => ({ ...adapter(s.target, async () => { throw Error('Unexpected HEAD'); }), listPage: async () => { calls++; throw new ApiError(503, 'STORAGE_UNREACHABLE', 'Synthetic transient failure', true); } }) });
            f.ctx.storage = engine;
            const job = await addJob(f, s, 'storage.scan', { run_id: run, connection_id: s.connection, binding_id: s.binding }), states = [];
            try {
                for (let n = 1; n <= 3; n++) {
                    if (n > 1)
                        await f.ctx.tx(s.actor, db => db.query('UPDATE jobs SET run_after=now() WHERE id=$1', [job]));
                    assert.equal(await runOne(f.ctx, 'io'), true);
                    const row = (await f.ctx.tx(s.actor, db => db.query('SELECT state,error_code,attempts,run_after FROM jobs WHERE id=$1', [job]))).rows[0];
                    states.push(row);
                    assert.equal(row.attempts, n);
                    assert.equal(row.state, n < 3 ? 'waiting_retry' : 'needs_attention');
                    assert.equal(row.error_code, 'STORAGE_UNREACHABLE');
                    assert.equal(calls, n);
                }
                assert.equal(await runOne(f.ctx, 'io'), false);
                assert.equal(calls, 3);
            }
            finally {
                engine.close();
            }
            observations.cases.push({ case: 'bounded-job-retry', provider_calls: calls, states, eligibility_clock_advanced: true, real_SDK_retry_not_exercised: true });
        });
    }
    finally {
        await f.close();
        observations.finished_at = new Date().toISOString();
        observations.cleanup = { pool_closed: true, temporary_database_dropped: true, data_dir_removed: true };
        if (process.env.AT58_BUDGET_REPORT)
            await fs.writeFile(process.env.AT58_BUDGET_REPORT, JSON.stringify(observations, null, 2));
    }
});
