import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { runOne } from '../apps/server/src/jobs.ts';
import { StorageEngine } from '../apps/server/src/storage/service.ts';
import { fixture, tenant, addJob, adapter, gate } from './acceptance-storage-fixture.mjs';
const report = { schema: 'ekg-at58-dispatch-observations/v1', started_at: new Date().toISOString(), scope: 'Actual production runOne unscoped metadata admission/default CPU1 IO2, actual storage scan with controlled local provider pages. Gate-controlled overlap, no production latency/SLA inference. New engine/context object is app restart simulation, not OS/process crash.', cases: [] };
async function bounded(p) { let timer; try {
    return await Promise.race([p, new Promise((_, reject) => { timer = setTimeout(() => reject(Error('fixture gate timeout')), 15000); })]);
}
finally {
    clearTimeout(timer);
} }
async function scanRun(f, s) { const id = randomUUID(); await f.ctx.tx(s.actor, db => db.query('INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,created_by)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [id, s.actor.tenant_id, s.connection, s.binding, 'scan', { binding_revision: 1, config_revision: 1 }, { objects: 1000, requests: 20, bytes: 1000000, seconds: 120 }, s.actor.id])); return id; }
test('AT58 actual unscoped tenant admission and persisted scan cursor', { timeout: 180000, skip: !process.env.TEST_ADMIN_DATABASE_URL || !process.env.TEST_DATABASE_URL }, async (t) => {
    const f = await fixture();
    report.database = { name: f.name, role: f.flags, migrations: f.migrations };
    try {
        await t.test('B small scan receives free IO slot while A backlog is active; CPU remains independently admitted', async () => { const A = await tenant(f), B = await tenant(f), C = await tenant(f), aEntered = gate(), bEntered = gate(), cEntered = gate(), cpuEntered = gate(), releaseA = gate(), releaseB = gate(), releaseC = gate(), releaseCPU = gate(); const events = []; let firstA = true; const engine = new StorageEngine(f.ctx, { adapterFactory: async (c) => { const s = c.tenant_id === A.actor.tenant_id ? A : c.tenant_id === B.actor.tenant_id ? B : C; return { ...adapter(s.target, async () => { throw Error('No HEAD expected'); }), listPage: async (prefix, cursor, limit) => { events.push({ tenant: c.tenant_id, cursor: cursor ?? null, limit }); if (c.tenant_id === A.actor.tenant_id && firstA) {
                    firstA = false;
                    aEntered.resolve();
                    await releaseA.promise;
                } if (c.tenant_id === B.actor.tenant_id) {
                    bEntered.resolve();
                    await releaseB.promise;
                } if (c.tenant_id === C.actor.tenant_id) {
                    cEntered.resolve();
                    await releaseC.promise;
                } return { objects: [] }; } }; } }); f.ctx.storage = engine; f.ctx.content = { runJob: async () => { cpuEntered.resolve(); await releaseCPU.promise; } }; const jobsA = []; for (let i = 0; i < 12; i++) {
            const run = await scanRun(f, A);
            jobsA.push(await addJob(f, A, 'storage.scan', { run_id: run, connection_id: A.connection, binding_id: A.binding }));
        } const works = []; let workA, workB, cpuWork;
        try {
            await f.owner.query("UPDATE tenants SET last_io_dispatched_at=now()-interval '1 day' WHERE id=$1", [A.actor.tenant_id]);
            await f.owner.query('UPDATE jobs SET created_at=$2 WHERE id=ANY($1::uuid[])', [jobsA, new Date(Date.now() - 60000)]);
            workA = runOne(f.ctx, 'io'); works.push(workA); await bounded(aEntered.promise); const bRun = await scanRun(f, B), small = await addJob(f, B, 'storage.scan', { run_id: bRun, connection_id: B.connection, binding_id: B.binding }), bWork = runOne(f.ctx, 'io'); workB=bWork; works.push(workB); await bounded(bEntered.promise); const cRun = await scanRun(f, C), third = await addJob(f, C, 'storage.scan', { run_id: cRun, connection_id: C.connection, binding_id: C.binding }), cpu = await addJob(f, A, 'content.parse', {}), cpuCall = runOne(f.ctx, 'cpu'); cpuWork=cpuCall; works.push(cpuWork);
            await bounded(cpuEntered.promise);
            const cpuQueued = await addJob(f, C, 'content.parse', {});
            assert.equal(await runOne(f.ctx, 'io'), false, 'global two live IO slots must block third tenant');
            assert.equal(await runOne(f.ctx, 'cpu'), false, 'global CPU1 must block eligible second CPU in another tenant');
            assert.equal((await f.owner.query('SELECT state FROM jobs WHERE id=$1',[cpuQueued])).rows[0].state,'queued');
            const live = (await f.owner.query("SELECT tenant_id,kind,count(*)::int count FROM jobs WHERE state='running' AND leased_until>now() GROUP BY tenant_id,kind")).rows;
            assert.equal(live.filter(r => r.kind === 'storage.scan').reduce((n, r) => n + r.count, 0), 2);
            assert.equal(live.filter(r => r.kind === 'content.parse').reduce((n, r) => n + r.count, 0), 1);
            assert.equal(live.filter(r => r.tenant_id === A.actor.tenant_id && r.kind === 'storage.scan')[0].count, 1);
            const backlog = Number((await f.owner.query("SELECT count(*)::int count FROM jobs WHERE tenant_id=$1 AND state='queued'", [A.actor.tenant_id])).rows[0].count);
            assert.equal(backlog, 11);
            releaseB.resolve();
            await workB;
            assert.equal((await f.owner.query('SELECT state FROM jobs WHERE id=$1', [small])).rows[0].state, 'succeeded');
            const next = runOne(f.ctx, 'io'); works.push(next);
            await bounded(cEntered.promise);
            releaseC.resolve();
            await next;
            assert.equal((await f.owner.query('SELECT state FROM jobs WHERE id=$1', [third])).rows[0].state, 'succeeded');
            report.cases.push({ case: 'A12backlog-Bsmall-Cwaiting-and-CPU', production_runOne_unscoped: true, default_limits: { cpu: 1, io: 2 }, second_cpu_queued_and_rejected: true, live_snapshot: live, A_queued_when_B_running: backlog, B_completed_before_A_release: true, C_entered_after_B_released: true, events });
        }
        finally {
            releaseA.resolve();
            releaseB.resolve();
            releaseC.resolve();
            releaseCPU.resolve();
            const settled = await Promise.allSettled(works);
            const rejected = settled.filter(result => result.status==='rejected');
            if(rejected.length) throw new AggregateError(rejected.map(result=>result.reason),'Dispatcher fixture failed');
            engine.close();
            await f.owner.query("UPDATE jobs SET state='cancelled',leased_until=NULL,lease_token=lease_token+1 WHERE tenant_id=ANY($1::uuid[]) AND state IN('queued','running','waiting_retry')", [[A.actor.tenant_id, B.actor.tenant_id, C.actor.tenant_id]]);
        } });
        await t.test('scan continuation committed by one engine resumes at page3 in a new engine without duplicate pages', async () => { const s = await tenant(f), run = await scanRun(f, s), calls = []; let closed = 0; const make = () => new StorageEngine(f.ctx, { adapterFactory: async () => ({ ...adapter(s.target, async () => { throw Error('No HEAD expected'); }), listPage: async (prefix, cursor, limit) => { calls.push({ cursor: cursor ?? null, limit }); const n = cursor === 'cursor-2' ? 2 : cursor === 'cursor-1' ? 1 : 0; return { objects: [{ key: 'fixture/page-' + n + '.txt', size_bytes: 4, etag: 'etag-' + n, version_id: 'version-' + n }], ...(n < 2 ? { next_cursor: 'cursor-' + (n + 1) } : {}) }; }, close() { closed++; } }) }); const first = make(); f.ctx.storage = first; await addJob(f, s, 'storage.scan', { run_id: run, connection_id: s.connection, binding_id: s.binding }); assert.equal(await runOne(f.ctx, 'io'), true); const before = (await f.owner.query('SELECT state,cursor,stats FROM storage_runs WHERE id=$1', [run])).rows[0]; assert.equal(before.state, 'queued'); assert.equal(before.cursor.continuation, 'cursor-2'); assert.equal(Number(before.stats.objects), 2); first.close(); const second = make(); f.ctx.storage = second; assert.equal(await runOne(f.ctx, 'io'), true); const after = (await f.owner.query('SELECT state,cursor,stats FROM storage_runs WHERE id=$1', [run])).rows[0], objects = (await f.owner.query('SELECT key,version_id FROM storage_objects WHERE binding_id=$1 ORDER BY key', [s.binding])).rows; second.close(); assert.equal(after.state, 'completed'); assert.equal(Number(after.stats.objects), 3); assert.deepEqual(calls.map(c => c.cursor), [null, 'cursor-1', 'cursor-2']); assert.equal(objects.length, 3); assert.equal(closed, 2); report.cases.push({ case: 'new-engine-persisted-continuation', before, after, calls, objects, adapters_closed: closed, scope: 'App service instance re-creation; same process and database. Not OS/process crash acceptance.' }); });
    }
    finally {
        await f.close();
        report.finished_at = new Date().toISOString();
        report.cleanup = { temporary_database_dropped: true, pool_closed: true, app_closed: true, data_dir_removed: true };
        if (process.env.AT58_DISPATCH_REPORT)
            await fs.writeFile(process.env.AT58_DISPATCH_REPORT, JSON.stringify(report, null, 2));
    }
});
