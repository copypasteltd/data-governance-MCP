import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { fixture, tenant, addJob } from './acceptance-storage-fixture.mjs';
import { worker, until, delay, scanRun, runState, jobState, caseGuard, cleanupCase } from './acceptance-storage-process-harness.mjs';
const enabled = !!process.env.TEST_ADMIN_DATABASE_URL && !!process.env.TEST_DATABASE_URL;
const report = { schema: 'ekg-at58-real-process/v1', started_at: new Date().toISOString(), cases: [], scope: 'Actual owned Windows Node child processes, production automatic startJobs(default CPU1 IO2 tick1000ms lease90s heartbeat15s,periodic:false), actual PG and StorageEngine. Controlled synthetic List IPC; no vendor network or OS/PG crash. Natural lease expiry, no manual runOne or job-clock edits in recovery.' };
const reply = (w, m, result) => w.send({ type: 'page-reply', id: m.id, result });
async function seed(f, s) { const run = await scanRun(f, s), job = await addJob(f, s, 'storage.scan', { run_id: run, connection_id: s.connection, binding_id: s.binding }); return { run, job }; }
after(async () => { report.finished_at = new Date().toISOString(); if (process.env.AT58_PROCESS_REPORT)
    await fs.writeFile(process.env.AT58_PROCESS_REPORT, JSON.stringify(report, null, 2)); });
test('AT58 real child automatic startJobs admits B before A backlog drains and C after slot release', { skip: !enabled, timeout: 900000 }, async () => {
    const children = [], row = { case: 'automatic-child-tenant-admission', state: 'running' }, guard = caseGuard(children, 200000, {deferred:true});
    let f;
    report.cases.push(row);
    try {
        await guard.run(async () => {
            f = await fixture({ boundedQueries: true, onPhase:phase=>{(row.phases??=[]).push({phase,at:new Date().toISOString()});console.log(JSON.stringify({case:row.case,phase}));} });
            Object.assign(row, { database: f.name, role: f.flags });
            const A = await tenant(f), B = await tenant(f), C = await tenant(f), jobs = [];
            for (let n = 0; n < 12; n++)
                jobs.push(await seed(f, A));
            guard.start();guard.check();
            const w = worker(f);
            children.push(w);
            const ready = await w.wait(m => m.type === 'ready');
            assert.equal(ready.role.unsafe, false);
            const a = await w.wait(m => m.type === 'page' && m.tenant_id === A.actor.tenant_id), bJob = await seed(f, B), b = await w.wait(m => m.type === 'page' && m.tenant_id === B.actor.tenant_id);
            const cJob = await seed(f, C), windowStart = new Date().toISOString();
            await delay(2300);
            assert.equal(w.messages.some(m => m.type === 'page' && m.tenant_id === C.actor.tenant_id), false, 'No third tenant provider call while actual two IO handlers held');
            const live = (await f.owner.query("SELECT tenant_id,kind,count(*)::int count FROM jobs WHERE state='running' AND leased_until>clock_timestamp() GROUP BY tenant_id,kind")).rows;
            assert.equal(live.filter(j => j.kind === 'storage.scan').reduce((n, j) => n + j.count, 0), 2);
            const backlog = Number((await f.owner.query("SELECT count(*)::int count FROM jobs WHERE tenant_id=$1 AND state='queued'", [A.actor.tenant_id])).rows[0].count);
            assert.equal(backlog, 11);
            assert.equal((await jobState(f, cJob.job)).state, 'queued');
            reply(w, b, { objects: [] });
            await until(() => jobState(f, bJob.job), j => j.state === 'succeeded');
            assert.equal((await jobState(f, jobs[0].job)).state === 'running' || (await f.owner.query("SELECT count(*)::int count FROM jobs WHERE tenant_id=$1 AND state='running'", [A.actor.tenant_id])).rows[0].count === 1, true);
            const c = await w.wait(m => m.type === 'page' && m.tenant_id === C.actor.tenant_id);
            reply(w, c, { objects: [] });
            await until(() => jobState(f, cJob.job), j => j.state === 'succeeded');
            await f.ctx.tx(A.actor, db => db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL WHERE tenant_id=$1 AND state='queued'", [A.actor.tenant_id]));
            reply(w, a, { objects: [] });
            await until(async () => Number((await f.owner.query("SELECT count(*)::int count FROM jobs WHERE state='running' AND tenant_id=$1", [A.actor.tenant_id])).rows[0].count), n => n === 0);
            const exit = await w.stop();
            guard.check();
            row.state = 'passed';
            Object.assign(row, { child_pid: ready.pid, automatic: true, options: ready.options, live_snapshot: live, A_queued_when_B_active: backlog, B_completed_before_A_release: true, C_provider_not_called_during_full_window: { start: windowStart, minimum_ms: 2300 }, C_completed_after_B_release: true, exit, events: w.messages, manual_controls: 'A queued backlog explicitly cancelled only after B and C complete to make graceful fixture stop finite; admission and execution otherwise automatic.' });
        });
    }
    catch (error) {
        row.state = 'failed';
        row.failure = error.name;
        row.observed_children = children.map(c=>({pid:c.child.pid,events:c.messages,lifecycle:c.lifecycle}));
        throw error;
    }
    finally {
        await cleanupCase(children, f, row, guard);
    }
});
test('AT58 abrupt real worker exit and fresh automatic worker resume persisted cursor after natural90s lease expiry', { skip: !enabled, timeout: 900000 }, async () => {
    const children = [], row = { case: 'abrupt-process-exit-natural-lease-recovery', state: 'running' }, guard = caseGuard(children, 320000, {deferred:true});
    let f;
    report.cases.push(row);
    try {
        await guard.run(async () => {
            f = await fixture({ boundedQueries: true, onPhase:phase=>{(row.phases??=[]).push({phase,at:new Date().toISOString()});console.log(JSON.stringify({case:row.case,phase}));} });
            Object.assign(row, { database: f.name, role: f.flags });
            const s = await tenant(f), task = await seed(f, s);
            guard.start();guard.check();
            const first = worker(f, (m, w) => { if (m.cursor === null)
                reply(w, m, { objects: [{ key: 'fixture/page-0.txt', version_id: 'v0', etag: 'e0', size_bytes: 4 }], next_cursor: 'cursor-1' });
            else if (m.cursor === 'cursor-1')
                reply(w, m, { objects: [{ key: 'fixture/page-1.txt', version_id: 'v1', etag: 'e1', size_bytes: 4 }], next_cursor: 'cursor-2' }); });
            children.push(first);
            const firstReady = await first.wait(m => m.type === 'ready'), pending = await first.wait(m => m.type === 'page' && m.connection_id === s.connection && m.cursor === 'cursor-2', 60000);
            const interrupted = (await f.owner.query("SELECT id,state,attempts,lease_token,leased_until,clock_timestamp() pg_now FROM jobs WHERE tenant_id=$1 AND payload->>'run_id'=$2 AND state='running'", [s.actor.tenant_id, task.run])).rows;
            assert.equal(interrupted.length, 1);
            const old = interrupted[0];
            assert.notEqual(old.id, task.job, 'First two-page job must finish; next job interrupted at third page');
            assert.equal(old.attempts, 1);
            assert.equal((await jobState(f, task.job)).state, 'succeeded');
            const before = await runState(f, task.run), beforeObjects = (await f.owner.query('SELECT key,version_id FROM storage_objects WHERE binding_id=$1 ORDER BY key', [s.binding])).rows;
            assert.equal(before.cursor.continuation, 'cursor-2');
            assert.equal(Number(before.stats.objects), 2);
            assert.equal(beforeObjects.length, 2);
            const terminated = await first.abrupt();
            assert.equal(first.ended, true);
            const afterExit = await jobState(f, old.id);
            assert.equal(afterExit.state, 'running');
            assert.equal(afterExit.lease_live, true, 'Abrupt exit must not fake graceful job return or edit lease');
            guard.check();
            const next = worker(f);
            children.push(next);
            const nextReady = await next.wait(m => m.type === 'ready');
            assert.notEqual(nextReady.pid, firstReady.pid);
            const liveWindowStarted = new Date().toISOString();
            await delay(3000);
            assert.equal(next.messages.some(m => m.type === 'job-start' && m.run_id === task.run), false, 'New automatic loop must not execute live old lease');
            const stillLive = await jobState(f, old.id);
            assert.equal(stillLive.lease_live, true);
            assert.equal(String(stillLive.lease_token), String(old.lease_token));
            assert.equal(stillLive.attempts, 1);
            assert.equal((await runState(f, task.run)).cursor.continuation, 'cursor-2');
            const resumedPage = await next.wait(m => m.type === 'page' && m.connection_id === s.connection, 150000);
            assert.equal(resumedPage.cursor, 'cursor-2');
            const reclaimed = await jobState(f, old.id);
            assert.equal(reclaimed.state, 'running');
            assert.equal(reclaimed.attempts, 2);
            assert.equal(BigInt(reclaimed.lease_token), BigInt(old.lease_token) + 1n);
            assert.ok(new Date(reclaimed.pg_now) >= new Date(afterExit.leased_until), 'PG real clock must pass original lease expiry before reclaim');
            assert.equal((await runState(f, task.run)).cursor.continuation, 'cursor-2');
            assert.equal((await f.owner.query('SELECT count(*)::int count FROM storage_objects WHERE binding_id=$1', [s.binding])).rows[0].count, 2);
            reply(next, resumedPage, { objects: [{ key: 'fixture/page-2.txt', version_id: 'v2', etag: 'e2', size_bytes: 4 }] });
            const done = await until(() => runState(f, task.run), r => r.state === 'completed', 20000);
            await until(() => jobState(f, old.id), j => j.state === 'succeeded');
            const objects = (await f.owner.query('SELECT key,version_id,etag,size_bytes,scan_id FROM storage_objects WHERE binding_id=$1 ORDER BY key', [s.binding])).rows;
            assert.deepEqual(objects, [{ key: 'fixture/page-0.txt', version_id: 'v0', etag: 'e0', size_bytes: '4', scan_id: task.run }, { key: 'fixture/page-1.txt', version_id: 'v1', etag: 'e1', size_bytes: '4', scan_id: task.run }, { key: 'fixture/page-2.txt', version_id: 'v2', etag: 'e2', size_bytes: '4', scan_id: task.run }]);
            assert.equal(Number(done.stats.objects), 3);
            assert.equal((await jobState(f, task.job)).state, 'succeeded');
            assert.equal(done.cursor.continuation, null);
            assert.deepEqual(first.messages.filter(m => m.type === 'page').map(m => m.cursor), [null, 'cursor-1', 'cursor-2']);
            assert.deepEqual(next.messages.filter(m => m.type === 'page').map(m => m.cursor), ['cursor-2']);
            const exit = await next.stop();
            guard.check();
            row.state = 'passed';
            Object.assign(row, { initial_pid: firstReady.pid, restarted_pid: nextReady.pid, different_real_processes: true, options: nextReady.options, original_first_job_id: task.job, interrupted_job_before_exit: old, actual_abrupt_exit: terminated, interrupted_job_after_exit: afterExit, pre_expiry_window: { start: liveWindowStarted, minimum_ms: 3000, snapshot: stillLive }, job_after_natural_expiry_reclaim: reclaimed, run_before: before, run_after: done, objects_before: beforeObjects, objects_after: objects, page_events_before_exit: first.messages.filter(m => m.type === 'page'), page_events_after_restart: next.messages.filter(m => m.type === 'page'), no_job_or_cursor_timestamp_edits: true, no_manual_claim_or_runOne: true, interrupted_provider_request: 'No reply delivered; budget reservation may remain conservatively unknown until reconciliation; no claim of exact-once remote I/O.', graceful_new_process_exit: exit });
        });
    }
    catch (error) {
        row.state = 'failed';
        row.failure = error.name;
        row.observed_children = children.map(c=>({pid:c.child.pid,events:c.messages,lifecycle:c.lifecycle}));
        throw error;
    }
    finally {
        await cleanupCase(children, f, row, guard);
    }
});
