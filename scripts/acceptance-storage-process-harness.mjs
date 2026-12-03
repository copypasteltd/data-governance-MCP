import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
const directory = path.dirname(fileURLToPath(import.meta.url));
export const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
export async function bounded(work, ms, label = 'Acceptance deadline') {
    let timer;
    try {
        return await Promise.race([Promise.resolve().then(work), new Promise((_, reject) => { timer = setTimeout(() => reject(Error(label)), ms); })]);
    }
    finally {
        clearTimeout(timer);
    }
}
export async function until(read, predicate, timeout = 20000) {
    const deadline = performance.now() + timeout;
    let value;
    while (performance.now() < deadline) {
        value = await bounded(read, Math.min(10000, Math.max(1, deadline - performance.now())), 'Acceptance PG observation deadline');
        if (predicate(value))
            return value;
        await delay(100);
    }
    throw Error('Acceptance state deadline expired');
}
export function worker(f, onPage, options = {}) {
    const env = {};
    for (const name of ['SystemRoot', 'SYSTEMROOT', 'WINDIR', 'PATH', 'Path', 'TEMP', 'TMP', 'COMSPEC', 'ComSpec', 'LOCALAPPDATA', 'APPDATA', 'USERPROFILE'])
        if (process.env[name])
            env[name] = process.env[name];
    const compiled=process.env.EKG_ACCEPTANCE_COMPILED==='1';if(compiled)env.EKG_ACCEPTANCE_COMPILED='1';
    const child = spawn(process.execPath, [...(compiled?[]:['--import','tsx']),path.join(directory, 'acceptance-storage-process-worker.mjs')], { cwd: path.resolve(directory, '..'), env, stdio: ['ignore', 'pipe', 'pipe', 'ipc'], windowsHide: true });
    const messages = [], waiters = new Set(), lifecycle = [];
    let ended = false, exitResult, stderrBytes = 0, stdoutBytes = 0, fatal, expectedAbrupt = false;
    function fail(error) { fatal ??= error; for (const w of waiters) {
        clearTimeout(w.timer);
        w.reject(error);
    } waiters.clear(); }
    const exited = new Promise(resolve => {
        // An IPC/kill error with a PID is not a process exit. Only close confirms owned-process settlement.
        child.on('error', error => { lifecycle.push({ type: 'process-error', code: typeof error.code === 'string' ? error.code : 'CHILD_ERROR', pid: child.pid ?? null, at: new Date().toISOString() }); fail(Error('Acceptance child transport/process error')); });
        child.once('exit', (code, signal) => { lifecycle.push({ type: 'exit', code, signal, pid: child.pid ?? null, at: new Date().toISOString() }); });
        child.once('close', (code, signal) => { ended = true; exitResult = { code, signal, at: new Date().toISOString(), pid: child.pid ?? null, stdout_bytes: stdoutBytes, stderr_bytes: stderrBytes }; lifecycle.push({ type: 'close', ...exitResult }); resolve(exitResult); fail(Error('Acceptance child closed before expected event')); });
    });
    child.stdout.on('data', b => { stdoutBytes += b.length; });
    child.stderr.on('data', b => { stderrBytes += b.length; });
    function send(value) { if (ended || !child.connected) {
        fail(Error('Acceptance IPC disconnected'));
        return false;
    } try {
        child.send(value, error => { if (error) {
            lifecycle.push({ type: 'send-error', at: new Date().toISOString() });
            fail(Error('Acceptance IPC send failed'));
        } });
        return true;
    }
    catch {
        fail(Error('Acceptance IPC send failed'));
        return false;
    } }
    child.on('message', message => {
        if (!message || typeof message !== 'object' || !['ready', 'job-start', 'page', 'closed', 'worker-error', 'unexpected-provider'].includes(message.type) || messages.length >= 500) {
            fail(Error('Invalid acceptance child observation'));
            return;
        }
        messages.push({ ...message, observed_at: new Date().toISOString() });
        if (['worker-error', 'unexpected-provider'].includes(message.type)) {
            fail(Error('Acceptance worker reported failure'));
            return;
        }
        for (const w of [...waiters])
            if (w.predicate(message)) {
                clearTimeout(w.timer);
                waiters.delete(w);
                w.resolve(message);
            }
        if (message.type === 'page')
            try {
                onPage?.(message, { send });
            }
            catch {
                fail(Error('Controlled provider callback failed'));
            }
    });
    const wait = (predicate, timeout = 60000) => { const prior = messages.find(predicate); if (prior)
        return Promise.resolve(prior); if (fatal || ended)
        return Promise.reject(fatal ?? Error('Acceptance child already closed')); return new Promise((resolve, reject) => { const w = { predicate, resolve, reject, timer: setTimeout(() => { waiters.delete(w); reject(Error('Acceptance child event deadline expired')); }, timeout) }; waiters.add(w); }); };
    const waitExit = timeout => bounded(() => exited, timeout ?? 15000, 'Acceptance child exit deadline expired');
    const force = async (reason) => { if (!ended) {
        const requested = child.kill('SIGKILL');
        lifecycle.push({ type: 'kill-request', reason, signal: 'SIGKILL', requested, pid: child.pid ?? null, at: new Date().toISOString() });
    } return waitExit(); };
    const handle = { child, messages, lifecycle, wait, send, get ended() { return ended; }, get exitResult() { return exitResult; }, get failure() { return fatal; },
        async abrupt() { assert.ok(!ended); expectedAbrupt = true; const result = await force('test-crash'); assert.ok(result.code !== 0 || result.signal !== null); return { requested_signal: 'SIGKILL', termination_requested: true, actual_exit: result }; },
        async force(reason = 'parent-hard-deadline') { return force(reason); },
        async stop() { if (ended) {
            assert.equal(exitResult.code, 0, 'Unexpected nonzero exit cannot count as graceful cleanup');
            return exitResult;
        } send({ type: 'stop' }); try {
            const result = await waitExit();
            assert.equal(result.code, 0, 'Graceful acceptance worker must exit0');
            return result;
        }
        catch (error) {
            if (!ended)
                await force('graceful-stop-failed');
            throw error;
        } },
        async cleanup() { if (ended) {
            if (!expectedAbrupt && exitResult.code !== 0)
                throw Error('Unexpected worker termination during cleanup');
            return exitResult;
        } return this.stop(); }
    };
    // Initialization is not retained in messages. Never pass admin/database credentials via the child environment.
    if (options.initialize !== false)
        send({ type: 'init', runtimeUrl: f.runtimeUrl, storageKey: f.ctx.config.storageKey.toString('hex'), dataDir: f.root });
    return handle;
}
export function caseGuard(children, budgetMs, options = {}) {
    let expired = false, timer;
    const record = { budget_ms: budgetMs, created_at: new Date().toISOString(), started_at: null, deferred_until_fixture_ready: options.deferred === true, fired: false, forced_exits: [] };
    const start = () => {
        if (timer || expired) return;
        record.started_at = new Date().toISOString();
        timer = setTimeout(() => { expired = true; record.fired = true; record.fired_at = new Date().toISOString(); for (const c of children) {
            void c.force('parent-hard-deadline').then(exit => record.forced_exits.push(exit)).catch(() => record.forced_exits.push({ unknown: true }));
        } }, budgetMs);
    };
    if (!options.deferred) start();
    return { record, start, check() { if (expired)
            throw Error('Acceptance parent hard deadline exceeded'); }, async run(fn) { if (expired)
            throw Error('Acceptance parent hard deadline exceeded'); try {
            const result = await fn();
            if (expired)
                throw Error('Acceptance parent hard deadline exceeded');
            return result;
        }
        catch (error) {
            throw error;
        } }, clear() { clearTimeout(timer); }, get expired() { return expired; } };
}
export async function cleanupCase(children, f, row, guard) {
    const errors = [], outcomes = [];
    for (const c of children) {
        try {
            const exit = await bounded(() => c.cleanup(), 20000, 'Child cleanup deadline');
            outcomes.push({ pid: c.child.pid, settled: c.ended, exit, lifecycle: c.lifecycle });
        }
        catch (error) {
            errors.push(error);
            if (!c.ended)
                try {
                    await c.force('cleanup-fallback');
                }
                catch (second) {
                    errors.push(second);
                }
            outcomes.push({ pid: c.child.pid, settled: c.ended, exit: c.exitResult, error: true, lifecycle: c.lifecycle });
        }
    }
    let fixtureClosed = false;
    try {
        if (f) {
            await bounded(() => f.close(), 40000, 'Fixture cleanup deadline');
            fixtureClosed = true;
        }
    }
    catch (error) {
        errors.push(error);
    }
    guard.clear();
    row.guard = guard.record;
    row.cleanup = { child_outcomes: outcomes, all_child_processes_exited: children.every(c => c.ended), temporary_database_dropped: fixtureClosed, pool_closed: fixtureClosed, data_dir_removed: fixtureClosed, errors: errors.length };
    if (errors.length || guard.expired) {
        row.state = 'failed';
        throw new AggregateError(errors, 'Acceptance cleanup or parent deadline failed');
    }
}
export async function scanRun(f, s) { const { randomUUID } = await import('node:crypto'); const id = randomUUID(); await f.ctx.tx(s.actor, db => db.query('INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,created_by)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [id, s.actor.tenant_id, s.connection, s.binding, 'scan', { binding_revision: 1, config_revision: 1 }, { objects: 1000, requests: 20, bytes: 100000, seconds: 120 }, s.actor.id])); return id; }
export async function runState(f, run) { return (await f.owner.query('SELECT state,cursor,stats FROM storage_runs WHERE id=$1', [run])).rows[0]; }
export async function jobState(f, id) { return (await f.owner.query('SELECT id,state,attempts,lease_token,leased_until,clock_timestamp() AS pg_now,leased_until>clock_timestamp() AS lease_live FROM jobs WHERE id=$1', [id])).rows[0]; }
