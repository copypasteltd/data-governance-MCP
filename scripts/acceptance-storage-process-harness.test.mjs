import test from 'node:test';
import assert from 'node:assert/strict';
import { worker, bounded, until, caseGuard, cleanupCase } from './acceptance-storage-process-harness.mjs';
test('acceptance lifecycle: IPC error event with a live PID is not actual process close', { timeout: 30000 }, async () => {
    const h = worker(null, undefined, { initialize: false });
    try {
        await bounded(() => new Promise(resolve => h.child.once('spawn', resolve)), 10000);
        assert.ok(h.child.pid);
        h.child.emit('error', Object.assign(Error('synthetic IPC error event'), { code: 'ERR_IPC_CHANNEL_CLOSED' }));
        assert.equal(h.ended, false);
        assert.ok(h.failure);
        const killed = await h.abrupt();
        assert.equal(h.ended, true);
        assert.ok(killed.actual_exit.pid);
        assert.equal(h.lifecycle.some(e => e.type === 'process-error'), true);
        assert.equal(h.lifecycle.some(e => e.type === 'close'), true);
    }
    finally {
        await h.cleanup();
    }
});
test('acceptance lifecycle: independent parent deadline kills exact owned process and remains failed', { timeout: 30000 }, async () => {
    const h = worker(null, undefined, { initialize: false }), children = [h], guard = caseGuard(children, 500), row = { state: 'running' };
    let fixtureCloseCalls = 0;
    try {
        await assert.rejects(guard.run(async () => { await until(() => h.ended, Boolean, 15000); guard.check(); }), /hard deadline/);
        await until(() => h.ended, Boolean, 15000);
        assert.equal(guard.record.fired, true);
        assert.ok(h.exitResult);
        await assert.rejects(cleanupCase(children, { close: async () => { fixtureCloseCalls++; } }, row, guard), AggregateError);
        assert.equal(row.state, 'failed');
        assert.equal(row.cleanup.all_child_processes_exited, true);
        assert.equal(fixtureCloseCalls, 1);
    }
    finally {
        guard.clear();
        if (!h.ended)
            await h.force('unit-cleanup');
    }
});
test('acceptance lifecycle: nonzero worker exit is not swallowed as clean success', { timeout: 30000 }, async () => {
    const h = worker(null, undefined, { initialize: false }), children = [h], guard = caseGuard(children, 25000), row = { state: 'running' };
    let fixtureCloseCalls = 0;
    try {
        const closed = bounded(() => new Promise(resolve => h.child.once('close', resolve)), 20000);
        assert.equal(h.child.kill('SIGKILL'), true);
        await closed;
        assert.equal(h.ended, true);
        assert.notEqual(h.exitResult.code, 0);
        await assert.rejects(cleanupCase(children, { close: async () => { fixtureCloseCalls++; } }, row, guard), AggregateError);
        assert.equal(fixtureCloseCalls, 1);
        assert.equal(row.state, 'failed');
        assert.equal(row.cleanup.errors, 1);
        assert.equal(row.cleanup.all_child_processes_exited, true);
    }
    finally {
        guard.clear();
        if (!h.ended)
            await h.force('unit-cleanup');
    }
});
