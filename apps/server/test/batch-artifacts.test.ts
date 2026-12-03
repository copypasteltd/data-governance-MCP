import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomUUID } from 'node:crypto';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { withBatchArtifacts } from '../src/batch-artifacts.js';

function gate() { let resolve!: () => void; const promise = new Promise<void>(r => { resolve = r; }); return { promise, resolve }; }
async function fixture() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-batch-lifetime-'));
  const actor = { id: randomUUID(), tenant_id: randomUUID() } as Actor;
  let backendHeld = false, transactions = 0;
  const ctx = { config: { dataDir: root }, tx: async (_actor: Actor, fn: any) => {
    transactions++;
    let owns = false;
    const db = { query: async (sql: string) => {
      if (sql.includes('pg_try_advisory_xact_lock')) { if (backendHeld) return { rows: [{ held: false }] }; owns = true; backendHeld = true; return { rows: [{ held: true }] }; }
      if (sql.includes('pg_advisory_xact_lock')) { assert.equal(backendHeld, false, 'Unit schedule must not wait for fake PG lock'); owns = true; backendHeld = true; }
      return { rows: [{}] };
    } };
    try { return await fn(db); } finally { if (owns) backendHeld = false; }
  } } as unknown as Context;
  return { root, actor, ctx, loseBackend: () => { backendHeld = false; }, transactions: () => transactions, close: () => fs.rm(root, { recursive: true, force: true }) };
}

test('same-process cleanup cannot pass a pending rename after the simulated PG lock disappears', async () => {
  const f = await fixture(), entered = gate(), release = gate(), id = randomUUID();
  const temporary = path.join(f.root, 'owned.part'), final = path.join(f.root, 'owned.zip');
  await fs.writeFile(temporary, 'Only synthetic owned bytes');
  const producer = withBatchArtifacts(f.ctx, f.actor, id, 'produce', async check => {
    await check(); entered.resolve(); await release.promise; await fs.rename(temporary, final);
    throw Object.assign(new Error('Synthetic PG connection lost after pending local effect'), { code: 'ECONNRESET' });
  }).then(value => ({ value, error: undefined }), error => ({ value: undefined, error }));
  try {
    try {
      await entered.promise; f.loseBackend();
      let prematureClean = false;
      const cleanup = await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => { prematureClean = true; });
      assert.equal(cleanup.acquired, false, 'Backend lease loss must not permit a competing local cleanup while the old filesystem continuation is still alive');
      assert.equal(prematureClean, false);
    } finally { release.resolve(); await producer; }
    const result = await producer; assert.equal(result.error?.code, 'ECONNRESET');
    assert.equal(await fs.readFile(final, 'utf8'), 'Only synthetic owned bytes');
    const cleanup = await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => { await fs.unlink(final); });
    assert.equal(cleanup.acquired, true); await assert.rejects(fs.access(final), { code: 'ENOENT' });
  } finally { await f.close(); }
});

test('independent contexts sharing one canonical data directory cannot bypass a live local owner', async () => {
  const f = await fixture(), entered = gate(), release = gate(), id = randomUUID();
  const other = { ...f.ctx, config: { ...f.ctx.config, dataDir: path.join(f.root, '.', 'nested', '..') } } as Context;
  await fs.mkdir(path.join(f.root, 'nested'));
  const producer = withBatchArtifacts(f.ctx, f.actor, id, 'produce', async () => { entered.resolve(); await release.promise; });
  try {
    await entered.promise; f.loseBackend();
    assert.equal((await withBatchArtifacts(other, f.actor, id, 'cleanup', async () => { throw new Error('must not run'); })).acquired, false);
    assert.equal((await withBatchArtifacts(other, f.actor, id, 'produce', async () => { throw new Error('must not run'); })).acquired, false);
    assert.equal(f.transactions(), 1, 'Busy local guard must not hold or queue another PG client');
  } finally { release.resolve(); await producer; await f.close(); }
});

test('different tenant batch or data root remains independent', async () => {
  const f = await fixture(), entered = gate(), release = gate(), id = randomUUID();
  const producer = withBatchArtifacts(f.ctx, f.actor, id, 'produce', async () => { entered.resolve(); await release.promise; });
  const otherRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-batch-other-'));
  try {
    await entered.promise; f.loseBackend();
    assert.equal((await withBatchArtifacts(f.ctx, { ...f.actor, tenant_id: randomUUID() }, id, 'cleanup', async () => 1)).acquired, true);
    assert.equal((await withBatchArtifacts(f.ctx, f.actor, randomUUID(), 'cleanup', async () => 2)).acquired, true);
    assert.equal((await withBatchArtifacts({ ...f.ctx, config: { ...f.ctx.config, dataDir: otherRoot } }, f.actor, id, 'cleanup', async () => 3)).acquired, true);
  } finally { release.resolve(); await producer; await f.close(); await fs.rm(otherRoot, { recursive: true, force: true }); }
});

test('callback failure and transaction-start failure release the local guard', async () => {
  const f = await fixture(), id = randomUUID();
  try {
    await assert.rejects(withBatchArtifacts(f.ctx, f.actor, id, 'produce', async () => { throw new Error('callback failure'); }), /callback failure/);
    const rejected = { ...f.ctx, tx: async () => { throw new Error('transaction startup failure'); } } as unknown as Context;
    await assert.rejects(withBatchArtifacts(rejected, f.actor, id, 'produce', async () => undefined), /transaction startup failure/);
    assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => 4)).acquired, true);
  } finally { await f.close(); }
});

test('guard remains held until transaction completion and release follows commit failure', async () => {
  const f = await fixture(), finishedBody = gate(), finishTransaction = gate(), id = randomUUID();
  const delayed = { ...f.ctx, tx: async (a: Actor, fn: any) => { const value = await f.ctx.tx(a, fn); finishedBody.resolve(); await finishTransaction.promise; throw new Error('synthetic commit failure'); return value; } } as unknown as Context;
  const first = withBatchArtifacts(delayed, f.actor, id, 'produce', async () => undefined).then(() => null, e => e);
  try {
    await finishedBody.promise;
    assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, false);
  } finally { finishTransaction.resolve(); await first; }
  try { assert.equal((await first)?.message, 'synthetic commit failure'); assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, true); } finally { await f.close(); }
});


test('callback asynchronous finally is part of the protected lifetime', async () => {
  const f = await fixture(), enteredFinally = gate(), releaseFinally = gate(), id = randomUUID();
  const operation = withBatchArtifacts(f.ctx, f.actor, id, 'produce', async () => {
    try { throw new Error('original callback failure'); }
    finally { enteredFinally.resolve(); await releaseFinally.promise; }
  }).then(() => null, e => e);
  try {
    await enteredFinally.promise; f.loseBackend();
    assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, false);
  } finally { releaseFinally.resolve(); await operation; }
  try { assert.equal((await operation)?.message, 'original callback failure'); assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, true); } finally { await f.close(); }
});

test('PG lock denial and connection checkpoint rejection do not leave local ownership behind', async () => {
  const f = await fixture(), id = randomUUID();
  const denied = { ...f.ctx, tx: async (_a: Actor, fn: any) => fn({ query: async () => ({ rows: [{ held: false }] }) }) } as unknown as Context;
  const broken = { ...f.ctx, tx: async (_a: Actor, fn: any) => fn({ query: async (sql: string) => { if (sql === 'SELECT 1') throw Object.assign(new Error('checkpoint unavailable'), { code: 'ECONNRESET' }); return { rows: [{ held: true }] }; } }) } as unknown as Context;
  try {
    assert.equal((await withBatchArtifacts(denied, f.actor, id, 'cleanup', async () => { throw new Error('denied callback must not run'); })).acquired, false);
    await assert.rejects(withBatchArtifacts(broken, f.actor, id, 'produce', async () => undefined), { code: 'ECONNRESET' });
    assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, true);
  } finally { await f.close(); }
});

test('same-key reentry is nonwaiting and does not remove the outer owner', async () => {
  const f = await fixture(), id = randomUUID();
  try {
    const outer = await withBatchArtifacts(f.ctx, f.actor, id, 'produce', async () => {
      assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'produce', async () => undefined)).acquired, false);
      assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, false);
      assert.equal(f.transactions(), 1);
    });
    assert.equal(outer.acquired, true);
    assert.equal((await withBatchArtifacts(f.ctx, f.actor, id, 'cleanup', async () => undefined)).acquired, true);
  } finally { await f.close(); }
});

test('invalid scope fails before transaction acquisition', async () => {
  const f = await fixture();
  try {
    await assert.rejects(withBatchArtifacts(f.ctx, f.actor, '../unknown', 'produce', async () => undefined));
    await assert.rejects(withBatchArtifacts(f.ctx, { ...f.actor, tenant_id: null }, randomUUID(), 'cleanup', async () => undefined), { code: 'TENANT_REQUIRED' });
    assert.equal(f.transactions(), 0);
  } finally { await f.close(); }
});
