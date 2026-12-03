import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { randomBytes, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import { buildApp } from '../src/app.js';
const require = createRequire(import.meta.url);
const ops = await import(require('node:url').pathToFileURL(path.resolve('scripts/preflight.mjs')).href);

test('OPS-E1 requires a durable authenticated gate before restore and refuses uncoordinated startup', async () => {
  assert.equal(typeof ops.beginRestoration, 'function', 'old restore has only coordination prose; durable gate missing');
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-restore-gate-'));
  const storageKey = randomBytes(32), databaseUrl = 'postgres://synthetic@127.0.0.1:5432/' + randomUUID();
  try {
    await ops.assertRestorationReady({ dataDir, databaseUrl, storageKey });
    const required = await ops.beginRestoration({ dataDir, databaseUrl, storageKey, backup_manifest_sha256: 'a'.repeat(64), database_dump_sha256: 'b'.repeat(64), plan_sha256: 'c'.repeat(64) });
    assert.equal(required.phase, 'restoring');
    await assert.rejects(ops.assertRestorationReady({ dataDir, databaseUrl, storageKey }), /RESTORATION_NOT_READY/);
    await assert.rejects(buildApp({ dataDir, databaseUrl, storageKey, sessionKey: randomBytes(48).toString('hex'), production:false, jobEnabled:false }), /RESTORATION_NOT_READY/, 'real buildApp refuses before attempting a database connection');
    await ops.markRestorationNeedsReconciliation({ dataDir, databaseUrl, storageKey }, required);
    await assert.rejects(ops.assertRestorationReady({ dataDir, databaseUrl, storageKey }), /RESTORATION_NOT_READY/);
    const state = JSON.parse(await fs.readFile(path.join(dataDir, '.restore-recovery.json'), 'utf8'));
    state.payload.phase = 'accepted';
    await fs.writeFile(path.join(dataDir, '.restore-recovery.json'), JSON.stringify(state));
    await assert.rejects(ops.assertRestorationReady({ dataDir, databaseUrl, storageKey }), /RESTORATION_NOT_READY/);
  } finally { await fs.rm(dataDir, { recursive: true, force: true }); }
});

test('OPS-E1 accepted payload binds snapshot, ledger, target and key; arbitrary flag and cross-DB reuse fail', async () => {
  assert.equal(typeof ops.acceptRestoration, 'function', 'accepted restoration verification missing');
  const dataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'ekg-restore-accept-'));
  const storageKey = randomBytes(32), databaseUrl = 'postgres://synthetic@127.0.0.1:5432/' + randomUUID();
  const config = { dataDir, databaseUrl, storageKey };
  try {
    const required = await ops.beginRestoration({ ...config, backup_manifest_sha256: 'a'.repeat(64), database_dump_sha256: 'b'.repeat(64), plan_sha256: 'c'.repeat(64) });
    await ops.markRestorationNeedsReconciliation(config, required);
    await ops.acceptRestoration(config, required, { ledger_sha256: 'd'.repeat(64), actor: randomUUID(), purpose: 'Explicit synthetic recovery approval', database_verified_at: new Date().toISOString(), decision_count: 0 });
    const ready = await ops.assertRestorationReady(config); assert.equal(ready.phase, 'accepted');
    await assert.rejects(ops.assertRestorationReady({ ...config, databaseUrl: databaseUrl + '_foreign' }), /RESTORATION_NOT_READY/);
    await assert.rejects(ops.assertRestorationReady({ ...config, storageKey: randomBytes(32) }), /RESTORATION_NOT_READY/);
    await assert.rejects(ops.assertRestorationReady({ dataDir, databaseUrl }), /RESTORATION_NOT_READY/);
    await fs.unlink(path.join(dataDir, '.restore-recovery.json'));
    await fs.writeFile(path.join(dataDir, '.restore-recovery.json'), 'accepted');
    await assert.rejects(ops.assertRestorationReady(config), /RESTORATION_NOT_READY/);
  } finally { await fs.rm(dataDir, { recursive: true, force: true }); }
});
