import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const script = pathToFileURL(path.resolve('scripts/reconcile-restore.mjs')).href;

test('OPS-E1 decision ledger is strict, explicitly current, bounded, and tenant-scoped', async () => {
  const ops = await import(script);
  assert.equal(typeof ops.validateDecisionLedger, 'function');
  const tenant = randomUUID(), actor = randomUUID();
  const base = { schema: 'ekg-restore-decisions/v1', backup_manifest_sha256: 'a'.repeat(64), database_target_sha256: 'b'.repeat(64), actor, purpose: 'Synthetic explicit current revocations', reviewed_at: new Date().toISOString(), maintenance_confirmed: true, current_decisions_complete: true, external_objects_reconciled: true, tenants: [tenant], decisions: [] };
  assert.equal(ops.validateDecisionLedger(base).decisions.length, 0);
  for (const invalid of [
    { ...base, sql: 'UPDATE accounts SET disabled=false' },
    { ...base, current_decisions_complete: false },
    { ...base, maintenance_confirmed: false },
    { ...base, tenants: [tenant, tenant] },
    { ...base, decisions: [{ action: 'membership.revoke', tenant_id: randomUUID(), id: randomUUID(), expected_state: 'active' }] },
    { ...base, decisions: [{ action: 'account.enable', tenant_id: tenant, id: actor }] },
    { ...base, decisions: Array.from({length: 101}, () => ({ action: 'tenant.suspend', tenant_id: tenant, id: tenant, expected_state: 'active' })) },
    { ...base, decisions: [{ action: 'hold.release', tenant_id: tenant, id: randomUUID() }] },
    { ...base, decisions: [{ action: 'membership.revoke', tenant_id: tenant, id: randomUUID(), expected_state: 'active', raw_sql: 'x' }] },
  ]) assert.throws(() => ops.validateDecisionLedger(invalid), /ledger|decision|scope|bounded|confirm/i);
});
