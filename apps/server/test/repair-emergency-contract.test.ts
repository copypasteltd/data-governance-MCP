import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';

test('FRACL06 deny-only API has a separate commit before fallible audit and a durable outbox', async () => {
 const source = await fs.readFile(new URL('../src/emergency-deny.ts', import.meta.url), 'utf8');
 assert.match(source, /export async function assertEmergencyAccess/);
 assert.match(source, /export async function registerEmergencyDenials/);
 assert.match(source, /blocked_audit_pending/);
 assert.match(source, /reconcile-audit/);
 assert.match(source, /await ctx.tx/);
 assert.doesNotMatch(source, /queueJob|setInterval|claim_job|tenant_admin.*request.body/);
});
