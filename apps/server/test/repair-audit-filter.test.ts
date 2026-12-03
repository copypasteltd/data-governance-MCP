import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { auditFilterSchema, auditListSchema, auditWhere } from '../src/audit-filter.js';

// F-AUD05 before repair: GET's non-strict local schema silently stripped these
// fields, while export's strict three-field schema rejected them. This is a
// verified query/contract gap, not a cross-tenant authorization bypass.
test('F-AUD05: one strict bounded contract preserves every dimension and old empty filters', () => {
    const filters = { from: '2001-01-01T00:00:00Z', until: '2001-01-02T00:00:00+00:00', action: ' fixture ', actor_id: randomUUID(), resource_id: 'a%_literal', version_id: randomUUID(), channel: 'mcp' as const, request_id: 'exact/request', outcome: 'server_stream_complete', operation_id: 'a'.repeat(64) };
    assert.deepEqual(auditFilterSchema.parse(filters), { ...filters, action: 'fixture' });
    assert.deepEqual(auditFilterSchema.parse({}), {});
    const { limit, offset, ...listed } = auditListSchema.parse(filters);
    assert.equal(limit, 20); assert.equal(offset, 0);
    assert.deepEqual(listed, auditFilterSchema.parse(filters));
    assert.equal(auditFilterSchema.parse({ operation_id: randomUUID() }).operation_id?.length, 36);
    for (const input of [{ tenant_id: randomUUID() }, { unknown: true }, { actor_id: 'bad' }, { version_id: 'bad' }, { resource_id: '' }, { resource_id: 'x'.repeat(201) }, { request_id: 'x'.repeat(201) }, { request_id: 'bad\u0000id' }, { channel: 'platform' }, { outcome: '' }, { outcome: 'x'.repeat(101) }, { operation_id: 'bad' }, { action: ' ' }, { from: '2001-01-01' }, { from: '2001-01-02T00:00:00Z', until: '2001-01-01T00:00:00Z' }]) assert.equal(auditFilterSchema.safeParse(input).success, false, JSON.stringify(input));
    for (const input of [{ extra: 'x' }, { limit: 51 }, { offset: -1 }]) assert.equal(auditListSchema.safeParse(input).success, false);
});

test('SQL is static, exact, tenant-bound, JSON-safe and parameters cannot become query text', () => {
    const injection = "x' OR 1=1 --%_", filters = { action: injection, resource_id: injection, request_id: injection, outcome: injection };
    const where = auditWhere(filters);
    assert.ok(!where.sql.includes(injection));
    assert.match(where.sql, /e\.tenant_id=\$1/);
    assert.equal(where.values.length, 10);
    assert.equal(where.values[2], injection); assert.equal(where.values[4], injection);
    assert.doesNotMatch(where.sql, /ILIKE|LIKE|jsonb_array_elements\(e\.detail/i);
    assert.match(where.sql, /jsonb_typeof/);
    const shifted = auditWhere(filters, { tenantParameter: 1, paramOffset: 8 });
    assert.deepEqual(shifted.values, where.values); assert.match(shifted.sql, /\$18/);
    assert.throws(() => auditWhere({}, { tenantParameter: -1 }));
    assert.throws(() => auditWhere({}, { paramOffset: 0 }));
    assert.throws(() => auditWhere({ extra: 'not ignored' } as never));
});
