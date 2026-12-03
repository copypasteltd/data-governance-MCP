import test from 'node:test';
import assert from 'node:assert/strict';
import { z } from 'zod';
import { mcpToolSchemas } from '../src/mcp.js';

const version_id = '11111111-1111-4111-8111-111111111111';
const invitation_id = '22222222-2222-4222-8222-222222222222';
const access = { actions: ['read_content'], channel: 'web', reason: 'explicit access request', idempotency_key: 'repair-invitation-key-123' };

test('PE02 published JSON schema explains the effective dual-carrier response budget', () => {
  const search = JSON.stringify(z.toJSONSchema(mcpToolSchemas.search_knowledge));
  const excerpt = JSON.stringify(z.toJSONSchema(mcpToolSchemas.read_document_excerpt, { unrepresentable: 'any' }));
  assert.match(search, /8/);
  assert.match(search, /64|65536/);
  assert.match(excerpt, /3000/);
  assert.match(excerpt, /next_cursor/);
});

test('PE03 invitation or version target is strict, mutually exclusive and Web-only', () => {
  assert.equal(mcpToolSchemas.request_file_access.safeParse({ ...access, invitation_id }).success, true);
  assert.equal(mcpToolSchemas.request_file_access.safeParse({ ...access, version_id }).success, true);
  for (const input of [{ ...access }, { ...access, version_id, invitation_id }, { ...access, invitation_id, tenant_id: version_id }, { ...access, invitation_id, channel: 'mcp' }]) {
    assert.equal(mcpToolSchemas.request_file_access.safeParse(input).success, false);
  }
  const json = JSON.stringify(z.toJSONSchema(mcpToolSchemas.request_file_access, { unrepresentable: 'any' }));
  assert.match(json, /invitation_id/);
  assert.match(json, /anyOf|oneOf/);
});
