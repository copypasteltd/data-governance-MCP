import test from 'node:test';
import assert from 'node:assert/strict';
import * as schemas from '../src/schema';
import * as upload from '../src/upload';
const id = '11111111-1111-4111-8111-111111111111';
const version = '22222222-2222-4222-8222-222222222222';
const source = 'https://docs.example.invalid/exact-source';
const item = { id, client_item_id: id, file_name: 'selected.txt', size_bytes: 6, sha256: 'a'.repeat(64), intent: 'update', file_id: id, base_version_id: version, tag_ids: [version], source_url: source, owner_id: id };
const raw = { id, space_id: id, revision: 2, snapshot_revision: 2, payload_digest: 'b'.repeat(64), items: [item], secret: 'must-not-leave', body: 'must-not-leave' };

test('PE04 real plan DTO retains all confirmation intent and immutable server snapshot fields', () => {
  const planDto = (schemas as any).planDto;
  assert.ok(planDto, 'planDto must be shared by worker validation and recovery tests');
  const parsed = planDto.parse(raw);
  assert.deepEqual(parsed.items[0], item);
  assert.equal(parsed.payload_digest, raw.payload_digest);
  assert.equal(JSON.stringify(parsed).includes('must-not-leave'), false);
  assert.equal(planDto.safeParse({ ...raw, payload_digest: undefined }).success, false);
});

test('PE04 confirmation summary is derived from plan items, not empty current form', () => {
  const summary = (upload as any).planConfirmation;
  assert.equal(typeof summary, 'function');
  const exact = summary(raw);
  assert.equal(exact.items[0].intent, 'update');
  assert.equal(exact.items[0].file_id, id);
  assert.equal(exact.items[0].base_version_id, version);
  assert.equal(exact.items[0].source_url, source);
  assert.deepEqual(exact.items[0].tag_ids, [version]);
  assert.equal(exact.items[0].owner_id, id);
  assert.equal(JSON.stringify(exact).includes('must-not-leave'), false);
});
