import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
test('simulator exposes optional exact version and labels incomplete policy-only context',async()=>{const source=await readFile(new URL('../../web/src/pages/policy-simulator.tsx',import.meta.url),'utf8');assert.match(source,/version_id/);assert.match(source,/review_content/);assert.match(source,/incomplete_resource_context/);assert.match(source,/version.*?.*version_id/s);});
test('directory editor requires bounded JSON policy, manifest confirmation and same-key recovery',async()=>{const source=await readFile(new URL('../../web/src/pages/lifecycle.tsx',import.meta.url),'utf8');assert.match(source,/policySchema.safeParse/);assert.match(source,/32768/);assert.match(source,/snapshot_digest/);assert.match(source,/impacts.complete/);assert.match(source,/impact_digest/);assert.match(source,/same-key/);assert.match(source,/append.only/);});
