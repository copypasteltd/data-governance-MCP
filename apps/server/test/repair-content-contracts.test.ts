import test from 'node:test';
import assert from 'node:assert/strict';
import * as contracts from '@ekg/contracts';
import { readFile } from 'node:fs/promises';

const id = '00000000-0000-4000-8000-000000000001';
test('INGF01 plan preserves explicitly requested maintainer', () => {
  const input = contracts.planSchema.parse({space_id:id,items:[{client_item_id:'one',file_name:'one.txt',size_bytes:1,sha256:'a'.repeat(64),owner_id:id}]});
  assert.equal((input.items[0] as any).owner_id,id);
});
test('FRKB03 exact source refs derive version ids and reject ambiguous dual input', () => {
  const base = {title:'knowledge',body:'body',space_id:id};
  const ref = {version_id:id,locator:{type:'line',start:1,end:1},verification:'verified'};
  const parsed = contracts.knowledgeSchema.parse({...base,source_refs:[ref]}) as any;
  assert.deepEqual(parsed.source_version_ids,[id]); assert.deepEqual(parsed.source_refs,[ref]);
  assert.equal(contracts.knowledgeSchema.safeParse({...base,source_version_ids:[id],source_refs:[ref]}).success,false);
  assert.equal(contracts.knowledgeSchema.safeParse({...base,source_refs:[{...ref,locator:{type:'line',start:2,end:1}}]}).success,false);
});
test('F-ACC03 version and invitation targets are exclusive and remain web grants', () => {
  const base = {actions:['read_content'],reason:'request access'};
  assert.equal((contracts.accessRequestSchema.parse({...base,invitation_id:id}) as any).invitation_id,id);
  assert.equal(contracts.accessRequestSchema.safeParse({...base,version_id:id,invitation_id:id}).success,false);
  assert.equal(contracts.accessRequestSchema.safeParse({...base,version_id:id,channel:'mcp'}).success,false);
});
test('WD01 shared review_context is an exact bounded metadata object', () => {
  const schema = (contracts as any).reviewContextSchema;
  assert.ok(schema,'shared review_context schema exists');
  assert.equal(schema.safeParse({text:'raw body'}).success,false);
});
test('WD01 content preview never falls back to metadata-only review PDP', async () => {
  const source = await readFile(new URL('../src/content.ts',import.meta.url),'utf8');
  assert.ok(source.includes("assertVersion(db, actor, versionId, 'review_content')"));
  assert.ok(!source.includes("|| await assertVersion(db, actor, versionId, 'review')"));
});
test('WD02 failed download terminal audit retains begin attempt and version binding', async () => {
  const source = await readFile(new URL('../src/content.ts',import.meta.url),'utf8');
  const failedTail = source.slice(source.indexOf('} catch (error) {',source.indexOf("app.get('/api/v1/downloads/:id/content'")),source.indexOf('async function getStatus'));
  assert.match(failedTail,/attempt_id:/); assert.match(failedTail,/version_id:/); assert.match(failedTail,/outcome:/);
});
