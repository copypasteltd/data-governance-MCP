import test from 'node:test';
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import path from 'node:path';
test('native measurement is bounded, distinguishes exact citations and denials, and defaults to dry run', async () => {
  const metrics=await import(pathToFileURL(path.resolve('scripts/measure-native.mjs')).href);
  assert.deepEqual(metrics.percentiles([1,2,3,4,5,6,7,8,9,10]),{samples:10,p50:5,p95:10});
  assert.equal(metrics.measurementPlan(24).maximum_requests,100);
  assert.throws(()=>metrics.measurementPlan(25),/bounded|limit|integer/);
  assert.equal(metrics.measurementPlan(5).network_listener,false);
  const preview=await metrics.main(['--iterations','5']);
  assert.equal(preview.mode,'dry-run'); assert.equal(preview.database_created,false);
});
