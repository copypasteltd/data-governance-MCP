import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
const metrics=await import(new URL('../../../scripts/measure-native.mjs',import.meta.url).href);

test('AT49 migration selector includes future numbers, sorts numerically, and refuses duplicate prefixes',()=>{
 const files=['044_current.sql','2_second.sql','1000_future.sql','001_initial.sql','README.md','009_backup.sql.bak'];
 assert.deepEqual(metrics.measurementMigrations(files),['001_initial.sql','2_second.sql','044_current.sql','1000_future.sql']);
 assert.equal(files[0],'044_current.sql');
 assert.throws(()=>metrics.measurementMigrations(['001_a.sql','1_alias.sql']),/duplicate/i);
 assert.throws(()=>metrics.measurementMigrations([]),/empty/i);
 assert.throws(()=>metrics.measurementMigrations(['001/escape.sql']),/unsafe/i);
});
test('AT49 idle observation uses bounded harness-inclusive samples without a fake stable peak claim',async()=>{
 const plan=metrics.idleObservationPlan();assert.equal(plan.durationMs,2000);assert.equal(plan.intervalMs,100);assert.equal(plan.maximum_samples,21);
 assert.throws(()=>metrics.idleObservationPlan({durationMs:2001}),/bounded/i);
 assert.throws(()=>metrics.idleObservationPlan({durationMs:2000,intervalMs:10}),/bounded/i);
 let now=0,sample=0,cpuCalls=0;
 const result=await metrics.observeIdle({durationMs:25,intervalMs:10},{now:()=>now,rss:()=>100+sample++,cpu:()=>cpuCalls++?{user:3000,system:2000}:{user:1000,system:1000},wait:async(ms:number)=>{now+=ms;}});
 assert.equal(result.elapsed_ms,25);assert.equal(result.samples.length,4);assert.equal(result.rss_bytes.maximum_observed,103);
 assert.deepEqual(result.cpu_ms,{user:2,system:1});assert.equal(result.stable_idle_claim,false);assert.match(result.scope,/harness-inclusive/);
 const controller=new AbortController();controller.abort();await assert.rejects(metrics.observeIdle({signal:controller.signal}),/cancelled/i);
});
test('AT49 Windows load average is unavailable instead of measured zero',()=>{
 const host=metrics.measurementHost('win32',[0,0,0]);assert.equal(host.load_average.status,'UNAVAILABLE');assert.equal(host.load_average.values,null);assert.equal(host.host_cpu_utilization.status,'NOT_MEASURED');assert.ok(host.os_release);assert.ok(host.os_version);
 assert.deepEqual(metrics.measurementHost('linux',[1,2,3]).load_average.values,[1,2,3]);
});
test('AT49 histogram without ticks reports missing data rather than fabricated p95',()=>{
 const missing=metrics.eventLoopObservation({count:0,max:0,percentile:()=>{throw Error('empty histogram must not be read');}},{scope:'upload',elapsed_ms:2});
 assert.equal(missing.status,'INSUFFICIENT_SAMPLES');assert.equal(missing.p95,null);assert.equal(missing.max,null);
 const observed=metrics.eventLoopObservation({count:2n,max:9000000,percentile:(q:number)=>q*1000000},{scope:'upload',elapsed_ms:30});
 assert.equal(observed.samples,2);assert.equal(observed.p95,95);assert.equal(observed.max,9);
});
test('AT49 audit correlation requires exact tenant request and actions; no unsupported denial promise',()=>{
 const expected=[{tenant_id:'A',request_id:'one',kind:'search_allow',audit_actions_expected:['search.start']},{tenant_id:'A',request_id:'two',kind:'excerpt_deny',audit_actions_expected:[]}];
 const wrong=metrics.correlateAuditRows(expected,[{tenant_id:'B',request_id:'one',action:'search.start',authorization:[]}]);assert.equal(wrong.state,'partial');assert.deepEqual(wrong.requests[0].missing_actions,['search.start']);
 const matched=metrics.correlateAuditRows(expected,[{tenant_id:'A',request_id:'one',action:'search.start',authorization:[{decision:'allowed'}]}]);
 assert.equal(matched.state,'verified_for_expected_actions');assert.deepEqual(matched.requests[0].authorization_decisions,['allowed']);assert.equal(matched.requests[1].status,'NO_ASSERTED_AUDIT_CONTRACT');
});
test('AT49 actual seed and observers are wired while direct candidate peak stays separate',async()=>{
 const source=await readFile('scripts/measure-native.mjs','utf8');
 assert.ok(source.includes("measurementMigrations(await fs.readdir(path.resolve('migrations')))"));
 assert.ok(source.includes('const idle=await observeIdle({signal:options.signal})'));
 assert.ok(source.includes('upload_event_loop_ms:uploadObservation'));assert.ok(source.includes('candidate_parser_probe:candidateProbe'));
 assert.ok(source.includes('run_job_peak_claim:false'));assert.ok(source.includes('scheduler_fairness_claim:false'));
 assert.ok(source.includes('same-byte candidate direct probe chunks and exact lines'));assert.ok(source.includes("goldenChunks.map(c=>c.text).join('\\n')"));
 assert.ok(source.includes('extracted_text_sha256:contentHash(result.text)'));
 assert.ok(source.includes("detail->'_context'->>'request_id'"));assert.ok(source.includes('executed_module_inventory:await sourceFingerprints(modules)'));
 assert.equal(metrics.measurementPlan(5).network_listener,false);assert.equal(metrics.measurementPlan(24).maximum_requests,100);
 assert.throws(()=>metrics.measurementWorkload({maxRequests:1001}),/bounded/);
});
