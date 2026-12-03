import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import { randomUUID, createHash } from 'node:crypto';
import { runOne } from '../apps/server/src/jobs.ts';
import { StorageEngine } from '../apps/server/src/storage/service.ts';
import { ApiError } from '../apps/server/src/types.ts';
import { fixture, tenant, addJob, adapter, gate } from './acceptance-storage-fixture.mjs';
const observations = { schema: 'ekg-at58-control-observations/v1', started_at: new Date().toISOString(), cases: [], scope: 'Dedicated actual native PG/current migrations, production runOne and StorageEngine. Controlled local adapter counterpart, not vendor SDK. Explicit synthetic lease transition while delayed HEAD is pending.' };
test('AT58 credential propagation and cancelled source-error fencing', { timeout: 180000, skip: !process.env.TEST_ADMIN_DATABASE_URL || !process.env.TEST_DATABASE_URL }, async (t) => {
    const f = await fixture();
    observations.database = { name: f.name, role: f.flags, migration_files: f.migrations };
    try {
        for (const failure of [{ code: 'BLOCKED_CREDENTIALS', expected: 'blocked' }, { code: 'INSUFFICIENT_STORAGE_SCOPE', expected: 'blocked' }, { code: 'STORAGE_UNREACHABLE', expected: 'waiting_retry' }, { code: 'SOURCE_MISSING', expected: 'succeeded' }])
            await t.test('reconcile HEAD ' + failure.code + ' preserves control-versus-object outcome', async () => { const s = await tenant(f), run = randomUUID(), object = randomUUID(); let calls = 0; const engine = new StorageEngine(f.ctx, { adapterFactory: async () => adapter(s.target, async () => { calls++; throw new ApiError(403, failure.code, 'Synthetic provider response'); }) }); f.ctx.storage = engine; const cursor = { phase: 'verify_objects', binding_revision: 1, config_revision: 1, generation: randomUUID() }; await f.ctx.tx(s.actor, async (db) => { await db.query('INSERT INTO storage_runs(id,tenant_id,connection_id,binding_id,kind,cursor,budget,created_by)VALUES($1,$2,$3,$4,$5,$6,$7,$8)', [run, s.actor.tenant_id, s.connection, s.binding, 'reconcile', cursor, { objects: 100, requests: 20, bytes: 10000, temporary_bytes: 10000, seconds: 120 }, s.actor.id]); await db.query('INSERT INTO storage_objects(id,tenant_id,connection_id,binding_id,key,version_id,etag,size_bytes,state,scan_id)VALUES($1,$2,$3,$4,$5,$6,$7,8,$8,$9)', [object, s.actor.tenant_id, s.connection, s.binding, 'fixture/source.txt', 'exact-v1', 'opaque-e1', 'discovered', randomUUID()]); }); const id = await addJob(f, s, 'storage.reconcile', { run_id: run, connection_id: s.connection, binding_id: s.binding }); assert.equal(await runOne(f.ctx, 'io'), true); const job = (await f.owner.query('SELECT state,error_code,attempts FROM jobs WHERE id=$1', [id])).rows[0], current = (await f.owner.query('SELECT state,cursor,stats FROM storage_runs WHERE id=$1', [run])).rows[0]; observations.cases.push({ case: 'reconcile-' + failure.code, provider_head_calls: calls, job, run: current }); engine.close(); assert.equal(job.state, failure.expected); assert.equal(calls, 1); if (failure.expected !== 'succeeded') {
                assert.equal(job.error_code, failure.code);
                assert.equal(current.cursor.verification_cursor ?? null, null);
                assert.equal(Number(current.stats.verified ?? 0), 0);
                assert.equal((await f.owner.query("SELECT count(*)::int count FROM jobs WHERE payload->>'run_id'=$1", [run])).rows[0].count, 1);
            }
            else {
                assert.equal(job.error_code, null);
                assert.equal(current.cursor.phase, 'verify_versions');
                assert.equal(Number(current.stats.verified), 1);
                assert.equal((await f.owner.query('SELECT state FROM storage_objects WHERE id=$1', [object])).rows[0].state, 'source_missing');
            } await f.owner.query("UPDATE jobs SET state='cancelled',leased_until=NULL,lease_token=lease_token+1 WHERE tenant_id=$1 AND state IN('queued','running','waiting_retry')", [s.actor.tenant_id]); });
        for (const lease of ['cancelled', 'expired', 'active'])
            await t.test('transfer read SOURCE_MISSING with ' + lease + ' lease uses source-error mutation fence', async () => { const s = await tenant(f), file = randomUUID(), version = randomUUID(), entered = gate(), release = gate(); let calls = 0; const bytes = Buffer.from('original'), locator = { tenant_id: s.actor.tenant_id, space_id: s.space, binding_id: s.binding, binding_revision: 1, connection_id: s.connection, namespace_id: s.target.namespace_id, bucket: s.target.bucket, key: 'fixture/immutable.txt', provider_version_id: 'exact-v1', etag_opaque: 'exact-etag', stability_mode: 'source_version' }; await f.ctx.tx(s.actor, async (db) => { await db.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [file, s.actor.tenant_id, s.space, 'immutable.txt', s.actor.id]); await db.query('INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,mime,size_bytes,sha256,state,security_state,processing_state,storage_state,source,locator)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)', [version, s.actor.tenant_id, file, s.space, s.actor.id, 'immutable.txt', 'text/plain', bytes.length, createHash('sha256').update(bytes).digest('hex'), 'released', 'passed', 'complete', 'ready', { external: true }, locator]); await db.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, version]); }); const row = (await f.owner.query('SELECT * FROM file_versions WHERE id=$1', [version])).rows[0], engine = new StorageEngine(f.ctx, { adapterFactory: async () => adapter(s.target, async () => { calls++; entered.resolve(); await release.promise; throw new ApiError(409, 'SOURCE_MISSING', 'Synthetic missing exact source'); }) }); const before = (await f.owner.query('SELECT state,storage_state,source,locator FROM file_versions WHERE id=$1', [version])).rows[0]; f.ctx.storage = { runJob: async (job) => engine.readVersion(s.actor, row, job) }; const id = await addJob(f, s, 'storage.transfer', { connection_id: s.connection, binding_id: s.binding, active_source_version_id: version }), work = runOne(f.ctx, 'io'); let timer; try {
                await Promise.race([entered.promise, new Promise((_, reject) => { timer = setTimeout(() => reject(Error('HEAD did not start')), 20000); })]);
                if (lease === 'cancelled')
                    await f.ctx.tx(s.actor, db => db.query("UPDATE jobs SET state='cancelled',lease_token=lease_token+1,leased_until=NULL WHERE tenant_id=$1 AND id=$2", [s.actor.tenant_id, id]));
                if (lease === 'expired')
                    await f.ctx.tx(s.actor, db => db.query("UPDATE jobs SET leased_until=now()-interval '1 second' WHERE tenant_id=$1 AND id=$2", [s.actor.tenant_id, id]));
            }
            finally {
                clearTimeout(timer);
                release.resolve();
                await work;
            } const after = (await f.owner.query('SELECT state,storage_state,source,locator FROM file_versions WHERE id=$1', [version])).rows[0], job = (await f.owner.query('SELECT state,attempts,error_code FROM jobs WHERE id=$1', [id])).rows[0]; observations.cases.push({ case: lease + '-source-error', provider_head_calls: calls, job, before, after, scope: 'Production runOne transfer routing with controlled handler calling actual StorageEngine.readVersion; not full transfer manifest path.' }); engine.close(); assert.equal(calls, 1); if (lease === 'active') {
                assert.equal(job.state, 'needs_attention');
                assert.equal(job.error_code, 'SOURCE_MISSING');
                assert.equal(after.storage_state, 'unavailable');
                assert.equal(after.source.storage_source_state, 'source_missing');
                assert.equal(after.source.requires_source_review, true);
                assert.deepEqual(after.locator, before.locator);
                assert.equal(after.state, 'released');
            }
            else {
                assert.equal(job.state, lease === 'cancelled' ? 'cancelled' : 'running');
                assert.deepEqual(after, before, 'stale source-read error must not mutate source state');
            } await f.owner.query("UPDATE jobs SET state='cancelled',leased_until=NULL,lease_token=lease_token+1 WHERE tenant_id=$1 AND state IN('queued','running','waiting_retry')", [s.actor.tenant_id]); });
    }
    finally {
        await f.close();
        observations.finished_at = new Date().toISOString();
        observations.cleanup = { app_closed: true, pool_closed: true, temporary_database_dropped: true, data_dir_removed: true };
        if (process.env.AT58_OBSERVATIONS)
            await fs.writeFile(process.env.AT58_OBSERVATIONS, JSON.stringify(observations, null, 2));
    }
});
