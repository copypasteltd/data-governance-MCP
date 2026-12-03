import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import type { Actor } from '@ekg/contracts';
import type { Context } from '../src/types.js';
import { ApiError } from '../src/types.js';
import { audit, canonical, transaction } from '../src/db.js';
import { assertSpace, assertVersion } from '../src/authz.js';
import { assertApprovedPersonalTakeover, registerTakeover } from '../src/takeover.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
test('native PG: exact two-person personal takeover preserves PDP, privacy, provenance, and revocation', { skip: !enabled, timeout: 60000 }, async t => {
    const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2, connectionTimeoutMillis: 5000 });
    const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 3, connectionTimeoutMillis: 5000 });
    const app = Fastify({ logger: false }), tenant = randomUUID(), otherTenant = randomUUID();
    const actors: Record<string, Actor> = {};
    app.setErrorHandler((error: any, request, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'INTERNAL_ERROR' }, request_id: request.id }));
    const ctx = { app, pool, tx: transaction(pool), audit, config: {}, authenticate: async (request: any) => { const actor = actors[String(request.headers['x-test-actor'] || 'requester')]; if (!actor) throw new ApiError(401, 'AUTH_REQUIRED', 'Synthetic login only'); return { ...actor, roles: [...actor.roles], group_ids: [] }; } } as unknown as Context;
    const space = randomUUID(), directory = randomUUID(), file = randomUUID(), version = randomUUID(), deniedFile = randomUUID(), deniedVersion = randomUUID();
    const group = randomUUID(), denyGroup = randomUUID(), dimension = randomUUID(), tag = randomUUID(), denyTag = randomUUID();
    const call = (method: string, url: string, payload?: any, who = 'requester', match?: string) => app.inject({ method: method as any, url, payload, headers: { 'x-test-actor': who, ...(match === undefined ? {} : { 'if-match': match }) } });
    function data(response: Awaited<ReturnType<typeof app.inject>>) { assert.equal(response.statusCode, 200, response.body); return response.json().data; }
    const input = (overrides: Record<string, unknown> = {}) => ({ space_id: space, from_account_id: actors.source!.id, to_account_id: actors.recipient!.id, reason: 'Approved company workspace continuity purpose', ...overrides });
    const create = async (overrides: Record<string, unknown> = {}) => data(await call('POST', '/api/v1/personal-takeovers', input(overrides)));
    const decide = (row: any, decision = 'approve', who = 'reviewer', changes: Record<string, unknown> = {}, match = String(row.revision)) => call('POST', '/api/v1/personal-takeovers/' + row.id + '/decisions', { decision, reason: 'Exact metadata review for company continuity', snapshot_digest: row.snapshot_digest, snapshot_revision: row.revision, ...changes }, who, match);
    const read = (who = 'recipient', id = version) => { const actor = { ...actors[who]! }; return ctx.tx(actor, db => assertVersion(db, actor, id, 'read')); };
    const gate = (who = 'recipient', id = space) => { const actor = { ...actors[who]! }; return ctx.tx(actor, async db => { const s = (await db.query('SELECT id,tenant_id,kind,owner_id,state FROM spaces WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id])).rows[0]; return s ? assertApprovedPersonalTakeover(db, actor, s) : false; }); };
    try {
        const role = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
        assert.equal(role.rolsuper, false); assert.equal(role.rolbypassrls, false);
        await seed.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3),($4,$5,$6)', [tenant, 'Synthetic takeover', 'takeover-' + tenant, otherTenant, 'Other tenant', 'takeover-' + otherTenant]);
        for (const [name, role, currentTenant] of [['requester', 'tenant_admin', tenant], ['reviewer', 'tenant_admin', tenant], ['source', 'employee', tenant], ['recipient', 'employee', tenant], ['outsider', 'employee', tenant], ['foreign', 'tenant_admin', otherTenant]] as const) {
            const id = randomUUID(), session = randomUUID();
            await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@test.invalid', name, 'synthetic-not-a-credential']);
            await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles,state)VALUES($1,$2,$3,$4,$5)', [randomUUID(), currentTenant, id, [role], name === 'source' ? 'disabled' : 'active']);
            await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at,revoked_at)VALUES($1,$2,$3,$4,'synthetic',now()+interval '1 hour',$5)", [session, randomUUID(), id, currentTenant, name === 'source' ? new Date() : null]);
            actors[name] = { id, session_id: session, tenant_id: currentTenant, email: id + '@test.invalid', name, kind: 'web', roles: [role], group_ids: [], platform_admin: false, scopes: [] };
        }
        actors.bearer = { ...actors.requester!, kind: 'bearer' };
        await seed.query('INSERT INTO groups(id,tenant_id,name)VALUES($1,$2,$3),($4,$2,$5)', [group, tenant, 'Allowed original tag', denyGroup, 'Denied original tag']);
        for (const g of [group, denyGroup]) await seed.query('INSERT INTO group_members(tenant_id,group_id,account_id)VALUES($1,$2,$3)', [tenant, g, actors.recipient!.id]);
        await seed.query("INSERT INTO tag_dimensions(id,tenant_id,name,kind,operator)VALUES($1,$2,'Security dimension','security','ALL')", [dimension, tenant]);
        await seed.query("INSERT INTO tags(id,tenant_id,dimension_id,name,allow_groups,deny_groups)VALUES($1,$2,$3,'Allowed',$4,'{}'),($5,$2,$3,'Denied',$4,$6)", [tag, tenant, dimension, [group], denyTag, [denyGroup]]);
        const policy = { allow_users: [actors.source!.id], allow_groups: [], deny_users: [actors.outsider!.id], deny_groups: [], actions: ['read', 'write', 'download'], review_users: [], ai_allowed: false, tag_conditions: [{ dimension_id: dimension, operator: 'ALL', value_ids: [tag] }] };
        await seed.query("INSERT INTO spaces(id,tenant_id,name,kind,owner_id,policy)VALUES($1,$2,'PRIVATE SPACE TITLE','personal',$3,$4)", [space, tenant, actors.source!.id, policy]);
        await seed.query("INSERT INTO directories(id,tenant_id,space_id,name)VALUES($1,$2,$3,'PRIVATE DIRECTORY TITLE')", [directory, tenant, space]);
        for (const [f, v, ids] of [[file, version, [tag]], [deniedFile, deniedVersion, [tag, denyTag]]] as const) {
            await seed.query("INSERT INTO files(id,tenant_id,space_id,name,owner_id,directory_id)VALUES($1,$2,$3,'PRIVATE FILE TITLE',$4,$5)", [f, tenant, space, actors.source!.id, directory]);
            await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,state,security_state,storage_state,tag_ids)VALUES($1,$2,$3,$4,$5,'PRIVATE FILE TITLE',42,$6,'PRIVATE ORIGINAL BODY','released','passed','local',$7)", [v, tenant, f, space, actors.source!.id, 'a'.repeat(64), ids]);
            await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [f, v]);
        }
        const oldAudit = await ctx.tx({ ...actors.requester! }, db => audit(db, actors.requester!, 'synthetic.original', file, { original_actor: actors.source!.id }));
        const historical = (await seed.query('SELECT * FROM audit_events WHERE id=$1', [oldAudit])).rows[0];
        await registerTakeover(ctx); await app.ready();
        await t.test('creation is current Web tenant-admin only with disabled source, active same-tenant receiver, one-day expiry', async () => {
            for (const who of ['recipient', 'outsider', 'bearer']) assert.equal((await call('POST', '/api/v1/personal-takeovers', input(), who)).statusCode, 403);
            assert.ok([403, 404, 409].includes((await call('POST', '/api/v1/personal-takeovers', input(), 'foreign')).statusCode));
            assert.equal((await call('POST', '/api/v1/personal-takeovers', input({ to_account_id: actors.foreign!.id }))).statusCode, 422);
            assert.equal((await call('POST', '/api/v1/personal-takeovers', input({ to_account_id: actors.source!.id }))).statusCode, 422);
            assert.equal((await call('POST', '/api/v1/personal-takeovers', input({ tenant_id: otherTenant }))).statusCode, 422);
            assert.equal((await call('POST', '/api/v1/personal-takeovers', input({ expires_at: new Date(Date.now() + 2 * 86400_000).toISOString() }))).statusCode, 422);
            assert.equal((await call('POST', '/api/v1/personal-takeovers', input({ expires_at: new Date(Date.now() - 1000).toISOString() }))).statusCode, 422);
            await seed.query("UPDATE memberships SET state='active' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.source!.id]);
            assert.equal((await call('POST', '/api/v1/personal-takeovers', input())).statusCode, 409);
            await seed.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.source!.id]);
        });
        await t.test('GET returns minimum metadata only to requester, recipient, or current tenant administrator', async () => {
            const row = await create();
            for (const who of ['requester', 'recipient', 'reviewer']) { const response = await call('GET', '/api/v1/personal-takeovers/' + row.id, undefined, who); data(response); assert.ok(!/PRIVATE|sha256|file_ids|allow_users|snapshot"/.test(response.body)); assert.equal(response.headers.etag, '"1"'); }
            assert.equal((await call('GET', '/api/v1/personal-takeovers/' + row.id, undefined, 'outsider')).statusCode, 404);
            assert.equal((await call('GET', '/api/v1/personal-takeovers/' + row.id, undefined, 'foreign')).statusCode, 404);
            await seed.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND account_id=$2', [tenant, actors.reviewer!.id, ['employee']]);
            assert.equal((await call('GET', '/api/v1/personal-takeovers/' + row.id, undefined, 'reviewer')).statusCode, 404);
            assert.equal((await decide(row)).statusCode, 403);
            await seed.query('UPDATE memberships SET roles=$3 WHERE tenant_id=$1 AND account_id=$2', [tenant, actors.reviewer!.id, ['tenant_admin']]);
            const stored = (await seed.query('SELECT snapshot,snapshot_digest FROM personal_takeovers WHERE id=$1', [row.id])).rows[0];
            assert.equal(createHash('sha256').update(canonical(stored.snapshot)).digest('hex'), stored.snapshot_digest);
            assert.deepEqual(stored.snapshot.files.map((f: any) => f.id).sort(), [file, deniedFile].sort());
            assert.ok(stored.snapshot.versions.every((v: any) => v.sha256 && v.snapshot_revision));
            assert.equal(stored.snapshot.directories[0].id, directory); assert.equal(stored.snapshot.tags.length, 2);
            assert.ok(!/PRIVATE|text_content|local_path|file_name|password|credential/.test(JSON.stringify(stored)));
        });
        await t.test('approval requires independent administrator, digest/revision/If-Match and unchanged exact metadata', async () => {
            const row = await create();
            assert.equal((await decide(row, 'approve', 'requester')).statusCode, 403);
            assert.equal((await decide(row, 'approve', 'reviewer', { snapshot_digest: 'f'.repeat(64) })).statusCode, 412);
            assert.equal((await decide(row, 'approve', 'reviewer', { snapshot_revision: 99 })).statusCode, 412);
            assert.equal((await decide(row, 'approve', 'reviewer', {}, 'W/"1"')).statusCode, 412);
            assert.equal((await call('POST', '/api/v1/personal-takeovers/' + row.id + '/decisions', { decision: 'approve', reason: 'No If-Match', snapshot_digest: row.snapshot_digest, snapshot_revision: 1 }, 'reviewer')).statusCode, 412);
            const changes: [string, unknown[]][] = [
                ['UPDATE spaces SET revision=revision+1 WHERE id=$1', [space]],
                ["UPDATE spaces SET policy=jsonb_set(policy,'{ai_allowed}','true') WHERE id=$1", [space]],
                ['UPDATE files SET revision=revision+1 WHERE id=$1', [file]],
                ['UPDATE file_versions SET snapshot_revision=snapshot_revision+1 WHERE id=$1', [version]],
                ['UPDATE file_versions SET sha256=$2 WHERE id=$1', [version, 'b'.repeat(64)]],
                ['UPDATE directories SET revision=revision+1 WHERE id=$1', [directory]],
                ['UPDATE tags SET revision=revision+1 WHERE id=$1', [tag]],
                ['UPDATE tag_dimensions SET revision=revision+1 WHERE id=$1', [dimension]],
                ["INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,'NEW PRIVATE FILE',$4)", [randomUUID(), tenant, space, actors.source!.id]],
            ];
            for (const [sql, args] of changes) { const pending = await create(); await seed.query(sql, args); assert.equal((await decide(pending)).statusCode, 412, sql); }
            await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [space, policy]);
            const suspended = await create(); await seed.query("UPDATE spaces SET state='paused' WHERE id=$1", [space]); assert.equal((await decide(suspended)).statusCode, 412); await seed.query("UPDATE spaces SET state='active' WHERE id=$1", [space]);
            const archivedDirectory = await create(); await seed.query("UPDATE directories SET state='archived' WHERE id=$1", [directory]); assert.equal((await decide(archivedDirectory)).statusCode, 412); await seed.query("UPDATE directories SET state='active' WHERE id=$1", [directory]);
        });
        await t.test('approval rechecks identity state and expiry rather than trusting creation-time eligibility', async () => {
            const row = await create();
            await seed.query("UPDATE memberships SET state='active' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.source!.id]); assert.equal((await decide(row)).statusCode, 409);
            await seed.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.source!.id]);
            await seed.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.recipient!.id]); assert.equal((await decide(row)).statusCode, 422);
            await seed.query("UPDATE memberships SET state='active' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.recipient!.id]);
            await seed.query("UPDATE personal_takeovers SET expires_at=now()-interval '1 second' WHERE id=$1", [row.id]); assert.equal((await decide(row)).statusCode, 409);
        });
        let approved: any;
        await t.test('two-person approve changes only space ownership and explicit recipient allow, never broadens admin/PDP/tag/review scope', async () => {
            await assert.rejects(read()); await assert.rejects(read('reviewer')); assert.equal(await gate(), false);
            const previous = (await seed.query('SELECT revision FROM spaces WHERE id=$1', [space])).rows[0];
            const epoch = (await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch;
            const row = await create(); approved = data(await decide(row)); assert.equal(approved.state, 'approved'); assert.equal(approved.revision, 2);
            const s = (await seed.query('SELECT * FROM spaces WHERE id=$1', [space])).rows[0];
            assert.equal(s.owner_id, actors.recipient!.id); assert.equal(s.revision, previous.revision + 1);
            assert.deepEqual(s.policy, { ...policy, allow_users: [actors.source!.id, actors.recipient!.id] });
            assert.equal((await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch, epoch + 1);
            assert.equal((await read()).text_content, 'PRIVATE ORIGINAL BODY');
            for (const who of ['requester', 'reviewer', 'outsider', 'foreign', 'source']) await assert.rejects(read(who));
            await assert.rejects(read('recipient', deniedVersion));
            await assert.rejects(ctx.tx({ ...actors.reviewer! }, db => assertVersion(db, { ...actors.reviewer! }, version, 'review')));
            assert.equal(await gate(), true); assert.equal(await gate('reviewer'), false);
            assert.equal((await seed.query('SELECT owner_id FROM files WHERE id=$1', [file])).rows[0].owner_id, actors.source!.id);
            assert.equal((await seed.query('SELECT uploaded_by FROM file_versions WHERE id=$1', [version])).rows[0].uploaded_by, actors.source!.id);
            assert.deepEqual((await seed.query('SELECT * FROM audit_events WHERE id=$1', [oldAudit])).rows[0], historical);
            assert.equal((await seed.query('SELECT revoked_at FROM sessions WHERE id=$1', [actors.source!.session_id])).rows[0].revoked_at !== null, true);
            const event = (await seed.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND resource_id=$2 AND action='personal_takeover.approved'", [tenant, approved.id])).rows[0].detail;
            assert.equal(event.before.state, 'queued_review'); assert.equal(event.after.state, 'approved'); assert.equal(event.space_before.owner_id, actors.source!.id); assert.equal(event.space_after.owner_id, actors.recipient!.id);
            assert.ok(!/PRIVATE|text_content|local_path|file_name/.test(JSON.stringify(event)));
        });
        await t.test('helper remains supplementary: no session bypass; live disabled/owner gates and PDP policy remain authoritative', async () => {
            await seed.query("UPDATE memberships SET state='active' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.source!.id]); assert.equal(await gate(), false);
            await seed.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2", [tenant, actors.source!.id]);
            await seed.query('UPDATE spaces SET owner_id=$2 WHERE id=$1', [space, actors.requester!.id]); assert.equal(await gate(), false); await assert.rejects(read());
            await seed.query('UPDATE spaces SET owner_id=$2 WHERE id=$1', [space, actors.recipient!.id]);
            await seed.query("UPDATE directories SET policy=$2 WHERE id=$1", [directory, { allow_users: [actors.source!.id] }]); await assert.rejects(read());
            await seed.query("UPDATE directories SET policy='{}' WHERE id=$1", [directory]);
            await seed.query("UPDATE sessions SET revoked_at=now() WHERE id=$1", [actors.recipient!.session_id]);
            const actor = { ...actors.recipient! }; await assert.rejects(ctx.tx(actor, db => assertSpace(db, actor, space, 'read')));
            await seed.query('UPDATE sessions SET revoked_at=NULL WHERE id=$1', [actors.recipient!.session_id]);
            assert.equal(await gate(), true);
        });
        await t.test('revoke tightens only takeover-added allow, restores disabled owner, fences old recipient and never restarts source session', async () => {
            const revoked = data(await decide(approved, 'revoke')); assert.equal(revoked.state, 'revoked'); assert.equal(revoked.revision, 3);
            assert.equal((await seed.query('SELECT owner_id FROM spaces WHERE id=$1', [space])).rows[0].owner_id, actors.source!.id);
            assert.deepEqual((await seed.query('SELECT policy FROM spaces WHERE id=$1', [space])).rows[0].policy, policy);
            assert.equal(await gate(), false); await assert.rejects(read()); await assert.rejects(read('source'));
            assert.equal((await seed.query('SELECT state FROM memberships WHERE tenant_id=$1 AND account_id=$2', [tenant, actors.source!.id])).rows[0].state, 'disabled');
            assert.ok((await seed.query('SELECT revoked_at FROM sessions WHERE id=$1', [actors.source!.session_id])).rows[0].revoked_at);
            assert.equal((await decide(approved, 'revoke')).statusCode, 412);
        });
        await t.test('preexisting recipient allow and all denies survive approve/revoke; rejection is audited and never grants ownership', async () => {
            const another = randomUUID(), original = { allow_users: [actors.source!.id, actors.recipient!.id], allow_groups: [], deny_users: [actors.recipient!.id], deny_groups: [], review_users: [] };
            await seed.query("INSERT INTO spaces(id,tenant_id,name,kind,owner_id,policy)VALUES($1,$2,'PREEXISTING PRIVATE','personal',$3,$4)", [another, tenant, actors.source!.id, original]);
            const pending = await create({ space_id: another }); const granted = data(await decide(pending));
            const actor = { ...actors.recipient! }; await assert.rejects(ctx.tx(actor, db => assertSpace(db, actor, another, 'read')));
            data(await decide(granted, 'revoke')); assert.deepEqual((await seed.query('SELECT policy FROM spaces WHERE id=$1', [another])).rows[0].policy, original);
            const rejected = data(await decide(await create(), 'reject')); assert.equal(rejected.state, 'rejected'); assert.equal((await decide(rejected)).statusCode, 409);
            const events = (await seed.query("SELECT action,detail FROM audit_events WHERE tenant_id=$1 AND action LIKE 'personal_takeover.%'", [tenant])).rows;
            assert.ok(events.some(e => e.action === 'personal_takeover.rejected')); assert.ok(events.some(e => e.action === 'personal_takeover.revoked'));
            assert.ok(events.every(e => Object.hasOwn(e.detail, 'before') && Object.hasOwn(e.detail, 'after')));
        });
    } finally { await app.close(); await pool.end(); await seed.end(); }
});
