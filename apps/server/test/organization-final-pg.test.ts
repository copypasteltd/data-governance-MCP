import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import pg from 'pg';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import type { Actor, Policy, Role } from '@ekg/contracts';
import { authentication } from '../src/auth.js';
import { assertSpace, assertVersion } from '../src/authz.js';
import { audit, transaction } from '../src/db.js';
import { sha256 } from '../src/security.js';
import { ApiError, type Context } from '../src/types.js';
import { hasDelegatedReview, registerOrganizationFinal } from '../src/organization-final.js';

const enabled = Boolean(process.env.TEST_DATABASE_URL && process.env.TEST_ADMIN_DATABASE_URL);
type User = { actor: Actor; cookie: string };
// Native PostgreSQL only. Synthetic randomized tenants; no Docker, WSL or cloud.
// node scripts/with-test-env.mjs --test-db --import tsx --test apps/server/test/organization-final-pg.test.ts
test('native PG organization: bounded review delegation, directory closure and classification-only suggestions', { skip: !enabled, timeout: 60000 }, async t => {
    const seed = new pg.Pool({ connectionString: process.env.TEST_ADMIN_DATABASE_URL, max: 2 });
    const pool = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 5 });
    const app = Fastify({ logger: false });
    await app.register(cookie);
    app.setErrorHandler((error: any, req, reply) => reply.code(error instanceof ApiError ? error.status : error.name === 'ZodError' ? 422 : 500).send({ request_id: req.id, error: { code: error instanceof ApiError ? error.code : error.name === 'ZodError' ? 'VALIDATION_ERROR' : 'REQUEST_FAILED' } }));
    const tenant = randomUUID(), foreignTenant = randomUUID(), ids: string[] = [];
    const users: Record<string, User> = {};
    const ctx = { app, pool, tx: transaction(pool), audit, config: { publicUrl: 'http://127.0.0.1:39887', allowedOrigins: ['http://127.0.0.1:39887'], production: false } } as unknown as Context;
    ctx.authenticate = authentication(ctx);
    const fresh = (u: User): Actor => ({ ...u.actor, roles: [...u.actor.roles], group_ids: [], scopes: [] });
    const call = (method: 'GET' | 'POST' | 'PUT' | 'DELETE', url: string, u: User, payload?: Record<string, unknown>, revision?: string) => app.inject({ method, url, ...(payload === undefined ? {} : { payload }), headers: { cookie: 'ekg_session=' + u.cookie, 'x-csrf-token': 'synthetic-csrf', origin: ctx.config.publicUrl, ...(revision === undefined ? {} : { 'if-match': revision }) } });
    const deny = (fn: () => Promise<unknown>) => assert.rejects(fn, e => e instanceof ApiError && [403, 404].includes(e.status));
    const helper = (u: User, space: string) => { const a = fresh(u); return ctx.tx(a, db => hasDelegatedReview(db, a, space)); };
    const review = (u: User, space: string) => { const a = fresh(u); return ctx.tx(a, db => assertSpace(db, a, space, 'review')); };
    const space = async (owner: User, policy: Policy, kind = 'project', currentTenant = tenant) => { const id = randomUUID(); await seed.query('INSERT INTO spaces(id,tenant_id,name,owner_id,policy,kind)VALUES($1,$2,$3,$4,$5,$6)', [id, currentTenant, 'Synthetic organization space', owner.actor.id, policy, kind]); return id; };
    const directory = async (spaceId: string, parent: string | null = null) => { const id = randomUUID(); await seed.query('INSERT INTO directories(id,tenant_id,space_id,parent_id,name)VALUES($1,$2,$3,$4,$5)', [id, tenant, spaceId, parent, 'Synthetic directory']); return id; };
    const expires = () => new Date(Date.now() + 3600000).toISOString();
    try {
        const runtime = (await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];
        assert.equal(runtime.rolsuper, false); assert.equal(runtime.rolbypassrls, false);
        for (const id of [tenant, foreignTenant]) await seed.query('INSERT INTO tenants(id,name,slug)VALUES($1,$2,$3)', [id, 'Synthetic organization', 'organization-' + id]);
        for (const [name, role, currentTenant] of [['admin', 'tenant_admin', tenant], ['grantor', 'operator', tenant], ['recipient', 'publisher', tenant], ['peer', 'operator', tenant], ['staff', 'employee', tenant], ['manager', 'space_manager', tenant], ['outsider', 'operator', tenant], ['foreign', 'tenant_admin', foreignTenant]] as const) {
            const id = randomUUID(), session = randomUUID(), token = 'synthetic-' + randomUUID(); ids.push(id);
            await seed.query('INSERT INTO accounts(id,email,name,password_hash)VALUES($1,$2,$3,$4)', [id, id + '@example.invalid', name, 'synthetic-not-login']);
            await seed.query('INSERT INTO memberships(id,tenant_id,account_id,roles)VALUES($1,$2,$3,$4)', [randomUUID(), currentTenant, id, [role]]);
            await seed.query("INSERT INTO sessions(id,token_hash,account_id,tenant_id,csrf_token,expires_at)VALUES($1,$2,$3,$4,'synthetic-csrf',now()+interval '1 hour')", [session, sha256(token), id, currentTenant]);
            users[name] = { cookie: token, actor: { id, tenant_id: currentTenant, name, email: id + '@example.invalid', kind: 'web', platform_admin: false, session_id: session, roles: [role as Role], scopes: [], group_ids: [] } };
        }
        const admin = users.admin!, grantor = users.grantor!, recipient = users.recipient!, peer = users.peer!, staff = users.staff!, manager = users.manager!, outsider = users.outsider!, foreign = users.foreign!;
        const policy: Policy = { allow_users: [staff.actor.id, grantor.actor.id], actions: ['read', 'write', 'download'], review_users: [grantor.actor.id] };
        const exact = await space(manager, policy), other = await space(manager, { allow_users: [staff.actor.id], actions: ['write'] });
        const personal = await space(grantor, policy, 'personal');
        const foreignSpace = await space(foreign, {}, 'project', foreignTenant);
        const marker = 'SYNTHETIC_PRIVATE_ORIGINAL_' + randomUUID(), file = randomUUID(), version = randomUUID();
        await seed.query('INSERT INTO files(id,tenant_id,space_id,name,owner_id)VALUES($1,$2,$3,$4,$5)', [file, tenant, exact, 'unchanged-original.txt', staff.actor.id]);
        await seed.query("INSERT INTO file_versions(id,tenant_id,file_id,space_id,uploaded_by,file_name,size_bytes,sha256,text_content,state,security_state,processing_state)VALUES($1,$2,$3,$4,$5,'unchanged-original.txt',1,$6,$7,'released','passed','complete')", [version, tenant, file, exact, staff.actor.id, 'a'.repeat(64), marker]);
        await seed.query('UPDATE files SET released_version_id=$2 WHERE id=$1', [file, version]);
        const payload = (target = recipient.actor.id, spaceId = exact) => ({ action: 'review', space_id: spaceId, recipient_id: target, expires_at: expires(), reason: 'Synthetic reviewer coverage' });
        const create = async (by = grantor, target = recipient.actor.id, spaceId = exact) => { const r = await call('POST', '/api/v1/capability-delegations', by, payload(target, spaceId)); assert.equal(r.statusCode, 200, r.body); return r.json().data; };
        await registerOrganizationFinal(ctx); await app.ready();

        await t.test('staff without review and role-only reviewer cannot create delegation; scope action and seven days are strict', async () => {
            assert.equal((await call('POST', '/api/v1/capability-delegations', staff, payload())).statusCode, 403);
            assert.equal((await call('POST', '/api/v1/capability-delegations', outsider, payload())).statusCode, 403);
            assert.equal((await call('POST', '/api/v1/capability-delegations', grantor, payload(staff.actor.id))).statusCode, 422);
            assert.equal((await call('POST', '/api/v1/capability-delegations', grantor, payload(grantor.actor.id))).statusCode, 403);
            for (const p of [{ ...payload(), action: 'write' }, { ...payload(), roles: ['publisher'] }, { ...payload(), expires_at: new Date(Date.now() + 8 * 86400000).toISOString() }, { ...payload(), expires_at: new Date(Date.now() - 60000).toISOString() }]) assert.equal((await call('POST', '/api/v1/capability-delegations', grantor, p)).statusCode, 422);
            assert.equal((await seed.query('SELECT id FROM capability_delegations WHERE tenant_id=$1', [tenant])).rowCount, 0);
        });

        let delegation: any;
        await t.test('eligible reviewer gets only exact non-personal review; no role, source, file or tag mutation', async () => {
            await deny(() => review(recipient, exact));
            const before = (await seed.query('SELECT roles FROM memberships WHERE tenant_id=$1 AND account_id=$2', [tenant, recipient.actor.id])).rows[0];
            const source = (await seed.query('SELECT policy,revision FROM spaces WHERE id=$1', [exact])).rows[0];
            delegation = await create();
            assert.equal(await helper(recipient, exact), true); assert.equal(await helper(recipient, other), false);
            await review(recipient, exact); await deny(() => review(recipient, other));
            const actor = fresh(recipient); await deny(() => ctx.tx(actor, db => assertVersion(db, actor, version, 'read')));
            assert.deepEqual((await seed.query('SELECT roles FROM memberships WHERE tenant_id=$1 AND account_id=$2', [tenant, recipient.actor.id])).rows[0], before);
            assert.deepEqual((await seed.query('SELECT policy,revision FROM spaces WHERE id=$1', [exact])).rows[0], source);
            assert.equal((await seed.query('SELECT text_content FROM file_versions WHERE id=$1', [version])).rows[0].text_content, marker);
            assert.equal((await call('POST', '/api/v1/capability-delegations', recipient, payload(peer.actor.id))).statusCode, 403);
            const deniedPersonal = await call('POST', '/api/v1/capability-delegations', grantor, payload(recipient.actor.id, personal)); assert.equal(deniedPersonal.statusCode, 403);
            await seed.query("INSERT INTO capability_delegations(id,tenant_id,creator_id,recipient_id,space_id,action,expires_at,reason)VALUES($1,$2,$3,$4,$5,'review',now()+interval '1 hour','out of band personal')", [randomUUID(), tenant, grantor.actor.id, recipient.actor.id, personal]);
            assert.equal(await helper(recipient, personal), false);
        });

        await t.test('grantor disabled, role loss, policy loss, expiry and recipient deny invalidate immediately', async () => {
            await seed.query("UPDATE memberships SET state='disabled' WHERE tenant_id=$1 AND account_id=$2", [tenant, grantor.actor.id]); assert.equal(await helper(recipient, exact), false); await deny(() => review(recipient, exact));
            await seed.query("UPDATE memberships SET state='active',roles='{employee}' WHERE tenant_id=$1 AND account_id=$2", [tenant, grantor.actor.id]); assert.equal(await helper(recipient, exact), false);
            await seed.query("UPDATE memberships SET roles='{operator}' WHERE tenant_id=$1 AND account_id=$2", [tenant, grantor.actor.id]);
            await seed.query('UPDATE accounts SET disabled=true WHERE id=$1', [grantor.actor.id]); assert.equal(await helper(recipient, exact), false);
            await seed.query('UPDATE accounts SET disabled=false WHERE id=$1', [grantor.actor.id]);
            await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [exact, { allow_users: [staff.actor.id], actions: ['write'] }]); assert.equal(await helper(recipient, exact), false);
            await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [exact, { ...policy, deny_users: [recipient.actor.id] }]); assert.equal(await helper(recipient, exact), false); await deny(() => review(recipient, exact));
            await seed.query('UPDATE spaces SET policy=$2 WHERE id=$1', [exact, policy]);
            await seed.query("UPDATE capability_delegations SET expires_at=now()-interval '1 second' WHERE id=$1", [delegation.id]); assert.equal(await helper(recipient, exact), false);
            await seed.query("UPDATE capability_delegations SET expires_at=now()+interval '1 hour' WHERE id=$1", [delegation.id]); assert.equal(await helper(recipient, exact), true);
            await seed.query("UPDATE memberships SET roles='{employee}' WHERE tenant_id=$1 AND account_id=$2", [tenant, recipient.actor.id]); assert.equal(await helper(recipient, exact), false);
            await seed.query("UPDATE memberships SET roles='{publisher}' WHERE tenant_id=$1 AND account_id=$2", [tenant, recipient.actor.id]);
        });

        await t.test('list is own created/received or tenant admin metadata; RLS and reject/revoke audits hold', async () => {
            const foreignGrant = randomUUID();
            await seed.query("INSERT INTO capability_delegations(id,tenant_id,creator_id,recipient_id,space_id,action,expires_at,reason)VALUES($1,$2,$3,$3,$4,'review',now()+interval '1 hour','foreign-private-reason')", [foreignGrant, foreignTenant, foreign.actor.id, foreignSpace]);
            const own = await call('GET', '/api/v1/capability-delegations?direction=received', recipient); assert.equal(own.statusCode, 200, own.body); assert.ok(own.json().data.items.some((x: any) => x.id === delegation.id)); assert.doesNotMatch(own.body, /foreign-private|allow_groups|review_users|text_content|token_hash/);
            assert.equal((await call('GET', '/api/v1/capability-delegations', outsider)).json().data.items.length, 0);
            const listed = await call('GET', '/api/v1/capability-delegations', admin); assert.equal(listed.statusCode, 200); assert.ok(listed.json().data.items.length >= 2); assert.ok(!listed.body.includes(foreignGrant));
            assert.equal((await ctx.tx(fresh(admin), db => db.query('SELECT id FROM capability_delegations WHERE id=$1', [foreignGrant]))).rowCount, 0);
            assert.equal((await call('DELETE', '/api/v1/capability-delegations/' + delegation.id, outsider)).statusCode, 404);
            assert.equal((await call('DELETE', '/api/v1/capability-delegations/' + delegation.id, foreign)).statusCode, 404);
            assert.equal((await call('DELETE', '/api/v1/capability-delegations/' + delegation.id, recipient, { reason: 'Decline review responsibility' })).statusCode, 200); assert.equal(await helper(recipient, exact), false);
            const event = (await seed.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND action='capability_delegation.revoked' AND resource_id=$2", [tenant, delegation.id])).rows; assert.equal(event.length, 1); assert.equal(event[0].detail.rejected_by_recipient, true);
            const second = await create(); assert.equal((await call('DELETE', '/api/v1/capability-delegations/' + second.id, grantor)).statusCode, 200);
            const third = await create(); assert.equal((await call('DELETE', '/api/v1/capability-delegations/' + third.id, admin)).statusCode, 200);
            const adminGrant = await create(admin, peer.actor.id); assert.equal(await helper(peer, exact), true); await call('DELETE', '/api/v1/capability-delegations/' + adminGrant.id, admin);
        });

        await t.test('directory state uses mandatory exact revision, owner manage, epoch audit, ancestor cycle and byte preservation', async () => {
            const parent = await directory(exact), child = await directory(exact, parent), same = await directory(exact), foreignParent = await directory(other);
            const route = '/api/v1/directories/' + parent + '/state', input = { state: 'closed', reason: 'Close synthetic directory' };
            await seed.query('UPDATE files SET directory_id=$2 WHERE id=$1', [file, child]);
            const before = Number((await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch);
            for (const revision of [undefined, '0', '01', '1x', 'W/"1"']) assert.equal((await call('PUT', route, manager, input, revision)).statusCode, 412);
            assert.equal((await call('PUT', route, staff, input, '1')).statusCode, 403);
            const changed = await call('PUT', route, manager, input, '"1"'); assert.equal(changed.statusCode, 200, changed.body); assert.equal(changed.json().data.state, 'closed'); assert.equal(changed.json().data.revision, 2);
            assert.equal(Number((await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch), before + 1);
            const a = fresh(staff); await deny(() => ctx.tx(a, db => assertVersion(db, a, version, 'read')));
            const childChange = await call('PUT', '/api/v1/directories/' + child + '/state', manager, input, '1'); assert.equal(childChange.statusCode, 409);
            assert.equal((await call('PUT', route, manager, { state: 'active', reason: 'Reopen' }, '1')).statusCode, 412);
            assert.equal((await call('PUT', route, manager, { state: 'active', reason: 'Reopen' }, '2')).statusCode, 200);
            await seed.query('UPDATE directories SET parent_id=$2 WHERE id=$1', [same, foreignParent]); assert.equal((await call('PUT', '/api/v1/directories/' + same + '/state', manager, input, '1')).statusCode, 422);
            await seed.query('UPDATE directories SET parent_id=id WHERE id=$1', [same]); assert.equal((await call('PUT', '/api/v1/directories/' + same + '/state', manager, input, '1')).statusCode, 409);
            const original = (await seed.query('SELECT sha256,text_content FROM file_versions WHERE id=$1', [version])).rows[0]; assert.equal(original.sha256, 'a'.repeat(64)); assert.equal(original.text_content, marker);
            const events = (await seed.query("SELECT detail FROM audit_events WHERE tenant_id=$1 AND action='directory.state.changed' AND resource_id=$2", [tenant, parent])).rows; assert.equal(events.length, 2); assert.equal(events[0].detail.bytes_deleted, false);
            const foreignRead = await call('PUT', route, foreign, input, '3'); assert.equal(foreignRead.statusCode, 404);
        });

        await t.test('all endpoints require Web and state changes retain real CSRF enforcement', async () => {
            ctx.identity = { verifyAccessToken: async () => ({ ...fresh(admin), kind: 'bearer', scopes: ['ingest:write', 'files:write'] }) };
            for (const [method, url, body] of [
                ['GET', '/api/v1/capability-delegations', undefined],
                ['POST', '/api/v1/capability-delegations', payload()],
                ['POST', '/api/v1/classification-suggestions', { file_name: 'Finance.txt', space_id: exact }],
                ['DELETE', '/api/v1/capability-delegations/' + delegation.id, undefined],
            ] as const) {
                const response = await app.inject({ method, url, ...(body ? { payload: body } : {}), headers: { authorization: 'Bearer synthetic-not-real' } });
                assert.equal(response.statusCode, 403, response.body); assert.equal(response.json().error.code, 'WEB_ONLY');
            }
            const noCsrf = await app.inject({ method: 'POST', url: '/api/v1/capability-delegations', payload: payload(), headers: { cookie: 'ekg_session=' + grantor.cookie } });
            assert.equal(noCsrf.statusCode, 403); assert.equal(noCsrf.json().error.code, 'CSRF_FAILED');
        });

        await t.test('suggestions only match basename classification tags, cap ten, do not persist names or change any DB state', async () => {
            const classification = randomUUID(), security = randomUUID();
            for (const [id, kind] of [[classification, 'classification'], [security, 'security']]) await seed.query('INSERT INTO tag_dimensions(id,tenant_id,name,kind)VALUES($1,$2,$3,$4)', [id, tenant, 'Synthetic ' + kind, kind]);
            for (const name of ['Finance', 'prefix-only', ...Array.from({ length: 12 }, (_, i) => 'topic' + i + '-')]) await seed.query('INSERT INTO tags(id,tenant_id,dimension_id,name)VALUES($1,$2,$3,$4)', [randomUUID(), tenant, classification, name]);
            await seed.query('INSERT INTO tags(id,tenant_id,dimension_id,name)VALUES($1,$2,$3,$4)', [randomUUID(), tenant, security, 'Finance']);
            const before = (await seed.query('SELECT id,name,allow_groups,deny_groups,revision FROM tags WHERE tenant_id=$1 ORDER BY id', [tenant])).rows;
            const epoch = (await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch;
            const filename = 'C:\\prefix-only\\Finance-SYNTHETIC_NAME_ONLY.txt';
            const result = await call('POST', '/api/v1/classification-suggestions', staff, { file_name: filename, space_id: exact }); assert.equal(result.statusCode, 200, result.body);
            const data = result.json().data; assert.equal(data.heuristic, true); assert.equal(data.confidence, 'low'); assert.equal(data.applied, false); assert.equal(data.automatic_release, false); assert.equal(data.evaluated_tag_limit, 500); assert.equal(data.suggestions.length, 1); assert.equal(data.suggestions[0].name, 'Finance'); assert.equal(data.suggestions[0].kind, 'classification'); assert.ok(!result.body.includes('SYNTHETIC_NAME_ONLY'));
            const many = await call('POST', '/api/v1/classification-suggestions', staff, { file_name: Array.from({ length: 12 }, (_, i) => 'topic' + i + '-').join('') + '.txt', space_id: exact }); assert.equal(many.statusCode, 200); assert.equal(many.json().data.suggestions.length, 10);
            assert.equal((await call('POST', '/api/v1/classification-suggestions', recipient, { file_name: 'Finance.txt', space_id: exact })).statusCode, 404);
            assert.equal((await call('POST', '/api/v1/classification-suggestions', staff, { file_name: 'x'.repeat(256), space_id: exact })).statusCode, 422);
            assert.deepEqual((await seed.query('SELECT id,name,allow_groups,deny_groups,revision FROM tags WHERE tenant_id=$1 ORDER BY id', [tenant])).rows, before);
            assert.equal((await seed.query('SELECT authz_epoch FROM tenants WHERE id=$1', [tenant])).rows[0].authz_epoch, epoch);
            assert.equal((await seed.query("SELECT id FROM audit_events WHERE tenant_id=$1 AND detail::text LIKE '%SYNTHETIC_NAME_ONLY%'", [tenant])).rowCount, 0);
            await seed.query("INSERT INTO tags(id,tenant_id,dimension_id,name) SELECT md5($1::text || i::text)::uuid,$1::uuid,$2::uuid,'filler-' || i::text FROM generate_series(1,501) i", [tenant, classification]);
            const last = 'ffffffff-ffff-4fff-8fff-ffffffffffff';
            await seed.query('INSERT INTO tags(id,tenant_id,dimension_id,name)VALUES($1,$2,$3,$4)', [last, tenant, classification, 'outside-bound']);
            const bounded = await call('POST', '/api/v1/classification-suggestions', staff, { file_name: 'outside-bound.txt', space_id: exact });
            assert.equal(bounded.statusCode, 200); assert.deepEqual(bounded.json().data.suggestions, []);
        });
    } finally {
        await app.close(); await pool.end();
        try {
            await seed.query('UPDATE files SET released_version_id=NULL WHERE tenant_id=$1', [tenant]);
            for (const table of ['capability_delegations', 'notifications', 'audit_events', 'file_versions', 'files', 'tags', 'tag_dimensions']) await seed.query('DELETE FROM ' + table + ' WHERE tenant_id=ANY($1::uuid[])', [[tenant, foreignTenant]]);
            await seed.query('UPDATE directories SET parent_id=NULL WHERE tenant_id=$1', [tenant]); await seed.query('DELETE FROM directories WHERE tenant_id=$1', [tenant]);
            for (const table of ['spaces', 'sessions', 'memberships']) await seed.query('DELETE FROM ' + table + ' WHERE tenant_id=ANY($1::uuid[])', [[tenant, foreignTenant]]);
            await seed.query('DELETE FROM accounts WHERE id=ANY($1::uuid[])', [ids]); await seed.query('DELETE FROM tenants WHERE id=ANY($1::uuid[])', [[tenant, foreignTenant]]);
        } finally { await seed.end(); }
    }
});
