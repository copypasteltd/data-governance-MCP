import { createHash, randomUUID } from 'node:crypto';
import type { FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import { z } from 'zod';
import { freshActor } from './authz.js';
import { canonical } from './db.js';
import type { Context, Queryable } from './types.js';
import { fail, json, requireRole, requireTenant } from './types.js';

type Row = Record<string, any>;
type Space = { id: string; tenant_id?: string; kind: string; owner_id: string; state?: string };
const uuid = z.string().uuid();
const reason = z.string().trim().min(3).max(2000);
const createSchema = z.object({ space_id: uuid, from_account_id: uuid, to_account_id: uuid, reason, expires_at: z.string().datetime({ offset: true }).optional() }).strict();
const decisionSchema = z.object({ decision: z.enum(['approve', 'reject', 'revoke']), reason, snapshot_digest: z.string().regex(/^[a-f0-9]{64}$/), snapshot_revision: z.number().int().positive() }).strict();
const PURPOSE = 'company_personal_workspace_takeover';
const DAY = 86400_000;
const LIMIT = 10000;
function digest(snapshot: unknown) { return createHash('sha256').update(canonical(snapshot)).digest('hex'); }
function unavailable(): never { fail(404, 'RESOURCE_UNAVAILABLE', '接管记录当前不可用'); }
function changed(): never { fail(412, 'SNAPSHOT_CHANGED', '接管快照已改变，请重新提交审核'); }
function identifier(request: FastifyRequest) { return uuid.parse((request.params as Row).id); }
function matches(request: FastifyRequest, row: Row, input: z.infer<typeof decisionSchema>) {
    const header = request.headers['if-match'];
    if (typeof header !== 'string' || ![String(row.revision), `"${row.revision}"`].includes(header) || input.snapshot_revision !== row.revision || input.snapshot_digest !== row.snapshot_digest) changed();
    if (!validSnapshot(row)) changed();
}
function validSnapshot(row: Row) {
    const snapshot = row.snapshot;
    return snapshot && snapshot.purpose === PURPOSE && snapshot.tenant_id === row.tenant_id && snapshot.space?.id === row.space_id && snapshot.space.kind === 'personal' && snapshot.space.owner_id === row.from_account_id &&
        snapshot.from_account_id === row.from_account_id && snapshot.to_account_id === row.to_account_id &&
        snapshot.recipient_preexisting_allow === Boolean(snapshot.space.policy?.allow_users?.includes(row.to_account_id)) && digest(snapshot) === row.snapshot_digest;
}
async function currentActor(db: Queryable, actor: Actor, administrator: boolean) {
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '个人工作区接管仅允许Web会话');
    requireTenant(actor); await freshActor(db, actor);
    // Serialize this governance transaction before any later epoch update; never upgrade shared tenant locks.
    const tenant = (await db.query('SELECT state FROM tenants WHERE id=$1 FOR NO KEY UPDATE', [actor.tenant_id])).rows[0];
    if (tenant?.state !== 'active') fail(403, 'ACCESS_REVOKED', '企业当前已停用');
    // A revoked session or removed administrative duty must not race a metadata decision.
    const row = (await db.query(
        `SELECT m.roles,m.state,a.disabled,t.state tenant_state FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id
         JOIN sessions se ON se.account_id=a.id AND se.tenant_id=m.tenant_id
         WHERE m.tenant_id=$1 AND m.account_id=$2 AND se.id=$3 AND se.revoked_at IS NULL AND se.expires_at>now() FOR SHARE OF m,a,se`,
        [actor.tenant_id, actor.id, actor.session_id],
    )).rows[0];
    if (!row || row.state !== 'active' || row.disabled || row.tenant_state !== 'active') fail(403, 'ACCESS_REVOKED', '当前职责或会话已失效');
    actor.roles = row.roles; if (administrator) requireRole(actor, ['tenant_admin']);
}
async function participants(db: Queryable, tenant: string, from: string, to: string, requireActiveRecipient = true) {
    if (from === to) fail(422, 'INVALID_RECIPIENT', '交出人和接收人不能相同');
    const rows = (await db.query(
        'SELECT m.account_id,m.state,a.disabled FROM memberships m JOIN accounts a ON a.id=m.account_id WHERE m.tenant_id=$1 AND m.account_id=ANY($2::uuid[]) ORDER BY m.account_id FOR SHARE OF m,a',
        [tenant, [from, to]],
    )).rows;
    const source = rows.find(r => r.account_id === from), recipient = rows.find(r => r.account_id === to);
    if (!source || source.state !== 'disabled') fail(409, 'DISABLE_FIRST', '请先停用本企业的交出成员');
    if (!recipient || requireActiveRecipient && (recipient.state !== 'active' || recipient.disabled)) fail(422, 'INVALID_RECIPIENT', '接收人必须是本企业有效成员');
}
async function bounded(db: Queryable, sql: string, values: unknown[]) {
    const rows = (await db.query(sql, [...values, LIMIT + 1])).rows;
    if (rows.length > LIMIT) fail(409, 'TAKEOVER_TOO_LARGE', '工作区元数据超过单次接管限制');
    return rows;
}
async function spaceForUpdate(db: Queryable, tenant: string, id: string, reviewing = false, tightening = false) {
    // FOR UPDATE also fences new children through the existing composite FK, preventing snapshot phantoms.
    const space = (await db.query('SELECT id,tenant_id,kind,owner_id,state,revision,policy FROM spaces WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [tenant, id])).rows[0];
    if (!space || space.kind !== 'personal' || !tightening && space.state !== 'active') { if (reviewing) changed(); unavailable(); }
    return space;
}
async function snapshot(db: Queryable, tenant: string, space: Row, from: string, to: string) {
    // Deliberately project metadata only: no title, file name, original text, local path, blob, or credentials.
    const files = await bounded(db, 'SELECT id,revision,state,owner_id,directory_id,released_version_id,policy FROM files WHERE tenant_id=$1 AND space_id=$2 ORDER BY id LIMIT $3 FOR SHARE', [tenant, space.id]);
    const versions = await bounded(db, 'SELECT id,file_id,sha256,snapshot_revision,state,security_state,storage_state,tag_ids FROM file_versions WHERE tenant_id=$1 AND space_id=$2 ORDER BY id LIMIT $3 FOR SHARE', [tenant, space.id]);
    const directories = await bounded(db, 'SELECT id,parent_id,revision,state,policy FROM directories WHERE tenant_id=$1 AND space_id=$2 ORDER BY id LIMIT $3 FOR SHARE', [tenant, space.id]);
    const policies = [space.policy, ...files.map(f => f.policy), ...directories.map(d => d.policy)];
    const tagIds = [...new Set<string>([...versions.flatMap(v => v.tag_ids ?? []), ...policies.flatMap(p => (p?.tag_conditions ?? []).flatMap((c: Row) => c.value_ids ?? []))])].sort();
    if (tagIds.length > LIMIT) fail(409, 'TAKEOVER_TOO_LARGE', '工作区标签超过单次接管限制');
    const tags = tagIds.length ? (await db.query(
        `SELECT t.id,t.dimension_id,t.revision,t.allow_groups,t.deny_groups,d.revision dimension_revision,d.kind,d.operator
         FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id
         WHERE t.tenant_id=$1 AND t.id=ANY($2::uuid[]) ORDER BY t.id FOR SHARE OF t,d`, [tenant, tagIds],
    )).rows : [];
    if (tags.length !== tagIds.length) changed();
    // Bind dimensions independently too, including policy dimensions whose value list is empty.
    const dimensionIds = [...new Set<string>([...tags.map(t => t.dimension_id), ...policies.flatMap(p => (p?.tag_conditions ?? []).map((c: Row) => c.dimension_id))])].sort();
    const dimensions = dimensionIds.length ? (await db.query('SELECT id,revision,kind,operator FROM tag_dimensions WHERE tenant_id=$1 AND id=ANY($2::uuid[]) ORDER BY id FOR SHARE', [tenant, dimensionIds])).rows : [];
    if (dimensions.length !== dimensionIds.length) changed();
    return { purpose: PURPOSE, tenant_id: tenant, from_account_id: from, to_account_id: to, space, files, versions, directories, tags, dimensions, recipient_preexisting_allow: Boolean(space.policy?.allow_users?.includes(to)) };
}
function dto(row: Row) {
    return { id: row.id, state: row.state, revision: row.revision, snapshot_revision: row.revision, snapshot_digest: row.snapshot_digest,
        requester_id: row.requester_id, reviewer_id: row.reviewer_id, from_account_id: row.from_account_id, to_account_id: row.to_account_id, space_id: row.space_id,
        reason: row.reason, expires_at: row.expires_at, created_at: row.created_at, updated_at: row.updated_at, purpose: PURPOSE,
        scope: { space_revision: row.snapshot.space.revision, policy_digest: digest(row.snapshot.space.policy), files: row.snapshot.files.length, versions: row.snapshot.versions.length, directories: row.snapshot.directories.length, tags: row.snapshot.tags.length } };
}
function auditRecord(row: Row) { return { id: row.id, state: row.state, revision: row.revision, requester_id: row.requester_id, reviewer_id: row.reviewer_id, space_id: row.space_id, from_account_id: row.from_account_id, to_account_id: row.to_account_id, snapshot_digest: row.snapshot_digest, reason: row.reason, expires_at: row.expires_at }; }

/**
 * Supplemental private-job gate, NOT a subject/session or PDP bypass. The caller must first
 * validate its own job actor and assertJobSpace/assertJobVersion. It grants no read/review scope.
 * expires_at fences the review plan; a committed owner transfer lasts until explicit revocation.
 */
export async function assertApprovedPersonalTakeover(db: Queryable, recipient: Pick<Actor, 'id' | 'tenant_id'>, space: Space): Promise<boolean> {
    if (!recipient.tenant_id || space.kind !== 'personal' || space.owner_id !== recipient.id || space.tenant_id && space.tenant_id !== recipient.tenant_id) return false;
    const rows = (await db.query(
        `SELECT p.* FROM personal_takeovers p JOIN spaces s ON s.tenant_id=p.tenant_id AND s.id=p.space_id
         JOIN memberships source ON source.tenant_id=p.tenant_id AND source.account_id=p.from_account_id
         JOIN memberships receiver ON receiver.tenant_id=p.tenant_id AND receiver.account_id=p.to_account_id
         JOIN accounts a ON a.id=receiver.account_id JOIN tenants t ON t.id=p.tenant_id
         WHERE p.tenant_id=$1 AND p.space_id=$2 AND p.to_account_id=$3 AND p.state='approved' AND p.reviewer_id IS NOT NULL AND p.reviewer_id<>p.requester_id
         AND p.from_account_id<>p.to_account_id AND s.kind='personal' AND s.state='active' AND s.owner_id=p.to_account_id
         AND source.state='disabled' AND receiver.state='active' AND NOT a.disabled AND t.state='active' ORDER BY p.updated_at DESC,p.id`,
        [recipient.tenant_id, space.id, recipient.id],
    )).rows;
    return rows.some(validSnapshot);
}

export async function registerTakeover(ctx: Context) {
    const run = async (request: FastifyRequest, administrator: boolean, fn: (db: Queryable, actor: Actor) => Promise<unknown>) => {
        const actor = await ctx.authenticate(request);
        if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '个人工作区接管仅允许Web会话');
        requireTenant(actor); z.object({}).strict().parse(request.query);
        return json(request, await ctx.tx(actor, async db => { await currentActor(db, actor, administrator); return fn(db, actor); }));
    };
    ctx.app.post('/api/v1/personal-takeovers', async (request, reply) => {
        const input = createSchema.parse(request.body);
        const result = await run(request, true, async (db, actor) => {
            const now = Date.now(), expires = input.expires_at ? new Date(input.expires_at) : new Date(now + DAY);
            if (expires.getTime() <= now || expires.getTime() > now + DAY) fail(422, 'INVALID_EXPIRY', '审核计划有效期必须为未来一天以内');
            const tenant = requireTenant(actor);
            await participants(db, tenant, input.from_account_id, input.to_account_id);
            const space = await spaceForUpdate(db, tenant, input.space_id);
            if (space.owner_id !== input.from_account_id) fail(409, 'OWNER_CHANGED', '工作区当前所有者不是交出成员');
            const current = await snapshot(db, tenant, space, input.from_account_id, input.to_account_id);
            const row = (await db.query(
                `INSERT INTO personal_takeovers(id,tenant_id,requester_id,from_account_id,to_account_id,space_id,snapshot,snapshot_digest,expires_at,reason)
                 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
                [randomUUID(), tenant, actor.id, input.from_account_id, input.to_account_id, input.space_id, JSON.stringify(current), digest(current), expires, input.reason],
            )).rows[0];
            await ctx.audit(db, actor, 'personal_takeover.requested', row.id, { purpose: PURPOSE, before: null, after: auditRecord(row) });
            return dto(row);
        });
        reply.header('ETag', `"${(result.data as Row).revision}"`); return result;
    });
    ctx.app.get('/api/v1/personal-takeovers/:id', async (request, reply) => {
        const id = identifier(request);
        const result = await run(request, false, async (db, actor) => {
            const row = (await db.query('SELECT * FROM personal_takeovers WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id])).rows[0];
            if (!row || actor.id !== row.requester_id && actor.id !== row.to_account_id && !actor.roles.includes('tenant_admin')) unavailable();
            if (!validSnapshot(row)) unavailable();
            await ctx.audit(db, actor, 'personal_takeover.viewed', row.id, { purpose: PURPOSE, before: auditRecord(row), after: auditRecord(row) });
            return dto(row);
        });
        reply.header('ETag', `"${(result.data as Row).revision}"`); return result;
    });
    ctx.app.post('/api/v1/personal-takeovers/:id/decisions', async (request, reply) => {
        const input = decisionSchema.parse(request.body), id = identifier(request);
        const result = await run(request, true, async (db, actor) => {
            const tenant = requireTenant(actor);
            const row = (await db.query('SELECT * FROM personal_takeovers WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [tenant, id])).rows[0];
            if (!row) unavailable(); matches(request, row, input);
            if (input.decision === 'approve' && row.requester_id === actor.id) fail(403, 'SELF_APPROVAL_DENIED', '需要另一位当前企业管理员批准');
            if (input.decision === 'revoke' ? row.state !== 'approved' : row.state !== 'queued_review') fail(409, 'INVALID_STATE', '当前状态不可执行此决定');
            const before = auditRecord(row); let beforeSpace: Row | null = null, afterSpace: Row | null = null;
            if (input.decision === 'approve') {
                if (new Date(row.expires_at).getTime() <= Date.now()) fail(409, 'APPROVAL_EXPIRED', '接管审核计划已过期');
                await participants(db, tenant, row.from_account_id, row.to_account_id);
                const space = await spaceForUpdate(db, tenant, row.space_id, true);
                if (space.owner_id !== row.from_account_id) changed();
                const current = await snapshot(db, tenant, space, row.from_account_id, row.to_account_id);
                if (digest(current) !== row.snapshot_digest || canonical(current) !== canonical(row.snapshot)) changed();
                beforeSpace = space;
                const policy = { ...space.policy, allow_users: [...new Set<string>([...(space.policy.allow_users ?? []), row.to_account_id])] };
                afterSpace = (await db.query('UPDATE spaces SET owner_id=$3,policy=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id,owner_id,revision,policy', [tenant, row.space_id, row.to_account_id, policy])).rows[0];
                await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [tenant]);
            } else if (input.decision === 'revoke') {
                // Revocation is tightening: it remains possible even after receiver suspension or plan expiry.
                await participants(db, tenant, row.from_account_id, row.to_account_id, false);
                const space = await spaceForUpdate(db, tenant, row.space_id, true, true);
                if (space.owner_id !== row.to_account_id) changed(); beforeSpace = space;
                const policy = { ...space.policy };
                if (!row.snapshot.recipient_preexisting_allow) {
                    const users = (policy.allow_users ?? []).filter((id: string) => id !== row.to_account_id);
                    if (!users.length && !Object.hasOwn(row.snapshot.space.policy, 'allow_users')) delete policy.allow_users; else policy.allow_users = users;
                }
                afterSpace = (await db.query('UPDATE spaces SET owner_id=$3,policy=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id,owner_id,revision,policy', [tenant, row.space_id, row.from_account_id, policy])).rows[0];
                await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [tenant]);
            }
            const state = { approve: 'approved', reject: 'rejected', revoke: 'revoked' }[input.decision];
            const updated = (await db.query('UPDATE personal_takeovers SET state=$3,reviewer_id=coalesce(reviewer_id,$4),reason=$5,revision=revision+1,updated_at=now() WHERE tenant_id=$1 AND id=$2 RETURNING *', [tenant, id, state, actor.id, input.reason])).rows[0];
            await ctx.audit(db, actor, 'personal_takeover.' + state, row.id, { purpose: PURPOSE, before, after: auditRecord(updated), space_before: beforeSpace, space_after: afterSpace, historical_creators_preserved: true });
            return dto(updated);
        });
        reply.header('ETag', `"${(result.data as Row).revision}"`); return result;
    });
}
