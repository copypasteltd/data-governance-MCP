import { randomUUID } from 'node:crypto';
import { posix } from 'node:path';
import type { FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { Actor, Policy, Role } from '@ekg/contracts';
import { assertSpace, checkPolicyConditions, explicitDeny, freshActor, policyAllows } from './authz.js';
import { fail, json, requireTenant, type Context, type Queryable } from './types.js';

const uuid = z.string().uuid();
const reason = z.string().trim().min(1).max(2000);
const reviewRoles: readonly string[] = ['operator', 'publisher', 'tenant_admin'];
const maxDelegationMs = 7 * 24 * 60 * 60 * 1000;
const delegationFields = 'id,tenant_id,creator_id,recipient_id,space_id,action,expires_at,revoked_at,reason,created_at';
type Space = { id: string; tenant_id: string; kind: string; state: string; owner_id: string; policy: Policy };

// Deliberately no freshActor/assertSpace(review) here: a grantor is a current
// responsibility, not a borrowed session or another delegation in a grant chain.
async function currentMember(db: Queryable, tenant: string, id: string): Promise<Actor | null> {
    const row = (await db.query(
        `SELECT a.id,a.email,a.name,m.roles FROM accounts a
         JOIN memberships m ON m.account_id=a.id AND m.tenant_id=$1
         JOIN tenants t ON t.id=m.tenant_id
         WHERE a.id=$2 AND NOT a.disabled AND m.state='active' AND t.state='active'`,
        [tenant, id],
    )).rows[0];
    if (!row) return null;
    const groups = (await db.query('SELECT group_id FROM group_members WHERE tenant_id=$1 AND account_id=$2', [tenant, id])).rows;
    return { id, email: row.email, name: row.name, tenant_id: tenant, roles: row.roles as Role[], group_ids: groups.map(g => g.group_id), platform_admin: false, kind: 'web', scopes: [], session_id: '' };
}

function inPolicyWindow(policy: Policy): boolean {
    const now = Date.now();
    return (!policy.valid_from || Number.isFinite(Date.parse(policy.valid_from)) && Date.parse(policy.valid_from) <= now)
        && (!policy.expires_at || Number.isFinite(Date.parse(policy.expires_at)) && Date.parse(policy.expires_at) > now);
}

async function nativeReview(db: Queryable, actor: Actor, space: Space): Promise<boolean> {
    const policy = space.policy || {};
    if (!actor.roles.some(r => reviewRoles.includes(r)) || space.kind === 'personal' || space.state !== 'active'
        || explicitDeny(policy, actor) || !inPolicyWindow(policy) || !await checkPolicyConditions(db, actor, policy)) return false;
    return actor.roles.includes('tenant_admin')
        || Boolean(policy.review_users?.includes(actor.id) || policy.review_groups?.some(g => actor.group_ids.includes(g)))
        || policyAllows({ ...policy, actions: undefined }, actor, 'read', true).allowed;
}

/** Current, non-transitive review scope only. Never grants read/download/AI. */
export async function hasDelegatedReview(db: Queryable, actor: Actor, spaceId: string): Promise<boolean> {
    if (actor.kind !== 'web' || !actor.tenant_id) return false;
    const member = await currentMember(db, actor.tenant_id, actor.id);
    if (!member || !member.roles.some(r => reviewRoles.includes(r))) return false;
    const space = (await db.query('SELECT id,tenant_id,kind,state,owner_id,policy FROM spaces WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, spaceId])).rows[0] as Space | undefined;
    if (!space || space.kind === 'personal' || space.state !== 'active' || explicitDeny(space.policy || {}, member)
        || !inPolicyWindow(space.policy || {}) || !await checkPolicyConditions(db, member, space.policy || {})) return false;
    // Revalidate the seven-day upper bound too, including rows inserted out-of-band.
    const grants = (await db.query(
        `SELECT DISTINCT creator_id FROM capability_delegations
         WHERE tenant_id=$1 AND recipient_id=$2 AND space_id=$3 AND action='review'
           AND creator_id<>recipient_id AND revoked_at IS NULL AND expires_at>now()
           AND created_at<=now() AND expires_at>created_at AND expires_at<=created_at+interval '7 days'`,
        [actor.tenant_id, actor.id, spaceId],
    )).rows;
    for (const grant of grants) {
        const grantor = await currentMember(db, actor.tenant_id, grant.creator_id);
        if (grantor && await nativeReview(db, grantor, space)) return true;
    }
    return false;
}

function matchesRevision(raw: unknown, revision: number): boolean {
    if (typeof raw !== 'string') return false;
    const match = /^(?:"([1-9]\d*)"|([1-9]\d*))$/.exec(raw);
    const value = match && Number(match[1] || match[2]);
    return Number.isSafeInteger(value) && value === Number(revision);
}

// Only the target may be closed when reopening; every exact ancestor must be
// active and in the same tenant/space. Missing links and cycles fail closed.
async function directoryAncestors(db: Queryable, actor: Actor, directory: any): Promise<void> {
    const seen = new Set<string>([directory.id]);
    let id: string | null = directory.parent_id;
    while (id) {
        if (seen.has(id) || seen.size >= 30) fail(409, 'DIRECTORY_CYCLE', '目录继承不可用');
        seen.add(id);
        const parent = (await db.query('SELECT id,parent_id,space_id,state FROM directories WHERE tenant_id=$1 AND id=$2 FOR SHARE', [actor.tenant_id, id])).rows[0];
        if (!parent || parent.space_id !== directory.space_id) fail(422, 'INVALID_DIRECTORY', '目录必须属于相同空间');
        if (parent.state !== 'active') fail(409, 'DIRECTORY_CLOSED', '上级目录已关闭');
        id = parent.parent_id;
    }
}

export async function registerOrganizationFinal(ctx: Context): Promise<void> {
    async function web(req: FastifyRequest): Promise<Actor> {
        const actor = await ctx.authenticate(req);
        requireTenant(actor);
        if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '此操作只允许Web会话');
        return actor;
    }

    ctx.app.put('/api/v1/directories/:id/state', async req => {
        const actor = await web(req), id = uuid.parse((req.params as { id: string }).id);
        const input = z.object({ state: z.enum(['active', 'closed']), reason }).strict().parse(req.body);
        return ctx.tx(actor, async db => {
            await freshActor(db, actor);
            const directory = (await db.query('SELECT id,space_id,parent_id,name,state,revision FROM directories WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, id])).rows[0];
            if (!directory) fail(404, 'RESOURCE_UNAVAILABLE', '目录不可用');
            await assertSpace(db, actor, directory.space_id, 'manage');
            if (!matchesRevision(req.headers['if-match'], directory.revision)) fail(412, 'REVISION_CHANGED', '目录已变化，请刷新');
            await directoryAncestors(db, actor, directory);
            if (directory.state === input.state) return json(req, { ...directory, changed: false });
            const row = (await db.query('UPDATE directories SET state=$3,revision=revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id,space_id,parent_id,name,state,revision', [actor.tenant_id, id, input.state])).rows[0];
            await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]);
            await ctx.audit(db, actor, 'directory.state.changed', id, { before_state: directory.state, after_state: row.state, before_revision: directory.revision, revision: row.revision, reason: input.reason, bytes_deleted: false });
            return json(req, { ...row, changed: true });
        });
    });

    ctx.app.get('/api/v1/capability-delegations', async req => {
        const actor = await web(req);
        const query = z.object({ direction: z.enum(['received', 'created']).optional(), space_id: uuid.optional(), limit: z.coerce.number().int().min(1).max(50).default(20), offset: z.coerce.number().int().min(0).max(100000).default(0) }).strict().parse(req.query);
        return ctx.tx(actor, async db => {
            await freshActor(db, actor);
            const items = (await db.query(
                `SELECT ${delegationFields} FROM capability_delegations WHERE tenant_id=$1
                 AND ($3::text='received' AND recipient_id=$2 OR $3::text='created' AND creator_id=$2
                      OR $3::text IS NULL AND ($4::boolean OR creator_id=$2 OR recipient_id=$2))
                 AND ($5::uuid IS NULL OR space_id=$5) ORDER BY created_at DESC,id LIMIT $6 OFFSET $7`,
                [actor.tenant_id, actor.id, query.direction ?? null, actor.roles.includes('tenant_admin'), query.space_id ?? null, query.limit, query.offset],
            )).rows;
            return json(req, { items, next_offset: items.length === query.limit ? query.offset + query.limit : null });
        });
    });

    ctx.app.post('/api/v1/capability-delegations', async req => {
        const actor = await web(req);
        const input = z.object({ action: z.literal('review'), space_id: uuid, recipient_id: uuid, expires_at: z.string().datetime({ offset: true }), reason }).strict().parse(req.body);
        return ctx.tx(actor, async db => {
            const space = await assertSpace(db, actor, input.space_id, 'review') as Space;
            if (space.kind === 'personal') fail(403, 'PERSONAL_TAKEOVER_REQUIRED', '个人空间需要另行接管审批');
            if (input.recipient_id === actor.id) fail(403, 'SELF_DELEGATION_FORBIDDEN', '不能向本人扩大审核范围');
            // A delegated reviewer cannot re-delegate: authority must have an
            // independent current native review qualification or admin manage.
            if (!await nativeReview(db, actor, space)) fail(403, 'REVIEW_SCOPE_REQUIRED', '当前身份没有可委派的审核职责');
            if (actor.roles.includes('tenant_admin')) await assertSpace(db, actor, input.space_id, 'manage');
            const recipient = await currentMember(db, requireTenant(actor), input.recipient_id);
            if (!recipient || !recipient.roles.some(r => reviewRoles.includes(r))) fail(422, 'INVALID_RECIPIENT', '接收人必须是当前有效审核成员');
            if (explicitDeny(space.policy || {}, recipient) || !inPolicyWindow(space.policy || {}) || !await checkPolicyConditions(db, recipient, space.policy || {})) fail(403, 'REVIEW_SCOPE_REQUIRED', '空间安全条件不允许此审核委派');
            const clock = (await db.query('SELECT now() AS created_at')).rows[0].created_at as Date;
            const expires = Date.parse(input.expires_at), created = new Date(clock).getTime();
            if (expires <= created || expires > created + maxDelegationMs) fail(422, 'INVALID_EXPIRY', '审核委派有效期必须在未来七天内');
            const id = randomUUID();
            const row = (await db.query(
                `INSERT INTO capability_delegations(id,tenant_id,creator_id,recipient_id,space_id,action,expires_at,reason,created_at)
                 VALUES($1,$2,$3,$4,$5,'review',$6,$7,$8) RETURNING ${delegationFields}`,
                [id, actor.tenant_id, actor.id, input.recipient_id, input.space_id, input.expires_at, input.reason, clock],
            )).rows[0];
            await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]);
            await ctx.audit(db, actor, 'capability_delegation.created', id, { recipient_id: input.recipient_id, space_id: input.space_id, action: 'review', expires_at: input.expires_at, reason: input.reason, grants_content_access: false });
            return json(req, row);
        });
    });

    ctx.app.delete('/api/v1/capability-delegations/:id', async req => {
        const actor = await web(req), id = uuid.parse((req.params as { id: string }).id);
        const input = z.object({ reason: reason.optional() }).strict().parse(req.body ?? {});
        return ctx.tx(actor, async db => {
            await freshActor(db, actor);
            const row = (await db.query(`SELECT ${delegationFields} FROM capability_delegations WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, [actor.tenant_id, id])).rows[0];
            if (!row || row.creator_id !== actor.id && row.recipient_id !== actor.id && !actor.roles.includes('tenant_admin')) fail(404, 'RESOURCE_UNAVAILABLE', '委派不可用');
            if (row.revoked_at) return json(req, { id, revoked: true });
            await db.query('UPDATE capability_delegations SET revoked_at=now() WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, id]);
            await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1', [actor.tenant_id]);
            await ctx.audit(db, actor, 'capability_delegation.revoked', id, { recipient_id: row.recipient_id, space_id: row.space_id, action: 'review', rejected_by_recipient: row.recipient_id === actor.id, reason: input.reason || '审核委派已撤销' });
            return json(req, { id, revoked: true });
        });
    });

    ctx.app.post('/api/v1/classification-suggestions', async req => {
        const actor = await web(req);
        const input = z.object({ file_name: z.string().min(1).max(255).refine(v => !/[\u0000-\u001f\u007f]/.test(v)), space_id: uuid }).strict().parse(req.body);
        return ctx.tx(actor, async db => {
            await assertSpace(db, actor, input.space_id, 'write');
            // No filename persistence, audit payload, fetch, content read or tag
            // mutation. Both Windows/POSIX path prefixes are ignored in matching.
            const basename = posix.basename(input.file_name.replaceAll('\\', '/')).normalize('NFKC').toLowerCase();
            const tags = (await db.query(
                `SELECT t.id,t.name,t.dimension_id,d.name AS dimension_name FROM tags t
                 JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id
                 WHERE t.tenant_id=$1 AND d.kind='classification' ORDER BY t.id LIMIT 500`,
                [actor.tenant_id],
            )).rows;
            const suggestions = tags.filter(tag => { const name = String(tag.name).trim().normalize('NFKC').toLowerCase(); return name.length > 0 && basename.includes(name); }).slice(0, 10).map(tag => ({ ...tag, kind: 'classification' as const, confidence: 'low' as const, method: 'filename_tag_name_match' as const }));
            return json(req, { suggestions, heuristic: true, confidence: 'low', automatic_release: false, applied: false, evaluated_tag_limit: 500, suggestion_limit: 10, warning: '仅根据文件名进行低置信度规则建议；不读取正文、不修改标签或安全权限，也不自动放行。' });
        });
    });
}
