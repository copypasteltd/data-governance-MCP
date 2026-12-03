import { createHash, randomUUID } from 'node:crypto';
import{assertEmergencyHardPolicyGate}from'./emergency-deny.js';
import type { FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import { z } from 'zod';
import { assertLocatorAvailable, assertSpace, assertVersion, checkTagAccess, freshActor, hardPolicyConstraints } from './authz.js';
import { assertApprovedChannel } from './channels.js';
import { canonical, idempotent } from './db.js';
import type { Context, Queryable } from './types.js';
import { fail, json, requireRole, requireTenant } from './types.js';

type Row = Record<string, any>;
const uuid = z.string().uuid();
const condition = z.enum(['source_audience', 'source_tag_membership']);
const approvalSchema = z.object({ source_version_id: uuid, released_conditions: z.array(condition).max(2).refine(v => new Set(v).size === v.length) }).strict();
const approvalsSchema = z.array(approvalSchema).min(1).max(30).refine(v => new Set(v.map(x => x.source_version_id)).size === v.length);
const createSchema = z.object({
    target_space_id: uuid, source_version_ids: z.array(uuid).min(1).max(30).refine(v => new Set(v).size === v.length),
    title: z.string().trim().min(1).max(200), body: z.string().min(1).max(200000), reason: z.string().trim().min(3).max(2000),
    source_approvals: approvalsSchema, content_digest: z.string().regex(/^[a-f0-9]{64}$/), expires_at: z.string().datetime({ offset: true }).optional(),
}).strict();
const decisionSchema = z.object({ decision: z.enum(['release', 'return', 'reject', 'revoke']), reason: z.string().trim().min(3).max(2000), snapshot_revision: z.number().int().positive() }).strict();
const pageSchema = z.object({ limit: z.coerce.number().int().min(1).max(50).default(20), offset: z.coerce.number().int().min(0).max(100000).default(0) }).strict();
type Approval = z.infer<typeof approvalSchema>;

export function declassificationDigest(input: { target_space_id: string; source_version_ids: string[]; title: string; body: string; source_approvals: Approval[] }) {
    return createHash('sha256').update(canonical({ target_space_id: input.target_space_id, source_version_ids: input.source_version_ids, title: input.title, body: input.body, source_approvals: input.source_approvals })).digest('hex');
}
function unavailable(): never { fail(404, 'RESOURCE_UNAVAILABLE', '发布件当前不可用'); }
function identifier(request: FastifyRequest) { return uuid.parse((request.params as Row).id); }
async function securityActor(db: Queryable, actor: Actor) {
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '脱敏治理只允许Web会话');
    requireTenant(actor); await freshActor(db, actor); requireRole(actor, ['tenant_admin']);
}
function matches(request: FastifyRequest, revision: number) {
    const header = request.headers['if-match'];
    if (typeof header !== 'string' || header.replace(/^"|"$/g, '') !== String(revision)) fail(412, 'SNAPSHOT_CHANGED', '受审快照已改变，请刷新后重试');
}
function dto(row: Row, details = false) {
    return { id: row.id, state: row.state, revision: row.revision, snapshot_revision: row.revision, title: row.title,
        content_digest: row.content_digest, target_space_id: row.target_space_id, requester_id: row.requester_id, reviewer_id: row.reviewer_id,
        published_entry_id: row.published_entry_id, expires_at: row.expires_at, created_at: row.created_at,
        ...(details ? { body: row.body, reason: row.reason, source_version_ids: row.source_version_ids,
            source_approvals: row.source_snapshot?.approvals } : {}),
    };
}

async function locatorGate(db: Queryable, tenant: string, locator: Row | null): Promise<void> {
    await assertLocatorAvailable(db, { tenant_id: tenant }, locator);
}

async function graph(db: Queryable, actor: Actor, roots: string[], enforceRead: boolean) {
    const nodes: Row[] = [], byId = new Map<string, Row>();
    async function visit(sourceId: string, ancestry: Set<string>) {
        if (ancestry.has(sourceId) || ancestry.size >= 30) unavailable();
        if (byId.has(sourceId)) return;
        if (nodes.length >= 30) unavailable();
        const next = new Set(ancestry); next.add(sourceId);
        if (enforceRead) await assertVersion(db, actor, sourceId, 'read');
        const source = (await db.query(
            `SELECT v.id,v.tenant_id,v.file_id,v.space_id,v.sha256,v.snapshot_revision,v.tag_ids,v.state,v.security_state,v.storage_state,v.source,v.locator,
              f.state file_state,f.revision file_revision,f.directory_id,f.released_version_id,f.policy file_policy,
              s.state space_state,s.revision space_revision,s.policy space_policy,s.kind space_kind,s.owner_id space_owner_id
             FROM file_versions v JOIN files f ON f.tenant_id=v.tenant_id AND f.id=v.file_id
             JOIN spaces s ON s.tenant_id=v.tenant_id AND s.id=v.space_id WHERE v.tenant_id=$1 AND v.id=$2 FOR SHARE OF v,f,s`, [actor.tenant_id, sourceId],
        )).rows[0];
        if (!source || source.file_state !== 'active' || source.space_state !== 'active' || source.state !== 'released' ||
            source.security_state !== 'passed' || !['local', 'ready'].includes(source.storage_state) || source.source?.requires_source_review) unavailable();
        // Recheck full source entitlement after acquiring snapshot locks, not only before them.
        if (enforceRead) await assertVersion(db, actor, sourceId, 'read');
        if (source.source?.source_constraints !== undefined) unavailable(); // unsupported alternate graph encoding
        if (source.source?.source_version_ids !== undefined && !Array.isArray(source.source.source_version_ids)) unavailable();
        const children = source.source?.source_version_ids ?? [];
        if (children.length > 30 || children.some((v: unknown) => !uuid.safeParse(v).success)) unavailable();
        await locatorGate(db, requireTenant(actor), source.locator);
        const directories: Row[] = []; let directory = source.directory_id; const directoryIds = new Set<string>();
        while (directory) {
            if (directoryIds.has(directory) || directoryIds.size >= 30) unavailable(); directoryIds.add(directory);
            const row = (await db.query('SELECT id,parent_id,revision,policy,state,space_id FROM directories WHERE tenant_id=$1 AND id=$2 FOR SHARE', [actor.tenant_id, directory])).rows[0];
            if (!row || row.state !== 'active' || row.space_id !== source.space_id) unavailable(); directories.push(row); directory = row.parent_id;
        }
        const allTagIds = [...new Set([...(source.tag_ids ?? []), ...(source.space_policy?.tag_conditions ?? []).flatMap((c: Row) => c.value_ids ?? []), ...(source.file_policy?.tag_conditions ?? []).flatMap((c: Row) => c.value_ids ?? []), ...directories.flatMap(d => (d.policy?.tag_conditions ?? []).flatMap((c: Row) => c.value_ids ?? []))])] as string[];
        const tags = allTagIds.length ? (await db.query(
            `SELECT t.id,t.dimension_id,t.revision,t.allow_groups,t.deny_groups,d.kind,d.operator,d.revision dimension_revision
             FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id
             WHERE t.tenant_id=$1 AND t.id=ANY($2::uuid[]) ORDER BY t.id FOR SHARE OF t,d`, [actor.tenant_id, allTagIds],
        )).rows : [];
        if (tags.length !== allTagIds.length || tags.some(t => !['security', 'classification'].includes(t.kind))) unavailable();
        const node = { ...source, directories, tags, children }; nodes.push(node); byId.set(sourceId, node);
        for (const child of children) await visit(child, next);
    }
    for (const root of roots) await visit(root, new Set());
    return nodes.sort((a, b) => a.id.localeCompare(b.id));
}
function sourceSnapshot(nodes: Row[]) {
    return nodes.map(node => ({ id: node.id, sha256: node.sha256, snapshot_revision: node.snapshot_revision, state: node.state,
        file_state: node.file_state, file_revision: node.file_revision, released_version_id: node.released_version_id, file_policy: node.file_policy,
        space_id: node.space_id, space_revision: node.space_revision, space_policy: node.space_policy, space_kind: node.space_kind, space_owner_id: node.space_owner_id,
        tag_ids: node.tag_ids, tags: node.tags, directories: node.directories, children: node.children, locator: node.locator,
        source: node.source, security_state: node.security_state, storage_state: node.storage_state }));
}
async function snapshot(db: Queryable, actor: Actor, targetId: string, sources: string[]) {
    await db.query('SELECT id FROM spaces WHERE tenant_id=$1 AND id=$2 FOR SHARE', [actor.tenant_id, targetId]);
    const target = await assertSpace(db, actor, targetId, 'manage'); await assertSpace(db, actor, targetId, 'write');
    const sourcesNow = await graph(db, actor, sources, true);
    return { sources: sourceSnapshot(sourcesNow), target: { id: target.id, revision: target.revision, policy: target.policy, state: target.state } };
}
/** Return only the published artifact's reference to ordinary readers. The DB row
 * retains every source edge; approved waivers never give a source-original permit. */
export async function assertDeclassifiedKnowledge(db: Queryable, actor: Actor, knowledge: Row, action: string): Promise<Row> {
    if (!['read', 'ai'].includes(action)) unavailable();
    await freshActor(db, actor);
    if (knowledge.tenant_id !== actor.tenant_id || knowledge.state !== 'released' || !knowledge.declassification_id) unavailable();
    const approved = (await db.query('SELECT * FROM declassifications WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, knowledge.declassification_id])).rows[0];
    if (!approved || approved.state !== 'released' || !approved.reviewer_id || approved.reviewer_id === approved.requester_id ||
        approved.published_entry_id !== knowledge.id || !Number.isFinite(Date.parse(approved.expires_at)) || Date.parse(approved.expires_at) <= Date.now() || approved.target_space_id !== knowledge.space_id ||
        canonical(approved.source_version_ids) !== canonical(knowledge.source_version_ids) || approved.title !== knowledge.title || approved.body !== knowledge.body) unavailable();
    const parsed = approvalsSchema.safeParse(approved.source_snapshot?.approvals);
    if (!parsed.success) unavailable();
    if (declassificationDigest({ ...approved, source_approvals: parsed.data }) !== approved.content_digest) unavailable();
    const target = await assertSpace(db, actor, knowledge.space_id, 'read');
    if (action === 'ai') await assertApprovedChannel(db, actor);
    const tenant = (await db.query('SELECT settings FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0];
    if (action === 'ai' && (tenant?.settings?.ai_enabled !== true || target.policy?.ai_allowed !== true)) unavailable();
    const nodes = await graph(db, actor, approved.source_version_ids, false);
    // Policy/tag/version/graph changes require a new explicit review; do not carry old waivers onto new constraints.
    if (canonical(sourceSnapshot(nodes)) !== canonical(approved.source_snapshot.sources)) unavailable();
    for (const node of nodes) {
        await assertEmergencyHardPolicyGate(db,actor,{space_id:node.space_id,file_id:node.file_id,version_id:node.id,directory_id:node.directory_id});
        const grants = parsed.data.find(a => a.source_version_id === node.id)?.released_conditions ?? [];
        const waiveAudience = grants.includes('source_audience'), waiveTags = grants.includes('source_tag_membership');
        if ((tenant?.settings?.require_scan || tenant?.settings?.mandatory_scan || tenant?.settings?.malware_scan_required || tenant?.settings?.security?.mandatory_scan) && node.source?.scan_state !== 'passed') unavailable();
        if (!waiveAudience && node.space_kind === 'personal' && node.space_owner_id !== actor.id) unavailable();
        const waivers = { audience: waiveAudience, tagMembership: waiveTags };
        await hardPolicyConstraints(db, actor, { policy: node.space_policy, tag_ids: node.tag_ids, state: node.space_state }, action, waivers);
        if (Object.keys(node.file_policy ?? {}).length) await hardPolicyConstraints(db, actor, { policy: node.file_policy, tag_ids: node.tag_ids }, action, waivers);
        for (const directory of node.directories) {
            await hardPolicyConstraints(db, actor, { policy: directory.policy, tag_ids: node.tag_ids, state: directory.state }, action, { ...waivers, audience: waiveAudience || !Object.keys(directory.policy ?? {}).length });
        }
        if (!await checkTagAccess(db, actor, node.tag_ids, waiveTags)) unavailable();
        // AI channel approval is independent of audience/tag declassification.
        if (action === 'ai' && node.space_policy?.ai_allowed !== true) unavailable();
    }
    return { ...knowledge, source_version_ids: [], source_refs: [{ resource_type: 'knowledge_entry', resource_id: knowledge.id, version_id: knowledge.id }], declassified: true };
}

export async function registerDeclassification(ctx: Context) {
    const run = async (request: FastifyRequest, fn: (db: Queryable, actor: Actor) => Promise<unknown>) => {
        const actor = await ctx.authenticate(request); if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '脱敏治理只允许Web会话');
        requireTenant(actor); z.object({}).strict().parse(request.query);
        return json(request, await ctx.tx(actor, async db => { await securityActor(db, actor); return fn(db, actor); }));
    };
    ctx.app.post('/api/v1/declassifications', async request => {
        const input = createSchema.parse(request.body);
        if (declassificationDigest(input) !== input.content_digest) fail(422, 'CONTENT_DIGEST_MISMATCH', '人工发布件摘要不匹配');
        const expiry = input.expires_at ? new Date(input.expires_at) : new Date(Date.now() + 7 * 86400_000);
        if (expiry.getTime() <= Date.now() || expiry.getTime() > Date.now() + 30 * 86400_000) fail(422, 'INVALID_EXPIRY', '有效期必须为未来30天以内');
        return run(request, async (db, actor) => {
            const current = await snapshot(db, actor, input.target_space_id, input.source_version_ids);
            const ids = new Set(current.sources.map(s => s.id));
            if (input.source_approvals.some(a => !ids.has(a.source_version_id)) || input.source_version_ids.some(v => !input.source_approvals.some(a => a.source_version_id === v))) fail(422, 'SOURCE_APPROVAL_REQUIRED', '需逐来源明确解除条件');
            return idempotent(db, actor, 'declassification.create', request.headers['idempotency-key'], input, async () => {
                const row = (await db.query(
                    `INSERT INTO declassifications(id,tenant_id,requester_id,target_space_id,source_version_ids,title,body,reason,released_conditions,source_snapshot,content_digest,expires_at)
                     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
                    [randomUUID(), actor.tenant_id, actor.id, input.target_space_id, input.source_version_ids, input.title, input.body, input.reason,
                        [...new Set(input.source_approvals.flatMap(a => a.released_conditions))], JSON.stringify({ ...current, approvals: input.source_approvals }), input.content_digest, expiry],
                )).rows[0];
                await ctx.audit(db, actor, 'declassification.requested', row.id, { content_digest: row.content_digest, source_version_ids: input.source_version_ids, source_approvals: input.source_approvals, target_space_id: input.target_space_id, expires_at: expiry.toISOString() });
                return dto(row);
            });
        });
    });
    ctx.app.get('/api/v1/declassifications', async request => {
        const actor = await ctx.authenticate(request), query = pageSchema.parse(request.query);
        return ctx.tx(actor, async db => {
            await securityActor(db, actor);
            const rows = (await db.query('SELECT * FROM declassifications WHERE tenant_id=$1 ORDER BY created_at DESC,id LIMIT $2 OFFSET $3', [actor.tenant_id, query.limit, query.offset])).rows;
            return json(request, { items: rows.map(row => dto(row)), next_offset: rows.length === query.limit ? query.offset + query.limit : null });
        });
    });
    ctx.app.get('/api/v1/declassifications/:id', request => run(request, async (db, actor) => {
        const row = (await db.query('SELECT * FROM declassifications WHERE tenant_id=$1 AND id=$2', [actor.tenant_id, identifier(request)])).rows[0];
        if (!row) unavailable();
        await snapshot(db, actor, row.target_space_id, row.source_version_ids);
        await ctx.audit(db, actor, 'declassification.review_viewed', row.id, { content_digest: row.content_digest }); return dto(row, true);
    }));
    ctx.app.post('/api/v1/declassifications/:id/decisions', async request => {
        const input = decisionSchema.parse(request.body), declassificationId = identifier(request);
        return run(request, async (db, actor) => {
            const row = (await db.query('SELECT * FROM declassifications WHERE tenant_id=$1 AND id=$2 FOR UPDATE', [actor.tenant_id, declassificationId])).rows[0];
            if (!row) unavailable();
            matches(request, input.snapshot_revision);
            return idempotent(db, actor, 'declassification.decision:' + row.id, request.headers['idempotency-key'], input, async () => {
                if (input.snapshot_revision !== row.revision) fail(412, 'SNAPSHOT_CHANGED', '受审快照已改变');
                if (actor.id === row.requester_id && input.decision === 'release') fail(403, 'SELF_APPROVAL_DENIED', '需要另一位安全职责管理员批准');
                if (input.decision === 'revoke' ? row.state !== 'released' : row.state !== 'queued_review') fail(409, 'INVALID_STATE', '当前状态不可执行此决定');
                if (input.decision !== 'revoke') {
                    const current = await snapshot(db, actor, row.target_space_id, row.source_version_ids);
                    if (input.decision === 'release') {
                    if (Date.parse(row.expires_at) <= Date.now()) fail(409, 'APPROVAL_EXPIRED', '发布授权已过期');
                    if (canonical(current) !== canonical({ sources: row.source_snapshot?.sources, target: row.source_snapshot?.target })) fail(412, 'SNAPSHOT_CHANGED', '来源或目标已改变，请重新提交审核');
                    const approvals = approvalsSchema.parse(row.source_snapshot?.approvals);
                    if (declassificationDigest({ ...row, source_approvals: approvals }) !== row.content_digest) fail(412, 'CONTENT_DIGEST_MISMATCH', '受审发布件已改变');
                    }
                }
                let published = row.published_entry_id;
                if (input.decision === 'release') {
                    published = randomUUID();
                    await db.query(
                        `INSERT INTO knowledge_entries(id,tenant_id,space_id,title,body,owner_id,source_version_ids,state,reviewer_id,declassification_id)
                         VALUES($1,$2,$3,$4,$5,$6,$7,'released',$8,$9)`,
                        [published, actor.tenant_id, row.target_space_id, row.title, row.body, row.requester_id, row.source_version_ids, actor.id, row.id],
                    );
                }
                if (input.decision === 'revoke' && published) await db.query(
                    `UPDATE knowledge_entries SET state='withdrawn',updated_at=now() WHERE tenant_id=$1 AND id=$2 AND declassification_id=$3`, [actor.tenant_id, published, row.id],
                );
                const state = { release: 'released', return: 'returned', reject: 'rejected', revoke: 'revoked' }[input.decision];
                const updated = (await db.query(
                    `UPDATE declassifications SET state=$3,reviewer_id=$4,published_entry_id=$5,revision=revision+1,updated_at=now() WHERE tenant_id=$1 AND id=$2 RETURNING *`,
                    [actor.tenant_id, row.id, state, actor.id, published],
                )).rows[0];
                await ctx.audit(db, actor, 'declassification.' + input.decision, row.id, { content_digest: row.content_digest, source_version_ids: row.source_version_ids,
                    source_approvals: row.source_snapshot.approvals, reason: input.reason, published_entry_id: published, snapshot_revision: row.revision });
                return dto(updated);
            });
        });
    });
}
