import type { FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import { z } from 'zod';
import { idempotent } from './db.js';
import type { Context, Queryable } from './types.js';
import { fail, json, requireRole, requireTenant } from './types.js';

const clientId = z.string().min(1).max(200).regex(/^[\x21-\x7e]+$/).refine(value => !value.includes('*'), { message: '只允许精确客户端编号' });
const clientsSchema = z.array(clientId).max(100).refine(values => new Set(values).size === values.length, { message: '客户端编号不能重复' });
const inputSchema = z.object({
    require_ai_client_approval: z.boolean(), approved_ai_clients: clientsSchema, purpose: z.string().trim().min(3).max(2000),
}).strict();
type Settings = Record<string, unknown>;
type BoundActor = Actor & { client_id?: unknown; grant_id?: unknown };

function configuration(settings: Settings = {}) {
    if (settings.require_ai_client_approval !== undefined && typeof settings.require_ai_client_approval !== 'boolean') {
        fail(403, 'AI_CHANNEL_POLICY_INVALID', '企业渠道策略无效，请联系管理员');
    }
    const required = settings.require_ai_client_approval === true;
    const approved = clientsSchema.safeParse(settings.approved_ai_clients ?? []);
    if (!approved.success) fail(403, 'AI_CHANNEL_POLICY_INVALID', '企业渠道策略无效，请联系管理员');
    return { require_ai_client_approval: required, approved_ai_clients: [...approved.data].sort(),
        mode: required ? 'approved_clients' : 'legacy_global_ai', ai_enabled: settings.ai_enabled === true };
}

/** Gate external AI use only. Web personal preview remains governed by its own PDP.
 * Resolve the client from the current server-owned grant, never an arbitrary token
 * claim. Call in the same tenant transaction as the protected data operation. */
export async function assertApprovedChannel(db: Queryable, actor: Actor): Promise<void> {
    if (actor.kind === 'web') return;
    if (actor.kind !== 'bearer') fail(403, 'AI_CHANNEL_DENIED', '外部渠道身份不可用');
    const tenant = requireTenant(actor), claimed = actor as BoundActor;
    const result = await db.query(
        `SELECT g.id,g.client_id,t.settings,EXISTS(SELECT 1 FROM oauth_clients c WHERE c.client_id=g.client_id) known_client
         FROM grant_bindings g JOIN accounts a ON a.id=g.subject_id
         JOIN memberships m ON m.account_id=g.subject_id AND m.tenant_id=g.tenant_id
         JOIN tenants t ON t.id=g.tenant_id
         WHERE g.id=$1 AND g.subject_id=$2 AND g.tenant_id=$3 AND g.revoked_at IS NULL
           AND g.created_at>now()-interval '8 hours' AND g.created_at<=now()
           AND NOT a.disabled AND m.state='active' AND t.state='active'`,
        [actor.session_id, actor.id, tenant],
    );
    const binding = result.rows[0];
    if (!binding || claimed.client_id !== undefined && claimed.client_id !== binding.client_id ||
        claimed.grant_id !== undefined && claimed.grant_id !== binding.id) {
        fail(403, 'AI_CHANNEL_DENIED', '外部渠道授权已失效或不匹配');
    }
    const config = configuration(binding.settings);
    if (!config.ai_enabled) fail(403, 'AI_EGRESS_DENIED', '企业尚未启用外部AI使用');
    // Existing tenants with no flag retain the explicitly labelled legacy global
    // switch. New tenants are seeded with require_ai_client_approval=true by root.
    if (config.require_ai_client_approval && (!binding.known_client || !config.approved_ai_clients.includes(binding.client_id))) {
        fail(403, 'AI_CLIENT_NOT_APPROVED', '当前客户端尚未获本企业渠道批准');
    }
}

async function administrator(db: Queryable, actor: Actor) {
    if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '渠道治理只允许Web会话');
    const tenant = requireTenant(actor);
    const result = await db.query(
        `SELECT m.roles FROM memberships m JOIN accounts a ON a.id=m.account_id JOIN tenants t ON t.id=m.tenant_id
         JOIN sessions s ON s.account_id=m.account_id AND s.tenant_id=m.tenant_id
         WHERE m.tenant_id=$1 AND m.account_id=$2 AND s.id=$3 AND NOT s.platform
           AND m.state='active' AND t.state='active' AND NOT a.disabled
           AND s.revoked_at IS NULL AND s.expires_at>now()`, [tenant, actor.id, actor.session_id],
    );
    if (!result.rowCount) fail(403, 'ACCESS_REVOKED', '当前企业管理会话不可用');
    actor.roles = result.rows[0].roles; requireRole(actor, ['tenant_admin']);
}
function dto(row: { id: string; settings: Settings; authz_epoch: number }) {
    const config = configuration(row.settings);
    return { tenant_id: row.id, ...config, authz_epoch: row.authz_epoch,
        warning: config.require_ai_client_approval ? null : '兼容模式仅使用企业AI总开关，不代表逐客户端批准。建议开启精确客户端准入。',
    };
}

export async function registerChannels(ctx: Context) {
    const run = async (request: FastifyRequest, fn: (db: Queryable, actor: Actor) => Promise<unknown>) => {
        const actor = await ctx.authenticate(request);
        if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '渠道治理只允许Web会话');
        requireTenant(actor); z.object({}).strict().parse(request.query);
        return json(request, await ctx.tx(actor, async db => { await administrator(db, actor); return fn(db, actor); }));
    };
    ctx.app.get('/api/v1/channels', request => run(request, async (db, actor) => {
        const row = (await db.query('SELECT id,settings,authz_epoch FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0];
        if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '企业渠道配置不可用');
        await ctx.audit(db, actor, 'channels.viewed', actor.tenant_id, { mode: configuration(row.settings).mode });
        return dto(row);
    }));
    ctx.app.patch('/api/v1/channels', request => {
        const input = inputSchema.parse(request.body), normalized = { ...input, approved_ai_clients: [...input.approved_ai_clients].sort() };
        return run(request, async (db, actor) => {
            await db.query('SELECT id FROM tenants WHERE id=$1 FOR UPDATE', [actor.tenant_id]);
            return idempotent(db, actor, 'channels.configure', request.headers['idempotency-key'], normalized, async () => {
                // Global registration is necessary, never sufficient: this update
                // changes this tenant's approval only and grants no OAuth scope.
                const registered = await db.query('SELECT client_id FROM oauth_clients WHERE client_id=ANY($1::text[]) ORDER BY client_id FOR SHARE', [normalized.approved_ai_clients]);
                if (registered.rows.length !== normalized.approved_ai_clients.length) fail(422, 'UNKNOWN_AI_CLIENT', '只能批准已注册的精确客户端编号');
                const before = (await db.query('SELECT id,settings,authz_epoch FROM tenants WHERE id=$1', [actor.tenant_id])).rows[0];
                const settings = { require_ai_client_approval: normalized.require_ai_client_approval, approved_ai_clients: normalized.approved_ai_clients };
                const row = (await db.query(
                    `UPDATE tenants SET settings=settings||$2::jsonb,authz_epoch=authz_epoch+1 WHERE id=$1 AND state='active' RETURNING id,settings,authz_epoch`,
                    [actor.tenant_id, JSON.stringify(settings)],
                )).rows[0];
                if (!row) fail(403, 'ACCESS_REVOKED', '企业当前不可管理');
                await ctx.audit(db, actor, 'channels.configured', actor.tenant_id, { before: configuration(before.settings), after: configuration(row.settings),
                    purpose: normalized.purpose, authz_epoch: row.authz_epoch, scopes_granted: false, source_publication_changed: false });
                return dto(row);
            });
        });
    });
}
