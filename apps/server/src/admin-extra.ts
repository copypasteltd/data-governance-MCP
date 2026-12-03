import { createHash, randomUUID } from 'node:crypto';
import fs, { type FileHandle } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { Readable, Writable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Actor } from '@ekg/contracts';
import { z } from 'zod';
import { freshActor } from './authz.js';
import { idempotent } from './db.js';
import { auditFilterSchema, auditProjectionSql, auditWhere } from './audit-filter.js';
import type { Context, Queryable } from './types.js';
import { ApiError, fail, json, requireRole, requireTenant } from './types.js';

const uuid = z.string().uuid();
const pageSchema = z.object({
    limit: z.coerce.number().int().min(1).max(50).default(20),
    offset: z.coerce.number().int().min(0).max(100000).default(0),
}).strict();
const filterSchema = auditFilterSchema;
// The existing Web client sends {filters}; never silently discard unsupported filters.
const exportInputSchema = z.union([filterSchema, z.object({ filters: filterSchema }).strict()]);
const recordSchema = z.object({
    export_id: uuid, state: z.enum(['unknown', 'ready']), format: z.literal('csv'),
    filters: filterSchema, created_at: z.string().datetime(), cutoff: z.string().datetime(),
    event_count: z.number().int().min(0).max(10000), truncated: z.boolean(),
    size_bytes: z.number().int().min(0).max(16 * 1024 * 1024).optional(),
    sha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
}).strict();
type ExportRecord = z.infer<typeof recordSchema>;
const auditRoles = ['tenant_admin', 'auditor'];
const EXPORT_LIMIT = 10000, EXPORT_PAGE = 50, CHUNK_SIZE = 32 * 1024;

function id(request: FastifyRequest) { return uuid.parse((request.params as { id?: unknown }).id); }
function webOnly(actor: Actor) { if (actor.kind !== 'web') fail(403, 'WEB_ONLY', '此操作只允许Web会话'); }
function page<T>(items: T[], query: { limit: number; offset: number }) {
    return { items, next_offset: items.length === query.limit ? query.offset + query.limit : null };
}
async function auditActor(db: Queryable, actor: Actor) {
    webOnly(actor);
    requireTenant(actor);
    await freshActor(db, actor);
    requireRole(actor, auditRoles);
}
async function currentSession(db: Queryable, actor: Actor, platform: boolean) {
    const result = await db.query(
        `SELECT s.id FROM sessions s JOIN accounts a ON a.id=s.account_id
         WHERE s.id=$1 AND s.account_id=$2 AND s.platform=$3
           AND s.revoked_at IS NULL AND s.expires_at>now() AND NOT a.disabled
           AND (NOT $3::boolean OR a.platform_admin)`,
        [actor.session_id, actor.id, platform],
    );
    if (!result.rowCount) fail(401, 'SESSION_EXPIRED', '会话已失效');
}
function exportDTO(record: ExportRecord) {
    const { cutoff: _cutoff, ...safe } = record;
    const url = '/api/v1/audit-exports/' + record.export_id;
    return { ...safe, id: record.export_id, status_url: url,
        ...(record.state === 'ready' ? { content_url: url + '/content', download_url: url + '/content' } : {}),
    };
}
async function exportRecord(db: Queryable, actor: Actor, exportId: string): Promise<ExportRecord> {
    const result = await db.query(
        `SELECT result FROM idempotency_keys
         WHERE tenant_id=$1 AND operation='audit.export' AND result->>'export_id'=$2
         ORDER BY created_at DESC LIMIT 1`, [actor.tenant_id, exportId],
    );
    const parsed = recordSchema.safeParse(result.rows[0]?.result);
    if (!parsed.success || parsed.data.export_id !== exportId) fail(404, 'RESOURCE_UNAVAILABLE', '导出不可用');
    return parsed.data;
}

/** Only fixed audit identifiers are exported: no detail JSON, user text, paths or secrets.
 * Quote every cell and neutralize formula prefixes even after whitespace/control marks. */
export function auditCsvCell(value: unknown): string {
    let text = value instanceof Date ? value.toISOString() : value == null ? '' : String(value);
    text = text.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, 512);
    if (/^[\s\uFEFF\u200B-\u200F\u202A-\u202E]*[=+\-@]/u.test(text) || /^[\t\r\n]/u.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
}
function csvLine(values: unknown[]) { return values.map(auditCsvCell).join(',') + '\r\n'; }

/** All components are server-owned UUIDs. Reject symlinks/junctions, including
 * pre-existing files. The configured data root itself may be a mounted volume. */
async function exportPath(dataDir: string, tenant: string, exportId: string, create: boolean) {
    uuid.parse(tenant); uuid.parse(exportId);
    const root = await fs.realpath(path.resolve(dataDir));
    let directory = root;
    for (const component of ['exports', tenant]) {
        directory = path.join(directory, component);
        if (create) await fs.mkdir(directory, { mode: 0o700 }).catch(error => { if (error.code !== 'EEXIST') throw error; });
        const stat = await fs.lstat(directory);
        if (!stat.isDirectory() || stat.isSymbolicLink() || await fs.realpath(directory) !== directory) {
            fail(409, 'UNSAFE_STORAGE_PATH', '导出存储路径不安全');
        }
    }
    const file = path.join(directory, exportId + '.csv');
    const relative = path.relative(root, file);
    if (relative.startsWith('..') || path.isAbsolute(relative)) fail(409, 'UNSAFE_STORAGE_PATH', '导出存储路径不安全');
    try {
        const stat = await fs.lstat(file);
        if (stat.isSymbolicLink() || !stat.isFile()) fail(409, 'UNSAFE_STORAGE_PATH', '导出文件不安全');
    } catch (error: any) { if (error.code !== 'ENOENT') throw error; }
    return { directory, file };
}
async function syncDirectory(directory: string) {
    // Windows cannot open directories with fs.open; the file itself is always fsynced.
    if (process.platform === 'win32') return;
    const handle = await fs.open(directory, constants.O_RDONLY);
    try { await handle.sync(); } finally { await handle.close(); }
}
async function writeAll(handle: FileHandle, bytes: Buffer) {
    let offset = 0;
    while (offset < bytes.length) {
        const result = await handle.write(bytes, offset, bytes.length - offset);
        if (!result.bytesWritten) throw new Error('SHORT_WRITE');
        offset += result.bytesWritten;
    }
}

async function generateExport(ctx: Context, actor: Actor, record: ExportRecord): Promise<ExportRecord> {
    const target = await exportPath(ctx.config.dataDir, requireTenant(actor), record.export_id, true);
    if (await fs.lstat(target.file).then(() => true, error => { if (error.code === 'ENOENT') return false; throw error; })) {
        fail(409, 'EXPORT_ALREADY_EXISTS', '导出标识已存在');
    }
    const temporary = path.join(target.directory, record.export_id + '.' + randomUUID() + '.tmp');
    const handle = await fs.open(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | (constants.O_NOFOLLOW || 0), 0o600);
    let closed = false, count = 0, truncated = false, size = 0;
    const digest = createHash('sha256');
    try {
        // The durable audit.export.started transaction has committed before this point.
        await ctx.tx(actor, async db => {
            async function* rows() {
                yield Buffer.from('\uFEFF' + csvLine(['id', 'occurred_at', 'actor_id', 'action', 'resource_id', 'version_id', 'channel', 'outcome', 'request_id', 'operation_id']));
                let afterTime: unknown = null, afterId: unknown = null;
                for (;;) {
                    await auditActor(db, actor);
                    const limit = Math.min(EXPORT_PAGE, EXPORT_LIMIT + 1 - count);
                    const where = auditWhere(record.filters, { tenantParameter: 1, paramOffset: 8 });
                    const result = await db.query(
                        `SELECT id,occurred_at::text AS occurred_at,actor_id,action,resource_id,${auditProjectionSql} FROM audit_events e
                         WHERE e.tenant_id=$1 AND ($2::timestamptz IS NULL OR e.occurred_at >= $2)
                           AND ($3::timestamptz IS NULL OR e.occurred_at <= $3)
                           AND ($4::text IS NULL OR e.action=$4) AND e.occurred_at <= $5::timestamptz
                           AND ($6::timestamptz IS NULL OR (e.occurred_at,e.id)>($6::timestamptz,$7::uuid))
                           AND (${where.sql})
                         ORDER BY e.occurred_at,e.id LIMIT $8`,
                        [actor.tenant_id, record.filters.from ?? null, record.filters.until ?? null,
                            record.filters.action ?? null, record.cutoff, afterTime, afterId, limit, ...where.values],
                    );
                    for (const row of result.rows) {
                        if (count === EXPORT_LIMIT) { truncated = true; return; }
                        yield Buffer.from(csvLine([row.id, row.occurred_at, row.actor_id, row.action, row.resource_id, row.version_id, row.channel, row.outcome, row.request_id, row.operation_id]));
                        count++;
                        afterTime = row.occurred_at; afterId = row.id;
                    }
                    if (result.rows.length < limit) return;
                }
            }
            const writer = new Writable({
                write(chunk: Buffer, _encoding, done) {
                    size += chunk.length;
                    if (size > 16 * 1024 * 1024) { done(new Error('EXPORT_SIZE_LIMIT')); return; }
                    writeAll(handle, chunk).then(() => { digest.update(chunk); done(); }, done);
                },
            });
            await pipeline(Readable.from(rows()), writer);
            await auditActor(db, actor);
        });
        await handle.sync();
        await handle.close(); closed = true;
        await exportPath(ctx.config.dataDir, requireTenant(actor), record.export_id, false);
        await fs.rename(temporary, target.file);
        await syncDirectory(target.directory);
        return { ...record, state: 'ready', event_count: count, truncated, size_bytes: size, sha256: digest.digest('hex') };
    } finally {
        if (!closed) await handle.close().catch(() => {});
        await fs.unlink(temporary).catch(() => {});
        // A published file is deliberately retained if PG's final COMMIT is uncertain.
        // It has no public/static URL and cannot be downloaded until PG confirms ready.
    }
}

async function openVerifiedExport(ctx: Context, actor: Actor, record: ExportRecord) {
    let handle: FileHandle | undefined;
    try {
        const target = await exportPath(ctx.config.dataDir, requireTenant(actor), record.export_id, false);
        handle = await fs.open(target.file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size !== record.size_bytes || !record.sha256) fail(409, 'EXPORT_INTEGRITY_FAILED', '导出文件完整性不符');
        const digest = createHash('sha256'), buffer = Buffer.alloc(CHUNK_SIZE);
        let offset = 0;
        while (offset < stat.size) {
            const { bytesRead } = await handle.read(buffer, 0, buffer.length, offset);
            if (!bytesRead) fail(409, 'EXPORT_INTEGRITY_FAILED', '导出文件完整性不符');
            digest.update(buffer.subarray(0, bytesRead)); offset += bytesRead;
        }
        if (digest.digest('hex') !== record.sha256) fail(409, 'EXPORT_INTEGRITY_FAILED', '导出文件完整性不符');
        return handle;
    } catch (error: any) {
        await handle?.close().catch(() => {});
        if (error.code === 'ENOENT') fail(410, 'EXPORT_FILE_UNAVAILABLE', '导出文件当前不可用');
        throw error;
    }
}

export async function registerAdminExtra(ctx: Context) {
    const { app } = ctx;
    // Synchronous bounded work: no unrecognised admin job is put into the root runner.
    const activeTenants = new Set<string>();
    let activeExports = 0;

    app.get('/api/v1/groups/:id/members', async request => {
        const actor = await ctx.authenticate(request); webOnly(actor); requireTenant(actor);
        const groupId = id(request), query = pageSchema.parse(request.query);
        return ctx.tx(actor, async db => {
            await freshActor(db, actor);
            requireRole(actor, ['tenant_admin', 'operator', 'auditor', 'space_manager']);
            const group = await db.query('SELECT id FROM groups WHERE id=$1 AND tenant_id=$2', [groupId, actor.tenant_id]);
            if (!group.rowCount) fail(404, 'RESOURCE_UNAVAILABLE', '用户组不可用');
            const result = await db.query(
                `SELECT gm.account_id,a.name,a.email,m.roles,m.state FROM group_members gm
                 JOIN memberships m ON m.account_id=gm.account_id AND m.tenant_id=gm.tenant_id
                 JOIN accounts a ON a.id=gm.account_id
                 WHERE gm.tenant_id=$1 AND gm.group_id=$2 ORDER BY a.name,gm.account_id LIMIT $3 OFFSET $4`,
                [actor.tenant_id, groupId, query.limit, query.offset],
            );
            return json(request, page(result.rows, query));
        });
    });

    for (const platform of [false, true]) {
        const prefix = platform ? '/platform-api/v1' : '/api/v1';
        const sessionActor = async (request: FastifyRequest) => {
            const actor = await ctx.authenticate(request, platform); webOnly(actor);
            if (platform) {
                if (!actor.platform_admin) fail(403, 'FORBIDDEN', '没有平台管理权限');
                return { ...actor, tenant_id: null, roles: [], group_ids: [] } as Actor;
            }
            return actor;
        };
        app.get(prefix + '/me/sessions', async request => {
            const actor = await sessionActor(request), query = pageSchema.parse(request.query);
            return ctx.tx(actor, async db => {
                await currentSession(db, actor, platform);
                const result = await db.query(
                    `SELECT s.id,s.tenant_id,s.created_at,s.expires_at FROM sessions s
                     WHERE s.account_id=$1 AND s.platform=$2 AND s.revoked_at IS NULL AND s.expires_at>now()
                       AND ($2::boolean OR s.tenant_id IS NULL OR EXISTS(
                         SELECT 1 FROM ekg_my_memberships($1) m JOIN tenants t ON t.id=m.tenant_id
                         WHERE m.tenant_id=s.tenant_id AND m.state='active' AND t.state='active'))
                     ORDER BY s.created_at DESC,s.id LIMIT $3 OFFSET $4`,
                    [actor.id, platform, query.limit, query.offset],
                );
                return json(request, page(result.rows.map(row => ({
                    id: row.id, tenant_id: row.tenant_id, created_at: row.created_at, expires_at: row.expires_at,
                    kind: 'web', current: row.id === actor.session_id,
                })), query));
            });
        });
        const ownSession = async (db: Queryable, actor: Actor, sessionId: string) => {
            const result = await db.query(
                `SELECT s.id,s.tenant_id,s.created_at,s.expires_at,s.revoked_at FROM sessions s
                 WHERE s.account_id=$1 AND s.platform=$2 AND s.id=$5 LIMIT $3 OFFSET $4`,
                [actor.id, platform, 1, 0, sessionId],
            );
            const row = result.rows.find(row => row.id === sessionId);
            if (!row) fail(404, 'RESOURCE_UNAVAILABLE', '会话不可用');
            return row;
        };
        app.get(prefix + '/me/sessions/:id', async request => {
            const actor = await sessionActor(request), sessionId = id(request);
            z.object({}).strict().parse(request.query);
            return ctx.tx(actor, async db => {
                await currentSession(db, actor, platform);
                const row = await ownSession(db, actor, sessionId);
                return json(request, { id: row.id, tenant_id: row.tenant_id, created_at: row.created_at, expires_at: row.expires_at,
                    kind: 'web', current: row.id === actor.session_id,
                    state: row.revoked_at ? 'revoked' : new Date(row.expires_at).getTime() <= Date.now() ? 'expired' : 'active' });
            });
        });
        const revoke = async (request: FastifyRequest, reply: FastifyReply) => {
            const actor = await sessionActor(request), sessionId = id(request);
            const result = await ctx.tx(actor, async db => {
                await currentSession(db, actor, platform);
                const revoked = await db.query(
                    `UPDATE sessions SET revoked_at=now() WHERE id=$1 AND account_id=$2 AND platform=$3
                     AND revoked_at IS NULL AND expires_at>now() RETURNING id`, [sessionId, actor.id, platform],
                );
                if (!revoked.rowCount) {
                    const existing = await ownSession(db, actor, sessionId);
                    if (!existing.revoked_at) fail(404, 'RESOURCE_UNAVAILABLE', '会话不可用');
                }
                // A pre-tenant selector session has no tenant audit scope. Never fabricate a platform scope.
                if (revoked.rowCount && (actor.tenant_id || platform)) await ctx.audit(db, actor, platform ? 'platform.session_revoked' : 'session.revoked', sessionId);
                return { id: sessionId, state: 'revoked' as const, revoked: true, current: sessionId === actor.session_id };
            });
            if (result.current && typeof reply.clearCookie === 'function') reply.clearCookie(platform ? 'ekg_platform' : 'ekg_session', { path: '/' });
            return json(request, result);
        };
        app.delete(prefix + '/me/sessions/:id', revoke);
        app.post(prefix + '/me/sessions/:id/revoke', revoke);
    }

    app.patch('/platform-api/v1/demo-requests/:id', async request => {
        const authenticated = await ctx.authenticate(request, true); webOnly(authenticated);
        if (!authenticated.platform_admin) fail(403, 'FORBIDDEN', '没有平台管理权限');
        const actor: Actor = { ...authenticated, tenant_id: null, roles: [], group_ids: [] };
        const demoId = id(request), input = z.object({ state: z.enum(['received', 'contacted', 'closed']) }).strict().parse(request.body);
        return ctx.tx(actor, async db => {
            await currentSession(db, actor, true);
            const result = await db.query('UPDATE demo_requests SET state=$2 WHERE id=$1 RETURNING id,state,created_at', [demoId, input.state]);
            if (!result.rowCount) fail(404, 'RESOURCE_UNAVAILABLE', '申请不可用');
            await ctx.audit(db, actor, 'platform.demo_request_changed', demoId, { state: input.state });
            return json(request, result.rows[0]);
        });
    });

    app.post('/api/v1/audit-exports', async (request, reply) => {
        const actor = await ctx.authenticate(request); webOnly(actor);
        z.object({}).strict().parse(request.query);
        const tenant = requireTenant(actor), input = exportInputSchema.parse(request.body ?? {});
        const filters = 'filters' in input ? input.filters : input;
        const key = request.headers['idempotency-key'];
        let ownWork = false, reserved: ExportRecord | undefined;
        try {
            reserved = await ctx.tx(actor, async db => {
                await auditActor(db, actor);
                return idempotent(db, actor, 'audit.export', key, filters, async () => {
                    if (activeTenants.has(tenant) || activeExports >= 2) fail(429, 'EXPORT_BUSY', '导出繁忙，请稍后重试', true);
                    ownWork = true; activeTenants.add(tenant); activeExports++;
                    const now = new Date().toISOString();
                    const record: ExportRecord = { export_id: randomUUID(), state: 'unknown', format: 'csv', filters,
                        created_at: now, cutoff: now, event_count: 0, truncated: false };
                    await ctx.audit(db, actor, 'audit.export.started', record.export_id, { export_id: record.export_id, filters, outcome: 'unknown', max_events: EXPORT_LIMIT });
                    return record;
                });
            });
            reserved = recordSchema.parse(reserved);
            if (!ownWork) {
                if (reserved.state === 'unknown') reply.code(202);
                return json(request, exportDTO(reserved));
            }
            const completed = await generateExport(ctx, actor, reserved);
            await ctx.tx(actor, async db => {
                await auditActor(db, actor);
                const result = await db.query(
                    `UPDATE idempotency_keys SET result=$5 WHERE tenant_id=$1 AND actor_id=$2
                     AND operation=$3 AND key=$4 AND result->>'export_id'=$6 RETURNING key`,
                    [tenant, actor.id, 'audit.export', key, JSON.stringify(completed), completed.export_id],
                );
                if (!result.rowCount) fail(409, 'EXPORT_STATE_CHANGED', '导出状态已改变');
                await ctx.audit(db, actor, 'audit.export.ready', completed.export_id, { export_id: completed.export_id,
                    event_count: completed.event_count, truncated: completed.truncated, sha256: completed.sha256, size_bytes: completed.size_bytes });
            });
            return json(request, exportDTO(completed));
        } catch (error) {
            if (ownWork && reserved) {
                // Keep the durable unknown result. A missing/unconfirmed completion is never a success.
                await ctx.tx(actor, async db => {
                    await ctx.audit(db, actor, 'audit.export.unknown', reserved!.export_id, { export_id: reserved!.export_id, outcome: 'unknown' });
                }).catch(() => {});
                if (!(error instanceof ApiError)) fail(503, 'EXPORT_UNCONFIRMED', '导出未确认完成，请查询状态或联系管理员');
            }
            throw error;
        } finally {
            if (ownWork) { activeTenants.delete(tenant); activeExports--; }
        }
    });

    app.get('/api/v1/audit-exports/:id', async request => {
        const actor = await ctx.authenticate(request); webOnly(actor); requireTenant(actor);
        z.object({}).strict().parse(request.query);
        const exportId = id(request);
        return ctx.tx(actor, async db => {
            await auditActor(db, actor);
            const record = await exportRecord(db, actor, exportId);
            await ctx.audit(db, actor, 'audit.export.viewed', exportId, { state: record.state });
            return json(request, exportDTO(record));
        });
    });

    app.get('/api/v1/audit-exports/:id/content', async (request, reply) => {
        const actor = await ctx.authenticate(request); webOnly(actor); requireTenant(actor);
        z.object({}).strict().parse(request.query);
        const exportId = id(request);
        const record = await ctx.tx(actor, async db => {
            await auditActor(db, actor); return exportRecord(db, actor, exportId);
        });
        if (record.state !== 'ready') fail(409, 'EXPORT_NOT_READY', '导出尚未确认完成');
        const handle = await openVerifiedExport(ctx, actor, record);
        const attempt = randomUUID();
        try {
            await ctx.tx(actor, async db => {
                await auditActor(db, actor);
                const current = await exportRecord(db, actor, exportId);
                if (current.state !== 'ready' || current.sha256 !== record.sha256) fail(409, 'EXPORT_STATE_CHANGED', '导出状态已改变');
                await ctx.audit(db, actor, 'audit.export.content_started', exportId, { attempt_id: attempt, size_bytes: record.size_bytes, outcome: 'unknown' });
            });
        } catch (error) { await handle.close(); throw error; }
        async function* content() {
            let offset = 0, complete = false;
            const buffer = Buffer.alloc(CHUNK_SIZE);
            try {
                while (offset < record.size_bytes!) {
                    const { bytesRead } = await handle.read(buffer, 0, Math.min(buffer.length, record.size_bytes! - offset), offset);
                    if (!bytesRead) fail(409, 'EXPORT_INTEGRITY_FAILED', '导出文件完整性不符');
                    // Recheck current membership, role and session before every emitted chunk.
                    await ctx.tx(actor, db => auditActor(db, actor));
                    offset += bytesRead;
                    yield Buffer.from(buffer.subarray(0, bytesRead));
                }
                complete = true;
            } finally {
                await handle.close();
                await ctx.tx(actor, async db => {
                    await ctx.audit(db, actor, 'audit.export.content_finished', exportId, { attempt_id: attempt,
                        bytes_yielded: offset, outcome: complete ? 'server_stream_complete' : 'unknown', client_received: 'unknown' });
                });
            }
        }
        reply.type('text/csv; charset=utf-8').header('Content-Disposition', 'attachment; filename="audit-' + exportId + '.csv"');
        reply.header('Cache-Control', 'no-store').header('X-Content-Type-Options', 'nosniff');
        return reply.send(Readable.from(content()));
    });
}
