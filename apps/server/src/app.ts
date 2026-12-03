import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import cors from '@fastify/cors';
import staticPlugin from '@fastify/static';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { ZodError } from 'zod';
import { loadConfig } from './config.js';
import { createPool, transaction, audit } from './db.js';
import { authentication, registerAuth } from './auth.js';
import { registerAdmin } from './admin.js';
import { registerAdminExtra } from './admin-extra.js';
import{registerHandoff}from'./handoff.js';
import{registerPermissionRoutes}from'./permission-routes.js';
import{registerChannels}from'./channels.js';
import{registerTagging}from'./tagging.js';
import{registerEvents}from'./events.js';
import{registerOrganizationFinal}from'./organization-final.js';
import{registerTakeover}from'./takeover.js';
import{registerAuditIntegrity}from'./audit-integrity.js';
import { registerJobs, startJobs } from './jobs.js';
import { ApiError } from './types.js';
import type { Context, Config } from './types.js';
import{registerAuditContext}from'./audit-context.js';
import{registerReadBudgets}from'./rate-limits.js';
import{assertRestorationReady}from'./restore-readiness.js';
import{registerAccountLifecycle}from'./account-lifecycle.js';
import{registerEmergencyDenials}from'./emergency-deny.js';
import{registerEnterpriseIdentity}from'./enterprise-identity.js';
import{registerMailDelivery,runMailDeliveryJob,scheduleMailDelivery}from'./mail-delivery.js';
import{registerOperationRecovery}from'./operation-recovery.js';
import{registerOperationReceipts}from'./operation-receipts.js';
import{registerJobHandler,registerPeriodicWork}from'./job-registry.js';
import{registerRulesImpact,registerGovernanceComplete}from'./governance-complete.js';
import{registerEnhancementStatus,scheduleEnhancements}from'./enhancement-runtime.js';
import{runGlobalMailDeliveryOnce}from'./global-mail-admission.js';
import{browserDocumentEntry}from'./web-routing.js';
import{databaseCapacityFailure}from'./database-error.js';
export async function buildApp(overrides: Partial<Config> = {}, options: {
    skipModules?: boolean;
} = {}) {
    const config = await loadConfig(overrides);
    await assertRestorationReady(config);
    const pool = createPool(config.databaseUrl);
    if(config.production){const role=(await pool.query('SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user')).rows[0];const owned=await pool.query("SELECT 1 FROM pg_tables WHERE schemaname='public' AND tableowner=current_user LIMIT 1");if(role?.rolsuper||role?.rolbypassrls||owned.rowCount){await pool.end();throw new Error('Production runtime role must be non-owner NOSUPERUSER NOBYPASSRLS');}}
    const app = Fastify({ bodyLimit: 1048576, logger: { level: process.env.LOG_LEVEL || 'info',serializers:{req:(req:any)=>({method:req.method,url:String(req.url||'').split('?')[0],remoteAddress:req.ip})}, redact: ['req.headers.authorization', 'req.headers.cookie', 'body.password', 'body.secret_access_key', 'body.session_token', 'body.current_password', 'body.new_password'] }, trustProxy: config.trustedProxy.length ? config.trustedProxy : false, genReqId: () => randomUUID() });
    const ctx = {} as Context;
    Object.assign(ctx, { app, pool, config, tx: transaction(pool), audit });
    ctx.authenticate = authentication(ctx);
    registerAuditContext(app);
    registerReadBudgets(ctx);
    await app.register(cookie);
    registerEvents(ctx);
    await app.register(cors, { origin: (origin, cb) => cb(null, !origin || config.allowedOrigins.includes(origin)), credentials: true, allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token', 'Idempotency-Key', 'If-Match', 'MCP-Protocol-Version', 'MCP-Session-Id', 'Accept'], exposedHeaders: ['MCP-Session-Id', 'WWW-Authenticate'] });
    app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: 8388608 }, (_r, body, done) => done(null, body));
    app.addHook('onSend', async (req, reply, payload) => { if (req.url.startsWith('/api/') || req.url.startsWith('/auth/') || req.url.startsWith('/mcp') || req.url.startsWith('/platform-api/'))
        reply.header('Cache-Control', 'no-store'); reply.header('X-Content-Type-Options', 'nosniff'); reply.header('Referrer-Policy', 'same-origin'); reply.header('X-Frame-Options', 'DENY'); return payload; });
    app.setErrorHandler((error, req, reply) => { if (error instanceof ZodError)
        return reply.code(422).send({ request_id: req.id, error: { code: 'VALIDATION_ERROR', message: '输入不符合要求', retryable: false, fields: error.issues.map(x => ({ path: x.path.join('.'), message: x.message })) } }); if (error instanceof ApiError)
        return reply.code(error.status).send({ request_id: req.id, error: { code: error.code, message: error.message, retryable: error.retryable } }); const code = (error as any).code,capacity=databaseCapacityFailure(error);if(capacity){app.log.warn({code,request_id:req.id},'database request budget unavailable');return reply.code(capacity.status).send({request_id:req.id,error:{code:capacity.code,message:capacity.message,retryable:capacity.retryable}});} if (code === '23505')
        return reply.code(409).send({ request_id: req.id, error: { code: 'ALREADY_EXISTS', message: '记录已存在或发生并发冲突', retryable: false } }); if (code === '23503' || code === '22P02')
        return reply.code(422).send({ request_id: req.id, error: { code: 'INVALID_REFERENCE', message: '引用对象或编号不合法', retryable: false } }); if ((error as any).message?.includes('STORAGE_NAMESPACE_CONFLICT'))
        return reply.code(409).send({ request_id: req.id, error: { code: 'STORAGE_NAMESPACE_CONFLICT', message: '桶或前缀已被其他空间占用', retryable: false } }); app.log.error({ code: code || 'INTERNAL_ERROR', request_id: req.id }, 'request failed'); return reply.code((error as any).statusCode && (error as any).statusCode < 500 ? (error as any).statusCode : 500).send({ request_id: req.id, error: { code: 'REQUEST_FAILED', message: '请求暂时无法完成，请凭关联编号重试或联系管理员', retryable: true } }); });
    await registerEnterpriseIdentity(ctx,config.enhancements?.identity);
    await registerAuth(ctx);
    await registerOperationRecovery(ctx);
    await registerOperationReceipts(ctx);
    await registerMailDelivery(ctx,config.enhancements?.mail);
    registerJobHandler(ctx,'mail.delivery',job=>runMailDeliveryJob(ctx,job));
    registerPeriodicWork(ctx,'mail.delivery',()=>scheduleMailDelivery(ctx));
    registerPeriodicWork(ctx,'mail.global-recovery',(signal,limits)=>runGlobalMailDeliveryOnce(ctx,{signal,io:limits.io}));
    await registerAccountLifecycle(ctx);
    await registerAdmin(ctx);
    await registerAdminExtra(ctx);
    await registerHandoff(ctx);
    await registerPermissionRoutes(ctx);
    await registerRulesImpact(ctx);
    await registerEmergencyDenials(ctx);
    await registerChannels(ctx);
    await registerOrganizationFinal(ctx);
    await registerTakeover(ctx);
    registerAuditIntegrity(ctx);
    if (!options.skipModules) {
        const [{ registerStorage }, { registerContent }, { registerIdentity }, { registerMcp }] = await Promise.all([import('./storage/index.js'), import('./content.js'), import('./identity.js'), import('./mcp.js')]);
        await registerStorage(ctx);
        await registerContent(ctx);
        const{registerProcessing}=await import('./processing-services.js');await registerProcessing(ctx,config.enhancements?.processing);
        await registerGovernanceComplete(ctx);
        const[{registerAutomation},{registerAlerts},{registerMcpContribution}]=await Promise.all([import('./automation.js'),import('./alerts.js'),import('./mcp-contribution.js')]);
        const automation=await registerAutomation(ctx),alerts=await registerAlerts(ctx);await registerMcpContribution(ctx);
        registerJobHandler(ctx,'automation.archive',job=>automation.runJob(job));
        registerJobHandler(ctx,'automation.alerts',job=>alerts.runJob(job));
        registerPeriodicWork(ctx,'enhancements.schedule',signal=>scheduleEnhancements(ctx,signal));
        const {registerContentExtra}=await import('./content-extra.js');await registerContentExtra(ctx);
        const{registerDeclassification}=await import('./declassification.js');await registerDeclassification(ctx);
        const{registerMaintenance}=await import('./maintenance.js');await registerMaintenance(ctx);
        await registerTagging(ctx);
        await registerIdentity(ctx);
        await registerMcp(ctx);
    }
    registerEnhancementStatus(ctx);
    app.get('/health', async () => { await pool.query('SELECT 1'); return { status: 'ok', version: '0.1.0' }; });
    const webRoot = path.resolve('apps/web/dist');
    if (await fs.stat(webRoot).then(s => s.isDirectory()).catch(() => false)) {
        await app.register(staticPlugin, { root: webRoot, prefix: '/', wildcard: true });
        app.setNotFoundHandler(async (req, reply) => {const entry=browserDocumentEntry(req.url,req.method);if(!entry)return reply.code(404).send({request_id:req.id,error:{code:'NOT_FOUND',message:'资源或接口不存在',retryable:false}});return reply.type('text/html').sendFile(entry);});
    }
    const stop = config.jobEnabled ? startJobs(ctx) : () => { };
    app.addHook('onClose', async () => { await stop(); await pool.end(); });
    return { app, ctx };
}
