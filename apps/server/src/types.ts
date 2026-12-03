import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { Pool, PoolClient } from 'pg';
import type { Actor } from '@ekg/contracts';
import type{EnterpriseIdentityService}from'./enterprise-identity.js';
import type{EnhancementConfiguration}from'./enhancement-config.js';
import type{StorageEndpointProfile}from'./storage/endpoint-policy.js';
import type{ProcessingService}from'./processing-services.js';
export type Config = {
    port: number;
    host: string;
    publicUrl: string;
    databaseUrl: string;
    dataDir: string;
    sessionKey: string;
    storageKey: Buffer;
    production: boolean;
    trustedProxy: string[];
    allowedOrigins: string[];
    jobEnabled: boolean;
    enhancements?:EnhancementConfiguration;
    storageEndpointProfiles?:StorageEndpointProfile[];
};
export type Queryable = Pick<PoolClient, 'query'>;
export interface Context {
    app: FastifyInstance;
    pool: Pool;
    config: Config;
    authenticate: (request: FastifyRequest, platform?: boolean) => Promise<Actor>;
    tx: <T>(actor: Actor, fn: (db: PoolClient) => Promise<T>) => Promise<T>;
    audit: (db: Queryable, actor: Actor, action: string, resource?: string | null, detail?: Record<string, unknown>) => Promise<string>;
    storage?: any;
    content?: any;
    contentExtra?: {requestAccessFromInvitation:(actor:Actor,input:unknown,key:string)=>Promise<any>};
    identity?: any;
    enterpriseIdentity?:EnterpriseIdentityService;
    processing?:ProcessingService;
    automation?:{enqueueDue:(tenant:string,now?:Date)=>Promise<{queued:number}>;runJob:(job:any)=>Promise<unknown>};
    alerts?:{evaluate:(tenant:string,now?:Date)=>Promise<unknown>;runJob:(job:any)=>Promise<unknown>};
    contribution?:{call:(actor:Actor,name:any,input:unknown)=>Promise<unknown>};
}
declare module 'fastify' {
    interface FastifyRequest {
        actor?: Actor;
    }
}
export class ApiError extends Error {
    constructor(public status: number, public code: string, message: string, public retryable = false) { super(message); }
}
export function fail(status: number, code: string, message: string, retryable = false): never { throw new ApiError(status, code, message, retryable); }
export function requireTenant(actor: Actor): string { if (!actor.tenant_id)
    fail(403, 'TENANT_REQUIRED', '请选择企业'); return actor.tenant_id; }
export function requireRole(actor: Actor, roles: readonly string[]) { if (!actor.roles.some(r => roles.includes(r)))
    fail(403, 'FORBIDDEN', '当前身份没有此操作权限'); }
export function json<T>(request: FastifyRequest, data: T) { return { request_id: request.id, data }; }
