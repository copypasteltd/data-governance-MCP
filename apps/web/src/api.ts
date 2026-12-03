import type { ApiEnvelope } from "@ekg/contracts";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public requestId = "",
    public retryable = false,
  ) {
    super(message);
    this.name = "ApiError";
  }
}
export class ContextChangedError extends Error {
  constructor() {
    super("企业或会话已变更，请在当前工作区重试。");
    this.name = "AbortError";
  }
}
export type RequestOptions = {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
  headers?: Record<string, string>;
  public?: boolean;
  idempotencyKey?: string;
  revision?: number | string;
};
export type SecurityEvent =
  | { type: "reauth-required"; requestId: string }
  | { type: "reset" }
  | { type: "reauthenticated" };

export class ApiClient {
  private csrf = "";
  private securityListeners = new Set<(event: SecurityEvent) => void>();
  subscribeSecurity(listener: (event: SecurityEvent) => void) {
    this.securityListeners.add(listener);
    return () => { this.securityListeners.delete(listener); };
  }
  notifySecurity(event: SecurityEvent) {
    for (const listener of this.securityListeners) listener(event);
  }
  private challenge(error: ApiError) {
    if (error.status === 428 && error.code === "REAUTH_REQUIRED")
      this.notifySecurity({ type: "reauth-required", requestId: error.requestId });
    return error;
  }
  private generation = 0;
  private controllers = new Set<AbortController>();
  setCsrf(value: string) {
    this.csrf = value;
  }
  getCsrf() {
    return this.csrf;
  }
  reset() {
    this.generation++;
    this.csrf = "";
    for (const controller of this.controllers) controller.abort();
    this.controllers.clear();
    this.notifySecurity({ type: "reset" });
  }
  async blob(path: string, signal?: AbortSignal): Promise<Blob> {
    if (!path.startsWith("/") || path.startsWith("//") || /[\\\u0000-\u0020]/.test(path))
      throw new Error("只允许同源受控下载");
    const controller = new AbortController(),
      generation = this.generation;
    const abort = () => controller.abort();
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
    this.controllers.add(controller);
    try {
      const response = await fetch(path, {
        credentials: "same-origin",
        cache: "no-store",
        signal: controller.signal,
      });
      if (!response.ok) {
        const failure = await response.json().catch(() => null);
        if (generation !== this.generation || controller.signal.aborted) throw new ContextChangedError();
        throw this.challenge(new ApiError(
          response.status,
          failure?.error?.code ?? "DOWNLOAD_FAILED",
          failure?.error?.message ?? "原件传输失败，请检查当前授权。",
          failure?.request_id ?? "",
        ));
      }
      const result = await response.blob();
      if (generation !== this.generation || controller.signal.aborted) throw new ContextChangedError();
      return result;
    } finally {
      this.controllers.delete(controller);
      signal?.removeEventListener("abort", abort);
    }
  }
  async request<T>(
    path: string,
    options: RequestOptions = {},
  ): Promise<ApiEnvelope<T>> {
    if (!path.startsWith("/") || path.startsWith("//") || /[\\\u0000-\u0020]/.test(path))
      throw new Error("只允许同源应用接口");
    const controller = new AbortController();
    const generation = this.generation;
    this.controllers.add(controller);
    const abort = () => controller.abort();
    if (options.signal?.aborted) abort();
    else options.signal?.addEventListener("abort", abort, { once: true });
    const method = options.method ?? "GET";
    const headers = new Headers(options.headers);
    headers.set("Accept", "application/json");
    if (!["GET", "HEAD", "OPTIONS"].includes(method) && !options.public) {
      if (!this.csrf) {
        this.controllers.delete(controller);
        options.signal?.removeEventListener("abort", abort);
        throw new ApiError(
          403,
          "CSRF_REQUIRED",
          "会话校验信息缺失，请刷新或重新登录。",
        );
      }
      headers.set("X-CSRF-Token", this.csrf);
    }
    if (options.idempotencyKey)
      headers.set("Idempotency-Key", options.idempotencyKey);
    if (options.revision !== undefined)
      headers.set("If-Match", String(options.revision));
    let body: BodyInit | undefined;
    if (options.body instanceof Blob || options.body instanceof ArrayBuffer)
      body = options.body;
    else if (options.body !== undefined) {
      headers.set("Content-Type", "application/json");
      body = JSON.stringify(options.body);
    }
    try {
      const response = await fetch(path, {
        method,
        headers,
        body,
        signal: controller.signal,
        credentials: "same-origin",
        cache: "no-store",
      });
      if (generation !== this.generation || controller.signal.aborted) throw new ContextChangedError();
      // Identity revocation explicitly returns 204: only this status confirms without JSON.
      if (response.status === 204)
        return { request_id: response.headers.get("x-request-id") ?? "", data: undefined as T };
      const result = (await response.json().catch(() => null)) as
        | (ApiEnvelope<T> & {
            error?: { code?: string; message?: string; retryable?: boolean };
          })
        | null;
      if (generation !== this.generation || controller.signal.aborted) throw new ContextChangedError();
      if (!response.ok || result?.error)
        throw this.challenge(new ApiError(
          response.status,
          result?.error?.code ?? "HTTP_ERROR",
          result?.error?.message ?? "请求未完成，请核对服务状态后重试。",
          result?.request_id ?? "",
          result?.error?.retryable ?? false,
        ));
      if (!result || !("data" in result))
        throw new ApiError(
          response.status,
          "INVALID_RESPONSE",
          "服务返回格式不符合约定，未确认操作成功。",
        );
      return result;
    } finally {
      this.controllers.delete(controller);
      options.signal?.removeEventListener("abort", abort);
    }
  }
}
export const api = new ApiClient();
export const API = "/api/v1";
export const idempotencyKey = () => crypto.randomUUID().replaceAll("-", "_");

/** Finite list only: secrets/auth/provider configuration never become recovery requests. */
export function recoverableMutation(path:string,body:unknown,method='POST'):{operation:string;scope:Record<string,unknown>}|null{
 const b=(body&&typeof body==='object'&&!Array.isArray(body)?body:{})as Record<string,unknown>;const uuid=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9-]{36}$/i.test(v);const scope:Record<string,unknown>={};
 // Only the exact non-secret membership PATCH is enrolled; its scope never copies role/state bodies.
 if(path.startsWith('/api/v1/members/')){
  const target=path.slice('/api/v1/members/'.length),memberUuid=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
  const memberRoles=['tenant_admin','operator','space_manager','maintainer','employee','publisher','auditor'];
  if(method!=='PATCH'||!memberUuid.test(target)||!body||typeof body!=='object'||Array.isArray(body)||!Object.keys(b).every(k=>['roles','state'].includes(k)))return null;
  if(b.roles!==undefined&&(!Array.isArray(b.roles)||b.roles.length<1||!b.roles.every(role=>typeof role==='string'&&memberRoles.includes(role))))return null;
  if(b.state!==undefined&&(typeof b.state!=='string'||!['active','disabled'].includes(b.state)))return null;
  return{operation:'admin.member.patch:'+target,scope:{}};
 }
 for(const key of ['space_id','target_space_id','source_space_id','connection_id','dimension_id','file_id','version_id','plan_id','governance_plan_id','resource_id','target_id'])if(uuid(b[key]))scope[key]=b[key];
 if(['tag','dimension','group','space'].includes(String(b.target_type)))scope.target_type=b.target_type;
 for(const key of ['source_version_ids','resource_ids','tag_ids','version_ids','object_ids','allow_groups','deny_groups'])if(Array.isArray(b[key]))scope[key]=(b[key]as unknown[]).filter(uuid).slice(0,256);
 if(Array.isArray(b.items))scope.items=b.items.slice(0,256).map(x=>{const value=x as Record<string,unknown>;return uuid(value?.base_version_id)?{base_version_id:value.base_version_id}:{};});
 if(Array.isArray(b.references))scope.references=b.references.slice(0,256).flatMap(x=>{const value=x as Record<string,unknown>;return uuid(value?.version_id)?[{version_id:value.version_id}]:[];});
 if(path==='/api/v1/automation/schedules'&&b.schedule&&typeof b.schedule==='object'){const schedule=b.schedule as Record<string,unknown>;if(uuid(schedule.target_space_id))scope.target_space_id=schedule.target_space_id;if(Array.isArray(schedule.references))scope.references=schedule.references.flatMap(x=>uuid((x as Record<string,unknown>).version_id)?[{version_id:(x as Record<string,unknown>).version_id}]:[]);}
 const adminFixed:Record<string,string>={'/api/v1/spaces':'admin.space.create','/api/v1/groups':'admin.group.create','/api/v1/tag-dimensions':'admin.dimension.create','/api/v1/tags':'admin.tag.create','/api/v1/storage-scans':'storage.scan','/api/v1/storage-imports':'storage.import','/api/v1/storage-transfers':'storage.transfer','/api/v1/storage-reconciliations':'storage.reconcile'};
 if(method==='POST'&&adminFixed[path])return{operation:adminFixed[path]!,scope};
 if(method==='PATCH'&&path==='/api/v1/settings/tenant')return{operation:'admin.tenant.settings',scope};
 const fixed:Record<string,string>={'/api/v1/ingest-plans':'content.plan','/api/v1/uploads':'content.upload.start','/api/v1/access-requests':'content.access.request','/api/v1/downloads':'content.download.create','/api/v1/downloads/batches':'content.extra.batch.create','/api/v1/knowledge-entries':'content.knowledge.create','/api/v1/collections':'content.collection.create','/api/v1/directories':'content.extra.directory.create','/api/v1/automation/schedules':'automation.schedule.create','/api/v1/automation/alerts/rules':'alerts.rule.create','/api/v1/rules/impact-plans':'rules.impact.plan'};
 if(method==='POST'&&fixed[path])return{operation:fixed[path]!,scope};
 const p=path.split('/');if(p.length<5||p[1]!=='api'||p[2]!=='v1'||!uuid(p[4]))return null;const kind=p[3],id=p[4],action=p[5];let operation:string|undefined;
 if(method==='PATCH'&&kind==='spaces'&&!action&&p.length===5)operation=(Object.keys(b).every(k=>['name','description'].includes(k))?'admin.space.metadata:':'admin.space.governance:')+id;
 if(method==='PATCH'&&kind==='tags'&&!action&&p.length===5)operation='admin.tag.patch:'+id;
 if(kind==='groups'&&action==='members'){if(method==='POST'&&p.length===6&&uuid(b.account_id)){operation='admin.group.member.add:'+id;scope.account_id=b.account_id;}if(method==='DELETE'&&p.length===7&&uuid(p[6])){operation='admin.group.member.remove:'+id;scope.account_id=p[6];}}
 if(method==='POST'&&kind==='notifications'&&action==='read')operation='admin.notification.read:'+id;
 if(method==='PUT'&&kind==='spaces'&&action==='storage-binding')operation='storage.binding:'+id;
 if(method==='POST'&&kind==='storage-connections'&&['pause','resume','disconnect'].includes(action??''))operation='storage.connection.'+action+':'+id;
 if(method==='POST'&&kind==='storage-scans'&&['pause','resume','cancel'].includes(action??''))operation='storage.scan.'+action+':'+id;
 if(method==='POST'&&kind==='storage-transfers'&&action==='commit')operation='storage.transfer.commit:'+id;
 if(kind==='ingest-plans'&&action==='commit')operation='content.plan.commit:'+id;
 if(kind==='uploads'&&action==='complete')operation='content.upload.complete:'+id;
 if(kind==='reviews'&&action==='decisions')operation='content.review:'+id;
 if(kind==='access-requests'&&action==='decisions')operation='content.access.decision:'+id;
 if(kind==='access-grants'&&action==='revoke')operation='content.access.revoke:'+id;
 if(kind==='files'){if(method==='PATCH'&&!action)operation='file.permissions:'+id;else if(action==='tagging-plans')operation='tagging.plan:'+id;else if(action==='organization-plans')operation='content.extra.organization.plan:'+id;else if(action==='rollback-plans')operation='rollback.plan:'+id;else if(['trash','restore','purge'].includes(action??''))operation='content.file.'+action+':'+id;}
 if(kind==='directories'&&action==='policy'&&method==='PUT')operation='directory.policy:'+id;
 if(kind==='directories'&&method==='PATCH'&&!action)operation='content.extra.directory.update:'+id;
 if(kind==='tagging-plans'&&action==='commit')operation='tagging.commit:'+id;
 if(kind==='organization-plans'&&['commit','finalize'].includes(action??''))operation='content.extra.organization.'+action+':'+id;
 if(kind==='rule-impact-plans'&&action==='apply')operation='rules.apply:'+id;
 if(kind==='knowledge-entries'&&['submissions','decisions','withdraw'].includes(action??''))operation='content.knowledge.'+({submissions:'submit',decisions:'review',withdraw:'withdraw'}as Record<string,string>)[action!]+':'+id;
 if(kind==='knowledge-entries'&&method==='PUT'&&!action)operation='content.knowledge.revise:'+id;
 return operation?{operation,scope}:null;
}
function recoveryCanonical(v:unknown):string{if(v===null||typeof v!=='object')return JSON.stringify(v);if(Array.isArray(v))return '['+v.map(recoveryCanonical).join(',')+']';return '{'+Object.keys(v).sort().filter(k=>(v as Record<string,unknown>)[k]!==undefined).map(k=>JSON.stringify(k)+':'+recoveryCanonical((v as Record<string,unknown>)[k])).join(',')+'}';}
async function prepareMutation(path:string,body:unknown,options:RequestOptions,key:string){const mapped=recoverableMutation(path,body,options.method??'POST');if(!mapped||options.public)return;const bytes=new TextEncoder().encode(recoveryCanonical(body)),digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),v=>v.toString(16).padStart(2,'0')).join('');await api.request('/api/v1/operations/prepare',{method:'POST',body:{operation:mapped.operation,request_key:key,payload_digest:digest,scope:mapped.scope},signal:options.signal});}
export const mutate = async <T = unknown>(
  path: string,
  body: unknown = {},
  options: Omit<RequestOptions, "body"> = {},
) => { const key=options.idempotencyKey??idempotencyKey(); await prepareMutation(path,body,options,key); return api.request<T>(path, {
    method: "POST",
    ...options,
    idempotencyKey: key,
    body,
  }); };
export const isAbort = (error: unknown) =>
  error instanceof Error && error.name === "AbortError";
export const errorText = (error: unknown) =>
  error instanceof Error ? error.message : "请求失败，请重试。";
export const queryString = (
  values: Record<string, string | number | undefined>,
) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(values))
    if (v !== undefined && v !== "") q.set(k, String(v));
  return q.toString();
};
