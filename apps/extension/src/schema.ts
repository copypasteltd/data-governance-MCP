import { z } from 'zod';
export const LIMITS={message:512*1024,textChunk:32*1024,textBody:2*1024*1024,part:262144,file:100*1024*1024,batch:100*1024*1024,files:10,concurrency:2} as const;
export const bytes=(value:string)=>new TextEncoder().encode(value).byteLength;
const uuid=z.string().uuid();const nonce=z.string().regex(/^[A-Za-z0-9_-]{32,100}$/);const generation=z.number().int().nonnegative();
const base={v:z.literal(1),nonce,generation};
const metadataFields = {
 client_item_id: uuid, file_name: z.string().min(1).max(255), size_bytes: z.number().int().min(1).max(LIMITS.file),
 sha256: z.string().regex(/^[a-f0-9]{64}$/), intent: z.enum(['create','update']), file_id: uuid.optional(),
 base_version_id: uuid.optional(), tag_ids: z.array(uuid).max(40), source_url: z.string().max(4096).optional(), owner_id: uuid.optional(),
};
const validIntent = (item: {intent: string; file_id?: string; base_version_id?: string}) => item.intent === 'update' ? !!(item.file_id && item.base_version_id) : !item.file_id && !item.base_version_id;
const metadata = z.object(metadataFields).strict().refine(validIntent, 'Update needs exact file and base version; create cannot target a file');
export const itemDto = z.object({id: uuid, ...metadataFields}).strip().refine(validIntent, 'Invalid plan intent');
export const planDto = z.object({id: uuid, space_id: uuid, revision: z.number().int().positive(), snapshot_revision: z.number().int().positive(), payload_digest: z.string().regex(/^[a-f0-9]{64}$/), expires_at: z.string().optional(), items: z.array(itemDto).min(1).max(LIMITS.files)}).strip().refine(plan => plan.revision === plan.snapshot_revision && new Set(plan.items.map(item => item.id)).size === plan.items.length && new Set(plan.items.map(item => item.client_item_id)).size === plan.items.length, 'Invalid immutable plan snapshot');
export const confirmationSchema = z.object({plan_id: uuid, space_id: uuid, snapshot_revision: z.number().int().positive(), payload_digest: z.string().regex(/^[a-f0-9]{64}$/), items: z.array(itemDto).min(1).max(LIMITS.files)}).strict();
export function confirmationForPlan(raw: unknown): z.infer<typeof confirmationSchema> {
 const plan = planDto.parse(raw);
 return {plan_id: plan.id, space_id: plan.space_id, snapshot_revision: plan.revision, payload_digest: plan.payload_digest, items: plan.items};
}
function canonical(value: unknown): string {
 if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
 if (value && typeof value === 'object') return '{' + Object.entries(value).filter(([,entry]) => entry !== undefined).sort(([a],[b]) => a.localeCompare(b)).map(([key,entry]) => JSON.stringify(key) + ':' + canonical(entry)).join(',') + '}';
 return JSON.stringify(value);
}
export const sameConfirmation = (left: unknown, right: unknown) => canonical(left) === canonical(right);
export const recoveryDto = z.object({
 profile_id: z.string().max(40), actor_id: uuid, tenant_id: uuid, plan_id: uuid, space_id: uuid, plan_digest: z.string().regex(/^[a-f0-9]{64}$/), item_id: uuid,
 snapshot_revision: z.number().int().positive(), upload_id: uuid, client_item_id: uuid, file_name: z.string().min(1).max(255), size_bytes: z.number().int().positive().max(LIMITS.file), sha256: z.string().regex(/^[a-f0-9]{64}$/),
 part_size: z.literal(LIMITS.part), lease_expires_at: z.string().datetime(), create_key: z.string().regex(/^[A-Za-z0-9_-]{16,80}$/), complete_key: z.string().regex(/^[A-Za-z0-9_-]{16,80}$/), commit_key: z.string().regex(/^[A-Za-z0-9_-]{16,80}$/),
}).strip();
export const uiMessageSchema=z.discriminatedUnion('type',[
 z.object({...base,type:z.literal('STATUS')}).strict(),
 z.object({...base,type:z.literal('PROFILE_SELECT'),profile_id:z.string().regex(/^[a-z0-9_-]{1,40}$/)}).strict(),
 z.object({...base,type:z.literal('LOGIN')}).strict(),z.object({...base,type:z.literal('LOGOUT')}).strict(),
 z.object({...base,type:z.literal('SEARCH'),query:z.string().trim().min(1).max(1024)}).strict(),
 z.object({...base,type:z.literal('CAPTURE'),mode:z.enum(['selection','page'])}).strict(),
 z.object({...base,type:z.literal('CAPTURE_READ'),capture_id:uuid,offset:z.number().int().min(0).max(LIMITS.textBody)}).strict(),
 z.object({...base,type:z.literal('CAPTURE_CLEAR')}).strict(),
 z.object({...base,type:z.literal('PLAN'),space_id:uuid,items:z.array(metadata).min(1).max(LIMITS.files)}).strict(),
 z.object({...base,type:z.literal('CONFIRM_PLAN'),plan_id:uuid,snapshot_revision:z.number().int().positive(),summary:confirmationSchema}).strict(),
 z.object({...base,type:z.literal('INVALIDATE_PLAN'),plan_id:uuid}).strict(),
 z.object({...base,type:z.literal('UPLOAD_CREATE'),plan_id:uuid,item_id:uuid}).strict(),
 z.object({...base,type:z.literal('UPLOAD_READ'),upload_id:uuid}).strict(),
 z.object({...base,type:z.literal('PLAN_READ'),plan_id:uuid}).strict(),
 z.object({...base,type:z.literal('UPLOAD_CHUNK'),upload_id:uuid,part_number:z.number().int().min(1).max(400),chunk_index:z.number().int().min(0).max(7),data:z.string().max(43692).regex(/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/)}).strict(),
 z.object({...base,type:z.literal('UPLOAD_PART'),upload_id:uuid,part_number:z.number().int().min(1).max(400),sha256:z.string().regex(/^[a-f0-9]{64}$/)}).strict(),
 z.object({...base,type:z.literal('UPLOAD_COMPLETE'),upload_id:uuid}).strict(),
 z.object({...base,type:z.literal('COMMIT'),plan_id:uuid,snapshot_revision:z.number().int().positive()}).strict(),
 z.object({...base,type:z.literal('TASKS')}).strict(),
 z.object({...base,type:z.literal('SUBMISSION_STATUS'),submission_id:uuid}).strict(),
 z.object({...base,type:z.literal('OPEN_WEB'),destination:z.enum(['workspace','tasks','connections'])}).strict(),
 z.object({...base,type:z.literal('OPEN_CITATION'),uri:z.string().min(1).max(4096)}).strict(),
 z.object({...base,type:z.literal('RESOLVE_CITATION'),uri:z.string().min(1).max(4096)}).strict()
]);
export const helloSchema=z.object({v:z.literal(1),type:z.literal('UI_HELLO')}).strict();
const captureBase={v:z.literal(1),injection_id:uuid,generation};
export const contentMessageSchema=z.discriminatedUnion('type',[
 z.object({...captureBase,type:z.literal('CAPTURE_READY')}).strict(),
 z.object({...captureBase,type:z.literal('CAPTURE_CHUNK'),nonce,sequence:z.number().int().min(0).max(100),text:z.string().refine(x=>bytes(x)<=LIMITS.textChunk)}).strict(),
 z.object({...captureBase,type:z.literal('CAPTURE_END'),nonce,sequence:z.number().int().min(0).max(100),title:z.string().max(300),source_url:z.string().max(4096),partial:z.boolean()}).strict()
]);
export function checkSize(value:unknown):void {let serialized:string;try{serialized=JSON.stringify(value);}catch{throw new Error('INVALID_MESSAGE');}if(!serialized||bytes(serialized)>LIMITS.message)throw new Error('MESSAGE_TOO_LARGE');}
export function isUiSender(sender:{id?:string;url?:string;documentId?:string},id:string,root:string):boolean{return sender.id===id&&!!sender.documentId&&[root+'sidepanel.html',root+'options.html'].includes(sender.url??'');}
export const UI_PORT_NAME='EKG_UI_V1';
export function isUiPortSender(sender:{id?:string;url?:string;documentId?:string;frameId?:number;tab?:unknown},id:string,root:string):boolean{
 if(isUiSender(sender,id,root))return true;
 // Chromium native side panels omit documentId/frameId/tab. Only the exact owned UI page
 // may use this shape on a browser-created Port; sendMessage keeps its document guard.
 return sender.id===id&&sender.url===root+'sidepanel.html'&&sender.documentId===undefined&&sender.frameId===undefined&&sender.tab===undefined;
}
export function safeSourceUrl(raw:string,platformOrigins:readonly string[]):string {
 const url=new URL(raw);if(!['https:','http:'].includes(url.protocol)||url.username||url.password||platformOrigins.includes(url.origin))throw new Error('CAPTURE_FORBIDDEN');
 if(['localhost','127.0.0.1','[::1]'].includes(url.hostname))throw new Error('CAPTURE_FORBIDDEN');
 url.hash='';return url.href;
}
export function controlledUri(raw:string,publicBase:string):string {const url=new URL(raw,publicBase),path=/^\/app\/(files|knowledge)\/([a-f0-9-]+)$/.exec(url.pathname);if(url.origin!==publicBase||url.username||url.password||!path||!z.string().uuid().safeParse(path[2]).success||url.searchParams.getAll('version').length!==1||!z.string().uuid().safeParse(url.searchParams.get('version')).success||[...url.searchParams.keys()].some(k=>k!=='version')||!/^$|^#chunk-[0-9]+$/.test(url.hash))throw new Error('INVALID_REFERENCE');return url.href;}
