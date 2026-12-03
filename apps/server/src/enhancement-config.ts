import fs from'node:fs/promises';
import path from'node:path';
import{z}from'zod';
import{validateIdpPrivateAddresses}from'./enterprise-identity.js';
import{parseStorageEndpointProfiles,type StorageEndpointProfile}from'./storage/endpoint-policy.js';
const id=z.string().regex(/^[a-z][a-z0-9_-]{1,79}$/);
const endpoint=z.string().max(2048).refine(value=>{try{const url=new URL(value);return url.protocol==='https:'&&!url.username&&!url.password&&!url.search&&!url.hash&&!/[\u0000-\u001f\u007f]/.test(value);}catch{return false;}},'必须为实例批准的精确HTTPS地址');
const provider=z.object({issuer:endpoint,authorizationEndpoint:endpoint,tokenEndpoint:endpoint,jwksUri:endpoint,allow_private_addresses:z.array(z.string().min(2).max(80)).max(32).optional()}).strict().superRefine((value,ctx)=>{try{validateIdpPrivateAddresses(value.allow_private_addresses??[]);}catch{ctx.addIssue({code:'custom',message:'私有IdP地址必须由部署方逐IP批准，禁止本机、元数据和保留地址'});}});
const identity=z.object({mfaEnabled:z.boolean().default(false),ssoEnabled:z.boolean().default(false),scimEnabled:z.boolean().default(false),trustedProviders:z.array(provider).max(20).default([])}).strict().default({mfaEnabled:false,ssoEnabled:false,scimEnabled:false,trustedProviders:[]});
const smtp=z.object({id,host:z.string().min(1).max(253).regex(/^[a-zA-Z0-9.-]+$/),port:z.number().int().min(1).max(65535),secure:z.boolean(),timeoutMs:z.number().int().min(1000).max(30000).optional()}).strict();
const mail=z.object({endpoints:z.array(smtp).max(20).default([]),instance:z.object({enabled:z.boolean(),endpointId:id,sender:z.string().email().max(254),username:z.string().max(320).optional(),password:z.string().max(10000).optional()}).strict().optional()}).strict().default({endpoints:[]});
const root=z.object({base_url:endpoint,protocol:z.enum(['openai','azure-document-intelligence'])}).strict();
const processing=z.object({roots:z.record(id,root).default({}),virusEndpoints:z.record(id,z.object({host:z.string().min(1).max(253),port:z.number().int().min(1).max(65535)}).strict()).default({})}).strict().default({roots:{},virusEndpoints:{}});
const linuxAbsolute=z.string().max(4096).refine(value=>value.startsWith('/')&&value!=='/'&&path.posix.normalize(value)===value&&!/[\x00-\x1f\x7f]/.test(value),'必须为规范Linux绝对路径');
const linuxIsolation=z.object({cgroupRoot:linuxAbsolute.refine(value=>value.startsWith('/sys/fs/cgroup/')),compilerPath:linuxAbsolute.optional(),libraryRoots:z.array(linuxAbsolute.refine(value=>['/lib','/lib64','/usr/lib','/usr/lib64'].some(root=>value===root||value.startsWith(root+'/')))).min(1).max(24)}).strict();
const isolation=z.object({linux:linuxIsolation.optional(),mode:z.enum(['node-permission','native-strict']).default('node-permission'),rssMb:z.number().int().min(32).max(2048).optional(),commitMb:z.number().int().min(64).max(4096).optional(),cpuMs:z.number().int().min(10).max(120000).optional(),maxHandles:z.number().int().min(32).max(4096).optional()}).strict().default({mode:'node-permission'});
const schema=z.object({version:z.literal(1).default(1),identity,mail,processing,parserIsolation:isolation,storage:z.object({endpointProfiles:z.array(z.unknown()).max(32).default([])}).strict().default({endpointProfiles:[]})}).strict();
export type EnhancementConfiguration=Omit<z.infer<typeof schema>,'storage'>&{storage:{endpointProfiles:StorageEndpointProfile[]}};
export function parseEnhancementConfiguration(value:unknown):EnhancementConfiguration{
 const result=schema.safeParse(value??{});if(!result.success)throw new Error('ENHANCEMENT_CONFIG_INVALID');
 if(new Set(result.data.mail.endpoints.map(e=>e.id)).size!==result.data.mail.endpoints.length)throw new Error('ENHANCEMENT_CONFIG_INVALID');
 if(result.data.mail.instance?.enabled&&!result.data.mail.endpoints.some(e=>e.id===result.data.mail.instance!.endpointId))throw new Error('ENHANCEMENT_CONFIG_INVALID');
 return{...result.data,storage:{endpointProfiles:parseStorageEndpointProfiles(result.data.storage.endpointProfiles)}};
}
export async function loadEnhancementConfiguration(file:string|undefined,production:boolean):Promise<EnhancementConfiguration>{
 if(!file)return parseEnhancementConfiguration({parserIsolation:{mode:production?'native-strict':'node-permission'}});
 const absolute=path.resolve(file);if(!path.isAbsolute(file))throw new Error('ENHANCEMENT_CONFIG_FILE_MUST_BE_ABSOLUTE');
 for(let current=absolute;;current=path.dirname(current)){const stat=await fs.lstat(current);if(stat.isSymbolicLink())throw new Error('ENHANCEMENT_CONFIG_SYMLINK_REJECTED');if(path.dirname(current)===current)break;}
 const stat=await fs.lstat(absolute);if(!stat.isFile()||stat.size>65536)throw new Error('ENHANCEMENT_CONFIG_FILE_INVALID');if(production&&process.platform!=='win32'&&(stat.mode&0o077))throw new Error('ENHANCEMENT_CONFIG_PRIVATE_PERMISSIONS_REQUIRED');
 try{const value=JSON.parse(await fs.readFile(absolute,'utf8'));const result=parseEnhancementConfiguration(production&&value?.parserIsolation===undefined?{...value,parserIsolation:{mode:'native-strict'}}:value);if(production&&result.parserIsolation.mode!=='native-strict')throw new Error('ENHANCEMENT_PRODUCTION_NATIVE_ISOLATION_REQUIRED');return result;}catch(error){if(error instanceof Error&&error.message.startsWith('ENHANCEMENT_'))throw error;throw new Error('ENHANCEMENT_CONFIG_INVALID');}
}
