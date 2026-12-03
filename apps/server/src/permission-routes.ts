import {createHash}from'node:crypto';
import{z}from'zod';
import{policySchema,type Actor,type Policy}from'@ekg/contracts';
import{assertSpace,assertVersion,checkPolicyConditions,policyAllows,freshActor}from'./authz.js';
import{canonical,idempotent}from'./db.js';
import{requireRecentAuthentication}from'./auth.js';
import{collectPolicyImpact,collectDirectoryImpact,recordPolicyRevision}from'./policy-impact.js';
import{fail,json,requireRole,requireTenant,type Context,type Queryable}from'./types.js';
const uuid=z.string().uuid();const hash=(v:unknown)=>createHash('sha256').update(canonical(v)).digest('hex');
async function directoryChain(db:Queryable,actor:Actor,id:string|null,space:string){const chain:any[]=[];while(id){if(chain.some(d=>d.id===id)||chain.length>=30)fail(409,'DIRECTORY_CYCLE','目录继承不可用');const d=(await db.query('SELECT id,parent_id,space_id,revision,policy,state FROM directories WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,id])).rows[0];if(!d||d.space_id!==space||d.state==='closed')fail(422,'INVALID_DIRECTORY','目录必须属于相同空间');chain.push(d);id=d.parent_id;}return chain;}
async function validatePolicy(db:Queryable,actor:Actor,p:Policy){for(const group of [...(p.allow_groups||[]),...(p.deny_groups||[]),...(p.review_groups||[])])if(!(await db.query('SELECT 1 FROM groups WHERE tenant_id=$1 AND id=$2',[actor.tenant_id,group])).rowCount)fail(422,'INVALID_GROUP','权限组必须属于当前企业');for(const user of[...(p.allow_users||[]),...(p.deny_users||[]),...(p.review_users||[])])if(!(await db.query('SELECT 1 FROM memberships WHERE tenant_id=$1 AND account_id=$2',[actor.tenant_id,user])).rowCount)fail(422,'INVALID_SUBJECT','权限主体必须属于当前企业');for(const c of p.tag_conditions||[]){const t=await db.query("SELECT t.id FROM tags t JOIN tag_dimensions d ON d.tenant_id=t.tenant_id AND d.id=t.dimension_id WHERE t.tenant_id=$1 AND d.id=$2 AND d.kind='security' AND t.id=ANY($3::uuid[])",[actor.tenant_id,c.dimension_id,c.value_ids]);if(t.rowCount!==new Set(c.value_ids).size)fail(422,'INVALID_CONDITION','安全条件必须引用本企业的完整标签集合');}}
export async function registerPermissionRoutes(ctx:Context){
 async function managed(req:any,recent=false){const a=recent?await requireRecentAuthentication(ctx,req):await ctx.authenticate(req);requireTenant(a);if(a.kind!=='web')fail(403,'WEB_ONLY','权限配置只允许Web会话');return a;}
 ctx.app.get('/api/v1/groups/:id/history',async req=>{const a=await managed(req),id=uuid.parse((req.params as any).id),page=z.object({limit:z.coerce.number().int().min(1).max(50).default(20),offset:z.coerce.number().int().min(0).max(100000).default(0)}).strict().parse(req.query);return ctx.tx(a,async db=>{
  await freshActor(db,a);requireRole(a,['tenant_admin','auditor']);if(!(await db.query('SELECT id FROM groups WHERE tenant_id=$1 AND id=$2',[a.tenant_id,id])).rowCount)fail(404,'RESOURCE_UNAVAILABLE','权限组不可用');
  const group=(await db.query('SELECT id,name FROM groups WHERE tenant_id=$1 AND id=$2',[a.tenant_id,id])).rows[0];
  const items=(await db.query('SELECT h.id,h.group_id,h.account_id,h.version AS revision,h.valid_from,h.valid_until,h.recorded_by,h.legacy_baseline,a.name account_name,r.name recorded_by_name FROM group_membership_history h LEFT JOIN accounts a ON a.id=h.account_id LEFT JOIN accounts r ON r.id=h.recorded_by WHERE h.tenant_id=$1 AND h.group_id=$2 ORDER BY h.valid_from DESC,h.id DESC LIMIT $3 OFFSET $4',[a.tenant_id,id,page.limit,page.offset])).rows;
  return json(req,{group,items,append_only:true,legacy_history_before_baseline:'unknown',next_offset:items.length===page.limit?page.offset+page.limit:null});
 });});
 async function impact(db:Queryable,a:Actor,fileId:string,p:Policy){await freshActor(db,a);const file=(await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[a.tenant_id,fileId])).rows[0];if(!file)fail(404,'RESOURCE_UNAVAILABLE','资料不可用');const space=await assertSpace(db,a,file.space_id,'manage');await validatePolicy(db,a,p);const directories=await directoryChain(db,a,file.directory_id,file.space_id);const epoch=(await db.query('SELECT authz_epoch FROM tenants WHERE id=$1',[a.tenant_id])).rows[0]?.authz_epoch;const impacts=await collectPolicyImpact(db,a,[file.id]);return{file,space,directories,epoch,impacts,digest:hash({impacts,tenant:a.tenant_id,actor:a.id,file_id:file.id,revision:file.revision,after:p,space_revision:space.revision,directory_chain:directories,epoch})};}
 ctx.app.post('/api/v1/files/:id/policy-impact',async req=>{const a=await managed(req),p=z.object({policy:policySchema}).strict().parse(req.body);return ctx.tx(a,async db=>{const x=await impact(db,a,uuid.parse((req.params as any).id),p.policy);return json(req,{file_id:x.file.id,revision:x.file.revision,before:x.file.policy,after:p.policy,effective:{rule:'intersection',space_policy:x.space.policy,directory_policies:x.directories},impacts:x.impacts,snapshot_digest:x.digest,requires_confirmation:true});});});
 ctx.app.patch('/api/v1/files/:id',async req=>{const a=await managed(req,true),input=z.object({directory_id:uuid.nullable().optional(),policy:policySchema.optional(),impact_digest:z.string().regex(/^[a-f0-9]{64}$/).optional()}).strict().refine(x=>x.policy!==undefined||Object.hasOwn(x,'directory_id')).parse(req.body);return ctx.tx(a,async db=>{
  // Current identity and authority precede replay. Revision/digest checks apply only
  // to a new mutation; a same-key replay must not rewrite or fail on its old If-Match.
  await freshActor(db,a);const file=(await db.query('SELECT * FROM files WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[a.tenant_id,uuid.parse((req.params as any).id)])).rows[0];if(!file)fail(404,'RESOURCE_UNAVAILABLE','资料不可用');await assertSpace(db,a,file.space_id,'manage');
  const result=await idempotent(db,a,'file.permissions:'+file.id,req.headers['idempotency-key'],input,async()=>{
   const x=await impact(db,a,file.id,input.policy||{});
   if(String(req.headers['if-match']||'').replaceAll('"','')!==String(x.file.revision))fail(412,'REVISION_CHANGED','资料已变化，请刷新');if(input.policy!==undefined&&input.impact_digest!==x.digest)fail(412,'POLICY_IMPACT_CHANGED','权限影响已变化，请重新预览');
   const dir=Object.hasOwn(input,'directory_id')?input.directory_id||null:x.file.directory_id;await directoryChain(db,a,dir,x.file.space_id);
   const row=(await db.query('UPDATE files SET policy=$3,directory_id=$4,revision=revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id,name,space_id,owner_id,released_version_id,revision,state,policy,directory_id',[a.tenant_id,x.file.id,input.policy===undefined?x.file.policy:input.policy,dir])).rows[0];await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1',[a.tenant_id]);await recordPolicyRevision(db,a,'file',row.id,row.revision,x.file.policy,row.policy,input.impact_digest||x.digest,x.impacts);await ctx.audit(db,a,'file.permissions.changed',x.file.id,{before:x.file.policy,after:row.policy,directory_id:dir,impact_digest:input.impact_digest});return row;
  });return json(req,result);
 });});

 async function directoryImpact(db:Queryable,a:Actor,id:string,p:Policy){
  await freshActor(db,a);const d=(await db.query('SELECT * FROM directories WHERE tenant_id=$1 AND id=$2 FOR UPDATE',[a.tenant_id,id])).rows[0];if(!d)fail(404,'RESOURCE_UNAVAILABLE','目录不可用');
  const space=await assertSpace(db,a,d.space_id,'manage');await validatePolicy(db,a,p);const ancestors=await directoryChain(db,a,d.parent_id,space.id);const impacts=await collectDirectoryImpact(db,a,d.id,space.id);
  const epoch=(await db.query('SELECT authz_epoch FROM tenants WHERE id=$1',[a.tenant_id])).rows[0]?.authz_epoch;
  return{directory:d,space,ancestors,impacts,epoch,digest:hash({tenant:a.tenant_id,actor:a.id,directory:d.id,revision:d.revision,after:p,space_revision:space.revision,ancestors,impacts,epoch})};
 }
 ctx.app.post('/api/v1/directories/:id/policy-impact',async req=>{const a=await managed(req),input=z.object({policy:policySchema}).strict().parse(req.body);return ctx.tx(a,async db=>{const x=await directoryImpact(db,a,uuid.parse((req.params as any).id),input.policy);return json(req,{directory_id:x.directory.id,revision:x.directory.revision,before:x.directory.policy,after:input.policy,effective:{rule:'intersection',space_policy:x.space.policy,directory_policies:x.ancestors},impacts:x.impacts,snapshot_digest:x.digest,requires_confirmation:true});});});
 ctx.app.put('/api/v1/directories/:id/policy',async req=>{const a=await managed(req,true),input=z.object({policy:policySchema,impact_digest:z.string().regex(/^[a-f0-9]{64}$/).optional()}).strict().parse(req.body);return ctx.tx(a,async db=>{const x=await directoryImpact(db,a,uuid.parse((req.params as any).id),input.policy);
  const result=await idempotent(db,a,'directory.policy:'+x.directory.id,req.headers['idempotency-key'],input,async()=>{
   if(Number(req.headers['if-match'])!==x.directory.revision)fail(412,'REVISION_CHANGED','目录已变化');
   if(input.impact_digest!==x.digest)fail(412,'POLICY_IMPACT_CHANGED','请先核对当前目录影响摘要');
   const row=(await db.query('UPDATE directories SET policy=$3,revision=revision+1 WHERE tenant_id=$1 AND id=$2 RETURNING id,space_id,parent_id,name,revision,policy,state',[a.tenant_id,x.directory.id,input.policy])).rows[0];
   await db.query('UPDATE tenants SET authz_epoch=authz_epoch+1 WHERE id=$1',[a.tenant_id]);await recordPolicyRevision(db,a,'directory',row.id,row.revision,x.directory.policy,row.policy,x.digest,x.impacts);
   await ctx.audit(db,a,'directory.policy.changed',row.id,{before:x.directory.policy,after:row.policy,impact_digest:x.digest,impact_counts:x.impacts.counts});return row;
  });return json(req,result);
 });});
 ctx.app.get('/api/v1/policy-revisions',async req=>{const a=await managed(req),input=z.object({target_type:z.enum(['file','directory']),target_id:uuid,limit:z.coerce.number().int().min(1).max(50).default(20),offset:z.coerce.number().int().min(0).max(100000).default(0)}).strict().parse(req.query);return ctx.tx(a,async db=>{
  const table=input.target_type==='file'?'files':'directories';const target=(await db.query('SELECT space_id FROM '+table+' WHERE tenant_id=$1 AND id=$2',[a.tenant_id,input.target_id])).rows[0];if(!target)fail(404,'RESOURCE_UNAVAILABLE','资源不可用');await assertSpace(db,a,target.space_id,'manage');
  const items=(await db.query('SELECT id,target_type,target_id,revision,actor_id,created_at,before_policy,after_policy,impact_digest,authz_epoch FROM policy_revisions WHERE tenant_id=$1 AND target_type=$2 AND target_id=$3 ORDER BY revision DESC LIMIT $4 OFFSET $5',[a.tenant_id,input.target_type,input.target_id,input.limit,input.offset])).rows;return json(req,{items,append_only:true,next_offset:items.length===input.limit?input.offset+input.limit:null});
 });});

}
