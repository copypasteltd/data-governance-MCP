import { z } from 'zod';
const uuid=z.string().uuid(),key=z.string().regex(/^[A-Za-z0-9_-]{16,80}$/),hash=z.string().regex(/^[a-f0-9]{64}$/);
export const contributionPlanSchema=z.object({space_id:uuid,items:z.array(z.object({client_item_id:z.string().min(1).max(100),file_name:z.string().min(1).max(255),size_bytes:z.number().int().min(1).max(104857600),sha256:hash,intent:z.enum(['create','update']).default('create'),file_id:uuid.optional(),base_version_id:uuid.optional(),tag_ids:z.array(uuid).max(40).default([]),source_url:z.string().max(4096).optional(),owner_id:uuid.optional()}).strict()).min(1).max(10)}).strict();
export const contributionToolSchemas={
 prepare_ingest:z.object({plan:contributionPlanSchema,idempotency_key:key}).strict(),
 begin_ingest_upload:z.object({plan_id:uuid,plan_hash:hash,item_id:z.string().min(1).max(100),idempotency_key:key}).strict(),
 upload_ingest_part:z.object({plan_id:uuid,plan_hash:hash,upload_id:uuid,part_number:z.number().int().min(1).max(400),bytes_base64:z.string().min(4).max(349528),idempotency_key:key}).strict(),
 complete_ingest_upload:z.object({plan_id:uuid,plan_hash:hash,upload_id:uuid,idempotency_key:key}).strict(),
 submit_ingest:z.object({plan_id:uuid,plan_hash:hash,idempotency_key:key}).strict(),
};
export type ContributionTool=keyof typeof contributionToolSchemas;
export const contributionToolOutputSchemas={
 prepare_ingest:z.object({plan_id:uuid,plan_hash:hash,confirmation_url:z.string().url().max(2048),state:z.literal('awaiting_web_confirmation'),expires_at:z.string().datetime()}).strict(),
 begin_ingest_upload:z.object({plan_id:uuid,upload_id:uuid,part_size:z.literal(262144),part_count:z.number().int().min(1).max(400),state:z.enum(['uploading','completed'])}).strict(),
 upload_ingest_part:z.object({plan_id:uuid,part_number:z.number().int().min(1).max(400),size_bytes:z.number().int().min(1).max(262144),sha256:hash}).strict(),
 complete_ingest_upload:z.object({plan_id:uuid,upload_id:uuid,candidate_id:uuid,state:z.enum(['staged','queued_review','returned','rejected','released','revoked','withdrawn'])}).strict(),
 submit_ingest:z.object({plan_id:uuid,submission_id:uuid,state:z.enum(['queued_review','in_review','completed_mixed','released','returned','rejected','revoked']),enterprise_release:z.literal(false)}).strict(),
};
export const contributionAnnotations={readOnlyHint:false,destructiveHint:false,idempotentHint:true,openWorldHint:false};
export function decodeStrictPart(value:string):Buffer {if(typeof value!=='string'||value.length>349528||! /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw new Error('INVALID_BASE64');const out=Buffer.from(value,'base64');if(!out.length||out.length>262144||out.toString('base64')!==value)throw new Error('INVALID_PART');return out;}
export const webContributionConfirmationSchema=z.object({plan_hash:hash,snapshot_revision:z.number().int().positive(),target_space_id:uuid,lease_expires_at:z.string().datetime(),items:z.array(z.object({item_id:z.string().min(1).max(100),sha256:hash,size_bytes:z.number().int().positive(),intent:z.enum(['create','update']),file_id:uuid.optional(),base_version_id:uuid.optional()}).strict()).min(1).max(10)}).strict();
