import { z } from 'zod';
const id = z.string().uuid();
const revision = z.number().int().positive();
const digest = z.string().regex(/^[a-f0-9]{64}$/);
export const exactLocatorSchema = z.discriminatedUnion('type', [
  z.object({type:z.literal('line'),start:revision,end:revision}).strict().refine(v=>v.end>=v.start),
  z.object({type:z.literal('paragraph'),start:revision,end:revision}).strict().refine(v=>v.end>=v.start),
  z.object({type:z.literal('page'),page:revision}).strict(),
  z.object({type:z.literal('cell'),sheet:z.string().min(1).max(120),cell:z.string().regex(/^[A-Z]{1,3}[1-9][0-9]{0,6}$/)}).strict(),
  z.object({type:z.literal('section'),section:z.string().min(1).max(200)}).strict(),
]);
export const sourceRefSchema = z.object({version_id:id,locator:exactLocatorSchema,verification:z.enum(['verified','unverified'])}).strict();
export type SourceRef = z.infer<typeof sourceRefSchema>;
const counts = {allow_user_count:z.number().int().nonnegative(),allow_group_count:z.number().int().nonnegative(),deny_user_count:z.number().int().nonnegative(),deny_group_count:z.number().int().nonnegative()};
const person = z.object({id,name:z.string().max(300)}).strict();
export const reviewContextSchema = z.object({
  snapshot_revision:revision,content_hash:digest,
  target:z.object({id,name:z.string().max(300),kind:z.enum(['company','department','project','personal'])}).strict(),
  policy_summary:z.object({space_revision:revision,file_revision:revision.optional(),authz_epoch:revision,policy_digest:digest,...counts,actions:z.array(z.string().max(60)).max(30),ai_allowed:z.boolean()}).strict(),
  audience_summary:z.object({...counts,review_user_count:z.number().int().nonnegative(),review_group_count:z.number().int().nonnegative(),allow_users:z.array(person).max(100).optional(),allow_groups:z.array(person).max(100).optional(),deny_users:z.array(person).max(100).optional(),deny_groups:z.array(person).max(100).optional(),review_users:z.array(person).max(100).optional(),review_groups:z.array(person).max(100).optional()}).strict(),
  effects:z.object({security_tags:z.array(z.object({id,name:z.string().max(300),dimension_id:id,dimension_name:z.string().max(300),dimension_kind:z.string().max(60),revision,dimension_revision:revision}).strict()).max(40),source_version_ids:z.array(id).max(100),source_relation_count:z.number().int().nonnegative(),requested_owner:person.optional(),current_owner:person.optional(),owner_confirmation_required:z.boolean(),extraction_review:z.object({required:z.boolean(),method:z.enum(['ocr','machine']),precision:z.enum(['page','region','line','unknown']),provider_revision:z.number().int().positive().optional()}).strict().optional()}).strict(),
}).strict();
export type ReviewContext = z.infer<typeof reviewContextSchema>;
export const optionalReviewContext = reviewContextSchema.optional();
export const taskDtoSchema = z.object({kind:z.literal('task'),task_kind:z.string().max(120),id,state:z.string().max(80),created_at:z.unknown(),updated_at:z.unknown(),error_code:z.string().nullable(),attempts:z.number().int().nonnegative(),allowed_actions:z.array(z.enum(['cancel','retry'])).max(2)}).strict();
