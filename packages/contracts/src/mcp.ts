import { z } from 'zod';

/** Complete JSON-RPC result, including the duplicated text/structured carriers. */
export const MCP_RESPONSE_BUDGET = 64 * 1024;
export const MCP_EFFECTIVE_LIMITS = { search: 8, excerpt_chars: 3000, chunks: 6, knowledge_chars: 3500 } as const;
export const MCP_ACCEPTED_LIMITS = { search: 50, excerpt_chars: 12000 } as const;
const uuid = z.string().uuid();
const searchSchema = z.object({ query: z.string().trim().min(1).max(1024), space_id: uuid.optional(), tag_ids: z.array(uuid).max(30).optional(), owner_id: uuid.optional(), mime: z.string().max(120).optional(), file_state: z.literal('released').optional(), limit: z.number().int().min(1).max(MCP_ACCEPTED_LIMITS.search).default(MCP_EFFECTIVE_LIMITS.search).describe(`Requested count; effective per-call cap is ${MCP_EFFECTIVE_LIMITS.search} and may be smaller under the ${MCP_RESPONSE_BUDGET}-byte dual-carrier budget. Follow next_cursor until null.`), offset: z.number().int().min(0).max(10000).default(0), mode: z.enum(['keyword', 'semantic', 'hybrid']).default('keyword') });
const accessFields = { actions: z.array(z.enum(['read_content', 'download_original'])).min(1).max(2), channel: z.literal('web').default('web'), reason: z.string().trim().min(3).max(1000), requested_until: z.string().datetime().optional(), idempotency_key: z.string().regex(/^[A-Za-z0-9_-]{16,80}$/) };
export const mcpAccessRequestSchema = z.union([
  z.object({ version_id: uuid, ...accessFields }).strict(),
  z.object({ invitation_id: uuid, ...accessFields }).strict(),
]).describe('Exactly one target: a discoverable version_id OR a recipient-bound invitation_id. Web-channel request only, never approval or AI egress. Reuse the same idempotency_key after unknown results.');
const cursorSchema = z.string().min(1).max(4096);
export const locatorSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('line'), start: z.number().int().positive(), end: z.number().int().positive() }).strict(),
  z.object({ type: z.literal('paragraph'), start: z.number().int().positive(), end: z.number().int().positive() }).strict(),
  z.object({ type: z.literal('page'), page: z.number().int().positive() }).strict(),
  z.object({ type: z.literal('cell'), sheet: z.string().min(1).max(120), cell: z.string().regex(/^[A-Z]{1,3}[1-9][0-9]{0,6}$/) }).strict(),
  z.object({ type: z.literal('section'), section: z.string().min(1).max(200) }).strict(),
]);
const citationSchema = z.object({ resource_type: z.enum(['file', 'knowledge_entry']), resource_id: uuid, version_id: uuid, chunk_id: z.string().min(1).max(200).optional(), locator: locatorSchema.optional(), uri: z.string().max(2048) }).strict();
const citations = z.array(citationSchema).max(100);
const statusItem = z.object({ id: uuid, state: z.string().max(80), security_state: z.string().max(80).optional(), processing_state: z.string().max(80).optional(), storage_state: z.string().max(80).optional(), snapshot_revision: z.number().int().optional() }).strip();
const pageFields = { next_cursor: z.string().max(4096).nullable().optional(), truncated: z.boolean().optional() };
export const mcpToolOutputSchemas = {
  get_my_access_context: z.object({ tenant_id: uuid, account_id: uuid, channel: z.enum(['web', 'external']), spaces: z.array(z.object({ id: uuid, name: z.string().max(120), kind: z.string().max(80), actions: z.array(z.enum(['read', 'write'])).max(2) }).strip()).max(50), capabilities: z.object({ keyword_search: z.literal(true), semantic_search: z.boolean(), draft_preview: z.boolean(), original_download: z.boolean() }).strip(), limits: z.object({ search: z.literal(MCP_EFFECTIVE_LIMITS.search), excerpt_chars: z.literal(MCP_EFFECTIVE_LIMITS.excerpt_chars), chunks: z.literal(MCP_EFFECTIVE_LIMITS.chunks) }).strip() }).strip(),
  search_knowledge: z.object({ items: z.array(z.object({ resource_type: z.enum(['file', 'knowledge_entry']), id: uuid, file_id: uuid.optional(), entry_id: uuid.optional(), version_id: uuid, title: z.string().max(1000), snippet: z.string().max(12000), citation: citationSchema }).strip()).max(MCP_EFFECTIVE_LIMITS.search), retrieval_mode: z.enum(['keyword','semantic','hybrid']), ...pageFields }).strip(),
  get_knowledge_entry: z.object({ id: uuid, version_id: uuid, revision: z.number().int().positive(), title: z.string().max(1000), sections: z.array(z.object({ id: z.string().max(200), text: z.string().max(200000), locator: locatorSchema }).strip()).max(1000), citations, validity: z.string().max(80), ...pageFields }).strip(),
  read_document_excerpt: z.object({ file_id: uuid, version_id: uuid, chunks: z.array(z.object({ id: z.string().max(200), text: z.string().max(12000), locator: locatorSchema, citation: citationSchema.optional(), text_range: z.object({ start: z.number().int().nonnegative(), end: z.number().int().nonnegative() }).strip().optional() }).strip()).max(6), citations, processing_state: z.string().max(80).optional(), ...pageFields }).strip(),
  request_file_access: z.object({ id: uuid, version_id: uuid, actions: z.array(z.enum(['read_content', 'download_original'])).max(2), channel: z.literal('web'), state: z.string().max(80), revision: z.number().int(), requested_until: z.string().nullable(), created_at: z.string(), decision_reason: z.string().nullable().optional(), expires_at: z.string().nullable().optional(), invitation_id: uuid.optional(), approval_required: z.boolean().optional() }).strip(),
  get_request_status: z.object({ kind: z.enum(['access_request', 'task', 'ingest_submission']), id: uuid, state: z.string().max(80), created_at: z.string(), updated_at: z.string().optional(), items: z.array(statusItem).max(100).optional(), error_code: z.string().nullable().optional() }).strip(),
};
export const mcpToolSchemas = {
  get_my_access_context: z.object({}).strict(),
  search_knowledge: searchSchema.omit({ offset: true }).extend({ cursor: cursorSchema.optional() }).strict(),
  get_knowledge_entry: z.object({ entry_id: uuid, version: z.number().int().positive().optional(), cursor: cursorSchema.optional() }).strict(),
  read_document_excerpt: z.object({ file_id: uuid, version_id: uuid, chunk_ids: z.array(z.string().min(1).max(200)).min(1).max(6).optional(), locator: locatorSchema.optional(), max_chars: z.number().int().min(1).max(MCP_ACCEPTED_LIMITS.excerpt_chars).default(MCP_EFFECTIVE_LIMITS.excerpt_chars).describe(`Requested characters; effective cap ${MCP_EFFECTIVE_LIMITS.excerpt_chars} per call for the ${MCP_RESPONSE_BUDGET}-byte dual-carrier budget. A partial result has next_cursor; never treat it as the full document.`), cursor: cursorSchema.optional() }).strict().refine(v => !(v.chunk_ids && v.locator), 'Choose chunk_ids or locator'),
  request_file_access: mcpAccessRequestSchema,
  get_request_status: z.object({ kind: z.enum(['access_request', 'task', 'ingest_submission']), id: uuid }).strict(),
};
export type McpToolName = keyof typeof mcpToolSchemas;
export type McpAccessRequest = z.infer<typeof mcpAccessRequestSchema>;
export const mcpToolErrorSchema = z.object({ error: z.object({ code: z.string().max(100), message: z.string().max(500), retryable: z.boolean() }).strict() }).strict();
export const mcpEnvelopeSchema = (data: z.ZodType) => z.object({ contract_version: z.literal('1.0'), request_id: z.string().max(100), data: z.union([data, mcpToolErrorSchema]), warnings: z.array(z.string().max(500)).max(20) }).strict();

/** JSON Schema must preserve XOR constraints; Zod refinements alone are not discoverable. */
export function mcpInputJsonSchema(name: McpToolName): Record<string, unknown> {
  if (name === 'request_file_access') {
    const properties = z.toJSONSchema(z.object({ version_id: uuid.optional(), invitation_id: uuid.optional(), ...accessFields }).strict(), { io: 'input' });
    return { ...properties, description: mcpAccessRequestSchema.description, oneOf: [{ required: ['version_id'], not: { required: ['invitation_id'] } }, { required: ['invitation_id'], not: { required: ['version_id'] } }] };
  }
  const schema = z.toJSONSchema(mcpToolSchemas[name], { unrepresentable: 'any', io: 'input' });
  return name === 'read_document_excerpt' ? { ...schema, not: { required: ['chunk_ids', 'locator'] } } : schema;
}

/** Shared budget disclosures, used by the wire response and clients. */
export function mcpBudgetWarnings(name: McpToolName, input: unknown, partial: boolean): string[] {
  const requested = input as { limit?: number; max_chars?: number };
  const warnings: string[] = [];
  if (name === 'search_knowledge' && Number(requested.limit) > MCP_EFFECTIVE_LIMITS.search) warnings.push(`Requested search count exceeds effective per-call cap ${MCP_EFFECTIVE_LIMITS.search}; follow next_cursor.`);
  if (name === 'read_document_excerpt' && Number(requested.max_chars) > MCP_EFFECTIVE_LIMITS.excerpt_chars) warnings.push(`Requested excerpt exceeds effective per-call cap ${MCP_EFFECTIVE_LIMITS.excerpt_chars} characters; follow next_cursor.`);
  if (partial) warnings.push('Partial result; continue with next_cursor and identical inputs.');
  return warnings;
}

export function mcpToolAnnotations(name: McpToolName) {
  return { readOnlyHint: name !== 'request_file_access', destructiveHint: false, idempotentHint: true, openWorldHint: false };
}
