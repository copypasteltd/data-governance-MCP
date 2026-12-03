import { z } from 'zod';

const uuid = z.string().uuid();
const exactText = (max: number) => z.string().min(1).max(max).refine(value => !/[\u0000-\u001f\u007f]/u.test(value), 'Invalid control character');
/** One strict contract for list and export. All fields are optional for old stored exports. */
export const auditFilterSchema = z.object({
    from: z.string().datetime({ offset: true }).optional(),
    until: z.string().datetime({ offset: true }).optional(),
    action: z.string().trim().min(1).max(100).optional(),
    actor_id: uuid.optional(),
    resource_id: exactText(200).optional(),
    version_id: uuid.optional(),
    channel: z.enum(['web', 'bearer', 'mcp', 'job']).optional(),
    request_id: exactText(200).optional(),
    outcome: exactText(100).optional(),
    // Idempotency context uses SHA-256, while legacy operation IDs can be UUIDs.
    operation_id: z.union([uuid, z.string().regex(/^[a-f0-9]{64}$/)]).optional(),
}).strict().refine(value => !value.from || !value.until || Date.parse(value.from) <= Date.parse(value.until), { message: 'Invalid audit time range' });
export type AuditFilters = z.infer<typeof auditFilterSchema>;
export const auditListSchema = auditFilterSchema.safeExtend({
    limit: z.coerce.number().int().min(1).max(50).default(20),
    offset: z.coerce.number().int().min(0).max(100000).default(0),
});

// Alias e is fixed, never supplied by a caller. Object/array metadata never
// becomes serialized JSON in a CSV cell; only bounded scalar identifiers survive.
const scalarText = (json: string, text: string, max: number) =>
    `CASE WHEN jsonb_typeof(${json})='string' AND char_length(${text}) BETWEEN 1 AND ${max} THEN ${text} END`;
const uuidText = (expression: string) => `CASE WHEN (${expression}) ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN (${expression}) END`;
const requestText = "COALESCE(" + scalarText("e.detail #> '{_context,request_id}'", "e.detail #>> '{_context,request_id}'", 200) + ',' + scalarText("e.detail->'request_id'", "e.detail->>'request_id'", 200) + ')';
const channelText = "COALESCE(" + scalarText("e.detail #> '{_context,channel}'", "e.detail #>> '{_context,channel}'", 20) + ',' + scalarText("e.detail->'channel'", "e.detail->>'channel'", 20) + ')';
const operationText = "COALESCE(" + scalarText("e.detail #> '{_context,logical_operation_id}'", "e.detail #>> '{_context,logical_operation_id}'", 64) + ',' + scalarText("e.detail->'operation_id'", "e.detail->>'operation_id'", 64) + ',' + scalarText("e.detail->'logical_operation_id'", "e.detail->>'logical_operation_id'", 64) + ')';
export const auditProjection = {
    request_id: requestText,
    channel: `CASE WHEN (${channelText}) IN ('web','bearer','mcp','job') THEN (${channelText}) END`,
    version_id: 'COALESCE(' + uuidText(scalarText("e.detail->'version_id'", "e.detail->>'version_id'", 36)) + ',' + uuidText("CASE WHEN e.detail->>'resource_type'='file_version' OR EXISTS(SELECT 1 FROM file_versions audit_version WHERE audit_version.tenant_id=e.tenant_id AND audit_version.id::text=e.resource_id) THEN e.resource_id END") + ')',
    outcome: "COALESCE(" + scalarText("e.detail #> '{_context,outcome}'", "e.detail #>> '{_context,outcome}'", 100) + ',' + scalarText("e.detail->'outcome'", "e.detail->>'outcome'", 100) + ')',
    operation_id: `CASE WHEN (${operationText}) ~* '^([0-9a-f]{64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$' THEN (${operationText}) END`,
} as const;
export const auditProjectionSql = Object.entries(auditProjection).map(([key, expression]) => expression + ' AS ' + key).join(',');

const arrayAt = (expression: string) => "CASE WHEN jsonb_typeof(" + expression + ")='array' THEN " + expression + " ELSE '[]'::jsonb END";
const references = ["e.detail #> '{_context,authorization}'", "e.detail #> '{_context,refs}'", "e.detail->'refs'", "e.detail->'citations'"];
/** Parameter-only WHERE for FROM audit_events e. values start at paramOffset+1 (default 2).
 * tenantParameter names an already-bound tenant value; it is not duplicated in values.
 * Export reserves its first eight parameters, preserving its existing keyset/mock layout. */
export function auditWhere(input: AuditFilters, options: { tenantParameter?: number; paramOffset?: number } = {}) {
    const filters = auditFilterSchema.parse(input);
    const tenant = options.tenantParameter ?? 1, offset = options.paramOffset ?? tenant;
    if (!Number.isSafeInteger(tenant) || tenant < 1 || !Number.isSafeInteger(offset) || offset < tenant || offset > 10000) throw new Error('Invalid audit parameter layout');
    const values: (string | null)[] = [];
    const parameter = (value: string | undefined) => { values.push(value ?? null); return '$' + (offset + values.length); };
    const from = parameter(filters.from), until = parameter(filters.until), action = parameter(filters.action);
    const actor = parameter(filters.actor_id), resource = parameter(filters.resource_id), version = parameter(filters.version_id);
    const channel = parameter(filters.channel), request = parameter(filters.request_id), outcome = parameter(filters.outcome), operation = parameter(filters.operation_id);
    // Resource+version must describe the SAME primary object or SAME reference. Never mix two array elements.
    const primary = '(' + resource + '::text IS NULL OR e.resource_id=' + resource + ') AND (' + version + '::text IS NULL OR ' + auditProjection.version_id + '=' + version + ')';
    const referenceResource = scalarText("audit_ref.value->'resource_id'", "audit_ref.value->>'resource_id'", 200);
    const referenceVersion = 'COALESCE(' + uuidText(scalarText("audit_ref.value->'version_id'", "audit_ref.value->>'version_id'", 36)) + ',' + uuidText("CASE WHEN audit_ref.value->>'resource_type'='file_version' THEN audit_ref.value->>'resource_id' END") + ')';
    const referenced = references.map(source => `EXISTS(SELECT 1 FROM jsonb_array_elements(${arrayAt(source)}) AS audit_ref(value) WHERE jsonb_typeof(audit_ref.value)='object' AND (${resource}::text IS NULL OR (${referenceResource})=${resource}) AND (${version}::text IS NULL OR (${referenceVersion})=${version}))`);
    const sql = 'e.tenant_id=$' + tenant + ' AND (' + from + '::timestamptz IS NULL OR e.occurred_at>=' + from + ') AND (' + until + '::timestamptz IS NULL OR e.occurred_at<=' + until + ') AND (' + action + '::text IS NULL OR e.action=' + action + ') AND (' + actor + '::uuid IS NULL OR e.actor_id=' + actor + ') AND ((' + primary + ') OR ' + referenced.join(' OR ') + ') AND (' + channel + '::text IS NULL OR ' + auditProjection.channel + '=' + channel + ') AND (' + request + '::text IS NULL OR ' + auditProjection.request_id + '=' + request + ') AND (' + outcome + '::text IS NULL OR ' + auditProjection.outcome + '=' + outcome + ') AND (' + operation + '::text IS NULL OR ' + auditProjection.operation_id + '=' + operation + ')';
    return { sql, values };
}
