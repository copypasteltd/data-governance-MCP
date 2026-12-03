import { reviewContextSchema, type ReviewContext } from "@ekg/contracts";

type AudienceKey = "allow_users" | "allow_groups" | "deny_users" | "deny_groups" | "review_users" | "review_groups";
type AudienceRow = { key: AudienceKey; label: string; count: number; names: { id: string; name: string }[] | null };
const audienceFields: [AudienceKey, keyof ReviewContext["audience_summary"], string][] = [
  ["allow_users", "allow_user_count", "允许成员"], ["allow_groups", "allow_group_count", "允许组"],
  ["deny_users", "deny_user_count", "拒绝成员"], ["deny_groups", "deny_group_count", "拒绝组"],
  ["review_users", "review_user_count", "审核成员"], ["review_groups", "review_group_count", "审核组"],
];
const canonical = (value: unknown): string => JSON.stringify(value && typeof value === "object" && !Array.isArray(value)
  ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical((value as Record<string, unknown>)[key])]))
  : Array.isArray(value) ? value.map(canonical) : value);
export function buildReviewSummary(input: unknown) {
  const parsed = reviewContextSchema.safeParse(input);
  if (!parsed.success) return null;
  const context = parsed.data;
  const supplied = context.audience_summary as unknown as Record<string, unknown>;
  const audience: AudienceRow[] = audienceFields.map(([key, count, label]) => ({ key, label, count: context.audience_summary[count] as number,
    names: Array.isArray(supplied[key]) ? supplied[key] as AudienceRow["names"] : null }));
  return { context, target: context.target, audience };
}
export function compareReviewContexts(current: unknown, previous: unknown) {
  const a = buildReviewSummary(current), b = buildReviewSummary(previous);
  if (!a || !b) return [];
  const changes: { key: string; label: string; before: string; after: string }[] = [];
  if (canonical(a.target) !== canonical(b.target)) changes.push({ key: "target", label: "目标空间", before: b.target.name || "名称未提供", after: a.target.name || "名称未提供" });
  const describeAudience = (values: AudienceRow[]) => values.map(r => r.label + " " + r.count + "（" + (r.names === null ? "名单未提供" : r.names.length ? r.names.map(person => person.name || "名称未提供").join("、") : "已提供名单为空") + "）").join("；");
  if (canonical(a.audience) !== canonical(b.audience)) changes.push({ key: "audience", label: "受众规则", before: describeAudience(b.audience), after: describeAudience(a.audience) });
  if (canonical(a.context.effects.source_version_ids) !== canonical(b.context.effects.source_version_ids) || a.context.effects.source_relation_count !== b.context.effects.source_relation_count) changes.push({ key: "sources", label: "来源关联", before: b.context.effects.source_relation_count + " 项关联", after: a.context.effects.source_relation_count + " 项关联" });
  if (canonical(a.context.effects.requested_owner) !== canonical(b.context.effects.requested_owner) || canonical(a.context.effects.current_owner) !== canonical(b.context.effects.current_owner)) changes.push({ key: "owner", label: "负责人", before: b.context.effects.requested_owner?.name || b.context.effects.current_owner?.name || "未提供", after: a.context.effects.requested_owner?.name || a.context.effects.current_owner?.name || "未提供" });
  if (canonical(a.context.policy_summary) !== canonical(b.context.policy_summary)) changes.push({ key: "policy", label: "策略 / AI 限制", before: b.context.policy_summary.ai_allowed ? "允许 AI（仍需当前判权）" : "禁止 AI", after: a.context.policy_summary.ai_allowed ? "允许 AI（仍需当前判权）" : "禁止 AI" });
  if (a.context.content_hash !== b.context.content_hash) changes.push({ key: "content", label: "内容摘要", before: "原快照", after: "内容已变化，须重新核对预览" });
  return changes;
}
const kinds: Record<string, string> = { company: "企业空间", department: "部门空间", project: "项目空间", personal: "个人空间" };
const actions: Record<string, string> = { read: "读取", read_content: "读取正文", view_metadata: "查看元数据", download_original: "下载原件", use_for_ai: "用于 AI", contribute: "贡献", manage: "管理", review: "审核" };
export default function ReviewSummary({ context, previous }: { context: unknown; previous?: unknown }) {
  const summary = buildReviewSummary(context);
  if (!summary) return <div role="alert">未提供完整且有效的审核上下文，不能据此确认放行。</div>;
  const { target, audience, context: c } = summary;
  const changes = compareReviewContexts(context, previous);
  return <section aria-label="当前审核快照摘要" style={{ minWidth: 0, overflowWrap: "anywhere" }}>
    <h3>当前快照 · 放行影响核对</h3>
    <dl><dt>目标空间</dt><dd><strong>{target.name || "名称未提供"}</strong> · {kinds[target.kind]}</dd>
      <dt>审核快照</dt><dd>第 {c.snapshot_revision} 修订 · 只绑定本次内容，不批准后续新版本</dd>
      <dt>AI 限制</dt><dd>{c.policy_summary.ai_allowed ? "允许 AI：仍须逐次通过当前来源与权限检查" : "禁止 AI：不得用于模型问答或推理"}</dd>
      <dt>可用动作规则</dt><dd>{c.policy_summary.actions.length ? c.policy_summary.actions.map(value => actions[value] ?? value).join("、") : "未提供显式动作规则"}</dd></dl>
    <h4>受众规则 · 数量与服务端已提供名称</h4>
    <p className="hint">下列数量是规则中的主体数量，不是实际可访问人数。组内成员、继承交集和拒绝规则仍由服务端实时判权；名单缺失不能解读为全员或无人。</p>
    <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 230px), 1fr))", gap: 12 }}>
      {audience.map(row => <section key={row.key} style={{ border: "1px solid var(--line)", borderRadius: 6, padding: 12 }} aria-label={row.label}>
        <strong>{row.label}：{row.count}</strong>
        <p>{row.names === null ? "名单未提供" : row.names.length ? row.names.map(person => person.name || "名称未提供").join("、") : "已提供名单为空"}</p>
        {row.names !== null && <small>已提供名称 {row.names.length} 项；仅为规则主体，不展开组成员。</small>}
      </section>)}
    </div>
    <h4>批准效果与责任</h4>
    <dl><dt>当前负责人</dt><dd>{c.effects.current_owner?.name || "未提供"}</dd><dt>请求负责人</dt><dd>{c.effects.requested_owner?.name || "未提供"}{c.effects.owner_confirmation_required ? " · 本次决定需要明确确认负责人变化" : " · 未要求负责人变更确认"}</dd>
      <dt>安全标签</dt><dd>{c.effects.security_tags.length ? c.effects.security_tags.map(tag => tag.dimension_name + " / " + tag.name).join("；") : "未提供安全标签"}</dd>
      <dt>来源关联</dt><dd>{c.effects.source_relation_count} 项关联；已提供精确来源版本 {c.effects.source_version_ids.length} 项。版本名称未提供，详见高级核验信息。</dd></dl>
    {changes.length > 0 && <section role="status" aria-label="与上次展示快照对比"><h4>快照发生变化 · 原确认已撤销</h4><ul>{changes.map(change => <li key={change.key}><strong>{change.label}</strong>：{change.before} → {change.after}</li>)}</ul><p>请重新核对当前目标、受众、来源与内容，再作决定。</p></section>}
    <details><summary style={{ minHeight: 44, display: "list-item", padding: "12px 0", cursor: "pointer" }}>高级核验信息 · UUID、修订与摘要</summary>
      <dl><dt>内容 SHA-256</dt><dd><code>{c.content_hash}</code></dd><dt>策略 SHA-256</dt><dd><code>{c.policy_summary.policy_digest}</code></dd><dt>目标 ID</dt><dd><code>{target.id}</code></dd>
        <dt>权限修订</dt><dd>空间 {c.policy_summary.space_revision}；文件 {c.policy_summary.file_revision ?? "未提供"}；授权 epoch {c.policy_summary.authz_epoch}</dd>
        <dt>当前 / 请求负责人 ID</dt><dd><code>{c.effects.current_owner?.id || "未提供"}</code> / <code>{c.effects.requested_owner?.id || "未提供"}</code></dd>
        <dt>精确来源版本 ID</dt><dd>{c.effects.source_version_ids.length ? <ul>{c.effects.source_version_ids.map(id => <li key={id}><code>{id}</code></li>)}</ul> : "未提供来源版本"}</dd>
        {audience.filter(row => row.names?.length).map(row => <div key={row.key}><dt>{row.label} ID</dt><dd>{row.names?.map(person => <p key={person.id}>{person.name || "名称未提供"} · <code>{person.id}</code></p>)}</dd></div>)}
      </dl>
    </details>
  </section>;
}
