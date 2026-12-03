import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { API, ApiError, api, idempotencyKey, mutate } from "../api";
import { ids, number, record, str, text, type Row } from "../data";
import { useOperation, useResource } from "../hooks";
import { useSession } from "../session";
import { Alert, Badge, Button, DetailList, ErrorState, Field, Loading, Panel, Receipt } from "../ui";

export function ChannelPolicyPanel() {
  const session = useSession();
  const permitted = session.actor?.kind === "web" && session.actor.roles.includes("tenant_admin");
  const resource = useResource<Row>(permitted ? API + "/channels" : null);
  const operation = useOperation();
  const [strict, setStrict] = useState(true), [clients, setClients] = useState(""), [purpose, setPurpose] = useState("");
  const [confirmed, setConfirmed] = useState(false), [error, setError] = useState<unknown>(null);
  const key = useRef(idempotencyKey());
  useEffect(() => {
    if (!resource.data) return;
    setStrict(resource.data.require_ai_client_approval === true);
    setClients(Array.isArray(resource.data.approved_ai_clients) ? resource.data.approved_ai_clients.join("\n") : "");
    setConfirmed(false);
  }, [resource.data]);
  useEffect(() => { key.current = idempotencyKey(); setConfirmed(false); }, [strict, clients, purpose]);
  if (!permitted) return null;
  async function submit(event: FormEvent) {
    event.preventDefault(); setError(null);
    try {
      const list = clients.split(/[\s,，]+/).filter(Boolean);
      if (list.length > 100 || new Set(list).size !== list.length || list.some(value => !/^[\x21-\x7e]{1,200}$/.test(value) || value.includes("*"))) throw new Error("最多100个不重复的精确客户端 ID，不允许空白、通配符 * 或控制字符。");
      if (purpose.trim().length < 3 || !confirmed) throw new Error("填写至少3字变更目的，并明确确认渠道影响。");
      const response = await operation.run(() => mutate(API + "/channels", { require_ai_client_approval: strict, approved_ai_clients: list, purpose: purpose.trim() }, { method: "PATCH", idempotencyKey: key.current }));
      if (response) { setConfirmed(false); resource.reload(); }
    } catch (error) { setError(error); }
  }
  return <Panel title="外部 AI 精确渠道准入"><div className="formStack" style={{ padding: 24 }}>
    <ErrorState error={resource.error} retry={resource.reload}/>
    {resource.loading ? <Loading/> : resource.data && <form className="formStack" onSubmit={submit}>
      <div className="inlineActions"><Badge>{resource.data.require_ai_client_approval ? "精确客户端批准模式" : "Legacy 企业 AI 总开关兼容模式"}</Badge><Badge>AI 总开关：{resource.data.ai_enabled === true ? "已启用" : "未启用"}</Badge></div>
      {resource.data.require_ai_client_approval !== true && <Alert tone="warning">{text(resource.data.warning, "Legacy 模式没有逐客户端批准，不得将企业 AI 总开关理解为每个客户端已获准。新企业默认精确准入，建议明确迁移。")}</Alert>}
      <Alert>此控件只管理企业的渠道准入，不改变 AI 总开关、OAuth scope、文件正文、原件、来源约束或发布状态。客户端必须先在服务端注册；精确批准仍不等于资料可外发。</Alert>
      <label className="checkLabel"><input type="checkbox" checked={strict} onChange={event => setStrict(event.target.checked)}/><span>要求当前企业逐个批准已注册的精确 AI 客户端 ID（推荐）</span></label>
      {!strict && <Alert tone="warning">你正在选择 Legacy 兼容准入，不是关闭 AI。若 AI 总开关已启用，兼容模式不要求逐客户端审批；这可能扩大外部渠道集合，请核对风险。</Alert>}
      <Field label="获准客户端 ID" hint="逗号或换行分隔，只填服务端已注册的精确 ID，不能填显示名或 *。"><textarea value={clients} onChange={event => setClients(event.target.value)} maxLength={21000} rows={5}/></Field>
      <Field label="变更目的" required><textarea required minLength={3} maxLength={2000} value={purpose} onChange={event => setPurpose(event.target.value)}/></Field>
      <label className="checkLabel"><input type="checkbox" required checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/><span>已核对准入模式与精确 ID。此次确认不授资料读取、下载、发布或来源解除许可。</span></label>
      <ErrorState error={error}/><ErrorState error={operation.error}/><Receipt result={operation.result} label="服务端已确认企业渠道策略；不代表 AI 总开关或文件权限发生改变"/>
      <div className="formActions"><Button onClick={resource.reload} disabled={operation.pending}>重新读取渠道配置</Button><Button type="submit" variant="primary" disabled={!confirmed || operation.pending}>{operation.pending ? "等待渠道策略回执…" : "保存当前企业渠道准入"}</Button></div>
    </form>}
  </div></Panel>;
}

export function RetaggingPanel({ file, onChanged }: { file: Row; onChanged: () => void }) {
  const session = useSession();
  const [tagText, setTagText] = useState(""), [reason, setReason] = useState(""), [planId, setPlanId] = useState("");
  const [plan, setPlan] = useState<Row | null>(null), [confirmed, setConfirmed] = useState(false), [error, setError] = useState<unknown>(null), [unknownCommit, setUnknownCommit] = useState(false);
  const operation = useOperation();
  const planKey = useRef(idempotencyKey());
  useEffect(() => { planKey.current = idempotencyKey(); setConfirmed(false); }, [tagText, reason]);
  if (session.actor?.kind !== "web" || !session.actor.roles.includes("tenant_admin")) return null;
  async function create(event: FormEvent) {
    event.preventDefault(); setError(null);
    try {
      const tag_ids = ids(tagText);
      if (tag_ids.length > 40 || new Set(tag_ids).size !== tag_ids.length || tag_ids.some(id => !/^[0-9a-fA-F-]{36}$/.test(id))) throw new Error("最多40个不重复的准确标签 UUID；空集合表示明确移除标签，但仍保留原来源安全交集。");
      if (!reason.trim()) throw new Error("填写重分类目的。");
      const response = await operation.run(() => mutate<Row>(API + "/files/" + str(file, "id") + "/tagging-plans", { tag_ids, reason: reason.trim() }, { idempotencyKey: planKey.current }));
      if (response) { setPlan(response.data); setPlanId(str(response.data, "id")); setUnknownCommit(false); }
    } catch (error) { setError(error); }
  }
  async function load() {
    setConfirmed(false);
    const response = await operation.run(() => api.request<Row>(API + "/tagging-plans/" + encodeURIComponent(planId)));
    if (response) { setPlan(old => old?.id === response.data.id ? { ...old, ...response.data } : response.data); setUnknownCommit(false); }
  }
  async function commit() {
    if (!plan || !confirmed) return;
    setUnknownCommit(true);
    const response = await operation.run(() => mutate<Row>(API + "/tagging-plans/" + str(plan, "id") + "/commit", { snapshot_digest: plan.snapshot_digest }, { revision: number(plan.file_revision), idempotencyKey: str(plan, "id").replaceAll("-", "_") + "_commit" }));
    setConfirmed(false);
    if (response) { setPlan(old => ({ ...old, ...response.data })); setUnknownCommit(false); onChanged(); }
  }
  const needsAttention = unknownCommit || ["preparing", "needs_attention"].includes(str(plan ?? {}, "state"));
  const snapshotChanged = operation.error instanceof ApiError && operation.error.status === 412;
  return <Panel title="标签重分类：新候选与企业重审"><div className="formStack" style={{ padding: 24 }}>
    <Alert>只对当前已放行的固定源版本创建新候选。重分类不修改原字节、不替换正式指针，不自动解除旧安全标签或来源交集；需要独立放行。</Alert>
    {!file.released_version_id ? <Alert tone="warning">当前文件尚无已放行版本，不能发起正式版重分类。</Alert> : !plan && <form className="formStack" onSubmit={create}>
      <Field label="拟定的新标签 ID 集合" hint="填写完整新集合，逗号 / 换行分隔；空集合须在预览中核对原安全条件仍保留。"><textarea value={tagText} onChange={event => setTagText(event.target.value)} maxLength={1600}/></Field>
      <Field label="重分类理由" required><textarea required minLength={1} maxLength={2000} value={reason} onChange={event => setReason(event.target.value)}/></Field>
      <Button type="submit" variant="primary" disabled={operation.pending}>只生成重分类影响计划</Button>
    </form>}
    <form className="toolbar" onSubmit={event => { event.preventDefault(); void load(); }}><Field label="原重分类计划 ID" hint="手动保存计划 ID 以恢复，先查原结果，不换 key 重放复制。"><input required maxLength={36} value={planId} onChange={event => setPlanId(event.target.value)}/></Field><Button type="submit" disabled={!planId || operation.pending}>查询原计划实际状态</Button></form>
    {plan && <><DetailList data={plan} fields={[["id", "计划 ID"], ["state", "实际阶段"], ["source_version_id", "原已放行精确版本"], ["file_revision", "基础文件修订"], ["snapshot_digest", "受审影响摘要"], ["candidate_id", "新待审候选"], ["before_tag_ids", "原标签集合"], ["after_tag_ids", "新标签集合"], ["retained_source_security_tag_ids", "仍保留的原安全标签"], ["expires_at", "计划到期"]]}/>
      {plan.before_tag_ids === undefined && <Alert tone="warning">恢复查询只返回计划状态与拟定 tag_ids，未返回原影响明细时不得补造。需核对原预览与服务端当前快照；确认提交时仍会重验摘要。</Alert>}
      <Alert>新集合：<code>{text(plan.tag_ids)}</code>。即使移除标签，原固定源版本与安全约束仍通过来源交集保留，不是独立降密。</Alert>
      {needsAttention && <Alert tone="warning">当前操作已开始或结果未知。保留原计划 ID 并查询 / 人工对账，不得新建计划或更换幂等键重复复制。needs_attention 不代表回滚或已经释放容量。</Alert>}
      {snapshotChanged && <Alert tone="warning">412：基础版本、目录、策略或标签快照已改变。先查询原计划是否已发生副作用；确认仍未开始后再重新生成影响计划。</Alert>}
      {plan.state === "planned" && !needsAttention && !snapshotChanged && <><label className="checkLabel"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/><span>已核对 before / after、保留的旧安全限制与新候选重审效果。只确认提交该摘要，不批准正式放行。</span></label><Button variant="primary" disabled={!confirmed || operation.pending || !/^[a-f0-9]{64}$/.test(str(plan, "snapshot_digest"))} onClick={() => void commit()}>确认冻结计划并创建新待审候选</Button></>}
      {plan.candidate_id && <Alert>服务端已返回新候选 {text(plan.candidate_id)}，当前正式版本 {text(file.released_version_id)} 不因提交自动替换。<Link to="/app/reviews" className="linkButton">前往企业审核</Link></Alert>}
      {plan.state === "planned" && !needsAttention && <Button disabled={operation.pending} onClick={() => { setPlan(null); setConfirmed(false); planKey.current = idempotencyKey(); }}>放弃此预览，重新生成计划（不重放已开始任务）</Button>}
    </>}
    <ErrorState error={error}/><ErrorState error={operation.error}/><Receipt result={operation.result} label="服务端已确认当前阶段，请核对实际 state；提交不等于放行"/>
  </div></Panel>;
}
