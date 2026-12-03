import { useEffect, useState, type FormEvent } from "react";
import { API, ApiError, api, mutate, type RequestOptions } from "../api";
import { dateTime, record, rows, text, type Row } from "../data";
import { useOperation, useResource } from "../hooks";
import { useSession } from "../session";
import { Alert, Badge, Button, DetailList, Empty, ErrorState, Field, Loading, PageHead, Panel, Receipt } from "../ui";

type Mode = "audit-integrity" | "takeovers" | "delegations";
const uuid = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const revision = (value: unknown) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const padded = { padding: 24, minWidth: 0, overflowWrap: "anywhere" as const };
function useWrite() {
  const operation = useOperation(), [uncertain, setUncertain] = useState(false);
  async function write(path: string, body: Row, options: RequestOptions, accept: (data: Row) => boolean) {
    if (operation.pending || uncertain) return null;
    setUncertain(true);
    const result = await operation.run(async () => {
      try {
        const response = await mutate<Row>(path, body, options);
        if (!accept(record(response.data))) throw new Error("回执字段不完整，结果未知；请先查询原记录，不要重复提交。");
        return response;
      } catch (error) {
        if (error instanceof ApiError && error.status >= 400 && error.status < 500) setUncertain(false);
        throw error;
      }
    });
    if (result) setUncertain(false);
    return result;
  }
  return { ...operation, write, uncertain, reconciled: () => setUncertain(false) };
}
function Feedback({ operation, label }: { operation: ReturnType<typeof useWrite>; label: string }) {
  return <><ErrorState error={operation.error}/><Receipt result={operation.result} label={label}/>
    {operation.uncertain && !operation.pending && <Alert tone="warning">写入结果未知，已锁定再次提交。先读取服务端当前状态、核对原记录；不要把超时当失败或更换请求重复提交。</Alert>}</>;
}
function Reason({ value, onChange, min = 3 }: { value: string; onChange: (value: string) => void; min?: number }) {
  return <Field label="操作理由（不含敏感正文）" required><textarea required minLength={min} maxLength={2000} value={value} onChange={event => onChange(event.target.value)} rows={3}/></Field>;
}
export default function GovernanceFinal({ mode }: { mode: Mode }) {
  const session = useSession(), actor = session.actor;
  if (session.loading) return <Loading/>;
  if (!actor || actor.kind !== "web" || !actor.tenant_id) return <Alert tone="warning">治理操作仅支持当前企业 Web 会话。</Alert>;
  return <div key={[mode, actor.tenant_id, actor.id, session.generation].join(":")} className="stack">
    {mode === "audit-integrity" ? <AuditIntegrity/> : mode === "takeovers" ? <Takeovers/> : <Delegations/>}
  </div>;
}
function AuditIntegrity() {
  const actor = useSession().actor!, admin = actor.roles.includes("tenant_admin"), allowed = admin || actor.roles.includes("auditor");
  const integrity = useResource<Row>(allowed ? API + "/audit-integrity?full=true" : null), retention = useResource<Row>(allowed ? API + "/audit-retention" : null);
  const operation = useWrite(), [days, setDays] = useState(""), [hold, setHold] = useState(false), [reason, setReason] = useState(""), [confirmed, setConfirmed] = useState(false);
  const [copyState, setCopyState] = useState(""), [copyError, setCopyError] = useState<unknown>(null);
  useEffect(() => { if (retention.data) { setDays(String(retention.data.retention_days)); setHold(retention.data.legal_hold === true); setConfirmed(false); operation.reconciled(); } }, [retention.data]);
  const data = record(integrity.data), checkpoint = record(data.external_checkpoint);
  const exportable = digest(checkpoint.head_hash) && typeof checkpoint.sequence === "string" && /^\d+$/.test(checkpoint.sequence) && typeof checkpoint.tenant_key === "string";
  const safeCheckpoint = { tenant_key: checkpoint.tenant_key, sequence: checkpoint.sequence, head_hash: checkpoint.head_hash, algorithm: "sha256", independent_storage_required: true };
  async function copy() {
    setCopyError(null); setCopyState("");
    try { if (!exportable) throw new Error("checkpoint 不完整，不能复制。"); await navigator.clipboard.writeText(JSON.stringify(safeCheckpoint, null, 2)); setCopyState("已复制链头元数据；请保存至独立外部存储。"); }
    catch (error) { setCopyError(error); }
  }
  async function save(event: FormEvent) {
    event.preventDefault(); if (!admin || !confirmed || !revision(retention.data?.revision)) return;
    await operation.write(API + "/audit-retention", { retention_days: Number(days), legal_hold: hold, reason: reason.trim(), confirm: true }, { method: "PATCH", revision: String(retention.data?.revision) }, value => revision(value.revision) && value.retention_days === Number(days) && value.legal_hold === hold);
    setConfirmed(false); retention.reload();
  }
  if (!allowed) return <Alert tone="warning">仅当前企业管理员或审计员可读取审计治理；服务端仍逐次重验当前职责与会话。</Alert>;
  return <><PageHead eyebrow="GOVERNANCE / AUDIT" title="审计完整性" description="只验证审计链与链头，不读取或展示文件正文。审计员只读，保留策略仅企业管理员可改。"/>
    <Panel title="有界链验证" aside={<Button onClick={() => { setCopyState(""); integrity.reload(); }} disabled={integrity.loading}>重新验证</Button>}><div className="formStack" style={padded}>
      <Alert>full=true 单次最多检查 10,000 条。coverage=page 或 unknown 不代表全链验证通过；legacy_unsealed 是未封链历史记录，不能补称已验证。</Alert>
      <ErrorState error={integrity.error} retry={integrity.reload}/>{integrity.loading ? <Loading/> : integrity.data ? <>
        <div className="inlineActions"><Badge>{data.status === "valid" && data.full_chain_verified === true ? "当前全链验证通过" : data.status === "invalid" ? "发现链不一致" : "验证范围有限 / 结果未知"}</Badge><Badge>coverage: {text(data.coverage, "unknown")}</Badge></div>
        <DetailList data={data} fields={[["status", "服务端状态"], ["checked", "本次检查条数"], ["legacy_unsealed", "历史未封链条数"], ["full_chain_verified", "全链已验证"], ["issues", "诊断代码"]]}/>
        <Alert tone="warning">哈希链只能检测不一致，不能阻止数据库所有者重算。链头必须独立保存；这不是区块链或外部公证。</Alert>
        <DetailList data={checkpoint} fields={[["tenant_key", "企业链标识"], ["sequence", "链头序号（字符串）"], ["head_hash", "链头 SHA-256"]]}/>
        <Button onClick={() => void copy()} disabled={!exportable}>复制 checkpoint（仅链头元数据）</Button>{copyState && <Alert>{copyState}</Alert>}<ErrorState error={copyError}/>
      </> : !integrity.error && <Empty title="未返回验证结果" description="结果未知，不能推定完整性通过。"/>}
    </div></Panel>
    <Panel title="独立审计保留策略"><div className="formStack" style={padded}>
      <Alert>此策略独立于正文保留；automatic_deletion=false，不会自动删除审计记录。法律保留是独立约束，不等同正文授权。</Alert>
      <ErrorState error={retention.error} retry={retention.reload}/>{retention.loading ? <Loading/> : retention.data ? <form className="formStack" onSubmit={save}>
        <DetailList data={retention.data} fields={[["revision", "当前修订"], ["updated_at", "最后更新"], ["automatic_deletion", "自动删除"], ["reason", "服务端记录的策略理由"]]}/>
        <Field label="保留天数（30—36,500）" required><input type="number" required min={30} max={36500} step={1} value={days} disabled={!admin || operation.pending} onChange={event => { setDays(event.target.value); setConfirmed(false); }}/></Field>
        <label className="checkLabel"><input type="checkbox" checked={hold} disabled={!admin || operation.pending} onChange={event => { setHold(event.target.checked); setConfirmed(false); }}/><span>法律保留 legal_hold</span></label>
        {admin ? <><Reason value={reason} onChange={value => { setReason(value); setConfirmed(false); }}/><label className="checkLabel"><input type="checkbox" required checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/><span>确认修改当前修订的审计策略，不触发自动清理。</span></label>
          <Button type="submit" variant="primary" disabled={operation.pending || operation.uncertain || !confirmed || !revision(retention.data.revision)}>{operation.pending ? "等待回执…" : "确认保存审计保留策略"}</Button></> : <Alert>审计员只读；修改须由当前企业管理员执行。</Alert>}
      </form> : !retention.error && <Empty title="保留策略未报告"/>}
      <Button onClick={retention.reload} disabled={operation.pending}>重新读取实际策略</Button><Feedback operation={operation} label="服务端已确认审计保留策略（不自动删除）"/>
    </div></Panel></>;
}
function ScopeFields({ personal, busy, onSubmit }: { personal: boolean; busy: boolean; onSubmit: (body: Row) => Promise<unknown> }) {
  const [space, setSpace] = useState(""), [source, setSource] = useState(""), [recipient, setRecipient] = useState(""), [expiry, setExpiry] = useState(""), [reason, setReason] = useState(""), [error, setError] = useState<unknown>(null);
  async function submit(event: FormEvent) {
    event.preventDefault(); setError(null);
    try {
      const expires = new Date(expiry), remaining = expires.getTime() - Date.now();
      if (!Number.isFinite(remaining) || remaining <= 0 || remaining > (personal ? 1 : 7) * 86400000) throw new Error(personal ? "有效期必须在未来24小时内。" : "有效期必须在未来7天内。");
      await onSubmit({ space_id: space.trim(), ...(personal ? { from_account_id: source.trim(), to_account_id: recipient.trim() } : { action: "review", recipient_id: recipient.trim() }), expires_at: expires.toISOString(), reason: reason.trim() });
    } catch (error) { setError(error); }
  }
  return <form className="formStack" onSubmit={submit}>
    <Field label={personal ? "个人工作区 UUID" : "非个人空间 UUID"} required><input required pattern={uuid} maxLength={36} value={space} onChange={event => setSpace(event.target.value)}/></Field>
    {personal && <Field label="已停用交出成员 UUID" required><input required pattern={uuid} maxLength={36} value={source} onChange={event => setSource(event.target.value)}/></Field>}
    <Field label="本企业接收成员 UUID" required><input required pattern={uuid} maxLength={36} value={recipient} onChange={event => setRecipient(event.target.value)}/></Field>
    <Field label="到期时间（当前设备本地时区）" hint={personal ? "审核计划未来24小时内到期；提交时转换为带时区 ISO 时间。" : "未来7天内到期；接收人须为当前有效审核成员。"} required><input type="datetime-local" required value={expiry} onChange={event => setExpiry(event.target.value)}/></Field>
    <Reason value={reason} onChange={setReason} min={personal ? 3 : 1}/><ErrorState error={error}/>
    <Button type="submit" variant="primary" disabled={busy}>{busy ? "等待服务端…" : personal ? "生成服务端元数据快照，提交双人审核" : "仅委派 review 审核范围"}</Button>
  </form>;
}
const validTakeover = (value: Row) => typeof value.id === "string" && revision(value.revision) && Number(value.revision) > 0 && value.snapshot_revision === value.revision && digest(value.snapshot_digest) && ["queued_review", "approved", "rejected", "revoked"].includes(String(value.state));
function Takeovers() {
  const actor = useSession().actor!, admin = actor.roles.includes("tenant_admin"), operation = useWrite(), lookup = useOperation();
  const [id, setId] = useState(""), [plan, setPlan] = useState<Row | null>(null), [reason, setReason] = useState(""), [confirmed, setConfirmed] = useState(false);
  async function load(event: FormEvent) {
    event.preventDefault(); setPlan(null); setConfirmed(false);
    const response = await lookup.run(async () => { const result = await api.request<Row>(API + "/personal-takeovers/" + encodeURIComponent(id.trim())); if (!validTakeover(record(result.data))) throw new Error("接管快照不完整，结果未知。"); return result; });
    if (response) { setPlan(response.data); operation.reconciled(); operation.clear(); }
  }
  async function create(body: Row) {
    const result = await operation.write(API + "/personal-takeovers", body, {}, validTakeover);
    if (result) { setPlan(result.data); setId(String(result.data.id)); setConfirmed(false); }
  }
  async function decide(decision: "approve" | "reject" | "revoke") {
    if (!plan || !admin || !confirmed || reason.trim().length < 3 || decision === "approve" && plan.requester_id === actor.id) return;
    const result = await operation.write(API + "/personal-takeovers/" + encodeURIComponent(String(plan.id)) + "/decisions", { decision, reason: reason.trim(), snapshot_digest: plan.snapshot_digest, snapshot_revision: plan.snapshot_revision }, { revision: String(plan.revision) }, value => validTakeover(value) && value.id === plan.id && value.state === ({ approve: "approved", reject: "rejected", revoke: "revoked" }[decision]));
    setConfirmed(false); if (result) setPlan(result.data);
  }
  const stale = operation.error instanceof ApiError && [409, 412].includes(operation.error.status);
  const state = plan?.state, busy = operation.pending || operation.uncertain || lookup.pending || stale, scope = record(plan?.scope);
  return <><PageHead eyebrow="GOVERNANCE / TAKEOVER" title="个人工作区接管" description="企业离职治理的元数据审批；申请人不得自批，必须另一位当前企业管理员批准。"/>
    <Alert tone="warning">先停用交出成员，接收人须有效。快照由服务端生成，仅显示 ID、修订、摘要与数量；不显示文件名、个人正文或原件。接管不绕过标签、来源、渠道或内容权限。</Alert>
    <Panel title="按记录 ID 查询当前状态"><div className="formStack" style={padded}>
      <form className="formStack" onSubmit={load}><Field label="接管记录 UUID" hint="后端没有接管列表接口；保存创建回执的 ID，结果不明先查询原记录。" required><input required pattern={uuid} maxLength={36} value={id} onChange={event => { setId(event.target.value); setPlan(null); setConfirmed(false); }}/></Field><Button type="submit" disabled={operation.pending || lookup.pending}>读取服务端当前快照</Button></form>
      <ErrorState error={lookup.error}/>{lookup.pending && <Loading/>}{!plan && !lookup.pending && !lookup.error && <Empty title="尚未读取接管记录" description="请输入原记录 ID；不推测个人空间或审批状态。"/>}
      {plan && <><Badge value={state}/><DetailList data={plan} fields={[["id", "接管记录"], ["requester_id", "申请管理员"], ["reviewer_id", "审核管理员"], ["from_account_id", "交出成员"], ["to_account_id", "接收成员"], ["space_id", "个人工作区"], ["revision", "当前修订"], ["snapshot_digest", "受审快照摘要"], ["expires_at", "计划到期"], ["reason", "治理理由"]]}/>
        <DetailList data={scope} fields={[["space_revision", "空间修订"], ["policy_digest", "策略摘要"], ["files", "文件数"], ["versions", "版本数"], ["directories", "目录数"], ["tags", "标签数"]]}/>
        {admin && (state === "queued_review" || state === "approved") && <><Reason value={reason} onChange={value => { setReason(value); setConfirmed(false); }}/><label className="checkLabel"><input type="checkbox" checked={confirmed} onChange={event => setConfirmed(event.target.checked)}/><span>已核对当前快照摘要与修订；服务端会再验当前职责、所有者、参与人及快照。</span></label>
          <div className="inlineActions">{state === "queued_review" ? <><Button variant="primary" disabled={busy || !confirmed || reason.trim().length < 3 || plan.requester_id === actor.id || Date.parse(String(plan.expires_at)) <= Date.now()} onClick={() => void decide("approve")}>由另一管理员批准</Button><Button variant="danger" disabled={busy || !confirmed || reason.trim().length < 3} onClick={() => void decide("reject")}>拒绝</Button></> : <Button variant="danger" disabled={busy || !confirmed || reason.trim().length < 3} onClick={() => void decide("revoke")}>撤销接管</Button>}</div>
          {plan.requester_id === actor.id && state === "queued_review" && <Alert tone="warning">你是申请人，自批按钮已禁用。请另一位当前企业管理员凭记录 ID 审核。</Alert>}</>}
      </>}
      {!admin && <Alert>当前身份不可创建或决定接管；仅可查询后端允许你访问的记录。</Alert>}
      {stale && <Alert tone="warning">服务端快照或状态已变更，审批按钮锁定；请重新读取本记录后核对，不可沿用旧快照。</Alert>}
      <Feedback operation={operation} label="服务端已确认接管当前阶段；请核对状态，不代表正文可读"/>
    </div></Panel>
    {admin && !plan && <Panel title="新建接管审核"><div style={padded}><ScopeFields personal busy={busy} onSubmit={create}/></div></Panel>}
  </>;
}
function Delegations() {
  const actor = useSession().actor!, admin = actor.roles.includes("tenant_admin"), canCreate = actor.roles.some(role => ["tenant_admin", "operator", "publisher"].includes(role));
  const [offset, setOffset] = useState(0), [direction, setDirection] = useState(""), [reason, setReason] = useState("");
  const resource = useResource<Row>(API + "/capability-delegations?limit=20&offset=" + offset + (direction ? "&direction=" + direction : "")), operation = useWrite();
  const items = rows(resource.data), next = resource.data?.next_offset;
  async function create(body: Row) {
    const result = await operation.write(API + "/capability-delegations", body, {}, value => typeof value.id === "string" && value.action === "review" && value.space_id === body.space_id && value.recipient_id === body.recipient_id);
    if (result) resource.reload();
  }
  async function revoke(item: Row) {
    const result = await operation.write(API + "/capability-delegations/" + encodeURIComponent(String(item.id)), { reason: reason.trim() }, { method: "DELETE" }, value => value.id === item.id && value.revoked === true);
    if (result) resource.reload();
  }
  return <><PageHead eyebrow="GOVERNANCE / DELEGATION" title="临时审核委派" description="只委派精确非个人空间的 review scope，不授予正文读取、下载或外部 AI 权限。"/>
    <Alert tone="warning">最长7天，不得自委派或转委派。授予人（grantor）失去当前原生审核资格、成员停用、策略失效或到期时立即失效；记录尚未撤销不等于当前有效。个人空间必须走独立 takeover 审批。</Alert>
    <Panel title="服务端可见的委派记录"><div className="formStack" style={padded}>
      <Field label="记录方向"><select value={direction} onChange={event => { setDirection(event.target.value); setOffset(0); }}><option value="">全部可见</option><option value="created">我创建的</option><option value="received">我收到的</option></select></Field>
      <Button onClick={resource.reload} disabled={resource.loading || operation.pending}>读取当前记录</Button><ErrorState error={resource.error} retry={resource.reload}/>
      {resource.loading ? <Loading/> : resource.data && items.length === 0 ? <Empty title="当前范围没有委派记录"/> : items.map(item => <Panel key={String(item.id)} title={String(item.id)}>
        <DetailList data={{ ...item, expiry_display: dateTime(item.expires_at) }} fields={[["creator_id", "授予人"], ["recipient_id", "接收人"], ["space_id", "精确空间"], ["action", "仅审核动作"], ["expiry_display", "到期时间"], ["revoked_at", "撤销时间"], ["reason", "理由"]]}/>
        <div style={padded}><Badge>{item.revoked_at ? "已撤销" : Date.parse(String(item.expires_at)) <= Date.now() ? "已到期" : "未撤销 / 当前资格仍需服务端重验"}</Badge>
          {(admin || item.creator_id === actor.id || item.recipient_id === actor.id) && !item.revoked_at && <Button variant="danger" disabled={operation.pending || operation.uncertain || !reason.trim()} onClick={() => void revoke(item)}>{item.recipient_id === actor.id ? "拒绝此审核委派" : "撤销此审核委派"}</Button>}</div>
      </Panel>)}
      <div className="inlineActions"><Button disabled={offset === 0 || resource.loading} onClick={() => setOffset(value => Math.max(0, value - 20))}>上一页</Button><Button disabled={typeof next !== "number" || resource.loading} onClick={() => { if (typeof next === "number") setOffset(next); }}>下一页</Button><span>当前第 {offset / 20 + 1} 页；仅当前页，非完整清单。</span></div>
      <Reason value={reason} onChange={setReason} min={1}/><Feedback operation={operation} label="服务端已确认审核委派操作，不授予正文访问"/>
      {operation.uncertain && !operation.pending && <Alert>请先刷新并核对创建人、接收人、空间、到期及理由，必要时人工对账；本页不会自动重放未知写入。</Alert>}
    </div></Panel>
    {canCreate ? <Panel title="新建精确审核范围"><div style={padded}><ScopeFields personal={false} busy={operation.pending || operation.uncertain} onSubmit={create}/></div></Panel> : <Alert>当前角色不可创建审核委派；接收人可拒绝，授予人或企业管理员可撤销，均由后端重验。</Alert>}
  </>;
}
export function DirectoryStateControl({ directory, onChanged }: { directory: Row; onChanged: () => void }) {
  const session = useSession(), actor = session.actor, operation = useWrite(), [reason, setReason] = useState("");
  const allowed = actor?.kind === "web" && actor.roles.some(role => ["tenant_admin", "space_manager"].includes(role));
  const known = ["active", "closed"].includes(String(directory.state)) && revision(directory.revision) && Number(directory.revision) > 0;
  useEffect(() => { operation.reconciled(); setReason(""); }, [directory.id, directory.revision, session.generation]);
  async function submit(event: FormEvent) {
    event.preventDefault(); if (!allowed || !known || !reason.trim()) return;
    const state = directory.state === "active" ? "closed" : "active";
    const result = await operation.write(API + "/directories/" + encodeURIComponent(String(directory.id)) + "/state", { state, reason: reason.trim() }, { method: "PUT", revision: String(directory.revision) }, value => value.id === directory.id && value.state === state && revision(value.revision));
    if (result) onChanged();
  }
  if (!allowed) return null;
  return <Panel title="目录状态治理"><form className="formStack" style={padded} onSubmit={submit}>
    <Alert>关闭只收紧目录访问，不删除字节；重新启用要求同空间全部祖先有效。服务端逐次验证管理职责、所有权、当前修订与祖先链。</Alert>
    <div className="inlineActions"><Badge value={directory.state}/><span>revision: {text(directory.revision)}</span></div>
    {!known && <Alert tone="warning">目录状态或修订未知，必须重新读取后再操作。</Alert>}<Reason value={reason} onChange={setReason} min={1}/>
    <Button type="submit" variant={directory.state === "active" ? "danger" : "primary"} disabled={!known || operation.pending || operation.uncertain || !reason.trim()}>{operation.pending ? "等待回执…" : directory.state === "active" ? "确认关闭目录" : "确认重新启用目录"}</Button>
    <Feedback operation={operation} label="服务端已确认目录状态；未删除任何字节"/>
  </form></Panel>;
}
