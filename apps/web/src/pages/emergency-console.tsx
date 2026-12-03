import { useEffect, useRef, useState } from "react";
import { API, api, idempotencyKey, mutate, isAbort } from "../api";
import { dateTime, record, rows, text, type Row } from "../data";
import { useResource } from "../hooks";
import { useSession } from "../session";
import { Alert, Button, DataTable, Dialog, ErrorState, Field, Loading, PageHead, Panel } from "../ui";

// EMERGENCY_SAFETY_START
export type EmergencyAttempt = { action: "pause" | "reconcile" | "revoke"; id?: string; key: string; body: Record<string, unknown>; state: "ready" | "pending" | "confirmed" | "unknown" | "reauth_required" | "failed"; result?: Record<string, unknown>; error?: string };
const validId = (value: unknown): value is string => typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
export function validEmergencyInput(input: Record<string, unknown>) {
  return ["space", "file", "version", "directory"].includes(String(input.target_type)) && validId(input.target_id) && typeof input.reason === "string" && input.reason.trim().length >= 3 && input.reason.trim().length <= 2000 && Object.keys(input).every(key => ["target_type", "target_id", "reason"].includes(key));
}
export function prepareEmergencyAttempt(action: EmergencyAttempt["action"], body: Record<string, unknown>, id: string | undefined, attempts: EmergencyAttempt[], key: string): EmergencyAttempt {
  const payload = (value: Record<string, unknown>) => JSON.stringify(Object.fromEntries(Object.keys(value).sort().map(name => [name, value[name]])));
  const previous = attempts.find(item => item.action === action && (action === "pause" ? payload(item.body) === payload(body) : item.id === id));
  return previous ?? { action, body, id, key, state: "ready" };
}
export function emergencyStatus(row: Record<string, unknown>) {
  if (row.state === "revoked" && row.audit_pending === false && typeof row.revoke_audit_id === "string") return "已撤销此暂停 · 不代表获得访问权限";
  if (row.audit_pending === true && row.state === "blocked_audit_pending") return "已暂停 · 审计待补记（未恢复）";
  if (row.state === "blocked" && row.audit_pending === false && validId(row.audit_id)) return "已暂停 · 审计已确认";
  return "状态未确认 · 不得假定已恢复";
}
export function emergencyResponseConfirmed(attempt: EmergencyAttempt, result: Record<string, unknown>) {
  if (!validId(result.id) || attempt.id && result.id !== attempt.id) return false;
  if (attempt.action === "revoke") return result.state === "revoked" && result.audit_pending === false && validId(result.revoke_audit_id);
  if (attempt.action === "reconcile") return result.audit_pending === false && validId(result.audit_id) && ["blocked", "revoked"].includes(String(result.state));
  const proof = result.state === "blocked_audit_pending" && result.audit_pending === true || result.state === "blocked" && result.audit_pending === false && validId(result.audit_id) || result.state === "revoked" && result.audit_pending === false && validId(result.audit_id) && validId(result.revoke_audit_id);
  return result.target_type === attempt.body.target_type && result.target_id === attempt.body.target_id && proof;
}
export async function performEmergencyAttempt(attempt: EmergencyAttempt, operations: { send: (item: EmergencyAttempt) => Promise<Record<string, unknown>> }): Promise<EmergencyAttempt> {
  // Only an explicit ready attempt may send. Reauth notifications and unknown-state queries never resend.
  if (attempt.state !== "ready") return attempt;
  if (!["pause", "reconcile", "revoke"].includes(attempt.action) || !/^[A-Za-z0-9_-]{16,80}$/.test(attempt.key) || attempt.action === "pause" && !validEmergencyInput(attempt.body) || attempt.action !== "pause" && !validId(attempt.id) || attempt.action === "revoke" && (typeof attempt.body.reason !== "string" || attempt.body.reason.trim().length < 3 || attempt.body.reason.length > 2000 || Object.keys(attempt.body).some(key => key !== "reason")) || attempt.action === "reconcile" && Object.keys(attempt.body).length > 0) return { ...attempt, state: "failed", error: "准确目标、原因或原操作键无效，本次未发送。" };
  try {
    const result = await operations.send(attempt);
    return { ...attempt, result, id: validId(result.id) && (!attempt.id || attempt.id === result.id) ? result.id : attempt.id, state: emergencyResponseConfirmed(attempt, result) ? "confirmed" : "unknown", error: undefined };
  } catch (failure) {
    const error = failure as { status?: number; code?: string };
    if (error.status === 428 && error.code === "REAUTH_REQUIRED") return { ...attempt, state: "reauth_required", error: "需要当前会话重新认证。完成后重新核对并手动确认；不会自动重放。" };
    const unknown = !error.status || error.status >= 500 || error.code === "INVALID_RESPONSE";
    return { ...attempt, state: unknown ? "unknown" : "failed", error: unknown ? "结果未知，请查询原操作状态。暂停可能已生效；不可当成已恢复。" : "服务端未确认此操作，请刷新当前状态并检查授权。" };
  }
}
// EMERGENCY_SAFETY_END
const targetLabels: Record<string, string> = { space: "空间及其资料", directory: "目录及其下级", file: "单一文件", version: "精确版本" };
const actionLabels = { pause: "紧急暂停", reconcile: "补记审计", revoke: "撤销暂停" };
export default function EmergencyConsole() {
  const session = useSession();
  const allowed = Boolean(session.actor?.tenant_id && session.actor.kind === "web" && session.actor.roles.includes("tenant_admin"));
  const [offset, setOffset] = useState(0);
  const list = useResource<Row>(allowed ? API + "/emergency-denials?limit=20&offset=" + offset : null, [session.generation]);
  const [type, setType] = useState("version"), [target, setTarget] = useState(""), [reason, setReason] = useState("");
  const [draft, setDraft] = useState<EmergencyAttempt | null>(null), [confirmed, setConfirmed] = useState(false);
  const [attempts, setAttempts] = useState<EmergencyAttempt[]>([]), [querying, setQuerying] = useState(false), [error, setError] = useState<unknown>(null);
  const [recent, setRecent] = useState(false);
  const controller = useRef<AbortController | null>(null), alive = useRef(true), sending = useRef(false);
  useEffect(() => { alive.current = true; return () => { alive.current = false; controller.current?.abort(); }; }, []);
  useEffect(() => {
    const refreshRecent = () => setRecent(Boolean(session.recentUntil && Date.parse(session.recentUntil) > Date.now()));
    refreshRecent(); const timer = window.setInterval(refreshRecent, 1000); return () => window.clearInterval(timer);
  }, [session.recentUntil]);
  useEffect(() => api.subscribeSecurity(event => { if (event.type === "reauthenticated" || event.type === "reauth-required") { setConfirmed(false); list.reload(); } }), [list.reload]);
  useEffect(() => { setDraft(null); setConfirmed(false); setAttempts([]); controller.current?.abort(); }, [session.generation]);
  const save = (attempt: EmergencyAttempt) => setAttempts(old => [attempt, ...old.filter(item => item.key !== attempt.key)]);
  function prepare(action: EmergencyAttempt["action"], row?: Row) {
    setConfirmed(false); setError(null);
    const body = action === "pause" ? { target_type: type, target_id: target.trim(), reason: reason.trim() } : action === "revoke" ? { reason: "" } : {};
    const next = prepareEmergencyAttempt(action, body, typeof row?.id === "string" ? row.id : undefined, attempts, idempotencyKey());
    setDraft({ ...next, result: next.result ?? row });
  }
  async function send() {
    if (!draft || !confirmed || !session.recentUntil || Date.parse(session.recentUntil) <= Date.now() || !recent || sending.current || ["pending", "unknown", "confirmed"].includes(draft.state)) return;
    const item = { ...draft, state: "ready" as const }; sending.current = true;
    setDraft({ ...item, state: "pending" }); save({ ...item, state: "pending" }); setConfirmed(false);
    const c = new AbortController(); controller.current = c;
    const result = await performEmergencyAttempt(item, { send: async original => {
      const path = original.action === "pause" ? API + "/emergency-denials" : API + "/emergency-denials/" + original.id + (original.action === "reconcile" ? "/reconcile-audit" : "/revoke");
      const response = await mutate<Row>(path, original.body, { idempotencyKey: original.key, signal: c.signal });
      return response.data;
    } });
    sending.current = false;
    if (c.signal.aborted || !alive.current) return;
    save(result); setDraft(result); list.reload();
  }
  async function query(attempt: EmergencyAttempt) {
    if (querying || sending.current) return;
    setQuerying(true); setError(null); const c = new AbortController(); controller.current = c;
    try {
      const path = attempt.id ? API + "/emergency-denials/" + attempt.id : API + "/emergency-denials/by-operation/" + encodeURIComponent(attempt.key);
      const response = await api.request<Row>(path, { signal: c.signal });
      if (c.signal.aborted || !alive.current) return;
      const next = { ...attempt, id: validId(response.data.id) && (!attempt.id || attempt.id === response.data.id) ? response.data.id : attempt.id, result: response.data, state: emergencyResponseConfirmed(attempt, response.data) ? "confirmed" as const : attempt.state, error: undefined };
      save(next); if (draft?.key === next.key) { setDraft(next); setConfirmed(false); } list.reload();
    } catch (failure) { if (!isAbort(failure)) setError(failure); }
    finally { if (!c.signal.aborted && alive.current) setQuerying(false); }
  }
  if (!allowed) return <Alert tone="warning">紧急暂停控制台仅限当前企业的 Web 管理员。这里的入口不授予后端权限。</Alert>;
  const pending = draft?.state === "pending";
  const draftLocked = Boolean(draft && attempts.some(item => item.key === draft.key && item.state !== "ready"));
  const canSend = draft && (draft.action === "reconcile" || draft.action === "pause" && validEmergencyInput(draft.body) || draft.action === "revoke" && typeof draft.body.reason === "string" && draft.body.reason.trim().length >= 3);
  return <>
    <PageHead eyebrow="GOVERNANCE / EMERGENCY" title="紧急暂停控制台" description="先收紧、后补记。暂停可在审计故障时生效，撤销暂停必须与审计共同提交；不是授权捷径。" actions={<Button onClick={list.reload} disabled={list.loading || pending}>刷新暂停记录</Button>} />
    {!recent && <Alert tone="warning">当前会话未持有有效的近期再认证。请先完成再认证；本页不会自动重放任何暂停、补记或撤销请求。<div><Button onClick={() => api.notifySecurity({ type: "reauth-required", requestId: "" })}>完成当前会话再认证</Button></div></Alert>}
    <Panel title="创建准确范围的暂停">
      <form className="formStack" onSubmit={event => { event.preventDefault(); prepare("pause"); }}>
        <Field label="暂停目标类型"><select style={{ minHeight: 44 }} value={type} onChange={event => setType(event.target.value)}>{Object.entries(targetLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></Field>
        <Field label="准确目标 ID" required hint="只接受当前企业内的空间、目录、文件或版本 UUID，不接受通配符；服务端重新校验管理权限。"><input style={{ minHeight: 44 }} value={target} required maxLength={36} onChange={event => setTarget(event.target.value)} /></Field>
        <Field label="紧急暂停原因" required><textarea value={reason} minLength={3} maxLength={2000} required onChange={event => setReason(event.target.value)} /></Field>
        <Button type="submit" variant="danger" disabled={pending || !validEmergencyInput({ target_type: type, target_id: target.trim(), reason })}>核对范围后紧急暂停</Button>
      </form>
    </Panel>
    <div className="sectionGap"><Panel title="当前与历史暂停">
      {list.loading ? <Loading /> : list.error ? <ErrorState error={list.error} retry={list.reload} /> : <DataTable items={rows(list.data)} columns={[
        { key: "state", label: "状态（不靠颜色）", render: row => emergencyStatus(row) },
        { key: "target_type", label: "准确目标", render: row => <span>{targetLabels[text(row.target_type)] ?? "类型未提供"}<details><summary style={{ minHeight: 44, paddingTop: 12 }}>查看准确 ID</summary><code style={{ overflowWrap: "anywhere" }}>{text(row.target_id)}</code></details></span> },
        { key: "reason", label: "暂停原因" }, { key: "created_at", label: "创建时间", render: row => dateTime(row.created_at) },
      ]} actions={row => <>{row.audit_pending === true && row.state !== "revoked" && <Button disabled={pending} onClick={() => prepare("reconcile", row)}>核对并补记审计</Button>}{row.state !== "revoked" && <Button disabled={pending} onClick={() => prepare("revoke", row)}>核对撤销暂停</Button>}</>} />}
      <div className="formActions"><Button disabled={offset === 0 || list.loading || pending} onClick={() => setOffset(value => Math.max(0, value - 20))}>上一页</Button><span>第 {offset / 20 + 1} 页 · 每页 20 条</span><Button disabled={record(list.data).has_more !== true || list.loading || pending} onClick={() => setOffset(value => value + 20)}>下一页</Button></div>
    </Panel></div>
    <ErrorState error={error} />
    {attempts.length > 0 && <div className="sectionGap"><Panel title="本会话操作对账（不持久化秘密）"><ul>{attempts.map(item => <li key={item.key}><strong>{actionLabels[item.action]} · {item.state === "confirmed" && item.result ? emergencyStatus(item.result) : item.state === "pending" ? "等待服务端确认" : item.state === "reauth_required" ? "待重新认证（未自动重放）" : item.state === "unknown" ? "结果未知" : "未确认"}</strong><p>{item.error}</p><Button disabled={querying || pending} onClick={() => void query(item)}>只查询原操作状态</Button><details><summary style={{ minHeight: 44, paddingTop: 12 }}>原操作关联键</summary><code>{item.key}</code></details></li>)}</ul><p className="hint">关闭页面会清除本地对账项，不撤销已生效的暂停。未知结果只做查询，不按目标相似性假称本次成功。</p></Panel></div>}
    {draft && <Dialog title={actionLabels[draft.action] + " · 明确核对"} pending={pending} onClose={() => { setDraft(null); setConfirmed(false); }}>
      <div className="formStack"><Alert tone="warning">{draft.action === "revoke" ? "仅撤销这一条暂停，其他暂停与权限限制继续生效。审计待补记或未知结果不等于恢复。" : draft.action === "reconcile" ? "补记审计不会恢复访问。" : "只收紧准确目标的访问；不删除文件、不绕过现有权限。"}</Alert>
        <dl><dt>操作</dt><dd>{actionLabels[draft.action]}</dd><dt>准确目标 / 暂停记录</dt><dd><code style={{ overflowWrap: "anywhere" }}>{text(draft.body.target_id ?? draft.result?.target_id ?? draft.id)}</code></dd><dt>原因</dt><dd>{text(draft.body.reason ?? draft.result?.reason)}</dd></dl>
        {draft.action === "revoke" && <Field label="撤销原因" required><textarea value={text(draft.body.reason, "")} disabled={pending || draftLocked} minLength={3} maxLength={2000} onChange={event => { setDraft({ ...draft, body: { reason: event.target.value } }); setConfirmed(false); }} /></Field>}
        {draft.state === "confirmed" && draft.result && <Alert>{emergencyStatus(draft.result)}</Alert>}
        {draft.error && <Alert tone="warning">{draft.error}</Alert>}
        <label className="checkLabel" style={{ minHeight: 44 }}><input type="checkbox" checked={confirmed} disabled={pending || !recent || draft.state === "confirmed" || draft.state === "unknown"} onChange={event => setConfirmed(event.target.checked)} /><span>我已核对准确目标、影响与当前操作原因；仅执行这一项，不自动重放。</span></label>
        <div className="formActions"><Button disabled={pending} onClick={() => setDraft(null)}>关闭（不撤销已提交操作）</Button>{draft.state === "unknown" && <Button disabled={querying} onClick={() => void query(draft)}>只查询原操作状态</Button>}<Button variant="danger" disabled={pending || !recent || !confirmed || !canSend || draft.state === "unknown" || draft.state === "confirmed"} onClick={() => void send()}>{pending ? "等待服务端确认…" : "明确确认执行"}</Button></div>
      </div>
    </Dialog>}
  </>;
}
