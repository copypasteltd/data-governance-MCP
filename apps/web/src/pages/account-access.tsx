import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router-dom";
import { api, ApiError, idempotencyKey, isAbort } from "../api";
import { prepareDurableOperation } from "../operation-ledger";
import { dateTime, record, text, type Row } from "../data";
import { useSession } from "../session";
import { Alert, Button, ErrorState, Field, Logo, PageHead, Panel } from "../ui";
import layout from "../dashboard.module.css";
import s from "./pages.module.css";

// ACCOUNT_LIFECYCLE_START
export type AccountMode = "request-reset" | "consume-reset" | "accept-invitation" | "create-invitation";
export function accountLifecycleRequest(mode: AccountMode, input: Record<string, string>, signedIn: boolean) {
  if (mode === "request-reset") return { path: "/auth/password-reset/request", public: true, body: { email: input.email } };
  if (mode === "consume-reset") return { path: "/auth/password-reset/consume", public: true, body: { token: input.token, new_password: input.new_password } };
  if (mode === "accept-invitation") return { path: "/auth/invitations/consume", public: !signedIn, body: { token: input.token, ...(input.name ? { name: input.name } : {}), ...(!signedIn && input.password ? { password: input.password } : {}) } };
  return { path: "/api/v1/member-invitations", public: false, body: { email: (input.email ?? "").trim().toLowerCase(), ...(input.name ? { name: input.name.trim() } : {}), roles: [input.role], expires_in_seconds: 86400 } };
}
export function resetRequestNotice(_result: Record<string, unknown>) {
  return "如账号可用，将通过受控渠道提供重置指引。请求受理不表示邮件投递完成，也不确认该账号是否存在。";
}
// ACCOUNT_LIFECYCLE_END

export default function AccountAccess() {
  const location = useLocation(), session = useSession();
  const mode: AccountMode = location.pathname.startsWith("/app/") ? "create-invitation" : location.pathname.endsWith("/invitation") ? "accept-invitation" : location.pathname.endsWith("/reset-request") ? "request-reset" : "consume-reset";
  const titles: Record<AccountMode, string> = { "create-invitation": "邀请成员加入企业", "accept-invitation": "接受企业邀请", "request-reset": "请求账号恢复指引", "consume-reset": "设置新的登录密码" };
  const [pending, setPending] = useState(false), [error, setError] = useState<unknown>(null), [result, setResult] = useState<Row | null>(null);
  const [unknown, setUnknown] = useState(false), [operationRef, setOperationRef] = useState<string | null>(null);
  const form = useRef<HTMLFormElement>(null), request = useRef<AbortController | null>(null);
  const operation = useRef<{ input: string; key: string } | null>(null);
  useEffect(() => { setError(null); setResult(null); setUnknown(false); setOperationRef(null); operation.current = null; form.current?.reset(); return () => { request.current?.abort(); form.current?.reset(); }; }, [mode, session.generation]);
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (pending || unknown) return;
    const element = event.currentTarget, values = new FormData(element);
    const input: Record<string, string> = Object.fromEntries(Array.from(values.entries()).filter((entry): entry is [string, string] => typeof entry[1] === "string"));
    const config = accountLifecycleRequest(mode, input, Boolean(session.actor));
    const safeOperationInput = mode === "create-invitation" ? JSON.stringify(config.body) : "";
    if (!operation.current || operation.current.input !== safeOperationInput) operation.current = { input: safeOperationInput, key: idempotencyKey() };
    const c = new AbortController(); request.current = c; setPending(true); setError(null); setResult(null);
    // Clear token/password DOM immediately, retaining neither in component state nor storage.
    for (const name of ["token", "password", "new_password"]) { const field = element.elements.namedItem(name); if (field instanceof HTMLInputElement) field.value = ""; }
    try {
      if (mode === "create-invitation") { const prepared = await prepareDurableOperation(api, { operation: "member.invitation", key: operation.current.key, body: config.body, signal: c.signal }); if (c.signal.aborted) return; setOperationRef(prepared.id); }
      const response = await api.request<Row>(config.path, { method: "POST", public: config.public, body: config.body, idempotencyKey: operation.current.key, signal: c.signal });
      if (c.signal.aborted) return;
      const value = record(response.data);
      if (mode === "request-reset" && value.accepted !== true) throw new ApiError(200, "INVALID_RESPONSE", "尚未确认请求受理，请稍后查询。");
      // Only a documented metadata allowlist is rendered. A token is never persisted or echoed.
      setResult({ accepted: value.accepted, changed: value.changed, sign_in_required: value.sign_in_required, id: value.id, expires_at: value.expires_at, delivery: value.delivery, token_delivered: value.token_delivered });
      if (mode === "consume-reset") await session.refresh(true);
      element.reset();
    } catch (failure) {
      if (!c.signal.aborted && !isAbort(failure)) { setError(failure); if (mode !== "request-reset" && (!(failure instanceof ApiError) || failure.status >= 500 || failure.code === "INVALID_RESPONSE")) setUnknown(true); }
    } finally { if (!c.signal.aborted) setPending(false); }
  }
  const admin = mode === "create-invitation";
  const body = <>
    <PageHead eyebrow="IDENTITY / ACCOUNT LIFECYCLE" title={titles[mode]} description="恢复账号、加入企业与日常资料权限分别校验。安全交付凭据不会保存在浏览器或出现在链接参数中。" />
    {admin && !session.can("manage", ["tenant_admin"]) ? <Alert tone="warning">成员邀请需要当前企业管理员职责。平台管理员身份不自动授予企业邀请权。</Alert> : <Panel title={titles[mode]}>
      <form ref={form} onSubmit={submit} className={s.contentPad + " formStack"}>
        {mode === "request-reset" || admin ? <Field label="账号邮箱" required><input name="email" type="email" autoComplete="username" required maxLength={254} /></Field> : <Field label="由管理员安全交付的一次性令牌" required hint="粘贴到此表单，仅作为 POST body 提交；不要放在 URL、工单或公开聊天中。"><input name="token" type="password" autoComplete="off" required maxLength={512} /></Field>}
        {(admin || mode === "accept-invitation") && <Field label="姓名（可选）"><input name="name" autoComplete="name" maxLength={100} /></Field>}
        {admin && <Field label="本次授予的企业角色" required><select name="role" defaultValue="employee"><option value="employee">员工</option><option value="operator">操作员</option><option value="publisher">发布审核职责</option><option value="auditor">审计员</option><option value="space_manager">空间负责人</option><option value="tenant_admin">企业管理员（谨慎确认）</option></select></Field>}
        {(mode === "consume-reset" || mode === "accept-invitation" && !session.actor) && <Field label={mode === "consume-reset" ? "新的登录密码" : "新账号密码"} required hint="至少12位，不设默认密码；已有账号请先登录本人会话后再接受邀请，不能用邀请重设原密码。"><input name={mode === "consume-reset" ? "new_password" : "password"} type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></Field>}
        {mode === "accept-invitation" && session.actor && <Alert>当前登录账号：{text(session.actor.email)}。加入已有账号必须匹配邀请与本人 Web 会话，并校验 CSRF；不会更换或重设密码。</Alert>}
        {admin && <Alert tone="warning">邀请只返回 ID、到期与安全投递状态。原始令牌由部署方私有 outbox / CLI 安全交付，页面不展示或缓存令牌，不宣称邮件已发送。</Alert>}
        <ErrorState error={error} />
        {unknown && <Alert tone="warning">此操作结果未知；不要重新生成令牌或重复创建邀请。{operationRef && <>原责任ID：<code>{operationRef}</code>。</>}<Link to="/app/operations">打开操作确认中心核对原请求</Link>，刷新或重新登录后仍可查询本人在当前企业的责任记录。</Alert>}
        {result && <Alert tone="success">{mode === "request-reset" ? resetRequestNotice(result) : admin ? <>邀请已创建。ID：<code>{text(result.id)}</code>；到期：{dateTime(result.expires_at)}。交付方式：{text(result.delivery)}。请通过私有安全渠道交付，而非浏览器存储。</> : "服务端已确认。请使用本人账号重新登录；旧会话和授权按服务端规则撤销。"}</Alert>}
        <div className="formActions"><Link to="/login" className="linkButton">返回登录</Link><Button type="submit" variant="primary" disabled={pending || unknown}>{pending ? "等待服务端确认…" : titles[mode] + "（明确提交）"}</Button></div>
      </form>
    </Panel>}
    <div className="inlineActions"><Link to="/account/reset-request">请求恢复指引</Link><Link to="/account/reset">使用重置令牌</Link><Link to="/account/invitation">接受邀请</Link></div>
  </>;
  return admin ? body : <main className={layout.contextPicker}><Link to="/login"><Logo /></Link>{body}</main>;
}
