import { useEffect, useRef, useState } from "react";
import { API, api, ApiError, idempotencyKey, isAbort, mutate } from "../api";
import { dateTime, record, rows, str, text, type Row } from "../data";
import { useOperation, usePaged } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  DetailList,
  Dialog,
  ErrorState,
  Field,
  Loading,
  PageHead,
  Panel,
  Receipt,
  ScopeCard,
} from "../ui";
import { FormDialog, ListPanel } from "./shared";
import s from "./pages.module.css";
// IDENTITY_REVOKE_START
export type RevocationAttempt = { id: string; key: string; state: "ready" | "success" | "failed" | "unknown" };
export function identityState(item: Record<string, unknown>, now = Date.now()): string {
  if (item.revoked_at || item.state === "revoked") return "revoked";
  if (item.state === "expired") return "expired";
  const expiry = typeof item.expires_at === "string" ? Date.parse(item.expires_at) : NaN;
  if (Number.isFinite(expiry)) return expiry <= now ? "expired" : "active";
  return item.state === "active" ? "active" : "unknown";
}
export async function reconcileRevocation(item: RevocationAttempt, operations: {
  query: (id: string) => Promise<Record<string, unknown>>;
  revoke: (id: string, key: string) => Promise<unknown>;
}): Promise<RevocationAttempt> {
  if (item.state === "success") return item;
  if (item.state === "unknown") {
    try {
      const current = identityState(await operations.query(item.id));
      if (current === "revoked") return { ...item, state: "success" };
      if (current !== "active") return item;
    } catch { return item; }
  }
  try { await operations.revoke(item.id, item.key); return { ...item, state: "success" }; }
  catch (failure) {
    const error = failure as { status?: number; code?: string };
    return { ...item, state: !error.status || error.status >= 500 || error.code === "INVALID_RESPONSE" ? "unknown" : "failed" };
  }
}
// IDENTITY_REVOKE_END
export default function Profile() {
  const session = useSession();
  const sessions = usePaged(API + "/me/sessions");
  const [grantState, setGrantState] = useState("all");
  const grants = usePaged(API + "/me/grants", { state: grantState }, "cursor");
  const revocations = useRef(new Map<string, RevocationAttempt>());
  const collections = usePaged(API + "/collections");
  const [password, setPassword] = useState(false),
    [revoking, setRevoking] = useState<Row | null>(null);
  const op = useOperation();
  const mcp = window.location.origin + "/mcp";
  return (
    <>
      <PageHead
        eyebrow="ACCOUNT / PROFILE"
        title="账户与连接"
        description="查看本人身份、会话与收藏引用。撤销会话不等于追回已经显示或复制的资料。"
      />
      <div className="stack">
        <div className="splitGrid">
          <Panel title="当前身份">
            <DetailList
              data={(session.actor ?? {}) as unknown as Row}
              fields={[
                ["name", "姓名"],
                ["email", "邮箱"],
                ["id", "稳定账号 ID"],
                ["tenant_id", "当前企业"],
                ["roles", "当前角色"],
                ["session_id", "当前 Web 会话"],
              ]}
            />
            <div className={s.contentPad}>
              <p className="hint">近期认证有效至：{dateTime(session.recentUntil)}（仅服务端当前会话状态）</p>
              <Button onClick={() => setPassword(true)}>修改登录密码</Button>
              {session.can("manage", ["tenant_admin"]) && <a href="/app/account-access" className="linkButton">邀请企业成员（安全交付）</a>}
            </div>
          </Panel>
          <ScopeCard
            version="个人授权绑定所选企业"
            scope="只显示本人及职责范围"
            channel="Web / OAuth MCP"
          />
        </div>
        <Panel
          title="本人 Web 登录会话（独立于 OAuth 授权）"
          aside={
            <Button variant="ghost" onClick={sessions.reload}>
              刷新
            </Button>
          }
        >
          <ListPanel
            resource={sessions}
            columns={[
              {
                key: "kind",
                label: "类型",
                render: (r) => <Badge>{text(r.kind ?? r.type, "Web")}</Badge>,
              },
              {
                key: "client_name",
                label: "调用方",
                render: (r) => text(r.client_name ?? r.client_id, "本实例 Web"),
              },
              {
                key: "scopes",
                label: "范围",
                render: (r) =>
                  Array.isArray(r.scopes)
                    ? r.scopes.join(", ")
                    : text(r.scopes),
              },
              {
                key: "expires_at",
                label: "到期时间",
                render: (r) => dateTime(r.expires_at),
              },
              {
                key: "state",
                label: "状态",
                render: (r) => <Badge value={identityState(r)} />,
              },
            ]}
            actions={(r) => (
              <Button
                variant="danger"
                onClick={() => setRevoking({ ...r, identity_kind: "session" })}
                disabled={Boolean(r.revoked_at)}
              >
                {r.current === true ? "撤销当前登录" : "撤销 Web 会话"}
              </Button>
            )}
          />
        </Panel>
        <Panel title="本人 OAuth / MCP 委托授权" aside={<Button variant="ghost" onClick={grants.reload}>刷新授权</Button>}>
          <div className={s.contentPad}><Field label="授权状态"><select value={grantState} onChange={event => setGrantState(event.target.value)}><option value="all">全部历史状态</option><option value="active">当前有效</option></select></Field></div>
          <ListPanel resource={grants} columns={[
            { key: "client_id", label: "真实 client", render: row => <><strong>{text(row.client_name ?? row.client_id)}</strong><p className="hint"><code>{text(row.client_id)}</code></p></> },
            { key: "tenant_id", label: "绑定企业", render: row => <code>{text(row.tenant_id)}</code> },
            { key: "resource", label: "授权 resource（非文件权限）" },
            { key: "scopes", label: "实际 scopes", render: row => Array.isArray(row.scopes) ? row.scopes.map(value => text(value)).join(", ") : text(row.scopes) },
            { key: "expires_at", label: "到期时间", render: row => dateTime(row.expires_at) },
            { key: "state", label: "当前状态", render: row => <Badge value={identityState(row)} /> },
          ]} actions={row => <Button variant="danger" disabled={identityState(row) !== "active"} onClick={() => setRevoking({ ...row, identity_kind: "grant" })}>撤销该 OAuth 授权</Button>} />
          <div className={s.contentPad}><Alert>Web 会话退出与 OAuth 委托撤销分别管理；scope、client 或 resource 不等于文件读权。授权撤销不追回已经输出的内容。</Alert></div>
        </Panel>
        <Panel title="标准 MCP 连接">
          <div className={s.contentPad + " formStack"}>
            <Field
              label="当前实例 MCP 地址"
              hint="请向管理员核实生产 PUBLIC_BASE_URL，不能把本机地址发给外部客户端。"
            >
              <input readOnly value={mcp} onFocus={(e) => e.target.select()} />
            </Field>
            <p className="hint">
              通过个人 OAuth + PKCE 授权。scope 不代替文件权限，MCP session ID
              不授身份。外部输出仍需企业批准渠道与用途。
            </p>
            <div className="inlineActions">
              <a href="/developers/mcp" className="linkButton">
                接入说明与错误恢复
              </a>
              <a href="/developers/skill" className="linkButton">
                指引性 skill
              </a>
              <a href="/developers/extension" className="linkButton">
                Chrome 扩展边界
              </a>
            </div>
          </div>
        </Panel>
        <ErrorState error={op.error} />
        <Receipt result={op.result} />
        <Panel title="个人收藏引用">
          <ListPanel
            resource={collections}
            columns={[
              {
                key: "title",
                label: "引用",
                render: (r) => text(r.title ?? r.name, "受控引用"),
              },
              {
                key: "resources",
                label: "受控版本",
                render: (r) => (
                  <div>
                    {rows(r.resources).map((v) => (
                      <p key={str(v, "version_id")}>
                        <a
                          href={"/app/files/" + str(v, "file_id")}
                          className="linkButton"
                        >
                          {text(v.title)}
                        </a>
                        <br />
                        <code>{text(v.version_id)}</code>
                      </p>
                    ))}
                  </div>
                ),
              },
              { key: "unavailable_count", label: "已无权来源数" },
              {
                key: "created_at",
                label: "收藏时间",
                render: (r) => dateTime(r.created_at),
              },
            ]}
            actions={(r) => (
              <Button
                variant="danger"
                disabled={op.pending}
                onClick={() =>
                  void op.run(
                    () =>
                      mutate(
                        API + "/collections/" + str(r, "id"),
                        {},
                        { method: "DELETE" },
                      ),
                    collections.reload,
                  )
                }
              >
                移除收藏
              </Button>
            )}
          />
        </Panel>
        <Alert>
          个人工作区属于企业知识体系，并非绝对私人保险箱。企业接管需要授权与审计；收藏不会复制原文或持久授予访问权。
        </Alert>
      </div>
      {password && (
        <FormDialog
          title="修改登录密码"
          path="/auth/password"
          fields={[
            {
              name: "current_password",
              label: "当前密码",
              type: "password",
              required: true,
              maxLength: 256,
            },
            {
              name: "new_password",
              label: "新密码",
              type: "password",
              required: true,
              minLength: 12,
              maxLength: 256,
              hint: "使用至少12位独立密码；不设置默认密码，不在本地保存。",
            },
          ]}
          onClose={() => setPassword(false)}
          onDone={() => void session.refresh()}
          intro={
            <Alert tone="warning">
              密码更新可能撤销旧会话，按服务端回执重新登录。
            </Alert>
          }
          submitLabel="确认更新密码"
        />
      )}
      {revoking && <RevokeIdentity item={revoking} attempts={revocations.current} onClose={() => setRevoking(null)} onDone={() => { sessions.reload(); grants.reload(); if (revoking.identity_kind === "session" && (revoking.current === true || revoking.id === session.actor?.session_id)) void session.refresh(); }} />}
    </>
  );
}
function RevokeIdentity({ item, attempts, onClose, onDone }: {
  item: Row; attempts: Map<string, RevocationAttempt>; onClose: () => void; onDone: () => void;
}) {
  const id = str(item, "id"), kind = item.identity_kind === "grant" ? "grants" : "sessions";
  const ledgerId = kind + ":" + id;
  const [attempt, setAttempt] = useState<RevocationAttempt>(() => attempts.get(ledgerId) ?? { id, key: idempotencyKey(), state: "ready" });
  const [pending, setPending] = useState(false), [error, setError] = useState<unknown>(null);
  const request = useRef<AbortController | null>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; request.current?.abort(); }; }, []);
  async function submit() {
    if (pending) return;
    const c = new AbortController(); request.current = c; setPending(true); setError(null);
    attempts.set(ledgerId, attempt);
    const next = await reconcileRevocation(attempt, {
      query: async originalId => (await api.request<Row>(API + "/me/" + kind + "/" + encodeURIComponent(originalId), { signal: c.signal })).data,
      revoke: async (originalId, key) => {
        attempts.set(ledgerId, { ...attempt, state: "unknown" });
        return mutate(API + "/me/" + kind + "/" + encodeURIComponent(originalId) + "/revoke", {}, { idempotencyKey: key, signal: c.signal });
      },
    });
    // Keep the original operation even if the dialog closes while transport settles.
    attempts.set(ledgerId, next);
    if (c.signal.aborted || !mounted.current) return;
    setAttempt(next); setPending(false);
    if (next.state === "success") onDone();
    else setError(new ApiError(next.state === "unknown" ? 0 : 409, next.state === "unknown" ? "REVOCATION_UNKNOWN" : "REVOCATION_NOT_CONFIRMED", next.state === "unknown" ? "结果未确认。下次先查询同一 ID；不可换键或把 404 / 无权当撤销成功。" : "服务端未确认撤销，请核对状态并再次明确确认。"));
  }
  return <Dialog title={kind === "grants" ? "撤销本人 OAuth 委托" : "撤销本人 Web 会话"} onClose={onClose} pending={pending}>
    <div className="formStack"><Alert tone="warning">只撤销当前精确记录 <code>{id}</code>。此授权不能再发起新访问；不会追回已显示或复制的资料。撤销当前 Web 会话后需要重新登录。</Alert>
      <DetailList data={item} fields={[["tenant_id", "绑定企业"], ["client_id", "客户端"], ["resource", "resource"], ["scopes", "scopes"], ["expires_at", "到期时间"]]} />
      <ErrorState error={error} />
      {attempt.state === "success" && <Alert tone="success">服务端已确认此记录撤销。</Alert>}
      <div className="formActions"><Button disabled={pending} onClick={onClose}>关闭</Button>{attempt.state !== "success" && <Button variant="danger" disabled={pending} onClick={() => void submit()}>{pending ? "查询 / 等待确认…" : attempt.state === "unknown" ? "先查询原 ID 后确认撤销" : "确认撤销此记录"}</Button>}</div>
    </div>
  </Dialog>;
}
