import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { API, api, ApiError, idempotencyKey, isAbort, mutate, queryString } from "../api";
import {
  bytes,
  dateTime,
  ids,
  number,
  record,
  rows,
  str,
  text,
  type Row,
} from "../data";
import { useOperation, usePaged, useResource } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  DataTable,
  DetailList,
  Dialog,
  ErrorState,
  Field,
  Icon,
  Loading,
  PageHead,
  Panel,
  Receipt,
} from "../ui";
import { ActionDialog, FormDialog, ListPanel, RemoteSelect } from "./shared";
import s from "./pages.module.css";
import { PolicySimulator } from "./policy-simulator";
import{ChannelPolicyPanel}from"./final-controls";
import { RuleImpactControl } from "./rule-impact";
// TAG_EDITOR_PLAN_START
import { policySchema, uuid } from "@ekg/contracts";
export function tagEditorRequest(targetId: string | undefined, input: Record<string, unknown>) {
  const name = typeof input.name === "string" ? input.name.trim() : "";
  const parsed = policySchema.safeParse({ allow_groups: input.allow_groups, deny_groups: input.deny_groups });
  if (!name || name.length > 120 || !parsed.success) return null;
  const allow_groups = parsed.data.allow_groups ?? [], deny_groups = parsed.data.deny_groups ?? [];
  if (new Set(allow_groups).size !== allow_groups.length || new Set(deny_groups).size !== deny_groups.length) return null;
  const change = { name, allow_groups, deny_groups };
  if (targetId !== undefined) return uuid.safeParse(targetId).success ? { kind: "impact" as const, targetType: "tag" as const, targetId, change } : null;
  const dimension = uuid.safeParse(input.dimension_id);
  return dimension.success ? { kind: "create" as const, body: { dimension_id: dimension.data, ...change } } : null;
}
// TAG_EDITOR_PLAN_END
// GOVERNANCE_SAFETY_START
export function taskAllowedActions(task: Record<string, unknown>): ("retry" | "cancel")[] {
  return Array.isArray(task.allowed_actions) ? task.allowed_actions.filter((value): value is "retry" | "cancel" => value === "retry" || value === "cancel") : [];
}
export function taskRecoveryHint(task: Record<string, unknown>): string {
  const code = typeof task.error_code === "string" ? task.error_code : "";
  if (code === "STORAGE_PAUSED") return "存储已暂停：有权管理员恢复连接后，再按服务端允许动作重试。";
  if (code.includes("BUDGET_EXCEEDED")) return "资源预算阻塞：先调整预算或等待恢复，不循环提交重试。";
  if (code === "BLOCKED_CREDENTIALS") return "等待有效存储凭据：先修复连接并验证最小权限。";
  return "仅使用服务端 allowed_actions；结果未知时先查询原任务，不将 404 / 无权当作暂停或成功。";
}
const AUDIT_FILTER_KEYS = ["from", "until", "action", "actor_id", "resource_id", "version_id", "channel", "request_id", "outcome", "operation_id"];
export function auditFilters(input: Record<string, string>): Record<string, string> {
  return Object.fromEntries(AUDIT_FILTER_KEYS.flatMap(key => input[key] ? [[key, key === "action" ? input[key]!.trim() : input[key]!]] : []));
}
export function auditContentPath(value: Record<string, unknown>): string | null {
  if (value.state !== "ready") return null;
  const path = value.download_url ?? value.content_url;
  return typeof path === "string" && /^\/api\/v1\/audit-exports\/[A-Za-z0-9_-]+\/content$/.test(path) ? path : null;
}
export type AuditExportAttempt = { key: string; state: "new" | "unknown" | "ready" | "failed"; filters: Record<string, string>; export_id?: string; metadata?: Record<string, unknown> };
export async function reconcileAuditExport(attempt: AuditExportAttempt, operations: {
  status: (id: string) => Promise<Record<string, unknown>>;
  create: (filters: Record<string, string>, key: string) => Promise<Record<string, unknown>>;
}): Promise<AuditExportAttempt> {
  try {
    const value = attempt.export_id ? await operations.status(attempt.export_id) : await operations.create(attempt.filters, attempt.key);
    const id = typeof value.export_id === "string" ? value.export_id : typeof value.id === "string" ? value.id : attempt.export_id;
    return { ...attempt, export_id: id, metadata: value, state: value.state === "ready" ? "ready" : "unknown" };
  } catch (failure) {
    const error = failure as { status?: number; code?: string };
    // Existing/unknown requests never become safe to replace just because status is hidden.
    const unknown = attempt.state === "unknown" || Boolean(attempt.export_id) || !error.status || error.status >= 500 || error.code === "INVALID_RESPONSE";
    return { ...attempt, state: unknown ? "unknown" : "failed" };
  }
}
// GOVERNANCE_SAFETY_END
export default function Governance({ kind }: { kind: string }) {
  switch (kind) {
    case "tags":
      return <Tags />;
    case "tasks":
      return <Tasks />;
    case "access":
      return <Access />;
    case "audit":
      return <Audit />;
    case "handoffs":
      return <Handoffs />;
    case "settings":
      return <Settings />;
    default:
      return null;
  }
}
function Tags() {
  const dimensions = usePaged(API + "/tag-dimensions"),
    tags = usePaged(API + "/tags");
  const [create, setCreate] = useState<"dimension" | "tag" | null>(null),
    [editing, setEditing] = useState<Row | null>(null);
  const session = useSession();
  if (!session.can("manage", ["tenant_admin", "operator", "space_manager"]))
    return (
      <Alert tone="warning">
        标签与规则管理需要明确授权。普通自由文本标签不会自动赋予文件访问权。
      </Alert>
    );
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / TAGS"
        title="标签与规则"
        description="分类与安全用途明确区分。ANY / ALL 条件、拒绝优先与规则影响都需要有权人员核对。"
        actions={
          <>
            <Button onClick={() => setCreate("dimension")}>新建维度</Button>
            <Button variant="primary" onClick={() => setCreate("tag")}>
              <Icon name="plus" size={16} />
              新建标签
            </Button>
          </>
        }
      />
      <div className="stack">
        <Panel title="企业自定义维度">
          <ListPanel
            resource={dimensions}
            columns={[
              { key: "name", label: "维度" },
              {
                key: "kind",
                label: "用途",
                render: (r) => (
                  <Badge>
                    {r.kind === "security" ? "安全约束" : "普通分类"}
                  </Badge>
                ),
              },
              {
                key: "operator",
                label: "条件组合",
                render: (r) =>
                  r.operator === "ALL" ? "ALL · 满足全部" : "ANY · 满足任一",
              },
              {
                key: "id",
                label: "维度 ID",
                render: (r) => <code>{text(r.id)}</code>,
              },
            ]}
          />
        </Panel>
        <Panel title="标签值与绑定限制">
          <ListPanel
            resource={tags}
            columns={[
              { key: "name", label: "标签" },
              {
                key: "dimension_name",
                label: "所属维度",
                render: (r) => text(r.dimension_name ?? r.dimension_id),
              },
              {
                key: "allow_groups",
                label: "允许组",
                render: (r) =>
                  Array.isArray(r.allow_groups)
                    ? r.allow_groups.length + " 个组"
                    : "未设置",
              },
              {
                key: "deny_groups",
                label: "拒绝组",
                render: (r) =>
                  Array.isArray(r.deny_groups)
                    ? r.deny_groups.length + " 个组"
                    : "未设置",
              },
              { key: "revision", label: "修订" },
            ]}
            actions={(r) => (
              <Button onClick={() => setEditing(r)}>维护安全含义</Button>
            )}
          />
        </Panel>
        <Alert>
          分类标签不改变访问权。安全标签规则与文件绑定、降密或扩大受众需要独立权限和影响记录。空名单不是继承。
        </Alert>
      </div>
      {create === "dimension" && (
        <FormDialog
          title="新建自定义维度"
          path={API + "/tag-dimensions"}
          fields={[
            { name: "name", label: "维度名称", required: true, maxLength: 120 },
            {
              name: "kind",
              label: "用途",
              type: "select",
              initial: "classification",
              options: [
                { value: "classification", label: "普通分类（不授权）" },
                { value: "security", label: "安全约束（受控维护）" },
              ],
            },
            {
              name: "operator",
              label: "组合规则",
              type: "select",
              initial: "ANY",
              options: [
                { value: "ANY", label: "ANY · 任一值" },
                { value: "ALL", label: "ALL · 全部值" },
              ],
            },
          ]}
          onClose={() => setCreate(null)}
          onDone={dimensions.reload}
          intro={
            <Alert tone="warning">
              用途与组合规则有安全含义，不能用普通标签给自己扩权。
            </Alert>
          }
        />
      )}{" "}
      {(create === "tag" || editing) && (
        <TagEditor
          item={editing ?? undefined}
          onClose={() => {
            setCreate(null);
            setEditing(null);
          }}
          onDone={tags.reload}
        />
      )}
    </>
  );
}
function TagEditor({ item, onClose, onDone }: { item?: Row; onClose: () => void; onDone: () => void }) {
  const [dimension, setDimension] = useState(str(item ?? {}, "dimension_id"));
  const [name, setName] = useState(str(item ?? {}, "name"));
  const [allow, setAllow] = useState(Array.isArray(item?.allow_groups) ? item.allow_groups.join(", ") : "");
  const [deny, setDeny] = useState(Array.isArray(item?.deny_groups) ? item.deny_groups.join(", ") : "");
  const [checked, setChecked] = useState(false), [impactPending, setImpactPending] = useState(false);
  const op = useOperation();
  const proposal = tagEditorRequest(item ? str(item, "id") : undefined, { dimension_id: dimension, name, allow_groups: ids(allow), deny_groups: ids(deny) });
  const pending = op.pending || impactPending;
  const updated = () => { onDone(); onClose(); };
  return <Dialog title={item ? "维护标签安全含义 · 影响计划" : "新建标签"} wide onClose={onClose} pending={pending}>
    <form className="formStack" onSubmit={async event => {
      event.preventDefault();
      // Existing rules are applied only by RuleImpactControl using its exact current plan.
      if (pending || !checked || !proposal || proposal.kind !== "create") return;
      const response = await op.run(() => mutate(API + "/tags", proposal.body));
      if (response) updated();
    }}>
      <fieldset disabled={pending} style={{ border: 0, padding: 0, minWidth: 0 }} className="formStack">
        <legend>{item ? "拟议标签规则（尚未保存）" : "新标签"}</legend>
        <Field label="所属维度" required hint={item ? "既有标签维度不可变；影响提案不会包含 dimension_id。" : undefined}>
          <RemoteSelect path={API + "/tag-dimensions"} value={dimension} onChange={value => { setDimension(value); setChecked(false); }} required label="选择维度" disabled={Boolean(item) || pending} />
        </Field>
        <Field label="标签名称" required><input style={{ minHeight: 44 }} value={name} onChange={event => { setName(event.target.value); setChecked(false); }} required maxLength={120} /></Field>
        <Field label="允许组 ID" hint="逗号 / 换行分隔稳定 UUID。空名单不是继承，重复或无效组 ID 不生成提案。"><textarea value={allow} maxLength={4000} onChange={event => { setAllow(event.target.value); setChecked(false); }} /></Field>
        <Field label="拒绝组 ID"><textarea value={deny} maxLength={4000} onChange={event => { setDeny(event.target.value); setChecked(false); }} /></Field>
      </fieldset>
      <PolicySimulator policy={{ allow_groups: ids(allow), deny_groups: ids(deny) }} />
      {!proposal && <Alert tone="warning">名称、组 UUID 或名单格式无效。请修正后再预览；没有发送标签变更。</Alert>}
      {item ? <>
        <Alert tone="warning">既有标签只经影响计划保存。下方预览须核对全部历史影响，再以当前摘要明确应用；修改任何拟议字段会撤销旧计划与确认。</Alert>
        {proposal?.kind === "impact" && <RuleImpactControl key={JSON.stringify(proposal.change)} targetType={proposal.targetType} targetId={proposal.targetId} change={proposal.change} onPending={setImpactPending} onApplied={updated} />}
      </> : <label className="checkLabel" style={{ minHeight: 44 }}><input type="checkbox" checked={checked} disabled={pending} onChange={event => setChecked(event.target.checked)} /><span>我已核对新标签维度、安全用途和名单；创建不放宽现有资料的来源与空间权限。</span></label>}
      <ErrorState error={op.error} />
      <div className="formActions"><Button onClick={onClose} disabled={pending}>取消</Button>{!item && <Button type="submit" variant="primary" disabled={pending || !checked || !proposal}>{pending ? "等待服务端确认…" : "创建新标签"}</Button>}</div>
    </form>
  </Dialog>;
}
function Tasks() {
  const [filter, setFilter] = useState(""),
    [selected, setSelected] = useState<Row | null>(null),
    [cancel, setCancel] = useState<Row | null>(null);
  const list = usePaged(API + "/tasks", { state: filter || undefined });
  const op = useOperation();
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / TASKS"
        title="处理任务"
        description="检查、提取、持久存储、索引与企业审核是不同阶段。未知结果先查询，不盲目重复提交。"
        actions={<Button onClick={list.reload}>刷新状态</Button>}
      />
      <div className="toolbar">
        <Field label="任务状态">
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">全部有权任务</option>
            <option value="queued">排队中</option>
            <option value="running">处理中</option>
            <option value="failed">失败</option>
            <option value="waiting_retry">等待重试</option>
            <option value="blocked">阻塞（看错误码）</option>
            <option value="needs_attention">需人工处理</option>
            <option value="succeeded">已完成</option>
            <option value="cancelled">已取消</option>
          </select>
        </Field>
      </div>
      <ErrorState error={op.error} />
      <Receipt result={op.result} />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "kind",
              label: "任务",
              render: (r) => (
                <div>
                  {text(r.task_kind)}
                  <p className="hint">
                    <code>{text(r.id)}</code>
                  </p>
                </div>
              ),
            },
            {
              key: "state",
              label: "当前阶段",
              render: (r) => <Badge value={r.state} />,
            },
            { key: "error_code", label: "结构化错误码", render: row => <><code>{text(row.error_code)}</code><p className="hint">{taskRecoveryHint(row)}</p></> },
            { key: "attempts", label: "尝试次数" },
            {
              key: "progress",
              label: "进度",
              render: (r) =>
                r.progress === undefined ? "未报告" : text(r.progress),
            },
            {
              key: "created_at",
              label: "创建时间",
              render: (r) => dateTime(r.created_at),
            },
          ]}
          actions={(r) => (
            <>
              <Button onClick={() => setSelected(r)}>详情 / 恢复</Button>
              {taskAllowedActions(r).includes("cancel") && (
                <Button variant="danger" onClick={() => setCancel(r)}>
                  取消
                </Button>
              )}
            </>
          )}
        />
      </Panel>
      {selected && (
        <TaskDetail
          task={selected}
          onClose={() => setSelected(null)}
          onDone={list.reload}
        />
      )}{" "}
      {cancel && (
        <TaskDetail task={cancel} onClose={() => setCancel(null)} onDone={list.reload} />
      )}
    </>
  );
}
function TaskDetail({ task, onClose, onDone }: { task: Row; onClose: () => void; onDone: () => void }) {
  const path = API + "/tasks/" + str(task, "id");
  const data = useResource<Row>(path);
  const current = record(data.data);
  return <Dialog title="任务状态与可恢复动作" wide onClose={onClose}>
    <div className="formStack">
      {data.error ? <><Alert tone="warning">此任务不存在或当前无权查询（404 不披露存在性）。这不是暂停、预算阻塞或操作成功。</Alert><ErrorState error={data.error} retry={data.reload} /></> : data.loading ? <Loading /> : <>
        <DetailList data={current} fields={[["id", "任务 ID"], ["task_kind", "任务类型"], ["state", "当前状态"], ["error_code", "结构化错误码"], ["attempts", "尝试次数"], ["run_after", "下次可执行时间"], ["allowed_actions", "服务端允许动作"]]} />
        <Alert tone="warning">{taskRecoveryHint(current)}</Alert>
        <TaskActions task={current} path={path} onDone={() => { data.reload(); onDone(); }} />
        <div className="inlineActions"><Button onClick={data.reload}>查询实际状态</Button><Link to="/app/storage" className="linkButton">修复存储 / 凭据</Link></div>
      </>}
    </div>
  </Dialog>;
}
function TaskActions({ task, path, onDone }: { task: Row; path: string; onDone: () => void }) {
  const [pending, setPending] = useState(false), [unknown, setUnknown] = useState(false);
  const [error, setError] = useState<unknown>(null), [confirmed, setConfirmed] = useState(false);
  const operation = useRef<{ action: string; key: string } | null>(null);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);
  async function execute(action: "retry" | "cancel") {
    if (pending) return;
    const c = new AbortController(); request.current = c; setPending(true); setError(null); setConfirmed(false);
    try {
      const response = await api.request<Row>(path, { signal: c.signal });
      if (c.signal.aborted) return;
      if (unknown) { setUnknown(false); onDone(); return; } // Query only; another explicit click is required.
      if (!taskAllowedActions(response.data).includes(action)) throw new ApiError(409, "ACTION_UNAVAILABLE", "当前任务已不允许此动作，请刷新状态。");
      if (!operation.current || operation.current.action !== action) operation.current = { action, key: idempotencyKey() };
      await mutate(path + "/" + action, {}, { idempotencyKey: operation.current.key, signal: c.signal });
      if (!c.signal.aborted) { setConfirmed(true); onDone(); }
    } catch (failure) {
      if (!c.signal.aborted && !isAbort(failure)) { setError(failure); if (!(failure instanceof ApiError) || failure.status >= 500 || failure.code === "INVALID_RESPONSE") setUnknown(true); }
    } finally { if (!c.signal.aborted) setPending(false); }
  }
  return <><ErrorState error={error} />{unknown && <Alert tone="warning">该动作结果未知。先查询同一任务，查询不是再次提交；确认当前状态后才能明确重试。</Alert>}{confirmed && <Alert tone="success">服务端已确认动作，任务最终结果仍以当前状态为准。</Alert>}<div className="inlineActions">{unknown ? <Button disabled={pending} onClick={() => void execute(operation.current?.action === "cancel" ? "cancel" : "retry")}>只查询原任务</Button> : taskAllowedActions(task).map(action => <Button key={action} variant={action === "cancel" ? "danger" : "secondary"} disabled={pending} onClick={() => void execute(action)}>{action === "cancel" ? "明确取消未完成部分" : "明确请求受控重试"}</Button>)}</div></>;
}
function Access() {
  const session = useSession();
  const list = usePaged(API + "/access-requests");
  const [creating, setCreating] = useState(false),
    [decision, setDecision] = useState<Row | null>(null);
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / ACCESS"
        title="调档申请"
        description="有限授权绑定申请人、版本、动作、渠道与期限。批准不代表已下载，也不授 AI 外发权。"
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} />
            申请具体版本
          </Button>
        }
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "resource_name",
              label: "资料 / 版本",
              render: (r) => (
                <div>
                  {text(r.resource_name ?? r.file_name, "授权范围内资料")}
                  <p className="hint">
                    <code>{text(r.version_id)}</code>
                  </p>
                </div>
              ),
            },
            {
              key: "actions",
              label: "申请动作",
              render: (r) =>
                Array.isArray(r.actions)
                  ? r.actions
                      .map((a) =>
                        a === "download_original" ? "原件下载" : "受控正文",
                      )
                      .join(" / ")
                  : text(r.actions),
            },
            { key: "reason", label: "目的" },
            {
              key: "state",
              label: "结果",
              render: (r) => <Badge value={r.state} />,
            },
            {
              key: "expires_at",
              label: "有效期",
              render: (r) => dateTime(r.expires_at ?? r.requested_until),
            },
          ]}
          actions={(r) => (
            <>
              {session.can("review", [
                "tenant_admin",
                "operator",
                "publisher",
              ]) && r.state === "pending" ? (
                <Button onClick={() => setDecision(r)}>审批</Button>
              ) : (
                <span className="hint">
                  {r.state === "approved"
                    ? "返回具体文件取用，下载前重新鉴权"
                    : "等待 / 查看状态"}
                </span>
              )}
            </>
          )}
        />
      </Panel>
      <Alert>
        转发他人的申请或邀请不会获得访问。需要实际取用时返回相应精确版本，由受控出口重验并记录输出。
      </Alert>
      {creating && (
        <FormDialog
          title="申请有限取用"
          path={API + "/access-requests"}
          fields={[
            {
              name: "version_id",
              label: "准确版本 ID",
              required: true,
              maxLength: 36,
            },
            {
              name: "action",
              label: "申请动作",
              type: "select",
              initial: "read_content",
              options: [
                { value: "read_content", label: "受控正文阅读" },
                { value: "download_original", label: "原件下载" },
              ],
            },
            {
              name: "reason",
              label: "取用理由",
              type: "textarea",
              required: true,
              minLength: 3,
              maxLength: 1000,
            },
            {
              name: "requested_until",
              label: "申请截止（本机时区）",
              type: "datetime-local",
            },
          ]}
          bodyTransform={(b) => ({
            version_id: b.version_id,
            actions: [b.action],
            reason: b.reason,
            channel: "web",
            ...(b.requested_until
              ? {
                  requested_until: new Date(
                    String(b.requested_until),
                  ).toISOString(),
                }
              : {}),
          })}
          onClose={() => setCreating(false)}
          onDone={list.reload}
          submitLabel="提交申请"
          intro={
            <Alert>
              只对你已获准发现的准确版本申请；不会通过猜测 ID
              确认隐藏资料是否存在。
            </Alert>
          }
        />
      )}{" "}
      {decision && (
        <FormDialog
          title="审批有限取用"
          path={API + "/access-requests/" + str(decision, "id") + "/decisions"}
          fields={[
            {
              name: "decision",
              label: "决定",
              type: "select",
              initial: "reject",
              options: [
                { value: "reject", label: "拒绝" },
                { value: "approve", label: "批准本次有限取用" },
              ],
            },
            {
              name: "reason",
              label: "决定理由",
              type: "textarea",
              required: true,
              minLength: 3,
              maxLength: 1000,
            },
          ]}
          onClose={() => setDecision(null)}
          onDone={list.reload}
          intro={
            <>
              <DetailList
                data={decision}
                fields={[
                  ["version_id", "准确版本"],
                  ["account_id", "申请人"],
                  ["actions", "动作"],
                  ["channel", "渠道"],
                  ["requested_until", "期限"],
                  ["reason", "目的"],
                ]}
              />
              <Alert tone="warning">
                不得默认自批。批准不能突破空间、来源与渠道门禁，也不是全库通行证。
              </Alert>
            </>
          }
        />
      )}
    </>
  );
}
function Audit() {
  const [filters, setFilters] = useState<Record<string, string>>({}),
    [draft, setDraft] = useState<Record<string, string>>({}),
    [selected, setSelected] = useState<Row | null>(null);
  const list = usePaged(API + "/audit-events", filters);
  const [exportAttempt, setExportAttempt] = useState<AuditExportAttempt | null>(null);
  const [exportPending, setExportPending] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);
  const exportRequest = useRef<AbortController | null>(null);
  useEffect(() => () => exportRequest.current?.abort(), []);
  async function createOrQueryExport() {
    if (exportPending) return;
    const c = new AbortController(); exportRequest.current = c;
    const attempt = exportAttempt ?? { key: idempotencyKey(), state: "new" as const, filters: { ...filters } };
    setExportPending(true); setExportError(null);
    // Freeze the scope and original key before sending any write.
    setExportAttempt({ ...attempt, state: attempt.state === "ready" ? "ready" : "unknown" });
    const next = await reconcileAuditExport(attempt, {
      status: async id => (await api.request<Row>(API + "/audit-exports/" + encodeURIComponent(id), { signal: c.signal })).data,
      create: async (scope, key) => (await mutate<Row>(API + "/audit-exports", { filters: scope }, { idempotencyKey: key, signal: c.signal })).data,
    });
    if (c.signal.aborted) return;
    setExportAttempt(next); setExportPending(false);
    if (next.state !== "ready") setExportError(new ApiError(0, "EXPORT_UNCONFIRMED", next.state === "unknown" ? "导出结果未确认：保持原操作键与筛选范围，先查询原 metadata。" : "导出请求未被确认，请核对筛选和近期认证后明确重试。"));
  }
  const exportPath = auditContentPath(exportAttempt?.metadata ?? {});
  const session = useSession();
  if (!session.can("audit", ["tenant_admin", "auditor"]))
    return (
      <Alert tone="warning">
        访问审计需要独立 audit 权限；日志查看不授原件或正文权。
      </Alert>
    );
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / AUDIT"
        title="访问审计"
        description="关联逻辑操作与实际尝试，区分开始、输出、中断和未知，不将服务端传输完成称为员工已读。"
        actions={
          <><Button disabled={exportPending} onClick={() => void createOrQueryExport()}>{exportPending ? "查询 / 等待确认…" : exportAttempt ? "查询原导出 / 同键恢复" : "按当前筛选创建受控审计导出"}</Button>{exportAttempt && exportAttempt.state !== "unknown" && <Button disabled={exportPending} onClick={() => { setExportAttempt(null); setExportError(null); }}>明确开始另一份导出</Button>}</>
        }
      />
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setFilters(auditFilters(draft));
        }}
      >
        {[
          ["from", "起始时间（ISO，含时区）"],
          ["until", "截止时间（ISO，含时区）"],
          ["actor_id", "稳定主体 UUID"],
          ["resource_id", "资源 ID（精确匹配）"],
          ["version_id", "版本 UUID"],
          ["channel", "渠道 web / bearer / mcp / job"],
          ["request_id", "请求关联号（精确）"],
          ["operation_id", "逻辑操作 ID（UUID / 64hex）"],
          ["outcome", "结果（精确）"],
          ["action", "动作"],
        ].map(([key, label]) => (
          <Field key={key} label={label!}>
            <input
              value={draft[key!] ?? ""}
              onChange={(e) =>
                setDraft((d) => ({ ...d, [key!]: e.target.value }))
              }
              maxLength={200}
            />
          </Field>
        ))}
        <Button type="submit">按条件查询</Button>
      </form>
      <ErrorState error={exportError} />
      {exportAttempt && <Alert tone={exportAttempt.state === "ready" ? "success" : "warning"}>当前导出：{exportAttempt.state === "ready" ? "服务端已确认 ready，可从受控入口取件" : "未确认，不换键、不扩大筛选范围"}<p>绑定筛选：<code>{JSON.stringify(exportAttempt.filters)}</code></p>{exportAttempt.export_id && <p>导出 ID：<code>{exportAttempt.export_id}</code></p>}</Alert>}
      {exportPath && <a className="linkButton" download href={exportPath}>通过受控入口取件（重新鉴权与留痕）</a>}
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "created_at",
              label: "事件时间",
              render: (r) => dateTime(r.created_at ?? r.occurred_at),
            },
            {
              key: "actor_id",
              label: "稳定主体",
              render: (r) => <code>{text(r.actor_id ?? r.subject_id)}</code>,
            },
            { key: "action", label: "动作" },
            {
              key: "resource_id",
              label: "资源 / 版本",
              render: (r) => (
                <div>
                  <code>{text(r.resource_id)}</code>
                  <p className="hint">{text(r.version_id, "")}</p>
                </div>
              ),
            },
            {
              key: "result",
              label: "结果",
              render: (r) => <Badge value={r.result ?? r.outcome} />,
            },
            { key: "channel", label: "渠道" },
          ]}
          actions={(r) => (
            <Button onClick={() => setSelected(r)}>证据链</Button>
          )}
        />
      </Panel>
      {selected && (
        <Dialog
          title="审计关联与实际输出"
          wide
          onClose={() => setSelected(null)}
        >
          <DetailList
            data={selected}
            fields={[
              ["id", "事件 ID"],
              ["actor_id", "稳定主体"],
              ["tenant_id", "企业"],
              ["client_id", "调用方"],
              ["grant_id", "委托授权"],
              ["action", "动作"],
              ["resource_id", "资源"],
              ["version_id", "版本"],
              ["policy_revision", "策略版本"],
              ["review_id", "批准"],
              ["request_id", "请求关联"],
              ["attempt_id", "尝试关联"],
              ["phase", "输出阶段"],
              ["result", "结果"],
              ["output_bytes", "实际输出字节"],
              ["reason", "原因"],
            ]}
          />
          <Alert>
            未返回字段保持未知，不补造“已读 / 已保存”。日志默认不含正文、token
            或秘密。
          </Alert>
        </Dialog>
      )}
    </>
  );
}
function Handoffs() {
  const list = usePaged(API + "/handoffs");
  const [creating, setCreating] = useState(false);
  const session = useSession();
  if (!session.can("manage", ["tenant_admin"]))
    return <Alert tone="warning">资产交接需要企业管理职责。</Alert>;
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / HANDOFF"
        title="资产交接"
        description="先停用并撤销访问，再交接维护与待办责任。无接收人保留待办，不延长离职账号。"
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            创建交接
          </Button>
        }
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "from_account_id",
              label: "原责任人",
              render: (r) => <code>{text(r.from_account_id)}</code>,
            },
            {
              key: "to_account_id",
              label: "接收责任人",
              render: (r) => <code>{text(r.to_account_id)}</code>,
            },
            {
              key: "state",
              label: "状态",
              render: (r) => <Badge value={r.state} />,
            },
            { key: "reason", label: "交接原因" },
            {
              key: "created_at",
              label: "创建时间",
              render: (r) => dateTime(r.created_at),
            },
          ]}
        />
      </Panel>
      <Alert>
        交接不会改写历史上传者、作者或批准者，不自动授予来源正文访问权。账号停用在“企业成员”中操作。
      </Alert>
      {creating && (
        <FormDialog
          title="创建企业资产交接"
          path={API + "/handoffs"}
          fields={[
            {
              name: "from_account_id",
              label: "已停用原责任人 account_id",
              required: true,
              maxLength: 36,
            },
            {
              name: "to_account_id",
              label: "接收责任人 account_id",
              required: true,
              maxLength: 36,
            },
            {
              name: "reason",
              label: "交接原因",
              type: "textarea",
              required: true,
              minLength: 3,
              maxLength: 2000,
            },
          ]}
          onClose={() => setCreating(false)}
          onDone={list.reload}
          intro={
            <Alert tone="warning">
              请先核实原账号已停用，接收人具备相应职责。服务端检查后才建立交接，不会因为交接扩大来源权限。
            </Alert>
          }
        />
      )}
    </>
  );
}
function Settings() {
  const current = useResource<Row>(API + "/settings/tenant");
  const values = record(current.data?.settings ?? current.data);
  const op = useOperation();
  const session = useSession();
  if (!session.can("manage", ["tenant_admin"]))
    return <Alert tone="warning">企业设置需要当前企业管理职责。</Alert>;
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / SETTINGS"
        title="企业设置"
        description="配额、保留与处理增强按企业明确配置。未配置安全项不解释为无限放行。"
      />
      <ChannelPolicyPanel/>
      <ErrorState error={current.error} retry={current.reload} />
      {current.loading ? (
        <Loading />
      ) : (
        current.data && (
          <Panel title="保留与增强策略">
            <form
              key={text(current.data.authz_epoch, "settings")}
              className="formStack"
              onSubmit={async (e) => {
                e.preventDefault();
                const fd = new FormData(e.currentTarget);
                await op.run(
                  () =>
                    mutate(
                      API + "/settings/tenant",
                      {
                        retention_days: number(fd.get("retention_days")),
                        ai_enabled: fd.get("ai_enabled") === "on",
                        ...(fd.get("storage_daily_bytes")
                          ? {
                              storage_daily_bytes: number(
                                fd.get("storage_daily_bytes"),
                              ),
                            }
                          : {}),
                      },
                      {
                        method: "PATCH",
                        revision: current.data?.revision as number | undefined,
                      },
                    ),
                  current.reload,
                );
              }}
            >
              <div className="formGrid">
                <Field
                  label="保留天数"
                  required
                  hint="不覆盖法律冻结；元数据、字节、派生物与审计可能有独立保留规则。"
                >
                  <input
                    name="retention_days"
                    type="number"
                    required
                    min={1}
                    max={36500}
                    defaultValue={number(values.retention_days, 30)}
                  />
                </Field>
                <Field
                  label="存储日字节预算"
                  hint="只允许正数；未返回容量不显示为无限。"
                >
                  <input
                    name="storage_daily_bytes"
                    type="number"
                    min={1}
                    defaultValue={
                      typeof values.storage_daily_bytes === "number"
                        ? values.storage_daily_bytes
                        : ""
                    }
                  />
                </Field>
              </div>
              <label className="checkLabel">
                <input
                  name="ai_enabled"
                  type="checkbox"
                  defaultChecked={values.ai_enabled === true}
                />
                <span>
                  申请启用已批准的 AI
                  处理能力（仍需处理方、数据类别与渠道准入，不会因勾选自动安装模型）
                </span>
              </label>
              <Alert tone="warning">
                基础版关键词检索与受控片段可用。语义、问答、OCR
                或外部扫描未启用时必须明确不可用，不以别的服务偷偷代替。
              </Alert>
              <ErrorState error={op.error} />
              <Receipt result={op.result} label="企业设置已由服务端保存" />
              <div className="formActions">
                <Button type="submit" variant="primary" disabled={op.pending}>
                  {op.pending ? "等待保存…" : "保存企业策略"}
                </Button>
              </div>
            </form>
          </Panel>
        )
      )}
    </>
  );
}
