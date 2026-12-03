import { useEffect, useRef, useState, type FormEvent } from "react";
import { policySchema, type Policy } from "@ekg/contracts";
import { API, idempotencyKey, mutate } from "../api";
import {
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
  Loading,
  PageHead,
  Panel,
  Receipt,
  ScopeCard,
} from "../ui";
import { ListPanel, RemoteSelect } from "./shared";

type ReleasedCondition = "source_audience" | "source_tag_membership";
type SourceApproval = {
  source_version_id: string;
  released_conditions: ReleasedCondition[];
};
type ReleasePayload = {
  target_space_id: string;
  source_version_ids: string[];
  title: string;
  body: string;
  source_approvals: SourceApproval[];
};
type PreparedRelease = {
  payload: ReleasePayload;
  content_digest: string;
  reason: string;
  expires_at?: string;
};
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// Exactly matches the server's canonical object order; arrays preserve user order.
function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  return (
    "{" +
    Object.keys(value)
      .sort()
      .map((key) => JSON.stringify(key) + ":" + canonical((value as Row)[key]))
      .join(",") +
    "}"
  );
}
async function digestRelease(payload: ReleasePayload): Promise<string> {
  const bytes = new TextEncoder().encode(canonical(payload));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}
function approvalSummary(value: unknown) {
  const selected = Array.isArray(value) ? value : [];
  return selected.length
    ? selected
        .map((condition) =>
          condition === "source_audience"
            ? "解除来源受众允许门禁"
            : condition === "source_tag_membership"
              ? "解除来源标签成员资格门禁"
              : "未知条件（不可确认）",
        )
        .join("；")
    : "保留所有来源条件";
}

export default function DeclassificationPage() {
  const session = useSession();
  const list = usePaged(API + "/declassifications");
  const [creating, setCreating] = useState(false);
  const [selected, setSelected] = useState<Row | null>(null);
  if (!session.actor?.roles.includes("tenant_admin"))
    return (
      <Alert tone="warning">
        独立发布治理需要本企业安全职责管理员。平台管理身份不授客户正文或独立发布批准权。
      </Alert>
    );
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / CONTROLLED PUBLICATION"
        title="人工核验与独立发布"
        description="对已人工处理的具体发布正文逐来源指定可解除条件，再由另一位有权管理员审核。不是自动脱敏、匿名化或对原件的普遍降密。"
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            创建人工发布审查
          </Button>
        }
      />
      <Alert>
        发布件、原件与 AI 外发分别授权。解除 source_audience /
        source_tag_membership 不解除当前
        deny、完整性、固定来源、放行、到期、处理方或 AI
        渠道门禁；原件读取与下载权限不变。
      </Alert>
      <div className="sectionGap">
        <Panel title="本企业受控发布审查">
          <ListPanel
            resource={list}
            columns={[
              { key: "title", label: "具体发布件" },
              {
                key: "state",
                label: "审查状态",
                render: (row) => <Badge value={row.state} />,
              },
              {
                key: "requester_id",
                label: "申请人",
                render: (row) => <code>{text(row.requester_id)}</code>,
              },
              {
                key: "snapshot_revision",
                label: "快照修订",
                render: (row) => text(row.snapshot_revision ?? row.revision),
              },
              {
                key: "expires_at",
                label: "有效期",
                render: (row) => dateTime(row.expires_at),
              },
            ]}
            actions={(row) => (
              <Button onClick={() => setSelected(row)}>
                核对正文 / 来源条件
              </Button>
            )}
          />
        </Panel>
      </div>
      {creating && (
        <CreateRelease
          onClose={() => setCreating(false)}
          onDone={() => {
            list.reload();
            setCreating(false);
          }}
        />
      )}
      {selected && (
        <ReviewRelease
          item={selected}
          onClose={() => setSelected(null)}
          onDone={list.reload}
        />
      )}
    </>
  );
}
function CreateRelease({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: () => void;
}) {
  const [target, setTarget] = useState("");
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [sourceText, setSourceText] = useState("");
  const [conditions, setConditions] = useState<
    Record<string, ReleasedCondition[]>
  >({});
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [prepared, setPrepared] = useState<PreparedRelease | null>(null);
  const [hashing, setHashing] = useState(false);
  const [localError, setLocalError] = useState<unknown>(null);
  const [confirmed, setConfirmed] = useState(false);
  const key = useRef(idempotencyKey());
  const operation = useOperation();
  const sourceIds = ids(sourceText);
  const signature = canonical({
    target,
    title,
    body,
    sourceText,
    conditions,
    reason,
    expiry,
  });
  const currentSignature = useRef(signature);
  currentSignature.current = signature;
  useEffect(() => {
    setPrepared(null);
    setConfirmed(false);
    key.current = idempotencyKey();
  }, [signature]);
  async function prepare(event: FormEvent) {
    event.preventDefault();
    setLocalError(null);
    setHashing(true);
    const snapshot = currentSignature.current;
    try {
      if (!uuidPattern.test(target))
        throw new Error("选择本企业有权管理与写入的目标空间。");
      if (!title.trim() || title.trim().length > 200)
        throw new Error("填写1—200字的发布标题。");
      if (!body || body.length > 200000)
        throw new Error("填写人工核验后的具体发布正文，最多200000字。");
      if (reason.trim().length < 3 || reason.trim().length > 2000)
        throw new Error("审查理由需要3—2000字。");
      if (
        !sourceIds.length ||
        sourceIds.length > 30 ||
        sourceIds.some((id) => !uuidPattern.test(id)) ||
        new Set(sourceIds).size !== sourceIds.length
      )
        throw new Error(
          "来源必须为1—30个不重复的精确版本 UUID，保留输入顺序，不接受latest或文件名。",
        );
      const payload: ReleasePayload = {
        target_space_id: target,
        source_version_ids: sourceIds,
        title: title.trim(),
        body,
        source_approvals: sourceIds.map((source_version_id) => ({
          source_version_id,
          released_conditions: conditions[source_version_id] ?? [],
        })),
      };
      const content_digest = await digestRelease(payload);
      const expires_at = expiry ? new Date(expiry).toISOString() : undefined;
      if (
        expires_at &&
        (Date.parse(expires_at) <= Date.now() ||
          Date.parse(expires_at) > Date.now() + 30 * 86400_000)
      )
        throw new Error(
          "发布授权期限必须是未来30天以内；不填写时由服务端默认7天。",
        );
      if (currentSignature.current !== snapshot)
        throw new Error("计算期间内容已改变，请重新核对发布摘要。");
      setPrepared({
        payload,
        content_digest,
        reason: reason.trim(),
        ...(expires_at ? { expires_at } : {}),
      });
    } catch (error) {
      setLocalError(error);
    } finally {
      setHashing(false);
    }
  }
  async function submit() {
    if (!prepared || !confirmed) return;
    const response = await operation.run(() =>
      mutate(
        API + "/declassifications",
        {
          ...prepared.payload,
          reason: prepared.reason,
          content_digest: prepared.content_digest,
          ...(prepared.expires_at ? { expires_at: prepared.expires_at } : {}),
        },
        { idempotencyKey: key.current },
      ),
    );
    if (response) onDone();
  }
  return (
    <Dialog
      title="人工发布正文与逐来源条件"
      wide
      onClose={onClose}
      pending={operation.pending}
    >
      <div className="formStack">
        <form className="formStack" onSubmit={prepare}>
          <Field
            label="目标受众空间"
            required
            hint="目标空间是发布件的访问上限；当前管理员也必须具备其管理与写入权。"
          >
            <RemoteSelect
              path={API + "/spaces"}
              value={target}
              onChange={setTarget}
              required
              label="选择受控发布空间"
            />
          </Field>
          <Field label="发布件标题" required>
            <input
              value={title}
              onChange={(event) => setTitle(event.target.value)}
              required
              maxLength={200}
            />
          </Field>
          <Field
            label="已经人工核验的发布正文"
            required
            hint="填写将真正对外披露的内容，而不是让系统自动做匿名化的指令。正文按纯文本保存。"
          >
            <textarea
              value={body}
              onChange={(event) => setBody(event.target.value)}
              required
              maxLength={200000}
              rows={12}
            />
          </Field>
          <Field
            label="精确来源 version_id（顺序保留）"
            required
            hint="按逗号或换行分隔，最多30个。来源图仍由服务端验证；未明确解除的递归来源条件继续保留。不要向无权人员发送内部来源图。"
          >
            <textarea
              value={sourceText}
              onChange={(event) => setSourceText(event.target.value)}
              required
              maxLength={1200}
            />
          </Field>
          {sourceIds.length > 0 && (
            <Panel title="每个来源明确决定解除什么 / 保留什么">
              <div className="formStack" style={{ padding: 20 }}>
                {sourceIds.slice(0, 30).map((sourceId, index) => (
                  <fieldset key={sourceId + index}>
                    <legend>
                      <code>{sourceId}</code>
                    </legend>
                    {(
                      [
                        ["source_audience", "解除来源允许受众限制"],
                        ["source_tag_membership", "解除来源标签成员资格限制"],
                      ] as const
                    ).map(([condition, label]) => (
                      <label className="checkLabel" key={condition}>
                        <input
                          type="checkbox"
                          checked={(conditions[sourceId] ?? []).includes(
                            condition,
                          )}
                          onChange={(event) =>
                            setConditions((old) => ({
                              ...old,
                              [sourceId]: event.target.checked
                                ? [...(old[sourceId] ?? []), condition]
                                : (old[sourceId] ?? []).filter(
                                    (value) => value !== condition,
                                  ),
                            }))
                          }
                        />
                        <span>{label}</span>
                      </label>
                    ))}
                    <p className="hint">
                      {approvalSummary(conditions[sourceId])}。当前 deny /
                      来源完整性 / 有效期等不能在这里解除。
                    </p>
                  </fieldset>
                ))}
              </div>
            </Panel>
          )}
          <Field label="人工处理及发布理由" required>
            <textarea
              value={reason}
              onChange={(event) => setReason(event.target.value)}
              minLength={3}
              maxLength={2000}
              required
            />
          </Field>
          <Field
            label="授权截止（本机时区，可选）"
            hint="留空由服务端默认7天；最长未来30天。到期不提供旧发布件旁路。"
          >
            <input
              type="datetime-local"
              value={expiry}
              onChange={(event) => setExpiry(event.target.value)}
            />
          </Field>
          <ErrorState error={localError} />
          <Button type="submit" disabled={hashing || operation.pending}>
            {hashing ? "计算规范化 SHA-256…" : "生成本次内容与条件摘要"}
          </Button>
        </form>
        {prepared && (
          <>
            <ScopeCard
              version={prepared.content_digest}
              scope={prepared.payload.target_space_id}
              channel="人工审查 · 独立发布件"
            />
            <Alert tone="warning">
              摘要仅绑定目标、准确来源顺序、trim后标题、正文和逐来源解除条件，不表示正文已实现匿名化或审核通过。申请人不能批准自己的release。
            </Alert>
            <label className="checkLabel">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
              />
              <span>
                我已人工核验具体正文、目标受众和逐来源条件；确认提交给另一位具有当前源读取权的企业管理员审查。
              </span>
            </label>
            <Button
              variant="primary"
              disabled={!confirmed || operation.pending}
              onClick={() => void submit()}
            >
              {operation.pending
                ? "等待审查创建回执…"
                : "提交绑定摘要的独立发布审查"}
            </Button>
          </>
        )}
        <ErrorState error={operation.error} />
        <Receipt
          result={operation.result}
          label="审查已被服务端接收，不等于发布"
        />
      </div>
    </Dialog>
  );
}
function ReviewRelease({
  item,
  onClose,
  onDone,
}: {
  item: Row;
  onClose: () => void;
  onDone: () => void;
}) {
  const session = useSession();
  const resource = useResource<Row>(
    API + "/declassifications/" + str(item, "id"),
  );
  const operation = useOperation();
  const [decision, setDecision] = useState("return"),
    [reason, setReason] = useState(""),
    [confirmed, setConfirmed] = useState(false);
  const data = record(resource.data);
  const self = data.requester_id === session.actor?.id;
  const revision = number(data.snapshot_revision ?? data.revision);
  const allowed =
    data.state === "released"
      ? decision === "revoke"
      : data.state === "queued_review"
        ? decision !== "revoke"
        : false;
  return (
    <Dialog
      title="人工发布审查与快照决定"
      wide
      onClose={onClose}
      pending={operation.pending}
    >
      <div className="formStack">
        <ErrorState error={resource.error} retry={resource.reload} />
        {resource.loading ? (
          <Loading label="验证当前源读取权并加载审查正文…" />
        ) : (
          resource.data && (
            <>
              <ScopeCard
                version={data.content_digest}
                scope={data.target_space_id}
                state={data.state}
                channel="企业安全职责 Web 审查"
              />
              <DetailList
                data={data}
                fields={[
                  ["id", "审查 ID"],
                  ["requester_id", "申请人"],
                  ["reviewer_id", "最近审核人"],
                  ["snapshot_revision", "快照修订"],
                  ["expires_at", "授权到期"],
                  ["reason", "申请处理理由"],
                  ["published_entry_id", "获准发布件 ID"],
                ]}
              />
              <h3>{text(data.title)}</h3>
              <pre className="textPreview">
                {text(data.body, "服务端未返回获权审查正文")}
              </pre>
              <DataTable
                items={rows(data.source_approvals)}
                columns={[
                  {
                    key: "source_version_id",
                    label: "内部精确来源",
                    render: (row) => <code>{text(row.source_version_id)}</code>,
                  },
                  {
                    key: "released_conditions",
                    label: "仅对本发布件解除",
                    render: (row) => approvalSummary(row.released_conditions),
                  },
                ]}
                emptyTitle="服务端未返回逐来源批准条件"
              />
              <Alert>
                来源关联仅供当前职责审查，不是普通读者可见来源目录。批准发布件不会授予原件、源
                ID 发现、原件下载或 AI
                外发权。来源或目标变化应重新审查，不以旧摘要放行。
              </Alert>
              {self && (
                <Alert tone="warning">
                  你是申请人，不能release本次独立发布。需要另一位具当前源读取与目标管理权的安全职责管理员批准。
                </Alert>
              )}
              <Field label="审查决定">
                <select
                  value={decision}
                  onChange={(event) => {
                    setDecision(event.target.value);
                    setConfirmed(false);
                  }}
                >
                  <option value="return">退回人工处理</option>
                  <option value="reject">拒绝本发布件</option>
                  <option value="release" disabled={self}>
                    批准当前具体发布件与条件
                  </option>
                  <option value="revoke">撤销既有独立发布</option>
                </select>
              </Field>
              <Field label="决定理由" required>
                <textarea
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                  minLength={3}
                  maxLength={2000}
                  required
                />
              </Field>
              <label className="checkLabel">
                <input
                  type="checkbox"
                  checked={confirmed}
                  onChange={(event) => setConfirmed(event.target.checked)}
                />
                <span>
                  已核对具体正文、digest、准确来源、解除 /
                  保留条件、当前目标与期限；不宣称系统自动完成匿名化。
                </span>
              </label>
              <ErrorState error={operation.error} />
              <Receipt
                result={operation.result}
                label="服务端已确认当前审查决定"
              />
              <div className="formActions">
                <Button onClick={onClose} disabled={operation.pending}>
                  关闭
                </Button>
                <Button
                  onClick={() => {
                    setConfirmed(false);
                    resource.reload();
                  }}
                  disabled={operation.pending}
                >
                  刷新受审快照
                </Button>
                <Button
                  variant={decision === "release" ? "primary" : "danger"}
                  disabled={
                    operation.pending ||
                    !confirmed ||
                    reason.trim().length < 3 ||
                    !allowed ||
                    !revision ||
                    (self && decision === "release")
                  }
                  onClick={() =>
                    void operation.run(
                      () =>
                        mutate<Row>(
                          API +
                            "/declassifications/" +
                            str(data, "id") +
                            "/decisions",
                          {
                            decision,
                            reason: reason.trim(),
                            snapshot_revision: revision,
                          },
                          { revision },
                        ),
                      () => {
                        onDone();
                        setConfirmed(false);
                        resource.reload();
                      },
                    )
                  }
                >
                  {operation.pending ? "等待服务端决定…" : "按当前快照提交决定"}
                </Button>
              </div>
            </>
          )
        )}
      </div>
    </Dialog>
  );
}

/** Manual finite JSON policy editing; role visibility never substitutes for source read. */
export function FilePolicyEditor({
  file,
  onChanged,
}: {
  file: Row;
  onChanged: () => void;
}) {
  const session = useSession();
  const [source, setSource] = useState(
    JSON.stringify(file.policy ?? {}, null, 2),
  );
  const [preview, setPreview] = useState<{
    policy: Policy;
    signature: string;
    data: Row;
  } | null>(null);
  const [error, setError] = useState<unknown>(null),
    [confirmed, setConfirmed] = useState(false);
  const operation = useOperation();
  useEffect(() => {
    setSource(JSON.stringify(file.policy ?? {}, null, 2));
    setPreview(null);
    setConfirmed(false);
  }, [file.id, file.revision]);
  const canEdit =
    session.actor?.roles.includes("tenant_admin") ||
    session.actor?.roles.includes("space_manager");
  if (!canEdit) return null;
  async function impact(event: FormEvent) {
    event.preventDefault();
    setError(null);
    setPreview(null);
    setConfirmed(false);
    try {
      const value = JSON.parse(source);
      const result = policySchema.safeParse(value);
      if (!result.success)
        throw new Error(
          "策略必须满足共享有限 Policy schema：只允许明确列表、动作、ANY/ALL、review职责和ai_allowed，不接受脚本或未知字段。",
        );
      const policy = result.data;
      const signature = canonical(policy);
      await operation.run(
        () =>
          mutate<Row>(
            API + "/files/" + str(file, "id") + "/policy-impact",
            { policy },
            { revision: number(file.revision) },
          ),
        (data) => setPreview({ policy, signature, data }),
      );
    } catch (error) {
      setError(error);
    }
  }
  return (
    <Panel title="具体文件的受限策略编辑">
      <form className="formStack" style={{ padding: 24 }} onSubmit={impact}>
        <Alert tone="warning">
          文件策略只能与空间、目录、标签、来源及放行规则取交集。管理员 /
          审核角色不是原件读取权，不得通过此编辑器绕过上限或自批降密。
        </Alert>
        <Field
          label="有限 Policy JSON"
          required
          hint="使用共享契约字段。省略继承与显式空名单不同；deny优先，未知字段会被拒绝。"
        >
          <textarea
            value={source}
            onChange={(event) => {
              setSource(event.target.value);
              setPreview(null);
              setConfirmed(false);
            }}
            spellCheck={false}
            rows={14}
            required
            maxLength={30000}
          />
        </Field>
        <ErrorState error={error} />
        <Button type="submit" disabled={operation.pending}>
          {operation.pending ? "查询真实策略影响…" : "先预览变更与有效交集"}
        </Button>
        {preview && (
          <>
            <div className="formGrid">
              <section>
                <h3>当前策略</h3>
                <pre className="textPreview">
                  {JSON.stringify(
                    preview.data.before ?? file.policy ?? {},
                    null,
                    2,
                  )}
                </pre>
              </section>
              <section>
                <h3>拟定策略</h3>
                <pre className="textPreview">
                  {JSON.stringify(
                    preview.data.after ?? preview.policy,
                    null,
                    2,
                  )}
                </pre>
              </section>
            </div>
            <h3>服务端有效交集与影响</h3>
            <pre className="textPreview">
              {JSON.stringify(
                preview.data.effective_intersection ??
                  preview.data.effective ??
                  preview.data,
                null,
                2,
              )}
            </pre>
            <label className="checkLabel">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(event) => setConfirmed(event.target.checked)}
              />
              <span>
                已核对服务端before /
                after与有效限制交集，明确确认本次文件修订的策略变更。
              </span>
            </label>
            <Button
              type="button"
              variant="primary"
              disabled={
                !confirmed ||
                operation.pending ||
                !/^[a-f0-9]{64}$/.test(str(preview.data, "snapshot_digest"))
              }
              onClick={async () => {
                setError(null);
                try {
                  if (
                    !/^[a-f0-9]{64}$/.test(str(preview.data, "snapshot_digest"))
                  )
                    throw new Error(
                      "服务端未返回有效影响摘要，必须重新预览，不能只凭确认按钮保存。",
                    );
                  const current = policySchema.parse(JSON.parse(source));
                  if (canonical(current) !== preview.signature)
                    throw new Error("策略编辑已改变，必须重新预览影响。");
                  const response = await operation.run(() =>
                    mutate(
                      API + "/files/" + str(file, "id"),
                      {
                        policy: preview.policy,
                        impact_digest: preview.data.snapshot_digest,
                      },
                      { method: "PATCH", revision: number(file.revision) },
                    ),
                  );
                  if (response) {
                    setPreview(null);
                    setConfirmed(false);
                    onChanged();
                  }
                } catch (error) {
                  setError(error);
                }
              }}
            >
              {operation.pending
                ? "等待修订确认…"
                : "确认按本次文件修订保存策略"}
            </Button>
          </>
        )}
        <ErrorState error={operation.error} />
        <Receipt
          result={operation.result}
          label="服务端已返回当前阶段回执；影响预览不代表策略已保存"
        />
      </form>
    </Panel>
  );
}
