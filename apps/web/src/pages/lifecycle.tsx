import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import { policySchema, type Policy } from "@ekg/contracts";
import { API, ApiError, api, idempotencyKey, mutate } from "../api";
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
  PageHead,
  Panel,
  Receipt,
  ScopeCard,
} from "../ui";
import { FormDialog, ListPanel, RemoteSelect } from "./shared";
import s from "./operations-panel.module.css";
import{DirectoryStateControl}from"./governance-final";
import {VersionRollback} from "./version-rollback";

type FileLifecycleProps = { file: Row; versions: Row[]; onChanged: () => void };
type GovernanceMode =
  | "invitations"
  | "handoffs"
  | "retention"
  | "trash"
  | "directories";
const stableId = (row: Row) => str(row, "version_id") || str(row, "id");
const digestValid = (value: unknown) =>
  typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const asReceipt = (response: { request_id: string; data: unknown }) => ({
  request_id: response.request_id,
  data: response.data,
});
function useControlledFile() {
  const urls = useRef(new Set<string>());
  useEffect(() => {
    const owned = urls.current;
    return () => {
      for (const url of owned) URL.revokeObjectURL(url);
      owned.clear();
    };
  }, []);
  return async (uri: string, name: string, allowed: RegExp) => {
    if (!allowed.test(uri))
      throw new Error("受控取件地址格式不正确，未打开任意外部链接。");
    const blob = await api.blob(uri);
    const url = URL.createObjectURL(blob);
    urls.current.add(url);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = name;
    anchor.click();
    return blob.size;
  };
}
function ConfirmAction({
  title,
  description,
  onClose,
  onConfirm,
  label = "确认执行",
  danger = false,
}: {
  title: string;
  description: ReactNode;
  onClose: () => void;
  onConfirm: () => Promise<unknown>;
  label?: string;
  danger?: boolean;
}) {
  const [pending, setPending] = useState(false),
    [checked, setChecked] = useState(false),
    [error, setError] = useState<unknown>(null);
  return (
    <Dialog title={title} onClose={onClose} pending={pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          setPending(true);
          setError(null);
          try {
            const result = await onConfirm();
            if (result !== false) onClose();
          } catch (error) {
            setError(error);
          } finally {
            setPending(false);
          }
        }}
      >
        {description}
        <label className="checkLabel">
          <input
            type="checkbox"
            required
            checked={checked}
            onChange={(e) => setChecked(e.target.checked)}
          />
          <span>
            我已核对对象、版本、影响与当前状态；以服务端最终回执为准。
          </span>
        </label>
        <ErrorState error={error} />
        <div className="formActions">
          <Button onClick={onClose} disabled={pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant={danger ? "danger" : "primary"}
            disabled={!checked || pending}
          >
            {pending ? "等待服务端确认…" : label}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Embed below FileDetail's version table. It never changes the parent file optimistically. */
export function FileLifecyclePanel({
  file,
  versions,
  onChanged,
}: FileLifecycleProps) {
  const session = useSession();
  const op = useOperation();
  const save = useControlledFile();
  const [selected, setSelected] = useState<string[]>([]),
    [batch, setBatch] = useState<Row | null>(null),
    [action, setAction] = useState<
      "directory" | "copy" | "move" | "trash" | null
    >(null),
    [savedPlan, setSavedPlan] = useState("");
  const canManage = session.can("manage", ["tenant_admin", "space_manager"]);
  const released = versions.filter((version) => version.state === "released");
  async function generateBatch() {
    const response = await op.run(() =>
      mutate<Row>(API + "/downloads/batches", { version_ids: selected }),
    );
    if (response) setBatch(response.data);
  }
  async function refreshBatch() {
    if (!batch) return;
    const response = await op.run(() =>
      api.request<Row>(
        API + "/downloads/batches/" + str(batch, "id") + "/status",
      ),
    );
    if (response) setBatch(response.data);
  }
  return (
    <Panel title="归档、整理与受控批量取用">
      <div className={s.body}>
        <VersionRollback file={file} versions={versions} onChanged={onChanged} />
        <Alert>
          普通目录归档只修改平台 metadata，不对对象桶执行重命名或
          copy-delete。跨空间整理必须先预览影响，再创建目标候选并重新审核；移动还需显式收尾。
        </Alert>
        <div className={s.actionRow}>
          {canManage && (
            <>
              <Button onClick={() => setAction("directory")}>归入目录</Button>
              <Button
                onClick={() => setAction("copy")}
                disabled={!file.released_version_id}
              >
                预览复制到其他空间
              </Button>
              <Button
                onClick={() => setAction("move")}
                disabled={!file.released_version_id}
              >
                预览移动到其他空间
              </Button>
              <Button variant="danger" onClick={() => setAction("trash")}>
                移入回收站
              </Button>
            </>
          )}
          <Link className="linkButton" to="/app/retention">
            查看保留与回收站
          </Link>
        </div>
        <details>
          <summary>恢复并查询已有整理计划</summary>
          <div className={s.compactRow}>
            <input
              aria-label="整理计划 ID"
              value={savedPlan}
              onChange={(e) => setSavedPlan(e.target.value)}
              placeholder="准确 plan ID，不凭文件名猜测"
              maxLength={36}
            />
            <Button disabled={!savedPlan} onClick={() => setAction("move")}>
              打开计划
            </Button>
          </div>
        </details>
        <div className={s.subsection}>
          <h3>选择本文件的已放行精确版本</h3>
          <DataTable
            items={released}
            columns={[
              {
                key: "select",
                label: "选入批次",
                render: (version) => (
                  <input
                    type="checkbox"
                    aria-label={"选择版本 " + stableId(version)}
                    checked={selected.includes(stableId(version))}
                    onChange={(e) =>
                      setSelected((old) =>
                        e.target.checked
                          ? [...old, stableId(version)]
                          : old.filter((id) => id !== stableId(version)),
                      )
                    }
                  />
                ),
              },
              {
                key: "id",
                label: "准确版本",
                render: (version) => <code>{stableId(version)}</code>,
              },
              {
                key: "sha256",
                label: "SHA-256",
                render: (version) => <code>{text(version.sha256)}</code>,
              },
              {
                key: "size_bytes",
                label: "大小",
                render: (version) => bytes(version.size_bytes),
              },
            ]}
            emptyTitle="没有可批量取用的已放行版本"
          />
          <div className={s.actionRow}>
            <Button
              variant="primary"
              disabled={!selected.length || selected.length > 20 || op.pending}
              onClick={() => void generateBatch()}
            >
              生成受控 ZIP（{selected.length} / 20）
            </Button>
            {batch && (
              <Button disabled={op.pending} onClick={() => void refreshBatch()}>
                查询包的实际状态
              </Button>
            )}
            {batch?.state === "ready" && (
              <Button
                disabled={op.pending}
                onClick={() =>
                  void op.run(async () => {
                    const size = await save(
                      str(batch, "uri"),
                      "知序-受控版本包.zip",
                      /^\/api\/v1\/downloads\/batches\/[A-Za-z0-9_-]+\/content$/,
                    );
                    return {
                      request_id: "",
                      data: {
                        state: "server_complete",
                        bytes: size,
                        client_saved: "unknown",
                      },
                    };
                  })
                }
              >
                重新鉴权后下载 ZIP
              </Button>
            )}
          </div>
          {batch && (
            <DetailList
              data={batch}
              fields={[
                ["id", "批量包 ID"],
                ["state", "实际状态"],
                ["version_ids", "准确版本清单"],
                ["sha256", "包 SHA-256"],
                ["size_bytes", "包字节数"],
                ["expires_at", "到期时间"],
              ]}
            />
          )}
          <p className="hint">
            创建或生成成功不等于实际取件。包内包含版本清单，下载前再次逐源判权；撤权或来源失效时旧包不可取用。
          </p>
        </div>
        <ErrorState error={op.error} />
        <Receipt
          result={op.result}
          label="服务端已确认当前操作；不代表员工已保存或已阅读"
        />
        {action === "directory" && (
          <DirectoryAssignment
            file={file}
            onClose={() => setAction(null)}
            onDone={onChanged}
          />
        )}
        {(action === "copy" || action === "move") && (
          <OrganizationDialog
            file={file}
            kind={action}
            initialPlan={savedPlan}
            onClose={() => {
              setAction(null);
              setSavedPlan("");
            }}
            onDone={onChanged}
          />
        )}
        {action === "trash" && (
          <ConfirmAction
            title="文件移入回收站"
            label="确认阻断普通出口"
            danger
            onClose={() => setAction(null)}
            description={
              <Alert tone="warning">
                当前文件 {text(file.name)}{" "}
                将停止普通检索与取用。合法审计保留，源对象桶不会被删除。当前修订{" "}
                {text(file.revision)}。
              </Alert>
            }
            onConfirm={async () => {
              const response = await op.run(() =>
                mutate(
                  API + "/files/" + str(file, "id") + "/trash",
                  {},
                  { revision: number(file.revision) },
                ),
              );
              if (response) onChanged();
              return Boolean(response);
            }}
          />
        )}
      </div>
    </Panel>
  );
}
function DirectoryAssignment({
  file,
  onClose,
  onDone,
}: {
  file: Row;
  onClose: () => void;
  onDone: () => void;
}) {
  const [directory, setDirectory] = useState(str(file, "directory_id"));
  const op = useOperation();
  return (
    <Dialog title="归入同空间目录" onClose={onClose} pending={op.pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          const response = await op.run(() =>
            mutate(
              API + "/files/" + str(file, "id"),
              { directory_id: directory || null },
              { method: "PATCH", revision: number(file.revision) },
            ),
          );
          if (response) {
            onDone();
            onClose();
          }
        }}
      >
        <Alert>
          只在本企业同一空间内归档。目录规则可能进一步收紧访问；不改写原件和历史责任。
        </Alert>
        <RemoteSelect
          path={
            API +
            "/directories?space_id=" +
            encodeURIComponent(str(file, "space_id"))
          }
          value={directory}
          onChange={setDirectory}
          label="根目录 / 选择有权目录"
        />
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button type="submit" variant="primary" disabled={op.pending}>
            按当前修订保存归档
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
function OrganizationDialog({
  file,
  kind,
  initialPlan,
  onClose,
  onDone,
}: {
  file: Row;
  kind: "copy" | "move";
  initialPlan: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const [target, setTarget] = useState(""),
    [reason, setReason] = useState(""),
    [plan, setPlan] = useState<Row | null>(null),
    [checked, setChecked] = useState(false),
    [confirmFinalize, setConfirmFinalize] = useState(false);
  const op = useOperation();
  useEffect(() => {
    if (!initialPlan) return;
    void op.run(
      () =>
        api.request<Row>(
          API + "/organization-plans/" + encodeURIComponent(initialPlan),
        ),
      setPlan,
    );
  }, [initialPlan]);
  async function create(e: FormEvent) {
    e.preventDefault();
    await op.run(
      () =>
        mutate<Row>(API + "/files/" + str(file, "id") + "/organization-plans", {
          action: kind,
          target_space_id: target,
          reason,
        }),
      setPlan,
    );
  }
  async function commit() {
    if (!plan) return;
    const response = await op.run(() =>
      mutate<Row>(
        API + "/organization-plans/" + str(plan, "id") + "/commit",
        { snapshot_digest: plan.snapshot_digest },
        {
          revision: number(plan.source_revision),
          idempotencyKey: str(plan, "id").replaceAll("-", "_") + "_commit",
        },
      ),
    );
    if (response) {
      setPlan((old) => ({ ...old, ...response.data }));
      onDone();
    }
  }
  async function refresh() {
    if (!plan) return;
    await op.run(
      () => api.request<Row>(API + "/organization-plans/" + str(plan, "id")),
      (data) => setPlan((old) => ({ ...old, ...data })),
    );
  }
  return (
    <Dialog
      title={
        kind === "copy"
          ? "跨空间复制：影响预览与候选"
          : "跨空间移动：候选与显式收尾"
      }
      wide
      onClose={onClose}
      pending={op.pending}
    >
      <div className="formStack">
        {!plan ? (
          <form className="formStack" onSubmit={create}>
            <ScopeCard
              version={file.released_version_id}
              scope={"源空间 " + str(file, "space_id")}
            />
            <Field label="目标可写空间" required>
              <RemoteSelect
                path={API + "/me/targets"}
                value={target}
                onChange={setTarget}
                required
                label="选择不同的目标空间"
              />
            </Field>
            <Field label="整理理由" required>
              <textarea
                required
                minLength={1}
                maxLength={2000}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </Field>
            <Button
              type="submit"
              variant="primary"
              disabled={op.pending || !target || target === file.space_id}
            >
              只生成影响预览
            </Button>
          </form>
        ) : (
          <>
            <DetailList
              data={plan}
              fields={[
                ["id", "整理计划 ID"],
                ["action", "动作"],
                ["state", "真实状态"],
                ["source_version_id", "固定源版本"],
                ["source_revision", "源文件修订"],
                ["target_space_id", "目标空间"],
                ["snapshot_digest", "本次确认摘要"],
                ["candidate_id", "目标候选"],
                ["target_file_id", "目标文件"],
              ]}
            />
            {(plan.before || plan.after) && (
              <div className={s.compare}>
                <section>
                  <h3>源范围快照</h3>
                  <pre>{JSON.stringify(plan.before, null, 2)}</pre>
                </section>
                <section>
                  <h3>目标范围快照</h3>
                  <pre>{JSON.stringify(plan.after, null, 2)}</pre>
                </section>
              </div>
            )}
            <Alert tone="warning">
              commit
              只固定复制字节并创建目标候选，目标需要独立审核放行。源限制仍保留；不是桶文件改名，也不是立即移动。412
              表示安全或内容快照变化，请重新生成计划。
            </Alert>
            {plan.state === "planned" && (
              <>
                <label className="checkLabel">
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(e) => setChecked(e.target.checked)}
                  />
                  <span>
                    已核对内容 hash、源 /
                    目标受众、标签与影响。确认创建目标待审核候选。
                  </span>
                </label>
                <Button
                  variant="primary"
                  disabled={
                    !checked || op.pending || !digestValid(plan.snapshot_digest)
                  }
                  onClick={() => void commit()}
                >
                  提交冻结计划，创建目标候选
                </Button>
              </>
            )}
            <div className={s.actionRow}>
              <Button disabled={op.pending} onClick={() => void refresh()}>
                查询原计划实际结果
              </Button>
              {Boolean(plan.target_file_id) && (
                <Link
                  to={"/app/files/" + str(plan, "target_file_id")}
                  className="linkButton"
                >
                  查看目标候选 / 放行状态
                </Link>
              )}
              <Link to="/app/reviews" className="linkButton">
                企业审核
              </Link>
              {plan.action === "move" && plan.state === "pending_review" && (
                <Button
                  variant="danger"
                  onClick={() => setConfirmFinalize(true)}
                >
                  目标已独立放行后，确认移动收尾
                </Button>
              )}
            </div>
            {plan.state === "finalized" && (
              <Alert>
                服务端已确认移动收尾：源普通发现入口关闭，但未删除原字节，来源约束继续保留。
              </Alert>
            )}
          </>
        )}
        <ErrorState error={op.error} />
        <Receipt
          result={op.result}
          label="服务端已确认此阶段结果，请核对实际 state"
        />
        {confirmFinalize && plan && (
          <ConfirmAction
            title="显式完成移动收尾"
            label="重新鉴权并确认收尾"
            danger
            onClose={() => setConfirmFinalize(false)}
            description={
              <Alert tone="warning">
                仅当目标对应候选已正式放行、hash
                与来源约束均匹配后才允许收尾。若尚待审核返回409，不能当移动已完成。原字节和历史批准不删除。
              </Alert>
            }
            onConfirm={async () => {
              const response = await op.run(() =>
                mutate<Row>(
                  API + "/organization-plans/" + str(plan, "id") + "/finalize",
                  { snapshot_digest: plan.snapshot_digest },
                  { revision: number(plan.source_revision) },
                ),
              );
              if (response) {
                setPlan((old) => ({ ...old, ...response.data }));
                onDone();
              }
              return Boolean(response);
            }}
          />
        )}
      </div>
    </Dialog>
  );
}

/** Parent owns route wiring. Supported modes intentionally share one small page family. */
export function GovernanceLifecyclePage({
  mode,
}: {
  mode: GovernanceMode | string;
}) {
  if (mode === "invitations") return <Invitations />;
  if (mode === "handoffs") return <Handoffs />;
  if (mode === "directories") return <Directories />;
  return <Retention initialTab={mode === "trash" ? "trash" : "holds"} />;
}
function Invitations() {
  const session = useSession(),
    list = usePaged(API + "/access-invitations");
  const [creating, setCreating] = useState(false),
    [request, setRequest] = useState<Row | null>(null),
    [revoke, setRevoke] = useState("");
  const op = useOperation();
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / INVITATIONS"
        title="有限发现邀请"
        description="邀请绑定本人、企业、精确版本和期限，只显示明确允许的 metadata。邀请不授正文权，转发无效。"
        actions={
          session.can("manage", ["tenant_admin", "space_manager"]) && (
            <Button variant="primary" onClick={() => setCreating(true)}>
              创建有限发现邀请
            </Button>
          )
        }
      />
      <Panel title="发给我的有效邀请">
        <ListPanel
          resource={list}
          columns={[
            {
              key: "metadata",
              label: "被批准披露的资料信息",
              render: (item) => (
                <div>
                  {Object.entries(record(item.metadata)).map(([key, value]) => (
                    <p key={key}>
                      {key}：{text(value)}
                    </p>
                  ))}
                </div>
              ),
            },
            {
              key: "version_id",
              label: "准确版本",
              render: (item) => <code>{text(item.version_id)}</code>,
            },
            {
              key: "expires_at",
              label: "发现期限",
              render: (item) => dateTime(item.expires_at),
            },
          ]}
          actions={(item) => (
            <Button onClick={() => setRequest(item)}>基于邀请申请取用</Button>
          )}
        />
      </Panel>
      <details className={s.extra}>
        <summary>有权管理者撤销已发邀请</summary>
        <div className={s.compactRow}>
          <input
            aria-label="待撤销邀请 ID"
            value={revoke}
            onChange={(e) => setRevoke(e.target.value)}
            maxLength={36}
          />
          <Button
            variant="danger"
            disabled={!revoke || op.pending}
            onClick={() =>
              void op.run(
                () =>
                  mutate(
                    API + "/access-invitations/" + encodeURIComponent(revoke),
                    {},
                    { method: "DELETE" },
                  ),
                list.reload,
              )
            }
          >
            撤销有限发现
          </Button>
        </div>
      </details>
      <ErrorState error={op.error} />
      <Receipt result={op.result} />
      {creating && (
        <InvitationCreator
          onClose={() => setCreating(false)}
          onDone={list.reload}
        />
      )}
      {request && (
        <FormDialog
          title="基于本人邀请申请取用"
          path={API + "/access-requests/from-invitation"}
          fields={[
            {
              name: "action",
              label: "申请动作",
              type: "select",
              initial: "read_content",
              options: [
                { value: "read_content", label: "受控正文" },
                { value: "download_original", label: "原件下载" },
              ],
            },
            {
              name: "reason",
              label: "目的",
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
          bodyTransform={(body) => ({
            invitation_id: request.id,
            actions: [body.action],
            reason: body.reason,
            ...(body.requested_until
              ? {
                  requested_until: new Date(
                    String(body.requested_until),
                  ).toISOString(),
                }
              : {}),
          })}
          intro={
            <Alert>
              申请不能超过邀请有效期。批准仍由有职责人员单独核验，不构成 AI
              外发权。
            </Alert>
          }
          onClose={() => setRequest(null)}
          onDone={list.reload}
          submitLabel="提交有限申请"
        />
      )}
    </>
  );
}
function InvitationCreator({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: () => void;
}) {
  const [fields, setFields] = useState(["file_name"]);
  const op = useOperation();
  return (
    <Dialog title="创建有限发现邀请" onClose={onClose} pending={op.pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          const response = await op.run(() =>
            mutate(API + "/access-invitations", {
              recipient_id: fd.get("recipient_id"),
              version_id: fd.get("version_id"),
              fields,
              reason: fd.get("reason"),
              expires_at: new Date(String(fd.get("expires_at"))).toISOString(),
            }),
          );
          if (response) {
            onDone();
            onClose();
          }
        }}
      >
        <Field label="接收人稳定 account_id" required>
          <input
            name="recipient_id"
            required
            pattern="[0-9a-fA-F-]{36}"
            maxLength={36}
          />
        </Field>
        <Field label="精确 version_id" required>
          <input
            name="version_id"
            required
            pattern="[0-9a-fA-F-]{36}"
            maxLength={36}
          />
        </Field>
        <fieldset>
          <legend>最小可披露字段</legend>
          <div className="checkGroup">
            {[
              ["file_name", "名称"],
              ["size_bytes", "字节大小"],
              ["mime", "格式"],
            ].map(([key, label]) => (
              <label className="checkLabel" key={key}>
                <input
                  type="checkbox"
                  checked={fields.includes(key!)}
                  onChange={(e) =>
                    setFields((old) =>
                      e.target.checked
                        ? [...old, key!]
                        : old.filter((value) => value !== key),
                    )
                  }
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <Field label="邀请理由" required>
          <textarea name="reason" required minLength={1} maxLength={1000} />
        </Field>
        <Field label="发现截止（本机时区，未来最多7天）" required>
          <input type="datetime-local" name="expires_at" required />
        </Field>
        <Alert tone="warning">
          仅允许发现与申请，不授正文或下载。接收人必须是当前企业有效成员，当前
          deny / 来源限制仍会阻断。
        </Alert>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={op.pending || !fields.length}
          >
            创建有期限邀请
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
function Handoffs() {
  const list = usePaged(API + "/handoffs"),
    session = useSession();
  const [creating, setCreating] = useState(false),
    [current, setCurrent] = useState<Row | null>(null);
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / HANDOFF"
        title="交接预览与接收"
        description="先停用交出账号，再按接收人当前权限逐项核对。交接不扩权，个人接管不可自动批准。"
        actions={
          session.can("manage", ["tenant_admin"]) && (
            <Button variant="primary" onClick={() => setCreating(true)}>
              创建交接预览
            </Button>
          )
        }
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "from_account_id",
              label: "交出账号",
              render: (item) => <code>{text(item.from_account_id)}</code>,
            },
            {
              key: "to_account_id",
              label: "接收账号",
              render: (item) => <code>{text(item.to_account_id)}</code>,
            },
            {
              key: "state",
              label: "状态",
              render: (item) => <Badge value={item.state} />,
            },
            {
              key: "created_at",
              label: "创建时间",
              render: (item) => dateTime(item.created_at),
            },
          ]}
          actions={(item) => (
            <Button onClick={() => setCurrent(item)}>逐项预览 / 接收</Button>
          )}
        />
      </Panel>
      {creating && (
        <FormDialog
          title="创建交接预览"
          path={API + "/handoffs"}
          fields={[
            {
              name: "from_account_id",
              label: "已停用交出成员 account_id",
              required: true,
              maxLength: 36,
            },
            {
              name: "to_account_id",
              label: "有效接收成员 account_id",
              required: true,
              maxLength: 36,
            },
            {
              name: "reason",
              label: "交接原因",
              type: "textarea",
              required: true,
              minLength: 3,
              maxLength: 1000,
            },
          ]}
          intro={
            <Alert>
              此阶段创建预览，不直接转移维护权。缺少接收权限的条目保留待办；历史作者、上传者和审批人不改写。
            </Alert>
          }
          onClose={() => setCreating(false)}
          onDone={list.reload}
        />
      )}
      {current && (
        <HandoffDetail
          row={current}
          onClose={() => setCurrent(null)}
          onDone={list.reload}
        />
      )}
    </>
  );
}
function HandoffDetail({
  row,
  onClose,
  onDone,
}: {
  row: Row;
  onClose: () => void;
  onDone: () => void;
}) {
  const session = useSession(),
    resource = useResource<Row>(API + "/handoffs/" + str(row, "id")),
    op = useOperation();
  const [confirmed, setConfirmed] = useState(false),
    [onBehalf, setOnBehalf] = useState(false);
  const data = record(resource.data ?? row);
  const isRecipient = data.to_account_id === session.actor?.id;
  return (
    <Dialog
      title="交接范围与接收确认"
      wide
      onClose={onClose}
      pending={op.pending}
    >
      <div className="formStack">
        <ErrorState error={resource.error} retry={resource.reload} />
        <DetailList
          data={data}
          fields={[
            ["id", "交接 ID"],
            ["from_account_id", "交出账号"],
            ["to_account_id", "接收账号"],
            ["state", "实际状态"],
            ["counts", "当前逐项检查统计"],
            ["task_kinds_supported", "可交接任务白名单（非全类型覆盖）"],
            ["unknown_storage_effects", "未知副作用处理规则"],
          ]}
        />
        <DataTable
          items={rows(data.items)}
          columns={[
            { key: "kind", label: "责任类型" },
            {
              key: "id",
              label: "有权可见对象",
              render: (item) => <code>{text(item.id, "不可披露")}</code>,
            },
            {
              key: "allowed",
              label: "是否可接收",
              render: (item) => (
                <Badge>{item.allowed ? "可接收" : "保留待办"}</Badge>
              ),
            },
            { key: "task_kind", label: "精确任务类型" },
            { key: "reason", label: "阻塞原因" },
            { key: "reconcile", label: "先对账，不重投", render: item => item.kind === "task" && item.reconciliation_required === true && item.id && session.actor?.roles.includes("tenant_admin") ? <Button disabled={op.pending} onClick={() => void op.run(() => mutate<Row>(API + "/handoffs/" + str(row, "id") + "/tasks/" + str(item, "id") + (item.task_kind === "storage.write" ? "/reconcile" : "/reconcile-run"), {}), () => { setConfirmed(false); resource.reload(); })}>只读核对原清单与固定字节</Button> : "—" },
          ]}
          emptyTitle="当前没有需转交的有权事项"
        />
        <Alert tone="warning">
          接收时再次核验，预览允许不保证后续仍可接收。部分成功按 transferred /
          blocked 分列，不会给无权条目扩权。个人工作区单独接管不在自动交接范围。仅列明的任务类型受支持；未知远端副作用先只读核对原 key、候选与哈希，对账成功仍须明确接收，不会直接重发或替换原件。
        </Alert>
        {!isRecipient && session.actor?.roles.includes("tenant_admin") && (
          <label className="checkLabel">
            <input
              type="checkbox"
              checked={onBehalf}
              onChange={(e) => setOnBehalf(e.target.checked)}
            />
            <span>
              作为企业管理员，明确代接收人确认（会独立留痕，不伪装为本人接收）。
            </span>
          </label>
        )}
        <label className="checkLabel">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
          />
          <span>已核对预览和阻塞条目，同意只接收当前获准责任。</span>
        </label>
        <ErrorState error={op.error} />
        <Receipt
          result={op.result}
          label="接收阶段已由服务端确认，请查看实际 transferred / blocked"
        />
        {op.result && (
          <pre className="textPreview">
            {JSON.stringify(op.result.data, null, 2)}
          </pre>
        )}
        <div className="formActions">
          <Button onClick={onClose} disabled={op.pending}>
            关闭
          </Button>
          <Button onClick={resource.reload} disabled={op.pending}>
            刷新逐项检查
          </Button>
          <Button
            variant="primary"
            disabled={
              !confirmed ||
              (!isRecipient && !onBehalf) ||
              op.pending ||
              data.state === "completed"
            }
            onClick={() =>
              void op.run(
                () =>
                  mutate(API + "/handoffs/" + str(data, "id") + "/accept", {
                    confirm: true,
                    confirm_on_behalf: !isRecipient && onBehalf,
                  }),
                () => {
                  onDone();
                  resource.reload();
                },
              )
            }
          >
            按当前权接收获准条目
          </Button>
        </div>
      </div>
    </Dialog>
  );
}
function Retention({ initialTab }: { initialTab: "trash" | "holds" }) {
  const [tab, setTab] = useState(initialTab),
    [create, setCreate] = useState(false),
    [confirm, setConfirm] = useState<{
      row: Row;
      kind: "restore" | "purge" | "release";
    } | null>(null);
  const list = usePaged(
    API + (tab === "trash" ? "/trash" : "/retention-holds"),
  );
  const op = useOperation();
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / RETENTION"
        title="回收站与保留锁"
        description="软删除、恢复、保留与物理清理分开。恢复重验当前权，不自动重新发布来源衍生知识。"
        actions={
          <Button variant="primary" onClick={() => setCreate(true)}>
            创建文件保留锁
          </Button>
        }
      />
      <div className={s.tabs} role="tablist" aria-label="生命周期范围">
        <Button
          role="tab"
          aria-selected={tab === "trash"}
          onClick={() => setTab("trash")}
        >
          回收站
        </Button>
        <Button
          role="tab"
          aria-selected={tab === "holds"}
          onClick={() => setTab("holds")}
        >
          保留锁
        </Button>
      </div>
      <Panel>
        <ListPanel
          resource={list}
          columns={
            tab === "trash"
              ? [
                  { key: "name", label: "文件" },
                  {
                    key: "state",
                    label: "状态",
                    render: (item) => <Badge value={item.state} />,
                  },
                  { key: "revision", label: "修订" },
                  { key: "space_id", label: "空间" },
                ]
              : [
                  {
                    key: "resource_id",
                    label: "被锁定文件",
                    render: (item) => <code>{text(item.resource_id)}</code>,
                  },
                  { key: "reason", label: "保留原因" },
                  {
                    key: "created_at",
                    label: "创建",
                    render: (item) => dateTime(item.created_at),
                  },
                  {
                    key: "released_at",
                    label: "解除",
                    render: (item) => dateTime(item.released_at),
                  },
                ]
          }
          actions={(item) =>
            tab === "trash" ? (
              <>
                <Button
                  onClick={() => setConfirm({ row: item, kind: "restore" })}
                >
                  按现权恢复
                </Button>
                <Button
                  variant="danger"
                  onClick={() => setConfirm({ row: item, kind: "purge" })}
                >
                  请求物理清理
                </Button>
              </>
            ) : (
              <Button
                variant="danger"
                disabled={Boolean(item.released_at)}
                onClick={() => setConfirm({ row: item, kind: "release" })}
              >
                确认解除保留锁
              </Button>
            )
          }
        />
      </Panel>
      <ErrorState error={op.error} />
      <Receipt result={op.result} label="服务端已确认当前生命周期阶段" />
      <Alert tone="warning">
        物理清理会受保留期、法律冻结、知识引用与 owned 存储边界检查。409 /
        manual_required 不是清理完成。断开桶或从平台移除记录不调用
        DeleteBucket。
      </Alert>
      {create && (
        <FormDialog
          title="创建文件保留锁"
          path={API + "/retention-holds"}
          fields={[
            {
              name: "resource_id",
              label: "稳定文件 ID",
              required: true,
              maxLength: 36,
            },
            {
              name: "reason",
              label: "保留原因",
              type: "textarea",
              required: true,
              minLength: 1,
              maxLength: 2000,
            },
          ]}
          onClose={() => setCreate(false)}
          onDone={list.reload}
        />
      )}{" "}
      {confirm && (
        <ConfirmAction
          title={
            confirm.kind === "restore"
              ? "恢复文件"
              : confirm.kind === "purge"
                ? "请求受控物理清理"
                : "解除保留锁"
          }
          danger={confirm.kind !== "restore"}
          onClose={() => setConfirm(null)}
          description={
            <Alert tone="warning">
              对象{" "}
              {text(
                confirm.row.name ?? confirm.row.resource_id ?? confirm.row.id,
              )}
              。操作会重验当前权、保留与引用。清理只创建受控请求，服务端可能阻断或要求人工处理。
            </Alert>
          }
          onConfirm={async () => {
            const selected = confirm;
            const endpoint =
              selected.kind === "release"
                ? API +
                  "/retention-holds/" +
                  str(selected.row, "id") +
                  "/release"
                : API +
                  "/files/" +
                  str(selected.row, "id") +
                  "/" +
                  selected.kind;
            const response = await op.run(() =>
              mutate(
                endpoint,
                {},
                {
                  revision:
                    selected.kind === "release"
                      ? undefined
                      : number(selected.row.revision),
                },
              ),
            );
            if (response) list.reload();
            return Boolean(response);
          }}
        />
      )}
    </>
  );
}
function Directories() {
  const [space, setSpace] = useState("");
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / DIRECTORIES"
        title="目录归档"
        description="目录只组织平台 metadata，不对源桶执行移动或重命名。父目录必须同企业同空间且无循环。"
      />
      <Field label="选择目录所属空间">
        <RemoteSelect
          path={API + "/spaces"}
          value={space}
          onChange={setSpace}
          label="选择空间"
        />
      </Field>
      {space && <DirectoryList space={space} />}
    </>
  );
}
function DirectoryList({ space }: { space: string }) {
  const list = usePaged(API + "/directories", { space_id: space });
  const [editing, setEditing] = useState<Row | null | false>(false);
  const [policyTarget, setPolicyTarget] = useState<Row | null>(null);
  return (
    <div className={s.extra}>
      <div className={s.actionRow}>
        <Button variant="primary" onClick={() => setEditing(null)}>
          新建目录
        </Button>
        <Button onClick={list.reload}>刷新目录</Button>
      </div>
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            { key: "name", label: "目录" },
            {
              key: "parent_id",
              label: "父目录 ID",
              render: (item) => <code>{text(item.parent_id, "根目录")}</code>,
            },
            { key: "revision", label: "修订" },
          ]}
          actions={(item) => (
            <div className="inlineActions"><Button onClick={() => setEditing(item)}>重命名 / 父目录</Button><Button onClick={() => setPolicyTarget(item)}>策略预览 / 历史</Button><DirectoryStateControl directory={item} onChanged={list.reload}/></div>
          )}
        />
      </Panel>
      {policyTarget && <DirectoryPolicyEditor directory={policyTarget} onClose={() => setPolicyTarget(null)} onChanged={list.reload} />}
      {editing !== false && (
        <FormDialog
          title={editing ? "维护目录" : "创建目录"}
          path={
            API + "/directories" + (editing ? "/" + str(editing, "id") : "")
          }
          method={editing ? "PATCH" : "POST"}
          fields={[
            {
              name: "name",
              label: "目录名称",
              required: true,
              maxLength: 120,
              initial: editing ? str(editing, "name") : "",
            },
            {
              name: "parent_id",
              label: "同空间父目录 ID（空为根）",
              maxLength: 36,
              initial: editing ? str(editing, "parent_id") : "",
            },
          ]}
          options={{ revision: editing ? number(editing.revision) : undefined }}
          bodyTransform={(body) => ({
            ...body,
            parent_id: body.parent_id || null,
            ...(!editing ? { space_id: space } : {}),
          })}
          onClose={() => setEditing(false)}
          onDone={list.reload}
        />
      )}
    </div>
  );
}

function DirectoryPolicyEditor({ directory, onClose, onChanged }: { directory: Row; onClose: () => void; onChanged: () => void }) {
  const id = str(directory, "id"), endpoint = API + "/directories/" + id;
  const [source, setSource] = useState(JSON.stringify(directory.policy || {}, null, 2));
  const [preview, setPreview] = useState<Row | null>(null), [checked, setChecked] = useState(false);
  const [pending, setPending] = useState(false), [error, setError] = useState<unknown>(null), [notice, setNotice] = useState("");
  const [receipt, setReceipt] = useState<Row | null>(null), [attempt, setAttempt] = useState<{ key: string; body: { policy: Policy; impact_digest: string }; revision: number } | null>(null);
  const history = usePaged(API + "/policy-revisions", { target_type: "directory", target_id: id });
  let policy: Policy | null = null, validation = "";
  try {
    if (source.length > 32768) throw new Error("有限 JSON 策略最多32768字符。");
    const parsed = policySchema.safeParse(JSON.parse(source));
    if (!parsed.success) throw new Error("策略必须符合有限字段、UUID、数组数量及时间格式；不接受未知字段。");
    policy = parsed.data;
  } catch (e) { validation = e instanceof SyntaxError ? "请输入有效的 JSON 对象。" : e instanceof Error ? e.message : "策略格式不正确。"; }
  async function inspect() {
    if (!policy || attempt) return;
    setPending(true); setError(null); setPreview(null); setChecked(false); setReceipt(null); setNotice("");
    try {
      const result = await mutate<Row>(endpoint + "/policy-impact", { policy });
      const impacts = record(result.data.impacts);
      if (impacts.complete !== true || !digestValid(result.data.snapshot_digest)) throw new Error("影响未完整计算，不能确认变更。");
      setPreview(result.data);
    } catch (e) { setError(e); } finally { setPending(false); }
  }
  async function submit() {
    if (!attempt && (!policy || !preview || !checked)) return;
    // same-key recovery: never create a second intent when the prior write outcome is unknown.
    const intent = attempt || { key: idempotencyKey(), body: { policy: policy!, impact_digest: str(preview!, "snapshot_digest") }, revision: number(preview!.revision) };
    setAttempt(intent); setPending(true); setError(null); setReceipt(null); setNotice("");
    try {
      const result = await mutate<Row>(endpoint + "/policy", intent.body, { method: "PUT", idempotencyKey: intent.key, revision: intent.revision });
      if (str(result.data, "id") !== id || number(result.data.revision) <= intent.revision) throw new Error("响应缺少已确认的目录修订，结果仍未知。");
      setReceipt(asReceipt(result)); setNotice("服务端已确认策略修订 " + number(result.data.revision));
      setSource(JSON.stringify(result.data.policy || {}, null, 2)); setAttempt(null); setPreview(null); setChecked(false); history.reload(); onChanged();
    } catch (e) {
      setError(e);
      if (e instanceof ApiError && e.status >= 400 && e.status < 500) { setAttempt(null); setPreview(null); setChecked(false); setNotice("服务端拒绝本次变更；请重新核对当前影响。"); }
      else {
        setNotice("变更结果未知，未标记成功。保留同一幂等键，可查询当前修订并同键重试。");
        try {
          const current = await mutate<Row>(endpoint + "/policy-impact", { policy: intent.body.policy });
          setNotice("变更结果未知；当前目录修订为 " + number(current.data.revision) + "。查询当前修订不等于写入成功，请使用同键重试确认。");
        } catch { /* A failed observation cannot establish either success or failure. */ }
      }
    } finally { setPending(false); }
  }
  return <Dialog title="目录有限策略 / append-only 修订历史" onClose={onClose} pending={pending}>
    <div className="formStack">
      <Alert>仅修改此目录策略；空间、祖先目录、文件与来源限制取交集。影响最多500项、深度小于30，超限必须分批，不可用截断结果确认。</Alert>
      <Field label="有限 JSON 策略" hint="仅支持合同中已定义的主体、动作、安全标签条件和时段字段。编辑后原摘要立即失效。">
        <textarea aria-label="有限 JSON 策略" aria-invalid={Boolean(validation)} aria-describedby={validation ? "directory-policy-error" : undefined} rows={12} maxLength={32768} value={source} disabled={pending || Boolean(attempt)} onChange={e => { setSource(e.target.value); setPreview(null); setChecked(false); setReceipt(null); setNotice(""); }} />
      </Field>
      {validation && <p id="directory-policy-error" role="alert">{validation}</p>}
      <Button disabled={pending || !policy || Boolean(attempt)} onClick={() => void inspect()}>生成当前影响预览</Button>
      {preview && <><DetailList data={preview} fields={[["revision", "目录修订"], ["snapshot_digest", "确认摘要"]]} /><details open><summary>影响 manifest（仅 metadata）</summary><pre>{JSON.stringify({ before: preview.before, after: preview.after, effective: preview.effective, impacts: preview.impacts }, null, 2)}</pre></details>
        <label className="checkLabel"><input type="checkbox" checked={checked} disabled={pending || Boolean(attempt)} onChange={e => setChecked(e.target.checked)} />我已核对全部 manifest，确认以当前摘要与 If-Match 提交。</label></>}
      <Button variant="primary" disabled={pending || (!attempt && (!preview || !checked || !policy))} onClick={() => void submit()}>{pending ? "正在核对…" : attempt ? "同键重试并确认结果" : "确认目录策略变更"}</Button>
      {attempt && <Alert>待确认幂等键：<code>{attempt.key}</code>。请勿关闭此窗口后以新键重复提交。</Alert>}
      {notice && <p role="status">{notice}</p>}<ErrorState error={error} />{receipt && <Receipt result={receipt} />}
      <Panel title="append-only 修订记录"><ListPanel resource={history} columns={[{ key: "revision", label: "修订" }, { key: "actor_id", label: "操作者" }, { key: "created_at", label: "记录时间", render: row => dateTime(row.created_at) }, { key: "impact_digest", label: "影响摘要" }]} /><p>这里只读取追加的历史修订，不提供 UPDATE / DELETE；历史记录不授予内容访问权。</p></Panel>
    </div>
  </Dialog>;
}

/** Embed in Storage after connections/spaces are loaded; no provider calls happen automatically. */
export function StorageLifecyclePanel({
  connections = [],
  spaces = [],
}: {
  connections?: Row[];
  spaces?: Row[];
}) {
  const [space, setSpace] = useState(""),
    [kind, setKind] = useState("storage-reconciliations"),
    [runId, setRunId] = useState(""),
    [run, setRun] = useState<Row | null>(null),
    [transfer, setTransfer] = useState(false),
    [commit, setCommit] = useState(false);
  const op = useOperation();
  async function load() {
    if (!runId) return;
    await op.run(
      () =>
        api.request<Row>(API + "/" + kind + "/" + encodeURIComponent(runId)),
      setRun,
    );
  }
  return (
    <Panel title="来源核对与固定版本迁移">
      <div className={s.body}>
        <Alert>
          核对用于发现来源变化，不凭半程 List / 403
          推断删除，不自动重新发布。迁移先固定字节、生成目标候选，独立审核后才能显式切换原版本物理
          locator；逻辑空间、ACL 与源限制不改。
        </Alert>
        <div className={s.twoColumns}>
          <Field label="需要核对的已绑定空间">
            {spaces.length ? (
              <select value={space} onChange={(e) => setSpace(e.target.value)}>
                <option value="">选择空间</option>
                {spaces.map((item) => (
                  <option key={str(item, "id")} value={str(item, "id")}>
                    {text(item.name)}
                  </option>
                ))}
              </select>
            ) : (
              <RemoteSelect
                path={API + "/spaces"}
                value={space}
                onChange={setSpace}
                label="选择核对空间"
              />
            )}
          </Field>
          <div className={s.actionRow}>
            <Button
              disabled={!space || op.pending}
              onClick={() =>
                void op.run(
                  () =>
                    mutate<Row>(API + "/storage-reconciliations", {
                      space_id: space,
                    }),
                  (data) => {
                    setKind("storage-reconciliations");
                    setRunId(str(data, "id"));
                    setRun(data);
                  },
                )
              }
            >
              创建一次有界来源核对
            </Button>
            <Button variant="primary" onClick={() => setTransfer(true)}>
              计划固定版本迁移
            </Button>
          </div>
        </div>
        {connections.length > 0 && (
          <p className="hint">
            连接状态：
            {connections
              .map((item) => text(item.name) + " / " + text(item.state))
              .join("；")}
            。paused / disconnected 连接不会自动恢复输出。
          </p>
        )}
        <form
          className={s.lookup}
          onSubmit={(e) => {
            e.preventDefault();
            void load();
          }}
        >
          <Field label="要查询的任务类型">
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="storage-reconciliations">来源核对</option>
              <option value="storage-transfers">固定版本迁移</option>
              <option value="storage-scans">对象发现</option>
              <option value="storage-imports">对象导入</option>
            </select>
          </Field>
          <Field label="准确任务 ID">
            <input
              value={runId}
              onChange={(e) => setRunId(e.target.value)}
              maxLength={36}
              required
            />
          </Field>
          <Button type="submit" disabled={op.pending || !runId}>
            查询真实阶段 / manifest
          </Button>
        </form>
        {run && (
          <>
            <DetailList
              data={run}
              fields={[
                ["id", "运行 ID"],
                ["kind", "类型"],
                ["state", "实际状态"],
                ["manifest_digest", "当前冻结 manifest 摘要"],
                ["stats", "已覆盖统计"],
                ["budget", "预算"],
                ["error_code", "异常分类"],
                ["has_continuation", "是否仍有后续页"],
              ]}
            />
            <DataTable
              items={rows(run.items)}
              columns={[
                { key: "version_id", label: "准确源版本" },
                { key: "candidate_id", label: "目标候选" },
                {
                  key: "state",
                  label: "逐项阶段",
                  render: (item) => <Badge value={item.state} />,
                },
                { key: "error_code", label: "异常" },
              ]}
              emptyTitle="服务端未返回逐项清单"
            />
            {kind === "storage-transfers" && run.state === "completed" && (
              <Button
                variant="primary"
                disabled={!digestValid(run.manifest_digest)}
                onClick={() => setCommit(true)}
              >
                已核对目标独立放行，确认切换固定 locator
              </Button>
            )}
          </>
        )}
        <ErrorState error={op.error} />
        <Receipt
          result={op.result}
          label="服务端已确认阶段，仍以实际 state / items 为准"
        />
        {transfer && (
          <StorageTransfer
            onClose={() => setTransfer(false)}
            onDone={(data) => {
              setKind("storage-transfers");
              setRunId(str(data, "id"));
              setRun(data);
            }}
          />
        )}
        {commit && run && (
          <ConfirmAction
            title="确认固定 locator 迁移"
            label="以 manifest_digest 提交切换"
            onClose={() => setCommit(false)}
            description={
              <Alert tone="warning">
                必须所有目标候选已独立放行且 SHA-256 /
                大小匹配，源与目标修订仍一致。仅切换固定物理定位，保留旧定位责任与源限制，不自动删旧字节。409
                / 412 时先查询，不换清单重提。
              </Alert>
            }
            onConfirm={async () => {
              const response = await op.run(() =>
                mutate<Row>(
                  API + "/storage-transfers/" + str(run, "id") + "/commit",
                  { manifest_digest: run.manifest_digest },
                ),
              );
              if (response) setRun((old) => ({ ...old, ...response.data }));
              return Boolean(response);
            }}
          />
        )}
      </div>
    </Panel>
  );
}
function StorageTransfer({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: (data: Row) => void;
}) {
  const [source, setSource] = useState(""),
    [target, setTarget] = useState(""),
    [versionIds, setVersionIds] = useState(""),
    [confirmed, setConfirmed] = useState(false);
  const op = useOperation();
  return (
    <Dialog
      title="计划企业固定版本迁移"
      wide
      onClose={onClose}
      pending={op.pending}
    >
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          const selected = ids(versionIds);
          const response = await op.run(() =>
            mutate<Row>(API + "/storage-transfers", {
              source_space_id: source,
              target_space_id: target,
              version_ids: selected,
              confirm: true,
              budget: {
                objects: selected.length,
                bytes: number(fd.get("bytes")),
                requests: number(fd.get("requests")),
                temporary_bytes: number(fd.get("temporary_bytes")),
                seconds: 120,
              },
            }),
          );
          if (response) {
            onDone(response.data);
            onClose();
          }
        }}
      >
        <div className={s.twoColumns}>
          <Field label="当前源空间" required>
            <RemoteSelect
              path={API + "/spaces"}
              value={source}
              onChange={setSource}
              label="选择源空间"
              required
            />
          </Field>
          <Field label="不重叠的新托管目标空间" required>
            <RemoteSelect
              path={API + "/spaces"}
              value={target}
              onChange={setTarget}
              label="选择托管读写目标"
              required
            />
          </Field>
        </div>
        <Field
          label="当前已放行源版本 ID"
          required
          hint="最多100个准确版本；不是文件名、latest 或任意对象 key。"
        >
          <textarea
            value={versionIds}
            onChange={(e) => setVersionIds(e.target.value)}
            required
            maxLength={4000}
          />
        </Field>
        <div className={s.twoColumns}>
          <Field label="源字节上限" required>
            <input
              name="bytes"
              type="number"
              min={1}
              max={1073741824}
              defaultValue={1073741824}
              required
            />
          </Field>
          <Field label="provider 请求上限" required>
            <input
              name="requests"
              type="number"
              min={1}
              max={2000}
              defaultValue={2000}
              required
            />
          </Field>
          <Field label="临时与快照字节预算" required>
            <input
              name="temporary_bytes"
              type="number"
              min={1}
              max={2147483648}
              defaultValue={2147483648}
              required
            />
          </Field>
        </div>
        <label className="checkLabel">
          <input
            type="checkbox"
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
            required
          />
          <span>
            确认范围与费用预算，先固定复制字节并生成目标待审核候选，不在此阶段切换原版本定位或删除旧桶。
          </span>
        </label>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={
              op.pending ||
              !confirmed ||
              !source ||
              !target ||
              source === target ||
              !ids(versionIds).length ||
              ids(versionIds).length > 100
            }
          >
            创建固定迁移任务
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
