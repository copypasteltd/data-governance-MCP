import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import type { Policy } from "@ekg/contracts";
import { API, api, mutate } from "../api";
import { ids, number, record, str, text, type Row } from "../data";
import { useOperation, usePaged } from "../hooks";
import {
  Alert,
  Badge,
  Button,
  Dialog,
  ErrorState,
  Field,
  Icon,
  PageHead,
  Panel,
  Receipt,
  ScopeCard,
} from "../ui";
import { ListPanel, RemoteSelect } from "./shared";
import s from "./pages.module.css";
import { PolicySimulator } from "./policy-simulator";
import { RuleImpactControl } from "./rule-impact";
// SPACE_EDITOR_PLAN_START
import { policySchema, spaceSchema, uuid } from "@ekg/contracts";
export function spacePolicyProposal(targetId: string, policy: unknown) {
  const parsed = policySchema.safeParse(policy);
  return uuid.safeParse(targetId).success && parsed.success ? { targetType: "space" as const, targetId, change: { policy: parsed.data } } : null;
}
export function spaceEditorRequest(targetId: string | undefined, input: Record<string, unknown>) {
  if (targetId === undefined) {
    const parsed = spaceSchema.safeParse({ name: input.name, kind: input.kind, policy: input.policy, description: input.description });
    return parsed.success ? { kind: "create" as const, body: parsed.data } : null;
  }
  if (!uuid.safeParse(targetId).success || typeof input.name !== "string" || !input.name.trim() || input.name.trim().length > 120 || typeof input.description !== "string" || input.description.length > 1000 || !["active", "closed"].includes(String(input.state))) return null;
  return { kind: "metadata" as const, body: { name: input.name.trim(), description: input.description, state: input.state as "active" | "closed" } };
}
// SPACE_EDITOR_PLAN_END
export default function Spaces() {
  const list = usePaged(API + "/spaces");
  const [editor, setEditor] = useState<Row | null | false>(false);
  const [binding, setBinding] = useState<Row | null>(null);
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / SPACES"
        title="空间管理"
        description="公司、部门、项目与个人空间给出访问上限。普通整理不会改写对象桶已有文件或放宽来源限制。"
        actions={
          <Button variant="primary" onClick={() => setEditor(null)}>
            <Icon name="plus" size={16} />
            新建空间
          </Button>
        }
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "name",
              label: "空间",
              render: (r) => (
                <div>
                  {text(r.name)}
                  <p className="hint">{text(r.description, "")}</p>
                </div>
              ),
            },
            {
              key: "kind",
              label: "归属类型",
              render: (r) =>
                ({
                  company: "公司",
                  department: "部门",
                  project: "项目",
                  personal: "个人工作区",
                })[str(r, "kind")] ?? text(r.kind),
            },
            {
              key: "state",
              label: "状态",
              render: (r) => <Badge value={r.state ?? "active"} />,
            },
            {
              key: "storage_mode",
              label: "存储模式",
              render: (r) =>
                text(
                  r.storage_mode ?? record(r.storage_binding).mode,
                  "磁盘 / 服务端配置",
                ),
            },
          ]}
          actions={(r) => (
            <>
              <Button onClick={() => setEditor(r)}>维护 / 策略</Button>
              <Button onClick={() => setBinding(r)}>绑定存储</Button>
              <Link
                to={"/app/upload?space=" + str(r, "id")}
                className="linkButton"
              >
                贡献
              </Link>
            </>
          )}
        />
      </Panel>
      {editor !== false && (
        <SpaceEditor
          item={editor ?? undefined}
          onClose={() => setEditor(false)}
          onDone={list.reload}
        />
      )}{" "}
      {binding && (
        <BindingEditor
          space={binding}
          onClose={() => setBinding(null)}
          onDone={list.reload}
        />
      )}
    </>
  );
}
export function PolicyFields({
  value,
  onChange,
}: {
  value: Policy;
  onChange: (p: Policy) => void;
}) {
  const condition = value.tag_conditions?.[0];
  const [dimension, setDimension] = useState(condition?.dimension_id ?? "");
  const [tagValues, setTagValues] = useState(
    condition?.value_ids.join(", ") ?? "",
  );
  const [operator, setOperator] = useState<"ANY" | "ALL">(
    condition?.operator ?? "ANY",
  );
  function conditions(d: string, v: string, op: "ANY" | "ALL") {
    setDimension(d);
    setTagValues(v);
    setOperator(op);
    onChange({
      ...value,
      tag_conditions:
        d && ids(v).length
          ? [{ dimension_id: d, operator: op, value_ids: ids(v) }]
          : [],
    });
  }
  return (
    <div className="formStack">
      <div className={s.policyGrid}>
        {(
          ["allow_groups", "allow_users", "deny_groups", "deny_users"] as const
        ).map((key) => (
          <Field
            key={key}
            label={
              {
                allow_groups: "允许组 ID",
                allow_users: "允许用户 ID",
                deny_groups: "拒绝组 ID",
                deny_users: "拒绝用户 ID",
              }[key]
            }
            hint="逗号 / 换行分隔稳定 UUID；空名单不是继承。"
          >
            <textarea
              maxLength={4000}
              value={value[key]?.join(", ") ?? ""}
              onChange={(e) =>
                onChange({ ...value, [key]: ids(e.target.value) })
              }
            />
          </Field>
        ))}
      </div>
      <details>
        <summary>标签条件（有限 ANY / ALL）</summary>
        <div className="formStack sectionGap">
          <Field label="标签维度 ID">
            <input
              value={dimension}
              onChange={(e) => conditions(e.target.value, tagValues, operator)}
              maxLength={36}
            />
          </Field>
          <Field label="组合条件">
            <select
              value={operator}
              onChange={(e) =>
                conditions(
                  dimension,
                  tagValues,
                  e.target.value as "ANY" | "ALL",
                )
              }
            >
              <option value="ANY">ANY · 满足任一值</option>
              <option value="ALL">ALL · 必须满足全部值</option>
            </select>
          </Field>
          <Field label="值 ID">
            <textarea
              value={tagValues}
              onChange={(e) => conditions(dimension, e.target.value, operator)}
              maxLength={4000}
            />
          </Field>
        </div>
      </details>
      <label className="checkLabel">
        <input
          type="checkbox"
          checked={value.ai_allowed === true}
          onChange={(e) => onChange({ ...value, ai_allowed: e.target.checked })}
        />
        <span>
          策略中允许 AI 读取（仍需处理方、来源及渠道获批，不单独授外发权）
        </span>
      </label>
      <div className={s.ruleSummary}>
        允许名单内按 OR；跨空间、文件、来源等限制按
        AND；拒绝优先。没有明确允许则拒绝。当前标签条件：
        {dimension
          ? operator === "ALL"
            ? "需满足全部所选值"
            : "满足任一所选值"
          : "未配置标签条件"}
        。
      </div>
    </div>
  );
}
function SpaceEditor({ item, onClose, onDone }: { item?: Row; onClose: () => void; onDone: () => void }) {
  const [policy, setPolicy] = useState<Policy>((item?.policy ?? {}) as Policy);
  const [name, setName] = useState(str(item ?? {}, "name")), [kind, setKind] = useState(str(item ?? {}, "kind", "project"));
  const [description, setDescription] = useState(str(item ?? {}, "description")), [state, setState] = useState(str(item ?? {}, "state", "active"));
  const [impactPending, setImpactPending] = useState(false);
  const op = useOperation(), pending = op.pending || impactPending;
  const request = spaceEditorRequest(item ? str(item, "id") : undefined, { name, kind, policy, description, state });
  const proposal = item ? spacePolicyProposal(str(item, "id"), policy) : null;
  const updated = () => { onDone(); onClose(); };
  return <Dialog title={item ? "维护空间 · 基本信息与策略分开保存" : "新建空间"} wide onClose={onClose} pending={pending}>
    <form className="formStack" onSubmit={async event => {
      event.preventDefault();
      if (!request || pending) return;
      // Metadata updates deliberately cannot include policy; only impact-plan apply saves an existing policy.
      const response = await op.run(() => mutate(API + "/spaces" + (item ? "/" + str(item, "id") : ""), request.body, { method: item ? "PATCH" : "POST", revision: item ? number(item.revision) : undefined }));
      if (response) updated();
    }}>
      <fieldset disabled={pending} style={{ border: 0, padding: 0, minWidth: 0 }} className="formStack"><legend>{item ? "空间基本信息" : "新空间信息"}</legend>
        <div className="formGrid"><Field label="空间名称" required><input style={{ minHeight: 44 }} value={name} onChange={event => setName(event.target.value)} required maxLength={120} /></Field>
          <Field label="空间类型" hint={item ? "既有空间类型不在此表单修改。" : undefined}><select style={{ minHeight: 44 }} value={kind} disabled={Boolean(item)} onChange={event => setKind(event.target.value)}><option value="company">公司</option><option value="department">部门</option><option value="project">项目</option><option value="personal">个人工作区</option></select></Field></div>
        <Field label="描述"><textarea value={description} onChange={event => setDescription(event.target.value)} maxLength={1000} /></Field>
        {item && <Field label="接收状态"><select style={{ minHeight: 44 }} value={state} onChange={event => setState(event.target.value)}><option value="active">开放接收</option><option value="closed">关闭空间，不再接收新任务</option></select></Field>}
      </fieldset>
      {item && <Alert>“保存基本信息”仅提交名称、描述和接收状态，不提交下面尚未确认的访问策略。策略改变须另做历史影响预览与明确应用。</Alert>}
      {item && <div className="formActions"><Button onClick={onClose} disabled={pending}>取消</Button><Button type="submit" variant="primary" disabled={pending || !request}>{op.pending ? "等待服务端确认…" : "仅保存空间基本信息"}</Button></div>}
      <section aria-label={item ? "拟议空间访问策略" : "新空间初始策略"}>
        <h3>{item ? "拟议空间访问策略（尚未保存）" : "初始访问策略"}</h3>
        <fieldset disabled={pending} style={{ border: 0, padding: 0, minWidth: 0 }}><legend>访问上限与 AI 限制</legend><PolicyFields value={policy} onChange={setPolicy} /></fieldset>
        <PolicySimulator policy={policy} />
        {item ? <>
          <Alert tone="warning">策略适用于所有历史版本及派生引用，不只最新文件。每次拟议策略变化会清除原计划和确认；保存基本信息不会保存此策略。</Alert>
          {proposal ? <RuleImpactControl key={JSON.stringify(proposal.change)} targetType={proposal.targetType} targetId={proposal.targetId} change={proposal.change} onPending={setImpactPending} onApplied={updated} /> : <Alert tone="warning">策略不符合当前共享契约，未生成影响提案。请修正 UUID、名单或条件后重试。</Alert>}
        </> : <Alert tone="warning">新空间初始策略仍受服务端授权约束，不放宽已有关联资料的来源限制。</Alert>}
      </section>
      <ErrorState error={op.error} />
      {!item && <div className="formActions"><Button onClick={onClose} disabled={pending}>取消</Button><Button variant="primary" type="submit" disabled={pending || !request}>{op.pending ? "等待服务端确认…" : "创建空间与初始策略"}</Button></div>}
    </form>
  </Dialog>;
}
function BindingEditor({
  space,
  onClose,
  onDone,
}: {
  space: Row;
  onClose: () => void;
  onDone: () => void;
}) {
  const [connection, setConnection] = useState(""),
    [prefix, setPrefix] = useState(""),
    [mode, setMode] = useState("source_readonly"),
    [confirmed, setConfirmed] = useState(false);
  const op = useOperation();
  return (
    <Dialog title="绑定企业存储范围" onClose={onClose} pending={op.pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          if (prefix && !prefix.endsWith("/")) return;
          const result = await op.run(() =>
            mutate(
              API + "/spaces/" + str(space, "id") + "/storage-binding",
              { connection_id: connection, prefix, mode },
              { method: "PUT", revision: number(space.revision) },
            ),
          );
          if (result) {
            onDone();
            onClose();
          }
        }}
      >
        <Alert>
          空间：{text(space.name)}。已有资产 / 在途任务不允许原 prefix
          换模式或重绑；请新建不重叠目标迁移。
        </Alert>
        <Field label="存储连接" required>
          <RemoteSelect
            path={API + "/storage-connections"}
            value={connection}
            onChange={setConnection}
            label="选择本企业连接"
            required
          />
        </Field>
        <Field
          label="目录前缀"
          hint="留空表示整桶；非空必须明确以 / 结尾，不静默修改。"
        >
          <input
            value={prefix}
            onChange={(e) => setPrefix(e.target.value)}
            maxLength={1024}
            pattern="^$|.*/$"
          />
        </Field>
        <Field label="访问模式">
          <select value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="source_readonly">只读来源（不接受平台上传）</option>
            <option value="managed_readwrite">
              托管读写（仅平台独占区新 key）
            </option>
          </select>
        </Field>
        <ScopeCard
          scope={prefix || "整桶根范围"}
          version={"空间修订 " + text(space.revision)}
        />
        <label className="checkLabel">
          <input
            type="checkbox"
            required
            checked={confirmed}
            onChange={(e) => setConfirmed(e.target.checked)}
          />
          <span>
            我已核对最终范围；同桶跨企业和同企业重叠前缀不允许。绑定并不使已有对象自动放行。
          </span>
        </label>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={op.pending || !connection || !confirmed}
          >
            确认绑定范围
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
