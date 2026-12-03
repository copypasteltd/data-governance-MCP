import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { API, mutate } from "../api";
import type { Role } from "@ekg/contracts";
import { dateTime, roleLabels, rows, str, text, type Row } from "../data";
import { useOperation, usePaged, useResource } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  DataTable,
  Dialog,
  ErrorState,
  Field,
  Icon,
  Loading,
  PageHead,
  Panel,
  Receipt,
} from "../ui";
import { FormDialog, ListPanel, RemoteSelect, roleOptions } from "./shared";
import s from "./pages.module.css";
import { RuleImpactControl } from "./rule-impact";
// GROUP_CHANGE_START
export function groupMemberChange(accountId: string, operation: string): { account_id: string; operation: "add" | "remove" } | null {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(accountId) || !["add", "remove"].includes(operation)) return null;
  return { account_id: accountId, operation: operation as "add" | "remove" };
}
// GROUP_CHANGE_END
export default function Organization({ kind }: { kind: "members" | "groups" }) {
  const session = useSession();
  const list = usePaged(API + "/" + kind);
  const [editing, setEditing] = useState<Row | null>(null),
    [creating, setCreating] = useState(false),
    [group, setGroup] = useState<Row | null>(null);
  if (!session.can("manage", ["tenant_admin"]))
    return (
      <Alert tone="warning">
        成员和组织管理需要当前企业的管理职责；前端入口不授予后端权限。
      </Alert>
    );
  return (
    <>
      <PageHead
        eyebrow={"GOVERNANCE / " + kind.toUpperCase()}
        title={kind === "members" ? "企业成员" : "部门与项目组"}
        description={
          kind === "members"
            ? "稳定账号 ID 保留历史责任。停用会阻断入口与委托任务，先停用再交接。"
            : "分组只在当前企业内生效。成员退出后按当前规则判权，组变更不改写历史记录。"
        }
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} />
            {kind === "members" ? "添加成员" : "新建组"}
          </Button>
        }
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={
            kind === "members"
              ? [
                  {
                    key: "name",
                    label: "成员",
                    render: (r) => (
                      <div>
                        {text(r.name)}
                        <p className="hint">{text(r.email)}</p>
                      </div>
                    ),
                  },
                  {
                    key: "roles",
                    label: "角色",
                    render: (r) => (
                      <div className="inlineActions">
                        {(Array.isArray(r.roles) ? r.roles : []).map((role) => (
                          <Badge key={text(role)}>
                            {roleLabels[text(role)] ?? text(role)}
                          </Badge>
                        ))}
                      </div>
                    ),
                  },
                  {
                    key: "state",
                    label: "状态",
                    render: (r) => <Badge value={r.state} />,
                  },
                  {
                    key: "account_id",
                    label: "账号 ID",
                    render: (r) => <code>{text(r.account_id)}</code>,
                  },
                ]
              : [
                  { key: "name", label: "组名称" },
                  {
                    key: "member_count",
                    label: "成员数量",
                    render: (r) =>
                      r.member_count === undefined
                        ? "未提供"
                        : text(r.member_count),
                  },
                  {
                    key: "created_at",
                    label: "创建时间",
                    render: (r) => dateTime(r.created_at),
                  },
                ]
          }
          actions={(r) => (
            <>
              <Button onClick={() => (kind === "members" ? setEditing(r) : setGroup(r))}>{kind === "members" ? "角色 / 停用" : "管理成员"}</Button>
              {kind === "groups" && <Link style={{ display: "inline-flex", alignItems: "center", minHeight: 44, padding: "8px 12px" }} to={"/app/groups/" + encodeURIComponent(str(r, "id")) + "/history"}>查看成员历史</Link>}
            </>
          )}
        />
      </Panel>
      {creating &&
        (kind === "members" ? (
          <MemberEditor
            onClose={() => setCreating(false)}
            onDone={list.reload}
          />
        ) : (
          <FormDialog
            title="新建部门 / 项目组"
            path={API + "/groups"}
            fields={[
              { name: "name", label: "组名称", required: true, maxLength: 120 },
            ]}
            onClose={() => setCreating(false)}
            onDone={list.reload}
          />
        ))}
      {editing && (
        <MemberEditor
          item={editing}
          onClose={() => setEditing(null)}
          onDone={list.reload}
        />
      )}{" "}
      {group && (
        <GroupMembers
          group={group}
          onClose={() => setGroup(null)}
          onDone={list.reload}
        />
      )}
    </>
  );
}
function MemberEditor({
  item,
  onClose,
  onDone,
}: {
  item?: Row;
  onClose: () => void;
  onDone: () => void;
}) {
  const [roles, setRoles] = useState<string[]>(
    Array.isArray(item?.roles) ? item.roles.map(String) : ["employee"],
  );
  const [state, setState] = useState(str(item ?? {}, "state", "active"));
  const op = useOperation();
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const data = item
      ? { roles, state }
      : {
          email: fd.get("email"),
          ...(fd.get("name") ? { name: fd.get("name") } : {}),
          roles,
          ...(fd.get("password") ? { password: fd.get("password") } : {}),
        };
    const result = await op.run(() =>
      mutate(API + "/members" + (item ? "/" + str(item, "id") : ""), data, {
        method: item ? "PATCH" : "POST",
      }),
    );
    if (result) {
      onDone();
      onClose();
    }
  }
  return (
    <Dialog
      title={item ? "更新成员角色与状态" : "添加企业成员"}
      onClose={onClose}
      pending={op.pending}
    >
      <form className="formStack" onSubmit={submit}>
        {item ? (
          <Alert>
            {text(item.name)} · {text(item.email)}
            <br />
            停用会阻断该成员的当前访问，历史审计不改写。
          </Alert>
        ) : (
          <>
            <Field label="邮箱" required>
              <input name="email" type="email" required maxLength={254} />
            </Field>
            <Field label="姓名">
              <input name="name" maxLength={100} />
            </Field>
            <Field
              label="初始密码"
              hint="关联已有账号不覆盖其密码。新账号密码须由有权管理员安全分发，不设置默认值。"
            >
              <input
                name="password"
                type="password"
                autoComplete="new-password"
                minLength={12}
                maxLength={256}
              />
            </Field>
          </>
        )}
        <fieldset>
          <legend>当前企业角色</legend>
          <div className={s.roleChecks}>
            {roleOptions.map((r) => (
              <label key={r.value} className="checkLabel">
                <input
                  type="checkbox"
                  checked={roles.includes(r.value)}
                  onChange={(e) =>
                    setRoles((old) =>
                      e.target.checked
                        ? [...old, r.value]
                        : old.filter((x) => x !== r.value),
                    )
                  }
                />
                <span>{r.label}</span>
              </label>
            ))}
          </div>
        </fieldset>
        {item && (
          <Field label="成员状态">
            <select value={state} onChange={(e) => setState(e.target.value)}>
              <option value="active">启用</option>
              <option value="disabled">停用并阻断访问</option>
            </select>
          </Field>
        )}
        <Alert tone="warning">
          角色委派不能越过当前管理员上限；审核、正文和审计仍分别判权。停用后去资产交接页处理责任移交。
        </Alert>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button onClick={onClose} type="button" disabled={op.pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={op.pending || !roles.length}
          >
            {op.pending ? "等待服务端确认…" : "保存成员"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
function GroupMembers({ group, onClose, onDone }: { group: Row; onClose: () => void; onDone: () => void }) {
  const list = usePaged(API + "/groups/" + str(group, "id") + "/members");
  const [accountId, setAccountId] = useState("");
  const [proposal, setProposal] = useState<{ account_id: string; operation: "add" | "remove" } | null>(null);
  const [mutationPending, setMutationPending] = useState(false);
  return <Dialog title={str(group, "name", "组") + " · 成员"} wide pending={mutationPending} onClose={onClose}>
    <div className="formStack">
      <Alert>组成员变化会影响历史版本和派生知识的当前权限。必须先预览准确变更的影响，再单独确认；不授予跨企业能力。</Alert>
      <form className="formStack" onSubmit={event => { event.preventDefault(); setProposal(groupMemberChange(accountId.trim(), "add")); }}>
        <Field label="稳定账号 ID" required hint="使用成员表的 account_id，不使用成员关系 ID。提交仅创建待预览提案，不直接改变成员资格。">
          <input style={{ minHeight: 44 }} disabled={mutationPending} value={accountId} onChange={event => { setAccountId(event.target.value); setProposal(null); }} required maxLength={36} />
        </Field>
        <Button type="submit" variant="primary" disabled={mutationPending || !groupMemberChange(accountId.trim(), "add")}>核对添加至组的影响</Button>
      </form>
      {proposal && <section aria-label="成员资格变更提案">
        <dl><dt>变更操作</dt><dd>{proposal.operation === "add" ? "添加成员" : "移出成员"}</dd><dt>稳定账号 ID</dt><dd><code style={{ overflowWrap: "anywhere" }}>{proposal.account_id}</code></dd><dt>目标组</dt><dd>{str(group, "name", "名称未提供")}</dd></dl>
        <RuleImpactControl key={proposal.operation + ":" + proposal.account_id} targetType="group" targetId={str(group, "id")} change={proposal} onPending={setMutationPending} onApplied={() => { list.reload(); onDone(); setProposal(null); if (proposal.operation === "add") setAccountId(""); }} />
      </section>}
      <ListPanel resource={list} columns={[{ key: "name", label: "姓名" }, { key: "email", label: "邮箱" }, { key: "account_id", label: "稳定账号 ID" }]} actions={row => <Button variant="danger" disabled={mutationPending || !groupMemberChange(str(row, "account_id"), "remove")} onClick={() => setProposal(groupMemberChange(str(row, "account_id"), "remove"))}>核对移出当前组的影响</Button>} />
    </div>
  </Dialog>;
}
