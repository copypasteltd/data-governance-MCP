import { useState } from "react";
import { useParams } from "react-router-dom";
import { mutate } from "../api";
import { bytes, dateTime, number, record, str, text, type Row } from "../data";
import { useOperation, usePaged } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  DetailList,
  Dialog,
  ErrorState,
  Icon,
  PageHead,
  Panel,
  Receipt,
} from "../ui";
import { FormDialog, ListPanel } from "./shared";
export default function Admin() {
  const { section } = useParams();
  return section === "demo-requests" ? <DemoRequests /> : <Tenants />;
}
function Tenants() {
  const session = useSession();
  const list = usePaged("/platform-api/v1/tenants");
  const [creating, setCreating] = useState(false),
    [editing, setEditing] = useState<Row | null>(null);
  if (!session.actor?.platform_admin)
    return <Alert tone="warning">需要独立平台管理员会话。</Alert>;
  return (
    <>
      <PageHead
        eyebrow="PLATFORM / TENANTS"
        title="企业管理"
        description="开通企业、分配初始管理员与管理额度。平台身份不自动获得客户正文、待审预览或企业放行权限。"
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} />
            开通企业
          </Button>
        }
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "name",
              label: "企业",
              render: (r) => (
                <div>
                  {text(r.name)}
                  <p className="hint">{text(r.slug)}</p>
                </div>
              ),
            },
            {
              key: "state",
              label: "状态",
              render: (r) => <Badge value={r.state ?? "active"} />,
            },
            {
              key: "quota_bytes",
              label: "容量配额",
              render: (r) =>
                bytes(r.quota_bytes ?? record(r.settings).quota_bytes),
            },
            {
              key: "created_at",
              label: "创建时间",
              render: (r) => dateTime(r.created_at),
            },
          ]}
          actions={(r) => (
            <Button onClick={() => setEditing(r)}>状态 / 配额</Button>
          )}
        />
      </Panel>
      <Alert>
        此处没有客户文件列表或原件入口。企业审核由其本企业具职责人员处理。
      </Alert>
      {creating && (
        <FormDialog
          title="开通企业与初始管理员"
          path="/platform-api/v1/tenants"
          fields={[
            { name: "name", label: "企业名称", required: true, maxLength: 160 },
            {
              name: "slug",
              label: "企业标识",
              required: true,
              maxLength: 80,
              hint: "使用小写字母、数字与短横线，稳定标识不作为资源访问授权。",
            },
            {
              name: "admin_email",
              label: "初始管理员邮箱",
              type: "email",
              required: true,
              maxLength: 254,
            },
            { name: "admin_name", label: "初始管理员姓名", maxLength: 100 },
            {
              name: "initial_password",
              label: "初始管理员密码（可选）",
              type: "password",
              minLength: 12,
              maxLength: 256,
              hint: "不设置硬编码默认密码；如服务端要求新账号密码，请安全填写并分发。",
            },
          ]}
          bodyTransform={(b) =>
            Object.fromEntries(Object.entries(b).filter(([_, v]) => v !== ""))
          }
          onClose={() => setCreating(false)}
          onDone={list.reload}
          submitLabel="确认开通企业"
        />
      )}
      {editing && (
        <FormDialog
          title="更新企业状态与配额"
          path={"/platform-api/v1/tenants/" + str(editing, "id")}
          method="PATCH"
          fields={[
            {
              name: "state",
              label: "企业状态",
              type: "select",
              initial: str(editing, "state", "active"),
              options: [
                { value: "active", label: "启用" },
                { value: "disabled", label: "停用企业并阻断新访问" },
              ],
            },
            {
              name: "quota_bytes",
              label: "容量配额（字节）",
              type: "number",
              initial:
                typeof (
                  editing.quota_bytes ?? record(editing.settings).quota_bytes
                ) === "number"
                  ? number(
                      editing.quota_bytes ??
                        record(editing.settings).quota_bytes,
                    )
                  : "",
              min: 1,
              required: true,
            },
          ]}
          options={{ revision: number(editing.revision) }}
          onClose={() => setEditing(null)}
          onDone={list.reload}
          intro={
            <Alert tone="warning">
              停用将阻断该企业入口与排队委托任务，不删除其合法审计或直接删除源桶。
            </Alert>
          }
        />
      )}
    </>
  );
}
function DemoRequests() {
  const list = usePaged("/platform-api/v1/demo-requests");
  const [selected, setSelected] = useState<Row | null>(null);
  const op = useOperation();
  return (
    <>
      <PageHead
        eyebrow="PLATFORM / DEMO REQUESTS"
        title="演示申请"
        description="公开联系信息与企业私密业务库分开。保存回执不代表已经回复；处理状态只在服务端确认后更新。"
      />
      <ErrorState error={op.error} />
      <Receipt result={op.result} />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "name",
              label: "联系人",
              render: (r) => (
                <div>
                  {text(r.name)}
                  <p className="hint">{text(r.email)}</p>
                </div>
              ),
            },
            { key: "company", label: "企业" },
            {
              key: "state",
              label: "处理状态",
              render: (r) => <Badge value={r.state ?? "pending"} />,
            },
            {
              key: "created_at",
              label: "申请时间",
              render: (r) => dateTime(r.created_at),
            },
          ]}
          actions={(r) => (
            <Button onClick={() => setSelected(r)}>查看与跟进</Button>
          )}
        />
      </Panel>
      {selected && (
        <Dialog title="演示申请详情" wide onClose={() => setSelected(null)}>
          <div className="formStack">
            <DetailList
              data={selected}
              fields={[
                ["id", "申请 ID"],
                ["name", "联系人"],
                ["email", "工作邮箱"],
                ["company", "企业"],
                ["created_at", "申请时间"],
                ["consent_at", "隐私同意时间"],
                ["message", "场景描述"],
                ["state", "跟进状态"],
              ]}
            />
            <ErrorState error={op.error} />
            <div className="inlineActions">
              <Button
                disabled={op.pending}
                onClick={() =>
                  void op.run(
                    () =>
                      mutate(
                        "/platform-api/v1/demo-requests/" + str(selected, "id"),
                        { state: "contacted" },
                        { method: "PATCH" },
                      ),
                    () => {
                      list.reload();
                      setSelected(null);
                    },
                  )
                }
              >
                标记已联系
              </Button>
              <Button
                disabled={op.pending}
                onClick={() =>
                  void op.run(
                    () =>
                      mutate(
                        "/platform-api/v1/demo-requests/" + str(selected, "id"),
                        { state: "closed" },
                        { method: "PATCH" },
                      ),
                    () => {
                      list.reload();
                      setSelected(null);
                    },
                  )
                }
              >
                结束跟进
              </Button>
            </div>
            <Alert>
              请仅在实际联系后标记，不据此自动发送邮件或承诺回复时限。
            </Alert>
          </div>
        </Dialog>
      )}
    </>
  );
}
