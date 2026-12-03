import { useState, type FormEvent } from "react";
import { API, mutate } from "../api";
import { bytes, dateTime, number, record, str, text, type Row } from "../data";
import { useOperation, usePaged, useResource } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  Dialog,
  ErrorState,
  Field,
  Icon,
  Loading,
  PageHead,
  Pagination,
  Panel,
  Receipt,
} from "../ui";
import { ListPanel, RemoteSelect } from "./shared";
import s from "./pages.module.css";
import{StorageLifecyclePanel}from"./lifecycle";
export default function Storage() {
  const session = useSession();
  const list = usePaged(API + "/storage-connections", {}, "none");
  const [creating, setCreating] = useState(false),
    [action, setAction] = useState<{ row: Row; kind: string } | null>(null),
    [space, setSpace] = useState("");
  const op = useOperation();
  if (!session.can("storage", ["tenant_admin"]))
    return (
      <Alert tone="warning">
        存储配置与对象清单需要当前企业 storage
        管理职责。平台管理员不自动获得企业桶密钥或正文。
      </Alert>
    );
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / STORAGE"
        title="存储与对象桶"
        description="连接企业自己的 OSS / R2 / S3。不部署额外存储服务，不返回桶直链，凭据仅写入且不在浏览器持久保存。"
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} />
            添加企业连接
          </Button>
        }
      />
      <div className="stack">
        <ErrorState error={op.error} />
        <Receipt result={op.result} />
        <ErrorState error={list.error} retry={list.reload} />
        {list.loading ? (
          <Loading />
        ) : (
          !list.error && (
            <>
              <div className="cardGrid">
                {list.items.map((r) => (
                  <article className={s.connectionCard} key={str(r, "id")}>
                    <header className={s.connectionHead}>
                      <div>
                        <h2>{text(r.name ?? r.bucket)}</h2>
                        <span>
                          {str(r, "provider").toUpperCase()} · 修订{" "}
                          {text(r.config_revision ?? r.revision)}
                        </span>
                      </div>
                      <Badge value={r.state} />
                    </header>
                    <dl className={s.connectionMeta}>
                      {[
                        ["bucket", "Bucket"],
                        ["prefix", "前缀范围"],
                        ["mode", "模式"],
                        ["last_tested_at", "最近测试"],
                        ["credential_fingerprint", "凭据指纹"],
                        ["capabilities", "provider 能力"],
                      ].map(([k, label]) => (
                        <div key={k}>
                          <dt>{label}</dt>
                          <dd>
                            {k === "last_tested_at"
                              ? dateTime(r[k!])
                              : text(
                                  r[k!],
                                  k === "prefix" ? "整桶根范围" : "未报告",
                                )}
                          </dd>
                        </div>
                      ))}
                    </dl>
                    <footer>
                      {["test", "rotate", "pause", "resume", "disconnect"].map(
                        (kind) => (
                          <Button
                            key={kind}
                            variant={
                              kind === "disconnect" ? "danger" : "secondary"
                            }
                            onClick={() => setAction({ row: r, kind })}
                          >
                            {
                              (
                                {
                                  test: "连通测试",
                                  rotate: "轮换凭据",
                                  pause: "暂停连接",
                                  resume: "恢复连接",
                                  disconnect: "断开连接",
                                } as Record<string, string>
                              )[kind]
                            }
                          </Button>
                        ),
                      )}
                    </footer>
                  </article>
                ))}
              </div>
              {!list.items.length && (
                <Alert>
                  还没有企业对象桶连接。未绑定对象桶的空间可继续使用实例磁盘。添加连接后，先测试能力，再在空间管理中绑定明确范围。
                </Alert>
              )}
              <Pagination {...list} />
            </>
          )
        )}
        <StorageLifecyclePanel connections={list.items}/>
        <Panel title="已有对象发现与导入">
          <div className={s.contentPad + " formStack"}>
            <Alert>
              默认只发现
              metadata，不下载全文、不自动放行。同物理桶仅属一家企业，同企业前缀不得重叠。桶外访问不在平台取用日志覆盖。
            </Alert>
            <Field label="选择已绑定的企业空间">
              <RemoteSelect
                path={API + "/spaces"}
                value={space}
                onChange={setSpace}
                label="选择待发现空间"
              />
            </Field>
            {space && <StorageObjects space={space} />}
          </div>
        </Panel>
      </div>
      {creating && (
        <ConnectionEditor
          onClose={() => setCreating(false)}
          onDone={list.reload}
        />
      )}{" "}
      {action && (
        <ConnectionAction
          row={action.row}
          kind={action.kind}
          onClose={() => setAction(null)}
          onDone={list.reload}
        />
      )}
    </>
  );
}
function ConnectionEditor({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: () => void;
}) {
  const [provider, setProvider] = useState("s3"),
    [mode, setMode] = useState("source_readonly"), [profileId,setProfileId]=useState("");
  const approved=useResource<Row>(API+"/storage-advanced/capabilities"),profiles=Array.isArray(approved.data?.endpoint_profiles)?approved.data.endpoint_profiles as Row[]:[];
  const selectedProfile=profiles.find(p=>p.id===profileId);
  const op = useOperation();
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const body: Row = {
      name: fd.get("name"),
      provider,
      bucket: fd.get("bucket"),
      prefix: fd.get("prefix") ?? "",
      mode,
      access_key_id: fd.get("access_key_id"),
      secret_access_key: fd.get("secret_access_key"),
      jurisdiction: fd.get("jurisdiction") ?? "default",
      authorization_confirmed: true,
    };
    if(provider==="s3"&&selectedProfile){body.endpoint_profile_id=profileId;body.bucket=selectedProfile.bucket;body.region=selectedProfile.region;}
    if (provider === "r2") body.account_id = fd.get("account_id");
    else if(!selectedProfile||provider!=="s3") body.region = fd.get("region");
    if (fd.get("session_token")) body.session_token = fd.get("session_token");
    const result = await op.run(() =>
      mutate(API + "/storage-connections", body),
    );
    if (result) {
      e.currentTarget?.reset();
      onDone();
      onClose();
    }
  }
  return (
    <Dialog
      title="连接企业自己的对象桶"
      wide
      onClose={onClose}
      pending={op.pending}
    >
      <form className="formStack" onSubmit={submit}>
        <div className="formGrid">
          <Field label="连接名称" required>
            <input name="name" maxLength={120} required />
          </Field>
          <Field label="Provider">
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value)}
            >
              <option value="oss">阿里云 OSS</option>
              <option value="r2">Cloudflare R2</option>
              <option value="s3">AWS S3 / 已批准兼容端点</option>
            </select>
          </Field>
          {provider==="s3"&&<Field label="端点配置" hint="仅可选择实例所有者已批准的精确配置，不接受自填 URL。"><select value={profileId} disabled={approved.loading||approved.data?.custom_endpoints_enabled!==true} onChange={e=>setProfileId(e.target.value)}><option value="">AWS 官方端点</option>{profiles.map(p=><option key={str(p,"id")} value={str(p,"id")}>{text(p.id)} · {text(p.bucket)} · {text(p.region)}</option>)}</select><ErrorState error={approved.error}/></Field>}
          <Field label="Bucket" required>
            <input name="bucket" minLength={3} maxLength={63} required key={profileId} defaultValue={selectedProfile?str(selectedProfile,"bucket"):""} readOnly={!!selectedProfile&&provider==="s3"}/>
          </Field>
          {provider === "r2" ? (
            <Field
              label="R2 Account ID"
              required
              hint="使用 S3 API 凭据，不是 Cloudflare 管理 API token。"
            >
              <input
                name="account_id"
                pattern="[a-zA-Z0-9_-]+"
                maxLength={128}
                required
              />
            </Field>
          ) : (
            <Field label="Region" required>
              <input
                name="region"
                key={profileId}
                defaultValue={selectedProfile?str(selectedProfile,"region"):""}
                readOnly={!!selectedProfile&&provider==="s3"}
                maxLength={80}
                placeholder={
                  provider === "oss" ? "oss-cn-hangzhou" : "ap-southeast-1"
                }
                required
              />
            </Field>
          )}
          {provider === "r2" && (
            <Field label="Jurisdiction">
              <select name="jurisdiction">
                <option value="default">Default</option>
                <option value="eu">EU</option>
                <option value="fedramp">FedRAMP</option>
              </select>
            </Field>
          )}
          <Field label="Prefix" hint="空值表示整桶；非空请明确以 / 结尾。">
            <input name="prefix" maxLength={1024} pattern="^$|.*/$" />
          </Field>
          <Field label="连接模式">
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="source_readonly">只读来源</option>
              <option value="managed_readwrite">托管读写</option>
            </select>
          </Field>
          <Field label="Access Key ID" required>
            <input
              name="access_key_id"
              type="password"
              autoComplete="off"
              minLength={3}
              maxLength={256}
              required
            />
          </Field>
          <Field label="Secret Access Key" required>
            <input
              name="secret_access_key"
              type="password"
              autoComplete="off"
              minLength={8}
              maxLength={512}
              required
            />
          </Field>
          <Field label="临时 Session Token（可选）">
            <input
              name="session_token"
              type="password"
              autoComplete="off"
              maxLength={4096}
            />
          </Field>
        </div>
        <Alert>
          秘密仅存在本次表单内存，提交后服务端加密保存，不回显。不得把密钥发给
          AI 配置。自定义 endpoint 必须实例精确批准，本表单不接受任意网络地址。
        </Alert>
        <label className="checkLabel">
          <input name="authorization_confirmed" required type="checkbox" />
          <span>
            我有权代表当前企业接入此物理桶与前缀，已核对只读 /
            读写模式。保存不表示企业资产已导入或审核放行。
          </span>
        </label>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button type="submit" variant="primary" disabled={op.pending}>
            {op.pending ? "保存受限连接…" : "保存连接并预约范围"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
function ConnectionAction({
  row,
  kind,
  onClose,
  onDone,
}: {
  row: Row;
  kind: string;
  onClose: () => void;
  onDone: () => void;
}) {
  const op = useOperation();
  const rotate = kind === "rotate";
  const labels: Record<string, string> = {
    test: "测试连接能力",
    rotate: "轮换同一目标凭据",
    pause: "暂停连接访问",
    resume: "恢复连接",
    disconnect: "断开企业连接",
  };
  return (
    <Dialog title={labels[kind] ?? kind} onClose={onClose} pending={op.pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          const body = rotate
            ? {
                access_key_id: fd.get("access_key_id"),
                secret_access_key: fd.get("secret_access_key"),
                ...(fd.get("session_token")
                  ? { session_token: fd.get("session_token") }
                  : {}),
              }
            : kind === "test"
              ? { write_probe: fd.get("write_probe") === "on" }
              : {};
          const result = await op.run(() =>
            mutate(
              API +
                "/storage-connections/" +
                str(row, "id") +
                "/" +
                (rotate ? "credential-revisions" : kind),
              body,
              { revision: number(row.config_revision ?? row.revision) },
            ),
          );
          if (result) {
            onDone();
            if (kind !== "test") onClose();
          }
        }}
      >
        <Alert>
          {text(row.name)} · {text(row.provider)} / {text(row.bucket)} · config
          revision {text(row.config_revision ?? row.revision)}
        </Alert>
        {rotate ? (
          <>
            <Field label="新 Access Key ID" required>
              <input
                name="access_key_id"
                type="password"
                autoComplete="off"
                minLength={3}
                required
              />
            </Field>
            <Field label="新 Secret Access Key" required>
              <input
                name="secret_access_key"
                type="password"
                autoComplete="off"
                minLength={8}
                required
              />
            </Field>
            <Field label="新临时 token（可选）">
              <input name="session_token" type="password" autoComplete="off" />
            </Field>
            <Alert tone="warning">
              轮换只允许同一物理目标。更换 bucket / account / prefix
              需要新绑定与迁移，不能当凭据轮换。
            </Alert>
          </>
        ) : kind === "test" ? (
          <>
            <Alert>
              默认只读有限探测，不偷偷写测试对象。provider
              能力以实际结果为准，不把 403 当作桶不存在。
            </Alert>
            {row.mode === "managed_readwrite" && (
              <label className="checkLabel">
                <input type="checkbox" name="write_probe" />
                <span>
                  明确允许在本平台独占 probe
                  区条件创建测试对象，可能产生请求费用。无安全删除能力时保留待人工处理。
                </span>
              </label>
            )}
          </>
        ) : (
          <Alert tone="warning">
            {kind === "resume"
              ? "恢复后仍需测试 / 对账，不自动重新发布已撤回资料。"
              : "暂停或断开会阻断新云 I/O、依赖输出与任务；不删除源、桶或审计。已发送请求的远端结果可能未知，需对账。"}
          </Alert>
        )}
        <ErrorState error={op.error} />
        <Receipt result={op.result} label="连接操作已由服务端确认" />
        {kind === "test" && op.result && (
          <pre className="textPreview">
            {JSON.stringify(op.result.data, null, 2)}
          </pre>
        )}
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={op.pending}>
            关闭
          </Button>
          <Button
            type="submit"
            variant={kind === "disconnect" ? "danger" : "primary"}
            disabled={op.pending}
          >
            {op.pending ? "等待服务端结果…" : labels[kind]}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
function StorageObjects({ space }: { space: string }) {
  const list = usePaged(
    API + "/spaces/" + space + "/storage-objects",
    {},
    "cursor",
  );
  const [selected, setSelected] = useState<string[]>([]),
    [confirm, setConfirm] = useState<"scan" | "import" | null>(null);
  const op = useOperation();
  return (
    <div className="formStack">
      <div className="inlineActions">
        <Button onClick={() => setConfirm("scan")}>有界发现 metadata</Button>
        <Button onClick={list.reload}>刷新发现清单</Button>
        <Button
          variant="primary"
          disabled={!selected.length}
          onClick={() => setConfirm("import")}
        >
          导入所选 {selected.length} 项
        </Button>
      </div>
      <ErrorState error={op.error} />
      <Receipt
        result={op.result}
        label="任务已由服务端接收；导入仍需企业审核"
      />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "select",
              label: "选择",
              render: (r) => (
                <input
                  aria-label={"选择对象 " + str(r, "key", str(r, "id"))}
                  type="checkbox"
                  checked={selected.includes(str(r, "id"))}
                  onChange={(e) =>
                    setSelected((old) =>
                      e.target.checked
                        ? [...old, str(r, "id")]
                        : old.filter((id) => id !== r.id),
                    )
                  }
                />
              ),
            },
            {
              key: "key",
              label: "精确对象 key",
              render: (r) => <code>{text(r.key ?? r.object_key)}</code>,
            },
            {
              key: "size_bytes",
              label: "估计大小",
              render: (r) => bytes(r.size_bytes),
            },
            {
              key: "state",
              label: "状态",
              render: (r) => <Badge value={r.state ?? "discovered"} />,
            },
            {
              key: "modified_at",
              label: "源修改时间",
              render: (r) => dateTime(r.modified_at),
            },
          ]}
        />
      </Panel>
      <p className="hint">
        这里仅是有权 metadata 页，不代表全桶某时刻的快照。失联 /
        半程失败不推断删除，ETag 不是 SHA-256。
      </p>
      {confirm && (
        <BudgetDialog
          title={
            confirm === "scan" ? "确认有界对象发现" : "确认冻结所选对象并导入"
          }
          isImport={confirm === "import"}
          count={selected.length}
          onClose={() => setConfirm(null)}
          onConfirm={async (budget) => {
            const r = await op.run(() =>
              mutate(
                API +
                  (confirm === "scan" ? "/storage-scans" : "/storage-imports"),
                {
                  space_id: space,
                  ...(confirm === "import"
                    ? { object_ids: selected, confirm_local_snapshot: true }
                    : {}),
                  budget,
                },
              ),
            );
            if (r) {
              setConfirm(null);
              if (confirm === "import") setSelected([]);
              list.reload();
            }
          }}
        />
      )}
    </div>
  );
}
function BudgetDialog({
  title,
  isImport,
  count,
  onClose,
  onConfirm,
}: {
  title: string;
  isImport: boolean;
  count: number;
  onClose: () => void;
  onConfirm: (budget: Row) => Promise<void>;
}) {
  const [pending, setPending] = useState(false);
  return (
    <Dialog title={title} onClose={onClose} pending={pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          setPending(true);
          try {
            await onConfirm({
              objects: number(fd.get("objects")),
              bytes: number(fd.get("bytes")),
              requests: number(fd.get("requests")),
              temporary_bytes: number(fd.get("temp")),
            });
          } finally {
            setPending(false);
          }
        }}
      >
        <Alert tone="warning">
          {isImport
            ? "冻结当前 " +
              count +
              " 个已选择对象，之后新增对象不会混入本批。导入会读取固定版本 / 快照并产生候选，仍需企业放行。"
            : "只发现对象 metadata，不默认 Get 全文或自动导入。扫描受分页和预算限制，达到上限为 partial。"}
          请求、流量与快照可能产生费用。
        </Alert>
        <div className={s.budgetGrid}>
          <Field label="对象上限" required>
            <input
              type="number"
              name="objects"
              min={1}
              max={isImport ? 100 : 10000}
              defaultValue={isImport ? Math.max(count, 1) : 1000}
              required
            />
          </Field>
          <Field label="源字节上限" required>
            <input
              name="bytes"
              type="number"
              min={1}
              defaultValue={1073741824}
              required
            />
          </Field>
          <Field label="provider 请求上限" required>
            <input
              name="requests"
              type="number"
              min={1}
              defaultValue={isImport ? 2000 : 100}
              required
            />
          </Field>
          <Field label="临时 / 新增快照字节预算" required>
            <input
              name="temp"
              type="number"
              min={1}
              defaultValue={2147483648}
              required
            />
          </Field>
        </div>
        {isImport && (
          <label className="checkLabel">
            <input type="checkbox" required />
            <span>
              无可靠 provider
              版本读取时，确认平台固定快照所需容量与保留；拒绝快照则不能正式放行。只读源不会改写。
            </span>
          </label>
        )}
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={pending}>
            取消
          </Button>
          <Button type="submit" variant="primary" disabled={pending}>
            {pending
              ? "等待接收…"
              : isImport
                ? "确认预算并创建导入任务"
                : "确认范围并创建发现任务"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
