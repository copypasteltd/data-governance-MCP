import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { API, api, mutate } from "../api";
import {
  bytes,
  dateTime,
  number,
  record,
  rows,
  str,
  text,
  type Row,
} from "../data";
import { useOperation, usePaged, useResource } from "../hooks";
import {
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
  ScopeCard,
  Alert,
} from "../ui";
import { ActionDialog, FormDialog, ListPanel } from "./shared";
import s from "./pages.module.css";
import{FileLifecyclePanel}from"./lifecycle";
import{FilePolicyEditor}from"./declassification";
import{RetaggingPanel}from"./final-controls";
export default function Files() {
  const { id } = useParams();
  return id ? <FileDetail id={id} /> : <FileList />;
}
function FileList() {
  const [q, setQ] = useState(""),
    [filter, setFilter] = useState(""),
    [view, setView] = useState("released");
  const list = usePaged(API + "/files", {
    q: filter || undefined,
    mine: view === "mine" ? "true" : undefined,
  });
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / FILES"
        title="文件资料"
        description="同名不是同一份文件，新版待审不会覆盖已放行版本。你只能看到当前有权的资料。"
        actions={
          <Link className={s.primaryLink} to="/app/upload">
            <Icon name="plus" size={16} />
            贡献资料
          </Link>
        }
      />
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setFilter(q);
        }}
      >
        <Field label="名称关键词">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            maxLength={200}
            placeholder="在当前有权范围查找"
          />
        </Field>
        <Field label="版本范围">
          <select value={view} onChange={(e) => setView(e.target.value)}>
            <option value="released">当前可见文件资料</option>
            <option value="mine">我的贡献与待审稿</option>
          </select>
        </Field>
        <Button type="submit">
          <Icon name="search" size={16} />
          查找
        </Button>
      </form>
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "name",
              label: "文件",
              render: (r) => (
                <Link className={s.fileName} to={"/app/files/" + str(r, "id")}>
                  <span>
                    <Icon name="file" />
                  </span>
                  <div>
                    <strong>{text(r.name ?? r.file_name)}</strong>
                    <small>
                      {text(r.mime_type ?? r.type, "文件")} ·{" "}
                      {bytes(r.size_bytes)}
                    </small>
                  </div>
                </Link>
              ),
            },
            { key: "space_name", label: "所属空间" },
            {
              key: "state",
              label: "治理状态",
              render: (r) => <Badge value={r.state ?? r.governance_state} />,
            },
            {
              key: "released_version_id",
              label: "正式版本",
              render: (r) => (
                <code>
                  {str(r, "released_version_id").slice(0, 8) || "尚未放行"}
                </code>
              ),
            },
            {
              key: "updated_at",
              label: "更新时间",
              render: (r) => dateTime(r.updated_at ?? r.created_at),
            },
          ]}
          emptyTitle="当前范围内没有文件"
        />
      </Panel>
    </>
  );
}
function FileDetail({ id }: { id: string }) {
  const detail = useResource<Row>(API + "/files/" + encodeURIComponent(id));
  const data = record(detail.data);
  const versionList = usePaged(
    API + "/files/" + encodeURIComponent(id) + "/versions",
  );
  const versions = versionList.items;
  const [preview, setPreview] = useState<Row | null>(null),
    [requestVersion, setRequestVersion] = useState<Row | null>(null),
    [deleting, setDeleting] = useState(false);
  const op = useOperation();
  const [previewText, setPreviewText] = useState("");
  const [previewMeta, setPreviewMeta] = useState<Row>({});
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<unknown>(null);
  const urls = useRef<Set<string>>(new Set());
  const released = str(data, "released_version_id");
  useEffect(() => {
    const owned = urls.current;
    return () => {
      for (const url of owned) URL.revokeObjectURL(url);
      owned.clear();
    };
  }, []);
  useEffect(() => {
    setPreviewText("");
    setPreviewMeta({});
    setPreviewError(null);
    if (!preview) return;
    const c = new AbortController();
    setPreviewLoading(true);
    const v = str(preview, "id") || str(preview, "version_id");
    const draft = v !== released;
    api
      .request<Row>(
        API +
          "/files/" +
          encodeURIComponent(id) +
          "/versions/" +
          encodeURIComponent(v) +
          (draft ? "/draft-preview" : "/preview"),
        { signal: c.signal },
      )
      .then((r) => {
        if (!c.signal.aborted) {
          setPreviewText(str(r.data, "text"));
          setPreviewMeta(r.data);
        }
      })
      .catch((e) => {
        if (!c.signal.aborted) setPreviewError(e);
      })
      .finally(() => {
        if (!c.signal.aborted) setPreviewLoading(false);
      });
    return () => c.abort();
  }, [preview, id, released]);
  async function download(version: Row) {
    await op.run(async () => {
      const r = await mutate<Row>(API + "/downloads", {
        version_id: str(version, "id") || str(version, "version_id"),
      });
      const uri = str(r.data, "uri");
      if (!/^\/api\/v1\/downloads\/[A-Za-z0-9_-]+\/content$/.test(uri))
        throw new Error("下载入口格式无效，未打开非受控链接。");
      const blob = await api.blob(uri);
      const url = URL.createObjectURL(blob);
      urls.current.add(url);
      const a = document.createElement("a");
      a.href = url;
      a.download = str(data, "name", "document");
      a.click();
      return r;
    });
  }
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / FILE DETAIL"
        title={str(data, "name", "文件详情")}
        description="正文预览、原件下载与审核查看是不同权限。所有操作仍由服务端重新验证。"
        actions={
          <Link to="/app/files" className="linkButton">
            返回文件列表
          </Link>
        }
      />
      <ErrorState error={detail.error} retry={detail.reload} />
      {detail.loading ? (
        <Loading />
      ) : (
        detail.data && (
          <div className="stack">
            <div className="splitGrid">
              <Panel title="版本与归属">
                <DetailList
                  data={data}
                  fields={[
                    ["id", "稳定文件 ID"],
                    ["space_name", "所属空间"],
                    ["owner_id", "维护人 ID"],
                    ["released_version_id", "已放行版本"],
                    ["state", "当前状态"],
                    ["revision", "资料修订"],
                  ]}
                />
                <div className={s.contentPad + " inlineActions"}>
                  {released && (
                    <Link
                      className="linkButton"
                      to={
                        "/app/upload?space=" +
                        str(data, "space_id") +
                        "&file=" +
                        id +
                        "&base=" +
                        released
                      }
                    >
                      提交新候选版本
                    </Link>
                  )}
                  <Button variant="danger" onClick={() => setDeleting(true)}>
                    移入回收站
                  </Button>
                </div>
              </Panel>
              <ScopeCard
                version={data.released_version_id}
                scope={data.visibility_summary ?? data.policy_summary}
                state={data.state}
              />
            </div>
            <ErrorState error={op.error} />
            <Receipt
              result={op.result}
              label="服务端已返回取用回执；不代表文件已保存或已阅读"
            />
            <FileLifecyclePanel file={data} versions={versions} onChanged={()=>{detail.reload();versionList.reload();}}/>
            <RetaggingPanel file={data} onChanged={()=>{detail.reload();versionList.reload();}}/>
            <FilePolicyEditor file={data} onChanged={()=>{detail.reload();versionList.reload();}}/>
            <Panel title="版本历史">
              <div className="toolbar"><Button onClick={versionList.reload} disabled={versionList.loading}>刷新处理状态</Button><span className="hint">上传检查与解析异步完成；处理中只能查看状态，检查通过后才可受限预览。</span></div>
              <ErrorState
                error={versionList.error}
                retry={versionList.reload}
              />
              <DataTable
                items={versions}
                columns={[
                  {
                    key: "id",
                    label: "版本",
                    render: (r) => (
                      <div>
                        <code>{text(r.id ?? r.version_id)}</code>
                        <p className="hint">{text(r.sha256, "未返回 hash")}</p>
                      </div>
                    ),
                  },
                  {
                    key: "state",
                    label: "放行",
                    render: (r) => (
                      <Badge value={r.state ?? r.governance_state} />
                    ),
                  },
                  {
                    key: "processing_state",
                    label: "提取",
                    render: (r) => <Badge value={r.processing_state} />,
                  },
                  {
                    key: "scan_state",
                    label: "恶意软件扫描",
                    render: (r) => (
                      <Badge value={r.scan_state ?? "not_scanned"} />
                    ),
                  },
                  {
                    key: "created_at",
                    label: "时间",
                    render: (r) => dateTime(r.created_at),
                  },
                ]}
                actions={(v) => (
                  <>
                    <Button onClick={() => setPreview(v)} disabled={v.security_state !== "passed" || !["complete", "partial"].includes(String(v.processing_state))}>受控预览</Button>
                    <Button onClick={() => setRequestVersion(v)}>
                      申请取用
                    </Button>
                    {(str(v, "id") || str(v, "version_id")) === released && (
                      <Button
                        disabled={op.pending}
                        onClick={() => void download(v)}
                      >
                        下载原件
                      </Button>
                    )}
                  </>
                )}
              />
            </Panel>
            <Alert>
              本人待审预览仅供 Web 受限整理，不授原件下载、共享或 AI
              外发权。隔离、未通过检查或不支持预览时会明确拒绝。
            </Alert>
          </div>
        )
      )}
      {preview && (
        <Dialog title="受控文本预览" wide onClose={() => setPreview(null)}>
          {previewLoading ? (
            <Loading />
          ) : previewError ? (
            <ErrorState error={previewError} />
          ) : (
            <div className="stack">
              {previewMeta.truncated === true && (
                <Alert tone="warning">
                  这里只展示部分提取内容，不代表全文已完成解析。
                </Alert>
              )}
              <div className="inlineActions">
                <Badge value={previewMeta.processing_state} />
                <Badge value={previewMeta.security_state} />
                <Badge value={previewMeta.scan_state ?? "not_scanned"} />
              </div>
              {previewText ? (
                <pre className="textPreview">{previewText}</pre>
              ) : (
                <Alert>
                  服务端未返回可展示的提取正文，不能用原件替代受限预览。
                </Alert>
              )}
            </div>
          )}
        </Dialog>
      )}
      {requestVersion && (
        <FormDialog
          title="申请当前版本取用"
          path={API + "/access-requests"}
          fields={[
            {
              name: "reason",
              label: "取用目的",
              type: "textarea",
              required: true,
              minLength: 3,
              maxLength: 1000,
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
              name: "requested_until",
              label: "申请截止时间（本机时区）",
              type: "datetime-local",
            },
          ]}
          bodyTransform={(b) => ({
            version_id:
              str(requestVersion, "id") || str(requestVersion, "version_id"),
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
          intro={
            <Alert>
              申请仅绑定当前版本与 Web 渠道，不是全库访问或 AI 外发授权。
            </Alert>
          }
          onClose={() => setRequestVersion(null)}
          onDone={detail.reload}
          submitLabel="提交申请"
        />
      )}
      {deleting && (
        <ActionDialog
          title="将文件移入回收站"
          path={API + "/files/" + encodeURIComponent(id) + "/trash"}
          revision={number(data.revision)}
          onClose={() => setDeleting(false)}
          onDone={detail.reload}
          danger
          label="确认移入回收站"
        >
          <Alert tone="warning">
            该操作将阻断普通搜索和读取，保留合法审计；不会直接删除来源对象桶。
          </Alert>
        </ActionDialog>
      )}
    </>
  );
}
