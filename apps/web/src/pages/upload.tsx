import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { API, api, idempotencyKey, isAbort, mutate } from "../api";
import { bytes, number, record, rows, str, text, type Row } from "../data";
import { useOperation } from "../hooks";
import {
  Alert,
  Badge,
  Button,
  DataTable,
  ErrorState,
  Field,
  Icon,
  PageHead,
  Panel,
  Receipt,
  ScopeCard,
} from "../ui";
import { RemoteSelect } from "./shared";
import s from "./pages.module.css";
type LocalItem = {
  client_item_id: string;
  file: File;
  sha256: string;
  progress: number;
  state: string;
  upload?: Row;
  error?: string;
};
function hashFile(
  file: File,
  workers: Set<Worker>,
  signal: AbortSignal,
  onProgress: (progress: number) => void,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("../hash.worker.ts", import.meta.url), {
      type: "module",
    });
    workers.add(worker);
    const cleanup = () => {
      workers.delete(worker);
      worker.terminate();
      signal.removeEventListener("abort", cancel);
    };
    const cancel = () => {
      cleanup();
      reject(new DOMException("已取消", "AbortError"));
    };
    signal.addEventListener("abort", cancel, { once: true });
    worker.onmessage = (e) => {
      if (e.data.error) {
        cleanup();
        reject(new Error(String(e.data.error)));
      } else if (e.data.sha256) {
        cleanup();
        resolve(String(e.data.sha256));
      } else onProgress(Number(e.data.progress));
    };
    worker.onerror = () => {
      cleanup();
      reject(new Error("文件 hash 计算失败"));
    };
    worker.postMessage({ file });
  });
}
export default function Upload() {
  const [params] = useSearchParams();
  const [space, setSpace] = useState(params.get("space") ?? ""),
    [items, setItems] = useState<LocalItem[]>([]),
    [plan, setPlan] = useState<Row | null>(null),
    [receipt, setReceipt] = useState<Row | null>(null),
    [phase, setPhase] = useState(0),
    [resumeId, setResumeId] = useState("");
  const op = useOperation();
  const [intent, setIntent] = useState(
      params.get("file") ? "update" : "create",
    ),
    [fileId, setFileId] = useState(params.get("file") ?? ""),
    [baseVersion, setBaseVersion] = useState(params.get("base") ?? ""),
    [tagIds, setTagIds] = useState(""),
    [ownerId, setOwnerId] = useState("");
  const workers = useRef(new Set<Worker>()),
    controller = useRef(new AbortController());
  const planKey = useRef(idempotencyKey());
  const selected = useRef<HTMLInputElement>(null);
  useEffect(
    () => () => {
      controller.current.abort();
      for (const w of workers.current) w.terminate();
      workers.current.clear();
    },
    [],
  );
  const update = (id: string, patch: Partial<LocalItem>) =>
    setItems((old) =>
      old.map((item) =>
        item.client_item_id === id ? { ...item, ...patch } : item,
      ),
    );
  function choose(files: FileList | null) {
    if (!files) return;
    setReceipt(null);
    setPlan(null);
    setPhase(0);
    planKey.current = idempotencyKey();
    setItems(
      Array.from(files).map((file) => ({
        client_item_id: crypto.randomUUID(),
        file,
        sha256: "",
        progress: 0,
        state: "待核对",
      })),
    );
  }
  async function createPlan(e: FormEvent) {
    e.preventDefault();
    if (!space || !items.length) return;
    await op.run(async () => {
      if (
        intent === "update" &&
        (items.length !== 1 || !fileId || !baseVersion)
      )
        throw new Error(
          "更新版本必须选择一份文件，并明确稳定文件 ID 与基础版本 ID。",
        );
      if (items.length > 100) throw new Error("单批最多100项，请拆分提交。");
      if (items.some((i) => !i.file.size || i.file.size > 209715200))
        throw new Error("单文件须大于0且不超过200 MiB，企业策略可能更严。");
      controller.current = new AbortController();
      const prepared = [];
      for (const item of items) {
        update(item.client_item_id, { state: "计算 SHA-256", progress: 0 });
        const sha256 =
          item.sha256 ||
          (await hashFile(
            item.file,
            workers.current,
            controller.current.signal,
            (p) => update(item.client_item_id, { progress: p }),
          ));
        update(item.client_item_id, { sha256, state: "已核对", progress: 0 });
        prepared.push({
          client_item_id: item.client_item_id,
          file_name: item.file.name,
          size_bytes: item.file.size,
          sha256,
          intent,
          ...(intent === "update"
            ? { file_id: fileId, base_version_id: baseVersion }
            : {}),
          tag_ids: tagIds.split(/[\s,，]+/).filter(Boolean),
          ...(ownerId.trim() ? {owner_id:ownerId.trim()} : {}),
        });
      }
      const result = await mutate<Row>(
        API + "/ingest-plans",
        { space_id: space, items: prepared },
        { idempotencyKey: planKey.current, signal: controller.current.signal },
      );
      setPlan(result.data);
      setPhase(1);
      return result;
    });
  }
  async function transfer() {
    if (!plan) return;
    const planId = str(plan, "id");
    controller.current = new AbortController();
    let hadFailure = false;
    await op.run(async () => {
      for (const item of items) {
        try {
          let upload = item.upload;
          if (!upload) {
            const r = await mutate<Row>(
              API + "/uploads",
              {
                plan_id: planId,
                item_id: item.client_item_id,
                part_size: 4194304,
              },
              {
                signal: controller.current.signal,
                idempotencyKey:
                  item.client_item_id.replaceAll("-", "_") + "_upload",
              },
            );
            upload = r.data;
            update(item.client_item_id, { upload });
          } else {
            upload = (
              await api.request<Row>(API + "/uploads/" + str(upload, "id"), {
                signal: controller.current.signal,
              })
            ).data;
          }
          const partSize = number(upload.part_size, 4194304);
          if (partSize < 262144 || partSize > 4194304)
            throw new Error("服务返回分片大小异常。");
          const present = new Set(
            rows(upload.parts).map((p) => number(p.part_number)),
          );
          update(item.client_item_id, { state: "上传中" });
          const count = Math.ceil(item.file.size / partSize);
          for (let part = 1; part <= count; part++) {
            if (!present.has(part)) {
              const blob = item.file.slice(
                (part - 1) * partSize,
                Math.min(item.file.size, part * partSize),
              );
              await api.request(
                API + "/uploads/" + str(upload, "id") + "/parts/" + part,
                {
                  method: "PUT",
                  body: blob,
                  headers: { "Content-Type": "application/octet-stream" },
                  idempotencyKey:
                    item.client_item_id.replaceAll("-", "_") + "_part_" + part,
                  signal: controller.current.signal,
                },
              );
            }
            update(item.client_item_id, { progress: part / count });
          }
          const complete = await mutate<Row>(
            API + "/uploads/" + str(upload, "id") + "/complete",
            {},
            { signal: controller.current.signal },
          );
          update(item.client_item_id, {
            state: "staged",
            progress: 1,
            error: undefined,
            upload: { ...upload, ...complete.data },
          });
        } catch (e) {
          if (isAbort(e)) throw e;
          hadFailure = true;
          update(item.client_item_id, {
            state: "failed",
            error: e instanceof Error ? e.message : "上传失败",
          });
        }
      }
      if (hadFailure)
        throw new Error(
          "部分文件暂存失败。已完成项保留，请核对回执后重试未完成项；尚未送企业审核。",
        );
      setPhase(2);
      return { request_id: "", data: { state: "staged" } };
    });
  }
  async function commit() {
    if (!plan) return;
    const result = await op.run(() =>
      mutate<Row>(
        API + "/ingest-plans/" + str(plan, "id") + "/commit",
        { snapshot_revision: number(plan.revision) },
        {
          revision: number(plan.revision),
          idempotencyKey: str(plan, "id").replaceAll("-", "_") + "_commit",
        },
      ),
    );
    if (result) {
      setReceipt({ request_id: result.request_id, data: result.data });
      setPhase(3);
    }
  }
  async function resume() {
    await op.run(async () => {
      const r = await api.request<Row>(
        API + "/uploads/" + encodeURIComponent(resumeId),
      );
      const upload = r.data;
      const local =
        items.find(
          (i) =>
            i.file.name === upload.file_name &&
            i.file.size === upload.total_size,
        ) ?? items[0];
      if (!local)
        throw new Error(
          "先重新选择原文件用于大小与 SHA-256 校验，服务器状态不代替本地原文件。",
        );
      const sha256 = await hashFile(
        local.file,
        workers.current,
        controller.current.signal,
        (p) => update(local.client_item_id, { progress: p }),
      );
      if (upload.sha256 && upload.sha256 !== sha256)
        throw new Error("所选文件 SHA-256 与原上传不一致，拒绝恢复。");
      const planResponse = await api.request<Row>(
        API + "/ingest-plans/" + str(upload, "plan_id"),
      );
      const match = rows(planResponse.data.items).find(
        (i) => str(i, "id") === str(upload, "item_id"),
      );
      if (
        !match ||
        str(match, "sha256") !== sha256 ||
        number(match.size_bytes) !== local.file.size
      )
        throw new Error("原计划不匹配所选文件，不能恢复。");
      setItems([
        {
          ...local,
          client_item_id: str(upload, "item_id"),
          sha256,
          upload,
          state: "待恢复",
          progress: 0,
        },
      ]);
      setPlan(planResponse.data);
      setPhase(1);
      return r;
    });
  }
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / CONTRIBUTE"
        title="贡献资料"
        description="先核对计划，再确认上传，最后送企业审核。检查或上传完成都不等于放行。"
        actions={
          <Link className="linkButton" to="/app/tasks">
            查看处理任务
          </Link>
        }
      />
      <ol className={s.steps}>
        {["选择与核对", "确认上传", "送企业审核", "查看回执"].map((name, i) => (
          <li key={name} className={i === phase ? s.current : ""}>
            {name}
          </li>
        ))}
      </ol>
      <div className="splitGrid">
        <Panel title="本次贡献">
          <div className={s.contentPad + " formStack"}>
            <form className="formStack" onSubmit={createPlan}>
              {!plan && (
                <>
                  <Field label="贡献动作">
                    <select
                      value={intent}
                      onChange={(e) => setIntent(e.target.value)}
                      disabled={op.pending}
                    >
                      <option value="create">新建资料</option>
                      <option value="update">
                        更新具体文件的新版本（重新审核）
                      </option>
                    </select>
                  </Field>
                  {intent === "update" && (
                    <div className="formGrid">
                      <Field label="稳定文件 ID" required>
                        <input
                          required
                          value={fileId}
                          onChange={(e) => setFileId(e.target.value)}
                          pattern="[0-9a-fA-F-]{36}"
                          maxLength={36}
                        />
                      </Field>
                      <Field label="基础版本 ID" required>
                        <input
                          required
                          value={baseVersion}
                          onChange={(e) => setBaseVersion(e.target.value)}
                          pattern="[0-9a-fA-F-]{36}"
                          maxLength={36}
                        />
                      </Field>
                    </div>
                  )}
                  <Field label="候选维护人账号 ID（默认本人）" hint="留空默认由本人维护；可指定当前企业活跃且有目标空间维护权限的成员。上传人仍单独保留，企业审核时明确确认候选维护人。">
                    <input value={ownerId} onChange={(e)=>setOwnerId(e.target.value)} maxLength={36} pattern="[0-9a-fA-F-]{36}" placeholder="留空：本人维护" disabled={op.pending}/>
                  </Field>
                  <Field
                    label="普通分类标签 ID"
                    hint="逗号分隔准确标签 ID；安全标签变更需独立授权，不因为上传自动扩权。"
                  >
                    <input
                      value={tagIds}
                      onChange={(e) => setTagIds(e.target.value)}
                      maxLength={1500}
                    />
                  </Field>
                </>
              )}
              <Field
                label="目标空间"
                required
                hint="只读来源空间不可作为普通上传目标。服务端会在计划创建与提交时再次验证。"
              >
                <RemoteSelect
                  path={API + "/me/targets"}
                  value={space}
                  onChange={setSpace}
                  required
                  label="选择有权可写空间"
                  disabled={Boolean(plan) || op.pending}
                />
              </Field>
              <div className={s.uploadZone}>
                <Icon name="upload" size={30} />
                <h3>选择这次要贡献的文件</h3>
                <p>
                  支持格式以企业白名单为准。单文件最大 200 MiB，批次最多 100
                  项。
                </p>
                <input
                  ref={selected}
                  type="file"
                  multiple
                  disabled={Boolean(plan) || op.pending}
                  aria-label="选择贡献文件"
                  onChange={(e) => choose(e.target.files)}
                />
              </div>
              {!plan && (
                <Button
                  type="submit"
                  variant="primary"
                  disabled={op.pending || !items.length || !space}
                >
                  {op.pending ? "核对 hash 与计划…" : "生成并核对上传计划"}
                </Button>
              )}
            </form>
            <ErrorState error={op.error} />
            {items.length > 0 && (
              <DataTable
                items={items.map((i) => ({
                  id: i.client_item_id,
                  name: i.file.name,
                  size: i.file.size,
                  state: i.state,
                  sha256: i.sha256,
                  progress: i.progress,
                  error: i.error,
                }))}
                columns={[
                  { key: "name", label: "文件" },
                  { key: "size", label: "大小", render: (r) => bytes(r.size) },
                  {
                    key: "state",
                    label: "阶段",
                    render: (r) => (
                      <div>
                        <Badge value={r.state} />
                        {Boolean(r.error) && (
                          <p className="hint">{text(r.error)}</p>
                        )}
                        <progress
                          className="uploadProgress"
                          value={number(r.progress)}
                          max={1}
                          aria-label={str(r, "name") + "进度"}
                        />
                      </div>
                    ),
                  },
                ]}
              />
            )}{" "}
            {plan && phase < 3 && (
              <>
                <Alert tone="warning">
                  计划 {str(plan, "id")} · 修订 {text(plan.revision)}。目标与
                  hash 已绑定；计划变化须重新核对。
                  {phase === 1
                    ? "点击确认上传只授权接收与检查，不授权企业放行。"
                    : "全部文件已暂存，点击送审才建立 submission。"}
                </Alert>
                <div className="formActions">
                  {phase === 1 && (
                    <Button
                      variant="primary"
                      onClick={() => void transfer()}
                      disabled={op.pending}
                    >
                      {op.pending ? "正在分片上传…" : "确认本计划并上传 / 恢复"}
                    </Button>
                  )}
                  {phase === 2 && (
                    <Button
                      variant="primary"
                      onClick={() => void commit()}
                      disabled={op.pending}
                    >
                      {op.pending ? "等待送审回执…" : "确认送企业审核"}
                    </Button>
                  )}
                  <Button
                    disabled={op.pending}
                    onClick={() => {
                      setPlan(null);
                      setPhase(0);
                      setItems([]);
                      if (selected.current) selected.current.value = "";
                    }}
                  >
                    重新选择
                  </Button>
                </div>
              </>
            )}
            {receipt && (
              <>
                <Receipt
                  result={receipt}
                  label="提交已由服务端确认，等待企业审核"
                />
                <DataTable
                  items={rows(record(receipt.data).items)}
                  columns={[
                    { key: "id", label: "条目" },
                    {
                      key: "state",
                      label: "送审状态",
                      render: (r) => <Badge value={r.state} />,
                    },
                  ]}
                  emptyTitle="回执未返回逐项明细，请到任务中心查询"
                />
                <Link className="linkButton" to="/app/tasks">
                  查询检查、处理与放行状态
                </Link>
              </>
            )}
            {op.pending && (
              <Button
                variant="danger"
                onClick={() => controller.current.abort()}
              >
                停止当前传输
              </Button>
            )}
            <details>
              <summary className="hint">恢复已有上传</summary>
              <div className="formStack sectionGap">
                <Field
                  label="上传 ID"
                  hint="先选择同一份原文件；恢复前查询服务端已收片与原计划，不新建幂等提交。"
                >
                  <input
                    value={resumeId}
                    onChange={(e) => setResumeId(e.target.value)}
                    maxLength={80}
                  />
                </Field>
                <Button
                  disabled={!resumeId || op.pending}
                  onClick={() => void resume()}
                >
                  查询并校验恢复
                </Button>
              </div>
            </details>
          </div>
        </Panel>
        <div className="stack">
          <ScopeCard
            version="每次更新创建新候选"
            scope="目标空间及当前标签策略"
            state={
              phase === 3 ? "queued_review" : phase === 2 ? "staged" : "draft"
            }
          />
          <Alert>
            待审正文只在检查通过且当前约束允许时，提供本人 Web
            受限预览。其他员工、扩展与外部 MCP 不获得待审正文。
          </Alert>
        </div>
      </div>
    </>
  );
}
