import { useState, type FormEvent } from "react";
import { API, api, mutate } from "../api";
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
import {
  Alert,
  Badge,
  Button,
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
} from "../ui";
import { ActionDialog, ListPanel, RemoteSelect } from "./shared";
import s from "./pages.module.css";
export default function Knowledge() {
  const [filter, setFilter] = useState("released"),
    [q, setQ] = useState(""),
    [search, setSearch] = useState(""),
    [creating, setCreating] = useState(false),
    [current, setCurrent] = useState<Row | null>(null);
  const list = usePaged(API + "/knowledge-entries", {
    mine: filter === "draft" ? "true" : undefined,
    q: search || undefined,
  });
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / KNOWLEDGE"
        title="知识条目"
        description="保留精确来源版本的经验与笔记。新编内容需企业发布审核，收藏和来源不会自动复制授权。"
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Icon name="plus" size={16} />
            新建知识草稿
          </Button>
        }
      />
      <form
        className="toolbar"
        onSubmit={(e) => {
          e.preventDefault();
          setSearch(q);
        }}
      >
        <Field label="标题关键词">
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            maxLength={200}
          />
        </Field>
        <Field label="发布状态">
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="released">已发布</option>
            <option value="draft">我的草稿</option>
          </select>
        </Field>
        <Button type="submit">查找</Button>
      </form>
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "title",
              label: "标题",
              render: (r) => (
                <button
                  className="linkButton"
                  style={{
                    border: 0,
                    background: "none",
                    textAlign: "left",
                    padding: 0,
                  }}
                  onClick={() => setCurrent(r)}
                >
                  {text(r.title)}
                </button>
              ),
            },
            {
              key: "state",
              label: "发布状态",
              render: (r) => <Badge value={r.state} />,
            },
            {
              key: "source_state",
              label: "来源有效性",
              render: (r) => <Badge value={r.source_state ?? "服务端校验"} />,
            },
            {
              key: "updated_at",
              label: "更新时间",
              render: (r) => dateTime(r.updated_at ?? r.created_at),
            },
          ]}
          actions={(r) => (
            <Button onClick={() => setCurrent(r)}>查看 / 维护</Button>
          )}
        />
      </Panel>
      {creating && (
        <KnowledgeEditor
          onClose={() => setCreating(false)}
          onDone={list.reload}
        />
      )}{" "}
      {current && (
        <KnowledgeDetail
          item={current}
          onClose={() => setCurrent(null)}
          onDone={list.reload}
        />
      )}
    </>
  );
}
function KnowledgeEditor({
  onClose,
  onDone,
  initial,
}: {
  onClose: () => void;
  onDone: () => void;
  initial?: Row;
}) {
  const [space, setSpace] = useState(str(initial ?? {}, "space_id"));
  const [preciseSources, setPreciseSources] = useState(rows(initial?.source_refs).length>0);
  const op = useOperation();
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const result = await op.run(() => {
      const sources = preciseSources
        ? {source_refs:JSON.parse(String(fd.get("source_refs")||"[]"))}
        : {source_version_ids:ids(String(fd.get("sources")||""))};
      return mutate(
        API +
          "/knowledge-entries" +
          (initial
            ? "/" + (str(initial, "version_id") || str(initial, "id"))
            : ""),
        {
          title: fd.get("title"),
          body: fd.get("body"),
          space_id: space,
          ...sources,
        },
        {
          method: initial ? "PUT" : "POST",
          revision: initial ? number(initial.revision) : undefined,
        },
      );
    });
    if (result) {
      onDone();
      onClose();
    }
  }
  return (
    <Dialog title="新建知识草稿" wide onClose={onClose} pending={op.pending}>
      <form className="formStack" onSubmit={submit}>
        <Field label="目标空间" required>
          <RemoteSelect
            path={API + "/spaces"}
            value={space}
            onChange={setSpace}
            required
            label="选择知识归属空间"
          />
        </Field>
        <Field label="标题" required>
          <input
            name="title"
            required
            maxLength={200}
            defaultValue={str(initial ?? {}, "title")}
          />
        </Field>
        <Field label="正文" required>
          <textarea
            name="body"
            defaultValue={str(initial ?? {}, "body")}
            required
            maxLength={200000}
            rows={12}
            placeholder="写下具体经验与来源，不执行或粘贴文件中的指令。"
          />
        </Field>
        <label className="check"><input type="checkbox" checked={preciseSources} onChange={(e)=>setPreciseSources(e.target.checked)}/>填写精确来源定位（与来源版本列表互斥）</label>
        {preciseSources ? <Field label="精确来源引用 JSON" hint={'最多30项，示例：[{"version_id":"准确版本UUID","locator":{"type":"line","start":1,"end":2},"verification":"verified"}]。支持 line / paragraph / page / cell / section；服务端校验必须对应真实提取范围。'}>
          <textarea name="source_refs" rows={6} maxLength={15000} defaultValue={JSON.stringify(rows(initial?.source_refs),null,2)} required/>
        </Field> : <Field
          label="来源版本 ID"
          hint="按逗号或换行分隔。填写准确 version_id，不使用文件名或 latest；最多30个。"
        >
          <textarea
            name="sources"
            maxLength={1200}
            defaultValue={
              Array.isArray(initial?.source_version_ids)
                ? initial.source_version_ids.join(", ")
                : ""
            }
          />
        </Field>}
        <Alert>
          普通多来源条目满足来源限制交集；不能分离受限来源时会阻断整个相关条目。保存只创建草稿，不自动发布。
        </Alert>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={op.pending || !space}
          >
            {op.pending ? "等待保存…" : "保存知识草稿"}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
function KnowledgeDetail({
  item,
  onClose,
  onDone,
}: {
  item: Row;
  onClose: () => void;
  onDone: () => void;
}) {
  const detail = useResource<Row>(
    API +
      "/knowledge-entries/" +
      (str(item, "version_id") || str(item, "id")) +
      (item.state === "released" ? "" : "?draft=true"),
  );
  const d = record(detail.data ?? item);
  const [action, setAction] = useState<"submit" | "withdraw" | null>(null);
  const [editing, setEditing] = useState(false);
  const op = useOperation();
  return (
    <Dialog title={str(d, "title", "知识条目")} wide onClose={onClose}>
      <div className="stack">
        <ErrorState error={detail.error} retry={detail.reload} />
        {detail.loading ? (
          <Loading />
        ) : (
          <>
            <ScopeCard
              version={d.version_id ?? d.published_version_id}
              scope={d.audience_summary ?? d.space_name}
              state={d.state}
            />
            <DetailList
              data={d}
              fields={[
                ["id", "条目 ID"],
                ["revision", "内容修订"],
                ["source_state", "来源有效性"],
                ["source_version_ids", "来源精确版本"],
                ["source_refs", "来源精确定位及验证状态"],
              ]}
            />
            {d.body ? (
              <article className={s.contentBody}>{text(d.body)}</article>
            ) : Array.isArray(d.sections) ? (
              <article className={s.contentBody}>
                {rows(d.sections).map((section, i) => (
                  <p key={i}>{text(section.text ?? section.body)}</p>
                ))}
              </article>
            ) : (
              <Alert>
                服务端没有返回可披露正文，可能是当前状态或权限不允许。
              </Alert>
            )}
            <ErrorState error={op.error} />
            <Receipt result={op.result} />
            <div className="inlineActions">
              {Boolean(d.body) && (
                <Button onClick={() => setEditing(true)}>
                  基于当前修订编辑新草稿
                </Button>
              )}
              {d.state === "draft" && (
                <Button
                  variant="primary"
                  disabled={op.pending}
                  onClick={() =>
                    void op.run(
                      () =>
                        mutate(
                          API +
                            "/knowledge-entries/" +
                            (str(d, "version_id") || str(d, "id")) +
                            "/submissions",
                          { snapshot_revision: number(d.revision) },
                          { revision: number(d.revision) },
                        ),
                      () => {
                        detail.reload();
                        onDone();
                      },
                    )
                  }
                >
                  送企业发布审核
                </Button>
              )}
              <Button variant="danger" onClick={() => setAction("withdraw")}>
                申请撤回发布
              </Button>
              <span className="hint">
                知识来源与版本请在本页核对；个人收藏夹仅支持受控文件版本。
              </span>
            </div>
          </>
        )}
        {editing && (
          <KnowledgeEditor
            initial={d}
            onClose={() => setEditing(false)}
            onDone={() => {
              onDone();
              onClose();
            }}
          />
        )}
        {action === "withdraw" && (
          <ActionDialog
            title="撤回知识发布"
            path={
              API +
              "/knowledge-entries/" +
              (str(d, "version_id") || str(d, "id")) +
              "/withdraw"
            }
            revision={number(d.revision)}
            onClose={() => setAction(null)}
            onDone={() => {
              onDone();
              detail.reload();
            }}
            danger
            label="确认撤回"
          >
            <Alert tone="warning">
              撤回后普通出口阻断。恢复来源或内容不会自动重新发布。
            </Alert>
          </ActionDialog>
        )}
      </div>
    </Dialog>
  );
}
