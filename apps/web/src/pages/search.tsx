import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { API, api, isAbort, mutate } from "../api";
import {referenceHref} from "../reference";
import { ids, record, rows, str, text, type Row } from "../data";
import { useOperation } from "../hooks";
import {
  Alert,
  Badge,
  Button,
  Empty,
  ErrorState,
  Field,
  Icon,
  Loading,
  PageHead,
  Pagination,
  Receipt,
} from "../ui";
import { RemoteSelect } from "./shared";
import s from "./pages.module.css";

// SEARCH_PAGING_START: dependency-free helpers exercised by native Node tests.
export type SearchCriteria = {
  query: string;
  space_id?: string;
  tag_ids?: string[];
  owner_id?: string;
  mime?: string;
  mode?: "keyword" | "semantic" | "hybrid";
};
export type SearchPosition = { offset: number; cursor?: string };
export type SearchNavigation = {
  queryKey: string;
  current: SearchPosition;
  history: SearchPosition[];
};
export function searchCriteriaKey(criteria: SearchCriteria): string {
  return JSON.stringify({
    query: criteria.query.trim(),
    space_id: criteria.space_id ?? "",
    tag_ids: criteria.tag_ids ?? [],
    owner_id: criteria.owner_id ?? "",
    mime: criteria.mime ?? "",
    mode: criteria.mode ?? "keyword",
  });
}
export function initialSearchNavigation(queryKey: string): SearchNavigation {
  return { queryKey, current: { offset: 0 }, history: [] };
}
export function searchContinuation(
  data: unknown,
  current: SearchPosition,
): SearchPosition | null {
  if (!data || typeof data !== "object") return null;
  const result = data as Record<string, unknown>;
  const candidate = result.next_offset;
  const offset =
    typeof candidate === "number" &&
    Number.isSafeInteger(candidate) &&
    candidate >= 0
      ? candidate
      : null;
  const cursor =
    typeof result.next_cursor === "string" &&
    result.next_cursor.length > 0 &&
    result.next_cursor.length <= 4096
      ? result.next_cursor
      : undefined;
  // The next offset is the server's inspected position, not the number of visible rows.
  // Cursor remains authoritative even when filtering produced an empty page.
  if (cursor && cursor !== current.cursor)
    return { offset: offset ?? current.offset, cursor };
  if (offset !== null && offset > current.offset) return { offset };
  return null;
}
export function nextSearchNavigation(
  state: SearchNavigation,
  next: SearchPosition | null,
): SearchNavigation {
  if (!next) return state;
  if (
    next.offset === state.current.offset &&
    next.cursor === state.current.cursor
  )
    return state;
  return {
    ...state,
    current: { ...next },
    history: [...state.history, { ...state.current }],
  };
}
export function previousSearchNavigation(
  state: SearchNavigation,
): SearchNavigation {
  if (!state.history.length) return state;
  return {
    ...state,
    current: { ...state.history[state.history.length - 1]! },
    history: state.history.slice(0, -1),
  };
}
export function searchRequestBody(
  criteria: SearchCriteria,
  position: SearchPosition,
) {
  return {
    query: criteria.query.trim(),
    ...(criteria.space_id ? { space_id: criteria.space_id } : {}),
    ...(criteria.tag_ids?.length ? { tag_ids: [...criteria.tag_ids] } : {}),
    ...(criteria.owner_id ? { owner_id: criteria.owner_id } : {}),
    ...(criteria.mime ? { mime: criteria.mime } : {}),
    limit: 20,
    offset: position.cursor ? 0 : position.offset,
    ...(position.cursor ? { cursor: position.cursor } : {}),
    mode: criteria.mode ?? ("keyword" as const),
  };
}
export function isCurrentSearchResponse(
  expected: number,
  current: number,
  aborted: boolean,
) {
  return !aborted && expected === current;
}
// SEARCH_PAGING_END

export default function Search() {
  const [params, setParams] = useSearchParams();
  const [query, setQuery] = useState(params.get("q") ?? "");
  const [space, setSpace] = useState(params.get("space") ?? "");
  const [tags, setTags] = useState(params.get("tags") ?? "");
  const [owner, setOwner] = useState(params.get("owner") ?? "");
  const [mime, setMime] = useState(params.get("mime") ?? "");
  const [mode,setMode]=useState<"keyword"|"semantic"|"hybrid">("keyword");
  const [run, setRun] = useState(0);
  const criteria: SearchCriteria = {
    query: params.get("q") ?? "",
    mode: ["semantic","hybrid"].includes(params.get("mode")||"") ? params.get("mode") as "semantic"|"hybrid" : "keyword",
    ...(params.get("space") ? { space_id: params.get("space")! } : {}),
    ...(params.get("tags") ? { tag_ids: ids(params.get("tags")!) } : {}),
    ...(params.get("owner") ? { owner_id: params.get("owner")! } : {}),
    ...(params.get("mime") ? { mime: params.get("mime")! } : {}),
  };
  const queryKey = searchCriteriaKey(criteria);
  useEffect(() => {
    setQuery(params.get("q") ?? "");
    setSpace(params.get("space") ?? "");
    setTags(params.get("tags") ?? "");
    setOwner(params.get("owner") ?? "");
    setMime(params.get("mime") ?? "");
    setMode(["semantic","hybrid"].includes(params.get("mode")||"")?params.get("mode") as "semantic"|"hybrid":"keyword");
  }, [queryKey]);
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!query.trim()) return;
    const tagIds = [...new Set(ids(tags))];
    setRun((value) => value + 1);
    setParams({
      q: query.trim(),
      ...(mode!=="keyword"?{mode}:{}),
      ...(space ? { space } : {}),
      ...(tagIds.length ? { tags: tagIds.join(",") } : {}),
      ...(owner.trim() ? { owner: owner.trim() } : {}),
      ...(mime.trim() ? { mime: mime.trim() } : {}),
    });
  }
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / SEARCH"
        title="检索与引用"
        description="仅检索当前有权、已放行的准确版本。关键词默认可用；语义与混合需企业明确配置，不降级冒充已执行。"
      />
      <form className={s.searchForm} onSubmit={submit}>
        <Field label="检索模式"><select value={mode} onChange={e=>setMode(e.target.value as typeof mode)}><option value="keyword">关键词 · 默认</option><option value="semantic">语义 · 需要批准的处理器</option><option value="hybrid">混合 · 语义加关键词</option></select></Field>
        <Field label="关键词" required>
          <input
            name="query"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            required
            maxLength={1024}
            placeholder="文件名称、业务词语或正文关键词"
          />
        </Field>
        <Button type="submit" variant="primary">
          <Icon name="search" size={18} />
          检索
        </Button>
        <div>
          <Badge>{mode==="keyword"?"关键词":mode==="semantic"?"语义":"混合"}模式 · 仅已放行正式资料</Badge>
          <span className="hint">语义、OCR 与问答未默认启用。<Link to="/app/processing">打开有据问答与处理工具</Link></span>
        </div>
        <details className="full">
          <summary>限定空间、标签与维护范围</summary>
          <div className={s.contentPad + " formStack"}>
            <Field label="空间">
              <RemoteSelect
                path={API + "/spaces"}
                value={space}
                onChange={setSpace}
                label="全部有权空间"
              />
            </Field>
            <div className="formGrid">
              <Field
                label="标签 ID（可选）"
                hint="逗号或换行分隔准确标签 UUID；最多30个。"
              >
                <input
                  value={tags}
                  onChange={(event) => setTags(event.target.value)}
                  maxLength={1200}
                />
              </Field>
              <Field label="维护人 account_id（可选）">
                <input
                  value={owner}
                  onChange={(event) => setOwner(event.target.value)}
                  pattern="^$|[0-9a-fA-F-]{36}"
                  maxLength={36}
                />
              </Field>
              <Field
                label="MIME 类型（可选）"
                hint="例如 text/plain 或 application/pdf，由服务端筛选。"
              >
                <input
                  value={mime}
                  onChange={(event) => setMime(event.target.value)}
                  maxLength={200}
                />
              </Field>
            </div>
          </div>
        </details>
      </form>
      <SearchResults
        key={queryKey + ":" + run}
        criteria={criteria}
        queryKey={queryKey}
      />
    </>
  );
}
function SearchResults({
  criteria,
  queryKey,
}: {
  criteria: SearchCriteria;
  queryKey: string;
}) {
  const [navigation, setNavigation] = useState<SearchNavigation>(() =>
    initialSearchNavigation(queryKey),
  );
  const [response, setResponse] = useState<{
    items: Row[];
    meta: Row;
    next: SearchPosition | null;
    warnings: string[];
    total?: number;
  } | null>(null);
  const [loading, setLoading] = useState(Boolean(criteria.query));
  const [error, setError] = useState<unknown>(null);
  const [revision, setRevision] = useState(0);
  const generation = useRef(0);
  const operation = useOperation();
  const positionKey = JSON.stringify(navigation.current);
  useEffect(() => {
    const controller = new AbortController(),
      requestGeneration = ++generation.current;
    setResponse(null);
    setError(null);
    setLoading(Boolean(criteria.query));
    if (!criteria.query)
      return () => {
        ++generation.current;
        controller.abort();
      };
    api
      .request<Row>(API + "/search", {
        method: "POST",
        body: searchRequestBody(criteria, navigation.current),
        signal: controller.signal,
      })
      .then((result) => {
        if (
          !isCurrentSearchResponse(
            requestGeneration,
            generation.current,
            controller.signal.aborted,
          )
        )
          return;
        const meta = record(result.data);
        const dataTotal = result.page?.total ?? meta.total;
        setResponse({
          items: rows(result.data),
          meta,
          next: searchContinuation(meta, navigation.current),
          warnings: result.warnings ?? [],
          ...(typeof dataTotal === "number" && Number.isFinite(dataTotal)
            ? { total: dataTotal }
            : {}),
        });
      })
      .catch((error) => {
        if (
          isCurrentSearchResponse(
            requestGeneration,
            generation.current,
            controller.signal.aborted,
          ) &&
          !isAbort(error)
        )
          setError(error);
      })
      .finally(() => {
        if (
          isCurrentSearchResponse(
            requestGeneration,
            generation.current,
            controller.signal.aborted,
          )
        )
          setLoading(false);
      });
    return () => {
      ++generation.current;
      controller.abort();
    };
  }, [queryKey, positionKey, revision]);
  // The keyed result context unmounts on any submitted query/scope/filter change.
  // Its request is aborted and generation invalidated; no previous response can repopulate it.
  if (!criteria.query)
    return (
      <Empty
        title="从一个具体问题或关键词开始"
        description="搜索只覆盖当前有权、已放行并完成对应提取的正式内容。"
      />
    );
  const next = response?.next ?? null;
  const items = response?.items ?? [];
  const meta = response?.meta ?? {};
  const partial =
    Boolean(next) || meta.truncated === true || meta.partial === true;
  return (
    <>
      <ErrorState
        error={error}
        retry={() => setRevision((value) => value + 1)}
      />
      <ErrorState error={operation.error} />
      <Receipt
        result={operation.result}
        label="服务端已确认收藏；收藏不复制授权"
      />
      {loading ? (
        <Loading label="正在当前有权范围检索…" />
      ) : (
        !error &&
        response && (
          <>
            <div className="toolbar">
              <span className="hint">
                关键词：{criteria.query} · 第 {navigation.history.length + 1} 页
                {response.total !== undefined
                  ? " · " + response.total + " 条有权结果"
                  : ""}
              </span>
              {partial && <Badge value="partial" />}
            </div>
            {partial && (
              <Alert tone="warning">
                这里只是当前有权结果页，不代表完整检索覆盖。
                {next
                  ? "服务端仍提供后续位置，即使本页为空也可继续下一页。"
                  : "服务端标记了部分结果，但未提供有效后续位置；请调整条件或重新检索，不能据此宣称已遍历全部。"}
              </Alert>
            )}
            {response.warnings.length > 0 && (
              <Alert tone="warning">{response.warnings.join("；")}</Alert>
            )}
            {items.length ? (
              <div className={s.searchResults}>
                {items.map((item, index) => {
                  const citation = record(item.citation),
                    fileId =
                      str(item, "file_id") || str(citation, "resource_id"),
                    version =
                      str(item, "version_id") || str(citation, "version_id"),
                    uri = str(citation, "uri");
                  const href = referenceHref(citation,window.location.origin) ?? "/app/references";
                  return (
                    <article
                      className={s.searchCard}
                      key={
                        str(item, "id") ||
                        str(item, "chunk_id") ||
                        String(index)
                      }
                    >
                      <header>
                        <h2>
                          <Link to={href}>
                            {text(
                              item.title ?? item.name ?? item.file_name,
                              "检索结果",
                            )}
                          </Link>
                        </h2>
                        <Badge value={item.state ?? "released"} />
                      </header>
                      <p>
                        {text(
                          item.excerpt ?? item.text ?? item.snippet,
                          "服务端未返回可披露片段。",
                        )}
                      </p>
                      <footer>
                        <span>
                          版本 <code>{version || "未返回"}</code>
                        </span>
                        <span>
                          定位{" "}
                          {text(item.locator ?? citation.locator, "未提供定位")}
                        </span>
                        <Link className="linkButton" to={href}>
                          打开时重新鉴权
                        </Link>
                        {fileId && version && (
                          <Button
                            disabled={operation.pending}
                            onClick={() =>
                              void operation.run(() =>
                                mutate(API + "/collections", {
                                  name: text(
                                    item.title ?? item.name ?? item.file_name,
                                    "收藏引用",
                                  ),
                                  resource_ids: [version],
                                }),
                              )
                            }
                          >
                            收藏引用
                          </Button>
                        )}
                      </footer>
                    </article>
                  );
                })}
              </div>
            ) : (
              <Empty
                title={
                  next ? "本页没有可披露的匹配资料" : "本页没有匹配的有权资料"
                }
                description={
                  next
                    ? "候选经当前权限过滤后本页为空。服务端仍有后续位置，请继续下一页，不会跳过后续有权内容。"
                    : "可调整关键词或空间范围。无结果不会确认隐藏资料是否存在，也不推断整个企业没有该内容。"
                }
              />
            )}
          </>
        )
      )}
      <Pagination
        page={navigation.history.length}
        limit={20}
        total={response?.total}
        loading={loading}
        hasNext={!error && Boolean(next)}
        previous={() => {
          setResponse(null);
          setError(null);
          setNavigation(previousSearchNavigation);
        }}
        next={() => {
          if (!next || loading || error) return;
          setResponse(null);
          setError(null);
          setNavigation((state) => nextSearchNavigation(state, next));
        }}
      />
    </>
  );
}
