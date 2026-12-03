import { useEffect, useRef, useState } from "react";
import { API, api, ApiError, idempotencyKey, isAbort, mutate } from "../api";
import { dateTime, number, record, rows, str, text, type Row } from "../data";
import { usePaged } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  DataTable,
  Dialog,
  ErrorState,
  Field,
  Loading,
  PageHead,
  Panel,
  Receipt,
} from "../ui";
import { ListPanel } from "./shared";
import ReviewSummary from "./review-summary";
// REVIEW_SAFETY_START
import { reviewContextSchema } from "@ekg/contracts";
export type ReviewAttempt = {
  id: string; key: string; fingerprint: string;
  state: "ready" | "success" | "skipped" | "failed" | "unknown";
  request_id?: string; context_changed?: boolean; error?: string; extraction_fingerprint?: string;
};
export function reviewContextFingerprint(input: unknown): string | null {
  const parsed = reviewContextSchema.safeParse(input);
  if (!parsed.success) return null;
  const canonical = (value: unknown): unknown => Array.isArray(value) ? value.map(canonical)
    : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical((value as Record<string, unknown>)[key])])) : value;
  return JSON.stringify(canonical(parsed.data));
}
export function reviewExtractionFields(input: unknown, decision: string, confirmedFingerprint: unknown): { confirm_extraction?: true } | null {
  const parsed = reviewContextSchema.safeParse(input);
  if (!parsed.success) return null;
  if (decision !== "release" || parsed.data.effects.extraction_review?.required !== true) return {};
  const fingerprint = reviewContextFingerprint(parsed.data);
  return typeof confirmedFingerprint === "string" && fingerprint !== null && confirmedFingerprint === fingerprint ? { confirm_extraction: true } : null;
}
function safeReviewContext(input: unknown): Row {
  const parsed = reviewContextSchema.safeParse(input);
  return parsed.success ? parsed.data : {};
}
export async function runReviewBatch(items: ReviewAttempt[], operations: {
  reconcile: (item: ReviewAttempt) => Promise<"success" | "skipped" | "ready" | "unknown">;
  validate: (item: ReviewAttempt) => Promise<string | null>;
  execute: (item: ReviewAttempt) => Promise<{ request_id?: string }>;
  signal?: AbortSignal;
  onResult?: (item: ReviewAttempt) => void;
}): Promise<ReviewAttempt[]> {
  const result: ReviewAttempt[] = [];
  const finish = (item: ReviewAttempt) => { result.push(item); operations.onResult?.(item); };
  for (const original of items) {
    if (operations.signal?.aborted) throw new DOMException("Context closed", "AbortError");
    let item = { ...original };
    if (["success", "skipped"].includes(item.state)) { finish(item); continue; }
    if (item.state === "unknown") {
      try { item.state = await operations.reconcile(item); }
      catch { item.state = "unknown"; }
      if (item.state !== "ready") { finish(item); continue; }
    }
    try {
      const current = await operations.validate(item);
      if (!current || current !== item.fingerprint) {
        finish({ ...item, state: "failed", context_changed: true, error: "内容、目标或受众摘要已变更，请刷新并重新核对。" }); continue;
      }
    } catch {
      finish({ ...item, state: "failed", error: "未能查询当前审核上下文，本项未发送决定。" }); continue;
    }
    try {
      const response = await operations.execute(item);
      finish({ ...item, state: "success", request_id: response.request_id, error: undefined });
    } catch (failure) {
      const error = failure as { status?: number; code?: string; message?: string };
      const unknown = !error.status || error.status >= 500 || error.code === "INVALID_RESPONSE";
      finish({ ...item, state: unknown ? "unknown" : "failed", error: unknown ? "结果未确认，先查询原操作状态。" : "服务端未批准本项，请检查当前状态。" });
    }
  }
  return result;
}
// REVIEW_SAFETY_END
export default function Reviews() {
  const session = useSession();
  const [state, setState] = useState("queued_review");
  const list = usePaged(API + "/review-queue", { state });
  const [selected, setSelected] = useState<Row[]>([]);
  const [receipt, setReceipt] = useState<Row | null>(null);
  // In-memory only; parent page key clears this ledger on identity changes.
  const ledger = useRef(new Map<string, ReviewAttempt & { decision: string; reason: string }>());
  const knowledgeItems = rows(record(list.data).knowledge_items).map(
    (item) => ({
      ...item,
      kind: "knowledge",
      snapshot_revision: item.snapshot_revision ?? item.revision,
    }),
  );
  if (!session.can("review", ["tenant_admin", "operator", "publisher"]))
    return (
      <Alert tone="warning">
        当前角色未提供企业审核入口。请联系有相应职责的管理员；服务端仍会独立判权。
      </Alert>
    );
  return (
    <>
      <PageHead
        eyebrow="GOVERNANCE / REVIEW"
        title="企业审核"
        description="核对精确内容、目标、标签与受众后做决定。审核查看不等于日常全库正文权，新版本必须重新审核。"
        actions={<Button onClick={list.reload}>刷新队列</Button>}
      />
      <div className="toolbar">
        <Field label="队列状态">
          <select value={state} onChange={(e) => setState(e.target.value)}>
            <option value="queued_review">待企业审核</option>
            <option value="released">已放行（可撤销）</option>
            <option value="returned">已退回</option>
            <option value="rejected">已拒绝</option>
          </select>
        </Field>
      </div>
      <Receipt result={receipt} label="审核决定已由服务端确认" />
      <Panel>
        <ListPanel
          resource={list}
          columns={[
            {
              key: "file_name",
              label: "候选资料",
              render: (r) => (
                <div>
                  <strong>{text(r.file_name ?? r.title)}</strong>
                  <p className="hint">
                    候选 <code>{str(r, "id").slice(0, 8)}</code>
                  </p>
                </div>
              ),
            },
            { key: "space_name", label: "目标空间" },
            { key: "uploaded_by", label: "提交人" },
            {
              key: "state",
              label: "审核状态",
              render: (r) => <Badge value={r.state} />,
            },
            {
              key: "created_at",
              label: "送审时间",
              render: (r) => dateTime(r.created_at),
            },
          ]}
          actions={(r) => (
            <Button onClick={() => setSelected([r])}>核对与决定</Button>
          )}
        />
      </Panel>
      <div className="sectionGap">
        <Panel title="知识发布审核">
          <DataTable
            items={knowledgeItems}
            columns={[
              { key: "title", label: "知识条目" },
              { key: "revision", label: "内容修订" },
              {
                key: "state",
                label: "发布状态",
                render: (r) => <Badge value={r.state} />,
              },
              {
                key: "version_id",
                label: "准确版本",
                render: (r) => <code>{text(r.version_id)}</code>,
              },
            ]}
            actions={(r) => (
              <Button onClick={() => setSelected([r])}>核对来源与决定</Button>
            )}
          />
        </Panel>
      </div>
      {list.items.length > 1 && state === "queued_review" && (
        <div className="sectionGap">
          <Button
            onClick={() => setSelected(list.items)}
            disabled={list.loading}
          >
            核对当前页逐项批量决定（最多20项）
          </Button>
        </div>
      )}
      {selected.length > 0 && (
        <ReviewDialog
          candidates={selected}
          ledger={ledger.current}
          onClose={() => setSelected([])}
          onDone={(result) => {
            setReceipt(result);
            list.reload();
          }}
        />
      )}
    </>
  );
}
function ReviewDialog({ candidates, ledger, onClose, onDone }: {
  candidates: Row[];
  ledger: Map<string, ReviewAttempt & { decision: string; reason: string }>;
  onClose: () => void;
  onDone: (result: Row) => void;
}) {
  const pendingOld = candidates.map(candidate => ledger.get(candidateKey(candidate))).find(item => item?.state === "unknown");
  const [index, setIndex] = useState(0);
  const [decision, setDecision] = useState(pendingOld?.decision ?? "release");
  const [reason, setReason] = useState(pendingOld?.reason ?? "");
  const [reviewed, setReviewed] = useState<Record<string, string>>({});
  // Independent, per-item manual original-vs-extraction proof. Never derived from the general confirmation.
  const [extractionReviewed, setExtractionReviewed] = useState<Record<string, string>>({});
  const [contexts, setContexts] = useState<Record<string, Row>>({});
  const [previousContexts, setPreviousContexts] = useState<Record<string, Row>>({});
  const latestContexts = useRef<Record<string, Row>>({});
  function rememberContext(id: string, next: Row) {
    const previous = latestContexts.current[id];
    if (previous && reviewContextFingerprint(previous) !== reviewContextFingerprint(next)) {
      setPreviousContexts(old => ({ ...old, [id]: previous }));
      setReviewed(old => Object.fromEntries(Object.entries(old).filter(([key]) => key !== id)));
      setExtractionReviewed(old => Object.fromEntries(Object.entries(old).filter(([key]) => key !== id)));
    }
    latestContexts.current = { ...latestContexts.current, [id]: next };
    setContexts(old => ({ ...old, [id]: next }));
  }
  const [preview, setPreview] = useState<Row | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(false);
  const [pending, setPending] = useState(false);
  const [reload, setReload] = useState(0);
  const [results, setResults] = useState<ReviewAttempt[]>(() => candidates.flatMap(c => { const item = ledger.get(candidateKey(c)); return item ? [item] : []; }));
  const controller = useRef<AbortController | null>(null);
  const alive = useRef(true);
  const current = candidates[index]!;
  const currentId = candidateKey(current);
  const context = contexts[currentId] ?? {};
  const fingerprint = reviewContextFingerprint(context);
  const hasUnknown = results.some(item => item.state === "unknown");
  const checked = Boolean(fingerprint && reviewed[currentId] === fingerprint);
  const extraction = record(record(context.effects).extraction_review);
  const extractionChecked = Boolean(fingerprint && extractionReviewed[currentId] === fingerprint);
  useEffect(() => { alive.current = true; return () => { alive.current = false; controller.current?.abort(); }; }, []);
  useEffect(() => api.subscribeSecurity(event => {
    if (event.type === "reauthenticated") { setReviewed({}); setExtractionReviewed({}); setReload(n => n + 1); }
  }), []);
  useEffect(() => {
    setPreview(null); setError(null); setLoading(true);
    const c = new AbortController();
    api.request<Row>(previewPath(current), { signal: c.signal }).then(response => {
      if (c.signal.aborted) return;
      const nextContext = safeReviewContext(response.data.review_context);
      const nextFingerprint = reviewContextFingerprint(nextContext);
      rememberContext(currentId, nextContext);
      setReviewed(old => old[currentId] === nextFingerprint ? old : Object.fromEntries(Object.entries(old).filter(([id]) => id !== currentId)));
      setExtractionReviewed(old => old[currentId] === nextFingerprint ? old : Object.fromEntries(Object.entries(old).filter(([id]) => id !== currentId)));
      setPreview({ ...response.data, text: response.data.text ?? response.data.body ?? rows(response.data.sections).map(part => text(part.text)).join("\n") });
    }).catch(failure => { if (!c.signal.aborted) setError(failure); })
      .finally(() => { if (!c.signal.aborted) setLoading(false); });
    return () => c.abort();
  }, [currentId, reload]);
  const accepted = candidates.every(candidate => {
    const id = candidateKey(candidate), previous = ledger.get(id);
    return previous?.state === "success" || previous?.state === "skipped" || previous?.state === "unknown" || Boolean(reviewed[id] && reviewed[id] === reviewContextFingerprint(contexts[id]) && reviewExtractionFields(contexts[id], decision, extractionReviewed[id]) !== null);
  });
  async function submit(reconcileOnly = false) {
    if (pending || loading || (!reconcileOnly && (!accepted || reason.trim().length < 3))) return;
    const c = new AbortController(); controller.current = c; setPending(true); setError(null);
    try {
      const input = candidates.map(candidate => {
        const id = candidateKey(candidate), previous = ledger.get(id);
        const currentFingerprint = reviewed[id] ?? "";
        if (previous?.state === "unknown" || previous?.state === "success" || previous?.state === "skipped") return previous;
        const extractionFingerprint = extractionReviewed[id];
        const sameOperation = previous && previous.decision === decision && previous.reason === reason && previous.fingerprint === currentFingerprint && previous.extraction_fingerprint === extractionFingerprint;
        const item = sameOperation ? previous : { id, key: idempotencyKey(), fingerprint: currentFingerprint, state: "ready" as const, decision, reason, extraction_fingerprint: extractionFingerprint };
        ledger.set(id, item); return item;
      });
      const activeInput = reconcileOnly ? input.filter(item => item.state === "unknown") : input;
      const processed = await runReviewBatch(activeInput, {
        signal: c.signal,
        onResult: item => { const original = ledger.get(item.id)!; ledger.set(item.id, { ...original, ...item }); },
        reconcile: async item => {
          const candidate = candidates.find(value => candidateKey(value) === item.id)!;
          const response = await api.request<Row>(statusPath(candidate) + "?idempotency_key=" + encodeURIComponent(item.key), { signal: c.signal });
          const matched = record(response.data.matched_decision), original = ledger.get(item.id)!;
          if (matched.idempotency_key === item.key && matched.decision === original.decision) return "success";
          const next = safeReviewContext(response.data.review_context);
          if (alive.current) rememberContext(item.id, next);
          const expectedState = original.decision === "revoke" ? "released" : "queued_review";
          if (response.data.matched_decision === null && typeof response.data.state === "string" && response.data.state !== expectedState) return "skipped";
          if (response.data.matched_decision === null && response.data.state === expectedState && reviewContextFingerprint(next) === item.fingerprint) return reconcileOnly ? "unknown" : "ready";
          return "unknown";
        },
        validate: async item => {
          if (reconcileOnly) return null;
          const candidate = candidates.find(value => candidateKey(value) === item.id)!;
          const response = await api.request<Row>(statusPath(candidate), { signal: c.signal });
          const next = safeReviewContext(response.data.review_context);
          if (alive.current) rememberContext(item.id, next);
          return reviewContextFingerprint(next);
        },
        execute: async item => {
          const candidate = candidates.find(value => candidateKey(value) === item.id)!;
          const original = ledger.get(item.id)!;
          const ctx = JSON.parse(item.fingerprint) as Row;
          const extractionFields = reviewExtractionFields(ctx, original.decision, original.extraction_fingerprint);
          if (extractionFields === null) throw new ApiError(422, "EXTRACTION_CONFIRMATION_REQUIRED", "须逐项对照原件核验当前机器提取快照；本项未发送决定。");
          // Record in-flight uncertainty before sending; closing must never lose this original key.
          ledger.set(item.id, { ...original, state: "unknown" });
          const effects = record(ctx.effects), owner = record(effects.requested_owner);
          return mutate(candidate.kind === "knowledge" ? API + "/knowledge-entries/" + str(candidate, "version_id") + "/decisions" : API + "/reviews/" + str(candidate, "id") + "/decisions", {
            decision: original.decision, reason: original.reason, snapshot_revision: number(ctx.snapshot_revision),
            ...(effects.owner_confirmation_required === true ? { owner_id: owner.id, confirm_owner: true } : {}),
            ...extractionFields,
          }, { idempotencyKey: item.key, revision: number(ctx.snapshot_revision), signal: c.signal });
        },
      });
      if (c.signal.aborted || !alive.current) return;
      const finished = input.map(item => processed.find(done => done.id === item.id) ?? item);
      for (const item of finished) { const original = ledger.get(item.id)!; ledger.set(item.id, { ...original, ...item }); }
      setResults(finished);
      const changed = new Set(finished.filter(item => item.context_changed).map(item => item.id));
      if (changed.size) {
        setReviewed(old => Object.fromEntries(Object.entries(old).filter(([id]) => !changed.has(id))));
        setExtractionReviewed(old => Object.fromEntries(Object.entries(old).filter(([id]) => !changed.has(id))));
      }
      const counts = Object.fromEntries(["success", "skipped", "failed", "unknown"].map(state => [state, finished.filter(item => item.state === state).length]));
      onDone({ request_id: finished.map(item => item.request_id).filter(Boolean).join(", "), data: { state: counts.failed || counts.unknown ? "completed_mixed" : "completed", counts, items: finished.map(({ fingerprint: _fingerprint, ...item }) => item) } });
    } catch (failure) { if (!c.signal.aborted && !isAbort(failure)) setError(failure); }
    finally { if (!c.signal.aborted && alive.current) setPending(false); }
  }
  const labels: Record<string, string> = { success: "服务端已确认", skipped: "当前状态不适用，已跳过（非本次成功）", failed: "失败 / 未发送", unknown: "结果未知，须原键查询" };
  return <Dialog title={candidates.length > 1 ? "批量审核 · 逐项快照核对" : "审核与放行"} wide onClose={onClose} pending={pending}>
    <div className="formStack">
      {candidates.length > 1 && <Field label="核对条目"><select value={index} disabled={pending} onChange={event => setIndex(Number(event.target.value))}>{candidates.map((candidate, i) => <option key={candidateKey(candidate)} value={i}>{i + 1} / {candidates.length} · {text(candidate.file_name ?? candidate.title)}</option>)}</select></Field>}
      <Button disabled={pending || loading} onClick={() => setReload(n => n + 1)}>刷新本项受控预览与上下文</Button>
      <ReviewSummary context={context} previous={previousContexts[currentId]} />
      {!fingerprint && <Alert tone="warning">服务端未提供完整且有效的审核上下文。不能自行猜测受众、目标或 hash，禁止确认放行。</Alert>}
      {loading ? <Loading label="加载职责内受控预览…" /> : error ? <ErrorState error={error} /> : Boolean(preview?.text) ? <><Badge value={preview?.processing_state} />{preview?.truncated === true && <Alert tone="warning">部分提取，不能据此假称全文已审。</Alert>}<pre className="textPreview">{text(preview?.text)}</pre></> : <Alert tone="warning">未返回受控正文预览，请核对当前处理状态；不等于已检查全文。</Alert>}
      <Field label="审核决定"><select value={decision} disabled={pending || hasUnknown} onChange={event => { setDecision(event.target.value); setReviewed({}); setExtractionReviewed({}); }}><option value="release">放行当前候选版本</option><option value="return">退回补充 / 修正</option><option value="reject">拒绝当前候选</option><option value="revoke">撤销既有放行</option></select></Field>
      <Field label="决定理由" required><textarea value={reason} disabled={pending || hasUnknown} onChange={event => setReason(event.target.value)} required minLength={3} maxLength={2000} /></Field>
      <label className="checkLabel"><input type="checkbox" checked={checked} disabled={loading || pending || !fingerprint} onChange={event => setReviewed(old => event.target.checked && fingerprint ? { ...old, [currentId]: fingerprint } : Object.fromEntries(Object.entries(old).filter(([id]) => id !== currentId)))} /><span>我已逐项核对内容 hash、目标、标签、受众与效果；如含负责人变化，我明确确认上述新负责人。本决定只绑定当前快照，不批准后续新版本。</span></label>
      {extraction.required === true && <section aria-label="机器提取文字人工核验"><Alert tone="warning">本候选包含{extraction.method === "ocr" ? " OCR" : "机器"}提取文字，定位精度：{({ page: "页级", region: "区域级", line: "行级", unknown: "未提供 / 未验证" } as Record<string, string>)[String(extraction.precision)] ?? "未提供"}；处理方修订 {text(extraction.provider_revision, "未提供")}。机器输出或置信度不是人工核验。须在当前授权范围内对照原件检查，不是仅勾选总确认。</Alert><label className="checkLabel" style={{ minHeight: 44 }}><input type="checkbox" checked={extractionChecked} disabled={loading || pending || hasUnknown || !fingerprint} onChange={event => setExtractionReviewed(old => event.target.checked && fingerprint ? { ...old, [currentId]: fingerprint } : Object.fromEntries(Object.entries(old).filter(([id]) => id !== currentId)))} /><span>已对照原件核验机器提取文字</span></label><p className="hint">此核验仅绑定当前条目与快照。未核验仍可退回或拒绝，但不能放行；上下文变化或重新认证会撤销核验。</p></section>}
      <p className="hint">已逐项核对 {Object.keys(reviewed).length} / {candidates.length} 项。发送前重新查询上下文；摘要变化必须刷新并重新确认。</p>
      {results.length > 0 && <Alert tone={hasUnknown ? "warning" : "info"}>{["success", "skipped", "failed", "unknown"].map(state => <p key={state}>{labels[state]}：{results.filter(item => item.state === state).length}</p>)}{results.map(item => <p key={item.id}>{item.id}：{labels[item.state]}{item.error ? " · " + item.error : ""}</p>)}</Alert>}
      <div className="formActions"><Button disabled={pending} onClick={onClose}>关闭（保留原键对账）</Button>{hasUnknown && <Button disabled={pending} onClick={() => void submit(true)}>只查询未知项原操作状态</Button>}<Button variant={decision === "release" ? "primary" : "danger"} disabled={pending || loading || !accepted || reason.trim().length < 3} onClick={() => void submit()}>{pending ? "逐项查询 / 等待确认…" : results.length ? "仅重试未确认项（未知先对账）" : "确认逐项审核决定"}</Button></div>
    </div>
  </Dialog>;
}
function candidateKey(candidate: Row) { return (candidate.kind === "knowledge" ? "knowledge:" : "file:") + str(candidate, "id"); }
function previewPath(candidate: Row) { return candidate.kind === "knowledge" ? API + "/knowledge-entries/" + str(candidate, "version_id") + "?review=true" : API + "/files/" + str(candidate, "file_id") + "/versions/" + str(candidate, "version_id") + "/draft-preview"; }
function statusPath(candidate: Row) { return candidate.kind === "knowledge" ? API + "/knowledge-entries/" + str(candidate, "version_id") + "/review-status" : API + "/reviews/" + str(candidate, "id") + "/status"; }
