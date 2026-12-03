import { Link, useParams } from "react-router-dom";
import { useState } from "react";
import { dateTime, record, rows, text, type Row } from "../data";
import { useResource } from "../hooks";
import { useSession } from "../session";
import { Alert, Button, Empty, ErrorState, Loading, PageHead, Panel } from "../ui";

// GROUP_HISTORY_START
export function groupHistoryPath(id: unknown, offset: number): string | null {
  if (typeof id !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id) || !Number.isInteger(offset) || offset < 0 || offset > 100000) return null;
  return "/api/v1/groups/" + id + "/history?limit=20&offset=" + offset;
}
export function nextHistoryOffset(data: Record<string, unknown>, current: number): number | null {
  return typeof data.next_offset === "number" && Number.isInteger(data.next_offset) && data.next_offset > current && data.next_offset <= 100000 ? data.next_offset : null;
}
export function historyBaseline(data: Record<string, unknown>): string {
  return data.legacy_history_before_baseline === "unknown" ? "历史基线之前的成员资格未知，不表示当时无人，也不能倒推入组时间。" : "基线之前的历史信息未提供；不根据当前成员名单补造历史。";
}
export function historyPerson(row: Record<string, unknown>, type: "account" | "recorded_by") {
  const value = type === "account" ? row.account_name : row.recorded_by_name;
  return typeof value === "string" && value.trim() ? value : "姓名未提供";
}
export function historyEvent(row: Record<string, unknown>) {
  if (row.legacy_baseline === true) return "历史基线 · 早期入组时间未知";
  if (row.valid_until) return "成员资格结束 · 保留原有效区间";
  return "成员资格开始 · 本区间尚未记录结束";
}
// GROUP_HISTORY_END
export default function GroupHistory() {
  const session = useSession();
  const { id } = useParams<{ id: string }>();
  const allowed = Boolean(session.actor?.roles.some(role => ["tenant_admin", "auditor"].includes(role)));
  const [offsets, setOffsets] = useState([0]);
  const offset = offsets[offsets.length - 1]!;
  const path = groupHistoryPath(id, offset);
  const resource = useResource<Row>(allowed ? path : null, [session.generation]);
  const data = record(resource.data), items = rows(resource.data), group = record(data.group);
  const next = nextHistoryOffset(data, offset);
  if (!allowed) return <Alert tone="warning">组成员历史仅限当前企业管理员或审计员，不能据此获取其他组或企业的成员名单。</Alert>;
  if (!path) return <Alert tone="error">组 ID 无效，未发送历史查询。请从部门与项目组入口选择准确记录。</Alert>;
  return <>
    <PageHead eyebrow="GOVERNANCE / GROUP HISTORY" title={typeof group.name === "string" && group.name ? group.name + " · 成员历史" : "组成员历史"} description="按成员资格区间展示追加记录，不把当前姓名当作历史姓名，不用现有组成员补造旧历史。" actions={<Button disabled={resource.loading} onClick={resource.reload}>刷新当前历史页</Button>} />
    <Link to="/app/groups" style={{ display: "inline-flex", alignItems: "center", minHeight: 44, marginBottom: 16 }}>返回部门与项目组</Link>
    <Alert tone="warning">{historyBaseline(data)}</Alert>
    <Panel title="成员资格时间线">
      {resource.loading ? <Loading label="读取此组职责范围内的历史…" /> : resource.error ? <ErrorState error={resource.error} retry={resource.reload} /> : <>
        <p>{typeof group.name === "string" && group.name ? "组名称：" + group.name : "组名称未提供"} · {data.append_only === true ? "追加记录，不改写历史" : "追加约束未提供"}</p>
        <p className="hint">姓名是接口在当前授权范围内提供的展示信息；姓名缺失时仅在高级信息中保留稳定 ID，不查询或枚举无关账号。区间结束不等于账号停用。</p>
        {!items.length ? <Empty title="本页未返回历史记录" description="这不证明基线之前无人，也不表示该组从未变更。" /> : <ol aria-label="组成员资格历史" style={{ paddingLeft: 24 }}>
          {items.map(item => <li key={text(item.id)} style={{ borderBottom: "1px solid var(--line)", padding: "16px 0", overflowWrap: "anywhere" }}>
            <strong>{historyEvent(item)}</strong>
            <dl><dt>成员</dt><dd>{historyPerson(item, "account")}</dd><dt>记录操作者</dt><dd>{historyPerson(item, "recorded_by")}</dd>
              <dt>{item.legacy_baseline === true ? "系统开始记录此基线" : "有效开始"}</dt><dd>{dateTime(item.valid_from)}</dd><dt>有效结束</dt><dd>{item.valid_until ? dateTime(item.valid_until) : "未记录结束；不据此保证当前仍在组内"}</dd>
              <dt>区间修订</dt><dd>{text(item.revision, "未提供")}</dd></dl>
            <details><summary style={{ minHeight: 44, padding: "12px 0", cursor: "pointer" }}>高级信息 · 稳定 ID</summary><dl><dt>历史记录</dt><dd><code>{text(item.id)}</code></dd><dt>成员账号</dt><dd><code>{text(item.account_id)}</code></dd><dt>记录操作者</dt><dd><code>{text(item.recorded_by)}</code></dd><dt>组</dt><dd><code>{text(item.group_id, id)}</code></dd></dl></details>
          </li>)}
        </ol>}
        <div className="formActions"><Button disabled={offsets.length === 1 || resource.loading} onClick={() => setOffsets(value => value.slice(0, -1))}>上一页</Button><span>第 {offsets.length} 页 · 每页最多 20 个区间</span><Button disabled={next === null || resource.loading} onClick={() => { if (next !== null) setOffsets(value => [...value, next]); }}>下一页</Button></div>
        {next === null && items.length > 0 && <p className="hint">接口未提供下一页。本次已返回记录之外、尤其历史基线之前的信息仍不能推断。</p>}
      </>}
    </Panel>
  </>;
}
