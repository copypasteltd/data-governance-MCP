import { Link } from "react-router-dom";
import { API, mutate } from "../api";
import { dateTime, str, text, type Row } from "../data";
import { useOperation, usePaged } from "../hooks";
import { useSession } from "../session";
import {
  Alert,
  Badge,
  Button,
  ErrorState,
  Icon,
  PageHead,
  Panel,
  Receipt,
  RouteLink,
  ScopeCard,
} from "../ui";
import { ListPanel } from "./shared";
import s from "./pages.module.css";
export default function Overview() {
  const session = useSession();
  const notifications = usePaged(API + "/notifications");
  const tasks = usePaged(API + "/tasks");
  const op = useOperation();
  return (
    <>
      <PageHead
        eyebrow="WORKSPACE / OVERVIEW"
        title={session.actor?.name ? "你好，" + session.actor.name : "工作总览"}
        description="从你当前有权处理的事项开始。资料贡献、企业放行与正式取用分别确认。"
        actions={
          <Link className={s.primaryLink} to="/app/upload">
            <Icon name="plus" size={17} />
            贡献资料
          </Link>
        }
      />
      <div className={s.overviewHero}>
        <div>
          <span className={s.eyebrow}>让知识在合适的范围内流动</span>
          <h2>
            资料有来源，
            <br />
            协作有边界。
          </h2>
          <p>
            你正在企业知识工作区。只展示服务端返回的有权记录，不推测全库数量。
          </p>
          <div className="inlineActions">
            <RouteLink to="/app/search">检索与引用</RouteLink>
            <RouteLink to="/app/access">我的调档申请</RouteLink>
          </div>
        </div>
        <ScopeCard version="引用绑定具体版本" scope="当前企业与个人职责" />
      </div>
      <div className={s.quickLinks}>
        {[
          ["/app/files", "file", "文件资料", "核对版本与取用范围"],
          ["/app/knowledge", "book", "知识条目", "保留来源，积累经验"],
          ["/app/tasks", "clock", "任务回执", "区分处理中与待审核"],
          ["/app/profile", "link", "接入与账户", "会话、MCP 与个人授权"],
        ].map(([to, icon, title, desc]) => (
          <Link key={to} to={to ?? "/app"}>
            <Icon name={icon} />
            <div>
              <strong>{title}</strong>
              <span>{desc}</span>
            </div>
            <Icon name="arrow" size={16} />
          </Link>
        ))}
      </div>
      <div className="stack">
        <ErrorState error={op.error} />
        <Receipt result={op.result} />
        <Panel
          title="通知与待办"
          aside={
            <Button variant="ghost" onClick={notifications.reload}>
              刷新
            </Button>
          }
        >
          <ListPanel
            resource={notifications}
            columns={[
              {
                key: "title",
                label: "事项",
                render: (r) => (
                  <div>
                    {text(r.title ?? r.message)}
                    <p className="hint">{text(r.body, "")}</p>
                  </div>
                ),
              },
              {
                key: "created_at",
                label: "时间",
                render: (r) => dateTime(r.created_at),
              },
              {
                key: "state",
                label: "状态",
                render: (r) => (
                  <Badge value={r.read_at ? "completed" : "pending"} />
                ),
              },
            ]}
            actions={(r) => (
              <>
                {!r.read_at && (
                  <Button
                    onClick={() =>
                      void op.run(
                        () =>
                          mutate(
                            API + "/notifications/" + str(r, "id") + "/read",
                          ),
                        notifications.reload,
                      )
                    }
                    disabled={op.pending}
                  >
                    标记已读
                  </Button>
                )}
                {typeof r.uri === "string" &&
                  r.uri.startsWith("/app/") &&
                  !r.uri.startsWith("//") && (
                    <Link className="linkButton" to={r.uri}>
                      打开
                    </Link>
                  )}
              </>
            )}
          />
        </Panel>
        <Panel
          title="当前任务"
          aside={<RouteLink to="/app/tasks">查看任务中心</RouteLink>}
        >
          <ListPanel
            resource={tasks}
            columns={[
              { key: "kind", label: "任务类型" },
              {
                key: "state",
                label: "阶段",
                render: (r) => <Badge value={r.state} />,
              },
              {
                key: "created_at",
                label: "创建时间",
                render: (r) => dateTime(r.created_at),
              },
            ]}
          />
        </Panel>
        <Alert>
          基础检索为关键词模式。语义搜索、OCR
          与生成问答仅在企业显式启用并完成准入后可用。
        </Alert>
      </div>
    </>
  );
}
