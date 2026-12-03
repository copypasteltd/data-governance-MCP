import { Component, Suspense, lazy, useState, type ComponentType, type ReactNode } from "react";
import { API } from "../api";
import { useResource } from "../hooks";
import { useSession } from "../session";
import { Alert, Button, ErrorState, Loading, PageHead, Panel } from "../ui";

// ENHANCEMENT_CONTAINER_START
export type EnhancementPanelId = "identity" | "processing" | "mail" | "storage" | "automation";
export type EnhancementPanel = { id: EnhancementPanelId; title: string; description: string };
const registeredPanels: EnhancementPanel[] = [
  { id: "identity", title: "企业身份与多因子", description: "绑定 SSO、同步组织与维护第二因子；不另装身份常驻服务。" },
  { id: "processing", title: "受控 AI 与内容处理", description: "配置检索、问答、OCR、扫描的用途与数据边界。" },
  { id: "mail", title: "邀请邮件投递", description: "配置真实投递通道，区分已排队、已投递与结果未知。" },
  { id: "storage", title: "高级存储与冷取回", description: "配置存储能力与安全 endpoint，保留云端结果未知状态。" },
  { id: "automation", title: "自动化与告警", description: "明确目标、时间规则与告警阈值；启用后仍按当前权限执行。" },
];
export function enhancementPanels(schema?: unknown): EnhancementPanel[] {
  if (!schema || typeof schema !== "object" || !Array.isArray((schema as Record<string, unknown>).panels)) return registeredPanels;
  const selected: EnhancementPanel[] = [];
  for (const entry of (schema as { panels: unknown[] }).panels) {
    if (!entry || typeof entry !== "object") continue;
    const row = entry as Record<string, unknown>, known = registeredPanels.find(panel => panel.id === row.id);
    if (!known || selected.some(panel => panel.id === known.id)) continue;
    selected.push({ ...known, title: typeof row.title === "string" && row.title.trim() && row.title.length <= 120 ? row.title : known.title });
  }
  return selected;
}
export function enhancementPanelState(capabilities: unknown, id: EnhancementPanelId) {
  const map = capabilities && typeof capabilities === "object" ? capabilities as Record<string, unknown> : {};
  const source = map.enhancements && typeof map.enhancements === "object" ? map.enhancements as Record<string, unknown> : map;
  const value = source[id];
  if (!value || typeof value !== "object") return { state: "unknown", enabled: false, label: "能力状态未提供 · 不推定启用" };
  const row = value as Record<string, unknown>;
  if (row.configured === false) return { state: "not_configured", enabled: false, label: "FEATURE_NOT_CONFIGURED · 尚未配置" };
  if (row.enabled === false) return { state: "disabled", enabled: false, label: "已关闭 · 不会主动调用外部服务" };
  if (row.configured === true && row.enabled === true) return { state: "enabled", enabled: true, label: "管理员已启用 · 不代表外部验收通过" };
  return { state: "unknown", enabled: false, label: "能力状态未提供 · 不推定启用" };
}
// ENHANCEMENT_CONTAINER_END

type PanelModule = { default?: ComponentType; ProcessingSettings?: ComponentType; MailSettingsPanel?: ComponentType };
// Compile-time allowlist: server capability/schema can never request arbitrary code or URLs.
const modules = import.meta.glob<PanelModule>(["./enterprise-access.tsx", "./processing-tools.tsx", "./operation-center.tsx", "./storage-advanced.tsx", "./automation-center.tsx"]);
const modulePaths: Record<EnhancementPanelId, [string, keyof PanelModule]> = {
  identity: ["./enterprise-access.tsx", "default"], processing: ["./processing-tools.tsx", "ProcessingSettings"],
  mail: ["./operation-center.tsx", "MailSettingsPanel"], storage: ["./storage-advanced.tsx", "default"], automation: ["./automation-center.tsx", "default"],
};
const panelComponents = Object.fromEntries(registeredPanels.map(({ id }) => [id, lazy(async () => {
  const [path, name] = modulePaths[id], load = modules[path];
  if (!load) throw new Error("FEATURE_NOT_CONFIGURED");
  const module = await load(), panel = module[name];
  if (!panel) throw new Error("FEATURE_NOT_CONFIGURED");
  return { default: panel };
})])) as Partial<Record<EnhancementPanelId, ComponentType>>;
class PanelBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() { return this.state.failed ? <Alert tone="warning">模块加载失败或 FEATURE_NOT_CONFIGURED · 当前配置界面未就绪，不表示已经配置完成。请检查模块与服务能力后重新打开；不要根据此提示推断外部调用结果。</Alert> : this.props.children; }
}
export default function EnhancementSettings({ capabilities, schema, panels }: { capabilities?: unknown; schema?: unknown; panels?: Partial<Record<EnhancementPanelId, ComponentType>> } = {}) {
  const session = useSession();
  const allowed = Boolean(session.actor?.tenant_id && session.actor.roles.includes("tenant_admin"));
  const remote = useResource<unknown>(allowed && capabilities === undefined ? API + "/enhancements/status" : null, [session.generation]);
  const capabilityData = capabilities ?? remote.data;
  const definitions = enhancementPanels(schema);
  const [selected, setSelected] = useState<EnhancementPanelId>("identity");
  const active = definitions.find(panel => panel.id === selected) ?? definitions[0];
  const ActivePanel = active ? panels?.[active.id] ?? panelComponents[active.id] : null;
  if (!allowed) return <Alert tone="warning">可选增强由当前企业管理员配置后启用。浏览设置入口不授予后端权限。</Alert>;
  return <>
    <PageHead eyebrow="ADMIN / OPTIONAL CAPABILITIES" title="企业可选增强设置" description="增强默认关闭。按用途配置并显式启用后才调用；配置存在不代表真实外部服务验收通过。" actions={<Button disabled={remote.loading} onClick={remote.reload}>刷新能力状态</Button>} />
    <Alert tone="warning">外部模型、身份、邮件与云能力没有配置时明确显示 FEATURE_NOT_CONFIGURED，不使用假供应商冒充成功。各面板单独保存与确认，不存在“一键全开”。</Alert>
    {remote.error && <ErrorState error={remote.error} retry={remote.reload} />}
    <nav aria-label="选择增强配置面板" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 230px), 1fr))", gap: 12, margin: "20px 0" }}>
      {definitions.map(panel => <Button key={panel.id} aria-pressed={active?.id === panel.id} variant={active?.id === panel.id ? "primary" : "secondary"} onClick={() => setSelected(panel.id)} style={{ minHeight: 88, textAlign: "left", whiteSpace: "normal", display: "block", padding: 16 }}>
        <strong style={{ display: "block" }}>{panel.title}</strong><span style={{ display: "block", marginTop: 8 }}>{enhancementPanelState(capabilityData, panel.id).label}</span>
      </Button>)}
    </nav>
    {active && ActivePanel ? <section aria-label={active.title} key={active.id + ":" + session.generation}><Panel title={active.title}><p>{active.description}</p><p className="hint">能力状态以此模块的当前服务端响应为准。若全局能力未提供状态，请在本面板查询；不会根据按钮存在推定能力已启用。</p></Panel><div className="sectionGap"><PanelBoundary><Suspense fallback={<Loading label="加载受控配置面板…" />}><ActivePanel /></Suspense></PanelBoundary></div></section> : <Alert>当前配置 schema 未提供可用产品面板；不生成任意 JSON 编辑器或猜测可写字段。</Alert>}
    {remote.loading && <Loading label="读取当前企业能力…" />}
    <p className="hint">密钥只写不回显；保存失败或结果未知时先查询当前设置。再认证成功不自动重放原配置请求。</p>
  </>;
}
