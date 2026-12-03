export type Row = Record<string, unknown>;
export const text = (value: unknown, fallback = "—"): string =>
  value === null || value === undefined || value === ""
    ? fallback
    : typeof value === "object"
      ? JSON.stringify(value)
      : String(value);
export const str = (row: Row, key: string, fallback = "") =>
  text(row[key], fallback);
export const rows = (value: unknown): Row[] => {
  if (Array.isArray(value))
    return value.filter((v) => v && typeof v === "object") as Row[];
  if (!value || typeof value !== "object") return [];
  const data = value as Row;
  for (const key of ["items", "spaces"])
    if (Array.isArray(data[key])) return data[key] as Row[];
  return [];
};
export const record = (value: unknown): Row =>
  value && typeof value === "object" && !Array.isArray(value)
    ? (value as Row)
    : {};
export const number = (value: unknown, fallback = 0) =>
  typeof value === "number" && Number.isFinite(value)
    ? value
    : typeof value === "string" &&
        value !== "" &&
        Number.isFinite(Number(value))
      ? Number(value)
      : fallback;
export const ids = (value: string) =>
  value
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
export const dateTime = (value: unknown) => {
  if (!value) return "—";
  const d = new Date(String(value));
  return Number.isNaN(d.valueOf())
    ? "—"
    : new Intl.DateTimeFormat("zh-CN", {
        dateStyle: "medium",
        timeStyle: "short",
        timeZoneName: undefined,
      }).format(d);
};
export const bytes = (value: unknown) => {
  const n = number(value, -1);
  if (n < 0) return "未知";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  const i = Math.min(4, Math.floor(Math.log(Math.max(n, 1)) / Math.log(1024)));
  return (
    (n / 1024 ** i).toLocaleString("zh-CN", { maximumFractionDigits: 1 }) +
    " " +
    units[i]
  );
};
export const roleLabels: Record<string, string> = {
  tenant_admin: "企业管理员",
  operator: "操作员",
  space_manager: "空间负责人",
  maintainer: "维护者",
  employee: "员工",
  publisher: "发布者",
  auditor: "审计员",
};
export const stateLabels: Record<string, string> = {
  active: "启用",
  disabled: "停用",
  open: "开放",
  closed: "已关闭",
  pending: "待处理",
  queued: "排队中",
  running: "处理中",
  processing: "处理中",
  completed: "已完成",
  completed_mixed: "部分完成",
  failed: "失败",
  unknown: "结果未知",
  cancelled: "已取消",
  queued_review: "待企业审核",
  staged: "已暂存",
  released: "已放行",
  returned: "已退回",
  rejected: "已拒绝",
  revoked: "已撤销",
  draft: "草稿",
  published: "已发布",
  withdrawn: "已撤回",
  approved: "已批准",
  testing: "测试中",
  ready_readonly: "只读就绪",
  ready_readwrite: "读写就绪",
  ready: "就绪",
  paused: "已暂停",
  disconnected: "已断开",
  degraded: "异常降级",
  invalid_credentials: "凭据失效",
  insufficient_scope: "权限不足",
  unreachable: "无法连接",
  unsupported: "不支持",
  discovered: "仅发现",
  partial: "部分结果",
  blocked_credentials: "等待有效凭据",
  budget_blocked: "预算阻塞",
  integrity_mismatch: "完整性异常",
  source_missing: "源文件缺失",
  not_scanned: "未运行恶意软件扫描",
  passed: "通过",
  checking: "检查中",
  writing: "持久化中",
};
