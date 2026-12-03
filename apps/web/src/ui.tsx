import {
  useEffect,
  useId,
  useRef,
  type ButtonHTMLAttributes,
  type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import { ApiError, errorText } from "./api";
import { stateLabels, text, type Row } from "./data";
import s from "./ui.module.css";

export function Icon({
  name = "file",
  size = 20,
}: {
  name?: string;
  size?: number;
}) {
  const paths: Record<string, ReactNode> = {
    file: (
      <>
        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z" />
        <path d="M14 2v6h6M8 13h8M8 17h5" />
      </>
    ),
    search: (
      <>
        <circle cx="10.5" cy="10.5" r="6.5" />
        <path d="m16 16 5 5" />
      </>
    ),
    grid: (
      <>
        <rect x="3" y="3" width="7" height="7" rx="1" />
        <rect x="14" y="3" width="7" height="7" rx="1" />
        <rect x="3" y="14" width="7" height="7" rx="1" />
        <rect x="14" y="14" width="7" height="7" rx="1" />
      </>
    ),
    shield: (
      <>
        <path d="m12 2 8 4v6c0 5-8 10-8 10S4 17 4 12V6Z" />
        <path d="m8 12 3 3 5-6" />
      </>
    ),
    users: (
      <>
        <circle cx="9" cy="8" r="3" />
        <path d="M3 21v-3a6 6 0 0 1 12 0v3M16 5a3 3 0 0 1 0 6M17 15a5 5 0 0 1 4 5" />
      </>
    ),
    upload: (
      <>
        <path d="M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5" />
      </>
    ),
    box: (
      <>
        <path d="m12 2 9 5-9 5-9-5 9-5ZM3 7v10l9 5 9-5V7M12 12v10" />
      </>
    ),
    tag: (
      <>
        <path d="M3 3h8l10 10-8 8L3 11Z" />
        <circle cx="7.5" cy="7.5" r="1" />
      </>
    ),
    clock: (
      <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7v6l4 2" />
      </>
    ),
    settings: (
      <>
        <path d="m9 3-1 3-3 1-2 5 3 2 1 4 5 3 3-3 4-1 2-5-3-3-1-4Z" />
        <circle cx="12" cy="12" r="3" />
      </>
    ),
    arrow: <path d="M4 12h16m-6-6 6 6-6 6" />,
    plus: <path d="M12 5v14M5 12h14" />,
    check: <path d="m5 12 4 4L19 6" />,
    close: <path d="m6 6 12 12M18 6 6 18" />,
    book: (
      <>
        <path d="M12 5C9 2 4 3 3 4v16c3-2 7-1 9 1 2-2 6-3 9-1V4c-1-1-6-2-9 1v16" />
      </>
    ),
    link: (
      <>
        <path
          d="m10 14 4-4M8 16l-2 2a4 4 0 0 1-6-6l5-5a4 4 0 0 1 6 0m2 10a4 4 0 0 0 6 0l5-5a4 4 0 0 0-6-6l-2 2"
          transform="translate(1 0) scale(.9)"
        />
      </>
    ),
    menu: <path d="M4 6h16M4 12h16M4 18h16" />,
    bell: (
      <>
        <path d="M5 17h14l-2-4V9a5 5 0 0 0-10 0v4ZM10 21h4" />
      </>
    ),
  };
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {paths[name] ?? paths.file}
    </svg>
  );
}
export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <span className={s.logo}>
      <span className={s.logoMark}>
        <i />
        <i />
        <i />
      </span>
      {!compact && (
        <span>
          知序<small>ZHIXU</small>
        </span>
      )}
    </span>
  );
}
export function Button({
  variant = "secondary",
  children,
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "ghost";
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      className={[s.button, s[variant], className].join(" ")}
      {...props}
    >
      {children}
    </button>
  );
}
export function Badge({
  value,
  children,
}: {
  value?: unknown;
  children?: ReactNode;
}) {
  const v = text(value, "");
  const tone = [
    "failed",
    "rejected",
    "revoked",
    "invalid_credentials",
    "integrity_mismatch",
    "source_missing",
  ].includes(v)
    ? s.bad
    : [
          "released",
          "active",
          "completed",
          "published",
          "ready",
          "ready_readonly",
          "ready_readwrite",
          "approved",
        ].includes(v)
      ? s.good
      : s.neutral;
  return (
    <span className={s.badge + " " + tone}>
      {children ?? stateLabels[v] ?? (v || "未报告")}
    </span>
  );
}
export function Alert({
  children,
  tone = "info",
}: {
  children: ReactNode;
  tone?: "info" | "warning" | "error" | "success";
}) {
  return (
    <div
      className={s.alert + " " + s[tone]}
      role={tone === "error" ? "alert" : "status"}
    >
      {children}
    </div>
  );
}
export function ErrorState({
  error,
  retry,
}: {
  error: unknown;
  retry?: () => void;
}) {
  if (!error) return null;
  const denied = error instanceof ApiError && [401, 403].includes(error.status);
  return (
    <Alert tone="error">
      <strong>{denied ? "当前操作不可用" : "请求未完成"}</strong>
      <p>{errorText(error)}</p>
      {error instanceof ApiError && (
        <small>
          {error.code}
          {error.requestId ? " · 关联号 " + error.requestId : ""}
          {[409, 412].includes(error.status)
            ? " · 快照已变更，请刷新后重新核对。"
            : ""}
        </small>
      )}
      {retry && (
        <div>
          <Button onClick={retry}>重新加载</Button>
        </div>
      )}
    </Alert>
  );
}
export function Empty({
  title = "这里还没有记录",
  description = "只展示当前企业中你有权访问的资料。",
  action,
}: {
  title?: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className={s.empty}>
      <span className={s.emptyIcon}>
        <Icon name="box" size={30} />
      </span>
      <h3>{title}</h3>
      <p>{description}</p>
      {action}
    </div>
  );
}
export function Loading({
  label = "正在加载当前权限范围内的数据…",
}: {
  label?: string;
}) {
  return (
    <div className={s.loading} role="status">
      <span className={s.spinner} />
      {label}
    </div>
  );
}
export function PageHead({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <header className={s.pageHead}>
      <div>
        {eyebrow && <span className={s.eyebrow}>{eyebrow}</span>}
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      <div className={s.actions}>{actions}</div>
    </header>
  );
}
export function Panel({
  title,
  aside,
  children,
  className = "",
}: {
  title?: string;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={s.panel + " " + className}>
      {(title || aside) && (
        <header className={s.panelHead}>
          <h2>{title}</h2>
          {aside}
        </header>
      )}
      {children}
    </section>
  );
}
export function Field({
  label,
  hint,
  children,
  required = false,
}: {
  label: string;
  hint?: string;
  children: ReactNode;
  required?: boolean;
}) {
  return (
    <label className={s.field}>
      <span>
        {label}
        {required && <span aria-hidden="true"> *</span>}
      </span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}
export function Dialog({
  title,
  children,
  onClose,
  wide = false,
  pending = false,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
  wide?: boolean;
  pending?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    return () => {
      dialog?.close();
      previous?.focus();
    };
  }, []);
  return (
    <dialog
      ref={ref}
      className={s.dialog + (wide ? " " + s.wide : "")}
      aria-labelledby={id}
      onCancel={(e) => {
        e.preventDefault();
        if (!pending) onClose();
      }}
    >
      <header className={s.dialogHead}>
        <h2 id={id}>{title}</h2>
        <Button
          variant="ghost"
          type="button"
          aria-label="关闭对话框"
          onClick={onClose}
          disabled={pending}
        >
          <Icon name="close" />
        </Button>
      </header>
      <div className={s.dialogBody}>{children}</div>
    </dialog>
  );
}
export type Column = {
  key: string;
  label: string;
  render?: (row: Row) => ReactNode;
};
export function DataTable({
  columns,
  items,
  emptyTitle,
  actions,
}: {
  columns: Column[];
  items: Row[];
  emptyTitle?: string;
  actions?: (row: Row) => ReactNode;
}) {
  if (!items.length) return <Empty title={emptyTitle} />;
  return (
    <div className={s.tableWrap}>
      <table>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.key} scope="col">
                {col.label}
              </th>
            ))}
            {actions && <th scope="col">操作</th>}
          </tr>
        </thead>
        <tbody>
          {items.map((row, i) => (
            <tr key={text(row.id, String(i))}>
              {columns.map((col) => (
                <td key={col.key}>
                  {col.render ? col.render(row) : text(row[col.key])}
                </td>
              ))}
              {actions && (
                <td>
                  <div className={s.rowActions}>{actions(row)}</div>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Pagination({
  page,
  limit,
  total,
  hasNext,
  loading,
  next,
  previous,
}: {
  page: number;
  limit: number;
  total?: number;
  hasNext: boolean;
  loading: boolean;
  next: () => void;
  previous: () => void;
}) {
  return (
    <div className={s.pagination}>
      <span>
        第 {page + 1} 页 · 每页 {limit} 条
        {total !== undefined ? " · 共 " + total + " 条" : ""}
      </span>
      <div>
        <Button onClick={previous} disabled={!page || loading}>
          上一页
        </Button>
        <Button onClick={next} disabled={!hasNext || loading}>
          下一页
        </Button>
      </div>
    </div>
  );
}
export function Receipt({
  result,
  label = "服务端已确认操作",
}: {
  result: Row | null;
  label?: string;
}) {
  if (!result) return null;
  const data = result.data as Row | undefined;
  const partial = data?.state === "completed_mixed" || data?.partial === true;
  return (
    <Alert tone={partial ? "warning" : "success"}>
      <strong>{partial ? "部分完成，请核对逐项回执" : label}</strong>
      <p>
        关联号：<code>{text(result.request_id)}</code>
      </p>
      {Array.isArray(result.warnings) &&
        (result.warnings as string[]).map((w, i) => <p key={i}>{w}</p>)}
    </Alert>
  );
}
export function DetailList({
  data,
  fields,
}: {
  data: Row;
  fields: [string, string][];
}) {
  return (
    <dl className={s.details}>
      {fields.map(([key, label]) => (
        <div key={key}>
          <dt>{label}</dt>
          <dd>{text(data[key])}</dd>
        </div>
      ))}
    </dl>
  );
}
export function ScopeCard({
  version,
  scope,
  channel = "Web · 当前身份",
  state,
}: {
  version?: unknown;
  scope?: unknown;
  channel?: string;
  state?: unknown;
}) {
  return (
    <div className={s.scopeCard}>
      <div className={s.scopeTop}>
        <Icon name="shield" />
        <strong>访问链</strong>
        {Boolean(state) && <Badge value={state} />}
      </div>
      <dl>
        <div>
          <dt>精确版本</dt>
          <dd>{text(version, "由服务端返回")}</dd>
        </div>
        <div>
          <dt>可见范围</dt>
          <dd>{text(scope, "按当前授权逐次判定")}</dd>
        </div>
        <div>
          <dt>取用途径</dt>
          <dd>{channel}</dd>
        </div>
      </dl>
      <div className={s.chain}>
        <span>企业</span>
        <i />
        <span>版本</span>
        <i />
        <span>范围</span>
        <i />
        <span>审计</span>
      </div>
    </div>
  );
}
export function RouteLink({
  to,
  children,
}: {
  to: string;
  children: ReactNode;
}) {
  return (
    <Link className={s.textLink} to={to}>
      {children}
      <Icon name="arrow" size={16} />
    </Link>
  );
}
