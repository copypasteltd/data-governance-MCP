import { useState, type FormEvent, type ReactNode } from "react";
import { API, mutate, type RequestOptions } from "../api";
import type { Policy } from "@ekg/contracts";
import { useSession } from "../session";
import { ids, number, str, text, type Row } from "../data";
import { useOperation, usePaged } from "../hooks";
import {
  Alert,
  Button,
  DataTable,
  Dialog,
  Empty,
  ErrorState,
  Field,
  Loading,
  Pagination,
  Receipt,
  type Column,
} from "../ui";
export type Paged = ReturnType<typeof usePaged>;
export function ListPanel({
  resource,
  columns,
  actions,
  emptyTitle,
}: {
  resource: Paged;
  columns: Column[];
  actions?: (row: Row) => ReactNode;
  emptyTitle?: string;
}) {
  return (
    <>
      {resource.error ? (
        <ErrorState error={resource.error} retry={resource.reload} />
      ) : resource.loading ? (
        <Loading />
      ) : (
        <>
          <DataTable
            items={resource.items}
            columns={columns}
            actions={actions}
            emptyTitle={emptyTitle}
          />
          {(resource.response?.warnings?.length ?? 0) > 0 && (
            <Alert tone="warning">
              {resource.response?.warnings?.join("；")}
            </Alert>
          )}
          <Pagination {...resource} />
        </>
      )}
    </>
  );
}
export type FormField = {
  name: string;
  label: string;
  type?:
    | "text"
    | "textarea"
    | "email"
    | "password"
    | "number"
    | "select"
    | "checkbox"
    | "datetime-local";
  required?: boolean;
  hint?: string;
  options?: { value: string; label: string }[];
  initial?: string | boolean | number;
  min?: number;
  max?: number;
  minLength?: number;
  maxLength?: number;
};
export function FormDialog({
  title,
  fields,
  path,
  method = "POST",
  onClose,
  onDone,
  bodyTransform,
  options = {},
  intro,
  submitLabel = "保存",
  children,
}: {
  title: string;
  fields: FormField[];
  path: string;
  method?: string;
  onClose: () => void;
  onDone: () => void;
  bodyTransform?: (data: Row) => unknown;
  options?: RequestOptions;
  intro?: ReactNode;
  submitLabel?: string;
  children?: ReactNode;
}) {
  const op = useOperation();
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const body: Row = {};
    for (const f of fields) {
      const raw = fd.get(f.name);
      body[f.name] =
        f.type === "checkbox"
          ? raw === "on"
          : f.type === "number"
            ? raw === "" || raw === null
              ? undefined
              : number(raw)
            : raw === null
              ? ""
              : f.type === "password"
                ? String(raw)
                : String(raw).trim();
    }
    const result = await op.run(() =>
      mutate(path, bodyTransform ? bodyTransform(body) : body, {
        method,
        ...options,
      }),
    );
    if (result) {
      onDone();
      onClose();
    }
  }
  return (
    <Dialog title={title} onClose={onClose} pending={op.pending}>
      <form className="formStack" onSubmit={submit}>
        {intro}
        {fields.map((f) => (
          <Field
            key={f.name}
            label={f.label}
            required={f.required}
            hint={f.hint}
          >
            {f.type === "textarea" ? (
              <textarea
                name={f.name}
                required={f.required}
                defaultValue={String(f.initial ?? "")}
                minLength={f.minLength}
                maxLength={f.maxLength ?? 4000}
              />
            ) : f.type === "select" ? (
              <select
                name={f.name}
                required={f.required}
                defaultValue={String(f.initial ?? "")}
              >
                {f.options?.map((o) => (
                  <option value={o.value} key={o.value}>
                    {o.label}
                  </option>
                ))}
              </select>
            ) : f.type === "checkbox" ? (
              <input
                name={f.name}
                type="checkbox"
                defaultChecked={Boolean(f.initial)}
                required={f.required}
              />
            ) : (
              <input
                name={f.name}
                type={f.type ?? "text"}
                autoComplete={
                  f.type === "password" ? "new-password" : undefined
                }
                required={f.required}
                defaultValue={String(f.initial ?? "")}
                min={f.min}
                max={f.max}
                minLength={f.minLength}
                maxLength={f.maxLength ?? 1000}
              />
            )}
          </Field>
        ))}
        {children}
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button type="submit" variant="primary" disabled={op.pending}>
            {op.pending ? "等待服务端确认…" : submitLabel}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
export function ActionDialog({
  title,
  path,
  body = {},
  revision,
  onClose,
  onDone,
  children,
  label = "确认执行",
  danger = false,
}: {
  title: string;
  path: string;
  body?: Row;
  revision?: number | string;
  onClose: () => void;
  onDone: () => void;
  children: ReactNode;
  label?: string;
  danger?: boolean;
}) {
  const op = useOperation();
  const [reason, setReason] = useState("");
  return (
    <Dialog title={title} onClose={onClose} pending={op.pending}>
      <form
        className="formStack"
        onSubmit={async (e) => {
          e.preventDefault();
          const result = await op.run(() => mutate(path, body, { revision }));
          if (result) {
            onDone();
            onClose();
          }
        }}
      >
        {children}
        <Field label="操作理由" required>
          <textarea
            required
            minLength={3}
            maxLength={2000}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        </Field>
        <ErrorState error={op.error} />
        <div className="formActions">
          <Button type="button" onClick={onClose} disabled={op.pending}>
            取消
          </Button>
          <Button
            type="submit"
            variant={danger ? "danger" : "primary"}
            disabled={op.pending}
          >
            {op.pending ? "等待确认…" : label}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
export function RemoteSelect({
  path,
  value,
  onChange,
  label = "选择项目",
  disabled = false,
  required = false,
}: {
  path: string;
  value: string;
  onChange: (v: string) => void;
  label?: string;
  disabled?: boolean;
  required?: boolean;
}) {
  const [q, setQ] = useState("");
  const connections = path.endsWith("/storage-connections");
  const list = usePaged(
    path,
    connections ? {} : { q: q || undefined },
    connections ? "none" : "offset",
  );
  return (
    <div className="formStack">
      <div className="toolbar" style={{ marginBottom: 0 }}>
        <input
          aria-label={label + "筛选"}
          placeholder="输入名称筛选，再选择当前页"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          disabled={disabled}
        />
      </div>
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        disabled={disabled || list.loading}
        required={required}
      >
        <option value="">{label}</option>
        {value && !list.items.some((item) => str(item, "id") === value) && (
          <option value={value}>已选择 · {value.slice(0, 8)}</option>
        )}
        {list.items.map((item) => (
          <option key={str(item, "id")} value={str(item, "id")}>
            {text(item.name ?? item.title ?? item.email ?? item.id)}
          </option>
        ))}
      </select>
      <ErrorState error={list.error} retry={list.reload} />
      {!list.error && !list.loading && !list.items.length && (
        <small className="hint">当前页暂无可选项目。</small>
      )}
      <Pagination {...list} />
    </div>
  );
}
export const roleOptions = Object.entries({
  tenant_admin: "企业管理员",
  operator: "操作员",
  space_manager: "空间负责人",
  maintainer: "维护者",
  employee: "员工",
  publisher: "发布者",
  auditor: "审计员",
}).map(([value, label]) => ({ value, label }));
export const referenceFields: FormField[] = [
  { name: "title", label: "标题", required: true, maxLength: 200 },
  {
    name: "body",
    label: "正文",
    type: "textarea",
    required: true,
    maxLength: 200000,
  },
];
