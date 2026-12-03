import { useCallback, useEffect, useState } from "react";
import { api, isAbort, queryString } from "./api";
import { number, record, rows, type Row } from "./data";
import type { ApiEnvelope } from "@ekg/contracts";

export function useResource<T>(
  path: string | null,
  dependencies: unknown[] = [],
) {
  const [response, setResponse] = useState<ApiEnvelope<T> | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(Boolean(path));
  const [revision, setRevision] = useState(0);
  const reload = useCallback(() => setRevision((n) => n + 1), []);
  useEffect(() => {
    setResponse(null);
    setError(null);
    setLoading(Boolean(path));
    if (!path) return;
    const controller = new AbortController();
    api
      .request<T>(path, { signal: controller.signal })
      .then((result) => {
        if (!controller.signal.aborted) setResponse(result);
      })
      .catch((error) => {
        if (!isAbort(error)) setError(error);
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
    // Each caller supplies stable primitives for its context.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, revision, ...dependencies]);
  return { data: response?.data, response, loading, error, reload };
}
export function usePaged(
  path: string,
  filters: Record<string, string | number | undefined> = {},
  mode: "offset" | "cursor" | "none" = "offset",
) {
  const filterKey = JSON.stringify(filters);
  const [page, setPage] = useState(0);
  const [cursors, setCursors] = useState<(string | undefined)[]>([undefined]);
  const [lastFilters, setLastFilters] = useState(filterKey);
  if (lastFilters !== filterKey) {
    setLastFilters(filterKey);
    setPage(0);
    setCursors([undefined]);
  }
  const limit = 20;
  const cursor = cursors[page];
  const parameters = queryString({
    ...filters,
    ...(mode === "none"
      ? {}
      : {
          limit,
          offset: mode === "offset" && !cursor ? page * limit : undefined,
          cursor,
        }),
  });
  const resource = useResource<unknown>(
    path + (parameters ? (path.includes("?") ? "&" : "?") + parameters : ""),
  );
  const items = rows(resource.data);
  const inner = record(resource.data);
  const pageInfo = record(resource.response?.page ?? inner.page);
  const nextCursor =
    typeof pageInfo.next_cursor === "string"
      ? pageInfo.next_cursor
      : typeof inner.next_cursor === "string"
        ? inner.next_cursor
        : undefined;
  const total =
    pageInfo.total !== undefined
      ? number(pageInfo.total)
      : inner.total !== undefined
        ? number(inner.total)
        : undefined;
  const explicitEnd =
    Object.hasOwn(pageInfo, "next_cursor") ||
    Object.hasOwn(inner, "next_cursor") ||
    Object.hasOwn(inner, "next_offset");
  const hasNext =
    mode !== "none" &&
    (Boolean(nextCursor) ||
      typeof inner.next_offset === "number" ||
      (!explicitEnd &&
        (total !== undefined
          ? (page + 1) * limit < total
          : items.length === limit)));
  const next = () => {
    if (!hasNext) return;
    setCursors((old) => {
      const copy = [...old];
      copy[page + 1] = nextCursor;
      return copy;
    });
    setPage((p) => p + 1);
  };
  const previous = () => setPage((p) => Math.max(0, p - 1));
  return { ...resource, items, page, limit, total, hasNext, next, previous };
}
export function useOperation() {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Row | null>(null);
  const run = async <T>(
    fn: () => Promise<ApiEnvelope<T>>,
    onSuccess?: (data: T) => void,
  ) => {
    setPending(true);
    setError(null);
    setResult(null);
    try {
      const response = await fn();
      setResult({
        request_id: response.request_id,
        data: response.data,
        warnings: response.warnings,
      });
      onSuccess?.(response.data);
      return response;
    } catch (error) {
      if (!isAbort(error)) setError(error);
      return null;
    } finally {
      setPending(false);
    }
  };
  return {
    pending,
    error,
    result,
    run,
    clear: () => {
      setError(null);
      setResult(null);
    },
  };
}
