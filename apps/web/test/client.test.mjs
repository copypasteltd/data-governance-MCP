import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createHash, randomBytes } from "node:crypto";
import ts from "typescript";

async function loadTypeScript(name) {
  const source = await readFile(
    new URL("../src/" + name, import.meta.url),
    "utf8",
  );
  const { outputText } = ts.transpileModule(source, {
    compilerOptions: {
      target: ts.ScriptTarget.ES2023,
      module: ts.ModuleKind.ESNext,
    },
  });
  return import(
    "data:text/javascript;base64," + Buffer.from(outputText).toString("base64")
  );
}
const { ApiClient, ApiError, ContextChangedError, idempotencyKey } =
  await loadTypeScript("api.ts");
const { Sha256, hashBlob } = await loadTypeScript("hash.ts");
const { rows } = await loadTypeScript("data.ts");
const originalFetch = globalThis.fetch;
const envelope = (data = {}) =>
  new Response(JSON.stringify({ request_id: "request-1", data }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });

test("API uses same-origin cookies, no-store and CSRF for writes", async () => {
  const client = new ApiClient();
  client.setCsrf("test-csrf");
  let captured;
  globalThis.fetch = async (path, options) => {
    captured = { path, options };
    return envelope({ saved: true });
  };
  try {
    const response = await client.request("/api/v1/spaces", {
      method: "POST",
      body: { name: "项目" },
      idempotencyKey: "1234567890abcdef",
      revision: 2,
    });
    assert.deepEqual(response.data, { saved: true });
    assert.equal(captured.options.credentials, "same-origin");
    assert.equal(captured.options.cache, "no-store");
    assert.equal(captured.options.headers.get("X-CSRF-Token"), "test-csrf");
    assert.equal(captured.options.headers.get("If-Match"), "2");
    assert.equal(
      captured.options.headers.get("Idempotency-Key"),
      "1234567890abcdef",
    );
    assert.deepEqual(JSON.parse(captured.options.body), { name: "项目" });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API blocks authenticated writes without CSRF before sending", async () => {
  const client = new ApiClient();
  let called = false;
  globalThis.fetch = async () => {
    called = true;
    return envelope();
  };
  try {
    await assert.rejects(
      client.request("/api/v1/tasks", { method: "POST", body: {} }),
      (e) => e instanceof ApiError && e.code === "CSRF_REQUIRED",
    );
    assert.equal(called, false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("public form requests do not require authenticated CSRF", async () => {
  const client = new ApiClient();
  let csrf;
  globalThis.fetch = async (_, options) => {
    csrf = options.headers.get("X-CSRF-Token");
    return envelope({ id: "saved" });
  };
  try {
    await client.request("/public-api/v1/demo-requests", {
      method: "POST",
      public: true,
      body: { consent: true },
    });
    assert.equal(csrf, null);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API preserves structured denial and request reference", async () => {
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        request_id: "denial-1",
        error: {
          code: "POLICY_DENIED",
          message: "当前动作不可用",
          retryable: false,
        },
      }),
      { status: 403 },
    );
  try {
    await assert.rejects(
      new ApiClient().request("/api/v1/files"),
      (e) =>
        e instanceof ApiError &&
        e.status === 403 &&
        e.code === "POLICY_DENIED" &&
        e.requestId === "denial-1",
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("context reset aborts in-flight requests and discards stale responses", async () => {
  const client = new ApiClient();
  let resolveResponse;
  let signal;
  globalThis.fetch = async (_, options) => {
    signal = options.signal;
    return new Promise((resolve) => {
      resolveResponse = resolve;
    });
  };
  try {
    const request = client.request("/api/v1/files");
    client.reset();
    assert.equal(signal.aborted, true);
    resolveResponse(envelope({ old_tenant_secret: "must-not-render" }));
    await assert.rejects(request, ContextChangedError);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("binary upload parts are not JSON encoded", async () => {
  const client = new ApiClient();
  client.setCsrf("test");
  const payload = new Blob(["part-content"]);
  let received;
  globalThis.fetch = async (_, options) => {
    received = options.body;
    return envelope();
  };
  try {
    await client.request("/api/v1/uploads/id/parts/1", {
      method: "PUT",
      body: payload,
      headers: { "Content-Type": "application/octet-stream" },
    });
    assert.equal(received, payload);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("API rejects external URLs and invalid success envelopes", async () => {
  const client = new ApiClient();
  await assert.rejects(client.request("https://other.test/api"));
  await assert.rejects(client.request("//other.test/api"));
  globalThis.fetch = async () =>
    new Response("<html>not API</html>", { status: 200 });
  try {
    await assert.rejects(
      client.request("/api/v1/files"),
      (e) => e instanceof ApiError && e.code === "INVALID_RESPONSE",
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("idempotency keys meet 16-80 ASCII allowlist and are unique", () => {
  const values = new Set(Array.from({ length: 100 }, () => idempotencyKey()));
  assert.equal(values.size, 100);
  for (const key of values) assert.match(key, /^[A-Za-z0-9_-]{16,80}$/);
});

test("incremental SHA-256 agrees with Node for padding boundaries and multichunk data", () => {
  for (const length of [0, 1, 55, 56, 63, 64, 65, 127, 128, 1024, 4194313]) {
    const input = randomBytes(length),
      hash = new Sha256();
    for (let i = 0; i < input.length; i += 777)
      hash.update(input.subarray(i, i + 777));
    assert.equal(
      hash.digest(),
      createHash("sha256").update(input).digest("hex"),
      "length " + length,
    );
    assert.throws(() => hash.digest());
  }
});

test("hashBlob hashes bounded slices and reports full progress", async () => {
  const blob = new Blob([randomBytes(4194400)]);
  const seen = [];
  const result = await hashBlob(blob, (progress) => seen.push(progress));
  assert.equal(
    result,
    createHash("sha256")
      .update(Buffer.from(await blob.arrayBuffer()))
      .digest("hex"),
  );
  assert.equal(seen.at(-1), 1);
  assert.equal(seen.length, 2);
});
