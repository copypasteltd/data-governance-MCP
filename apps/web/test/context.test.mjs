import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import ts from "typescript";
async function load(name) {
  const source = await readFile(
    new URL("../src/" + name, import.meta.url),
    "utf8",
  );
  const result = ts.transpileModule(source, {
    compilerOptions: {
      target: ts.ScriptTarget.ES2023,
      module: ts.ModuleKind.ESNext,
    },
  });
  return import(
    "data:text/javascript;base64," +
      Buffer.from(result.outputText).toString("base64")
  );
}
const { ApiClient, ContextChangedError } = await load("api.ts");
const { rows } = await load("data.ts");
test("collections accept actual arrays, paged items and targets spaces", () => {
  const item = { id: "space" };
  assert.deepEqual(rows([item]), [item]);
  assert.deepEqual(rows({ items: [item] }), [item]);
  assert.deepEqual(rows({ spaces: [item] }), [item]);
  assert.deepEqual(rows(null), []);
});
test("controlled blob downloads discard stale tenant responses", async () => {
  const original = globalThis.fetch;
  const client = new ApiClient();
  let finish;
  let signal;
  globalThis.fetch = async (_, options) => {
    signal = options.signal;
    return new Promise((resolve) => (finish = resolve));
  };
  try {
    const pending = client.blob("/api/v1/downloads/id/content");
    client.reset();
    assert.equal(signal.aborted, true);
    finish(new Response("private content"));
    await assert.rejects(pending, ContextChangedError);
  } finally {
    globalThis.fetch = original;
  }
});
