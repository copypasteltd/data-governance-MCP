import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import ts from "typescript";

// Execute the exact dependency-free pagination helpers used by SearchResults.
// No copy of the algorithm is maintained in this test.
const source = await readFile(
  new URL("../src/pages/search.tsx", import.meta.url),
  "utf8",
);
const start = source.indexOf("// SEARCH_PAGING_START");
const end = source.indexOf("// SEARCH_PAGING_END");
assert.ok(
  start >= 0 && end > start,
  "Actual search paging helpers must be present",
);
const { outputText } = ts.transpileModule(source.slice(start, end), {
  compilerOptions: {
    module: ts.ModuleKind.ESNext,
    target: ts.ScriptTarget.ES2023,
  },
});
const {
  searchCriteriaKey,
  initialSearchNavigation,
  searchContinuation,
  nextSearchNavigation,
  previousSearchNavigation,
  searchRequestBody,
  isCurrentSearchResponse,
} = await import(
  "data:text/javascript;base64," + Buffer.from(outputText).toString("base64")
);

const criteria = {
  query: "精确关键词",
  space_id: "space-a",
  tag_ids: ["tag-a"],
  owner_id: "owner-a",
  mime: "text/plain",
};
const key = searchCriteriaKey(criteria);

test("short visible page follows inspected next_offset instead of page size 20", () => {
  const next = searchContinuation(
    { items: [{ id: "visible" }], next_offset: 7 },
    { offset: 0 },
  );
  assert.deepEqual(next, { offset: 7 });
  const navigation = nextSearchNavigation(initialSearchNavigation(key), next);
  assert.equal(searchRequestBody(criteria, navigation.current).offset, 7);
  assert.notEqual(searchRequestBody(criteria, navigation.current).offset, 20);
});

test("empty visible page still has a usable server continuation", () => {
  const next = searchContinuation(
    { items: [], next_offset: 81, truncated: true },
    { offset: 37 },
  );
  assert.deepEqual(next, { offset: 81 });
  assert.ok(next, "UI must allow next despite zero visible items");
});

test("full visible page does not invent next when server ends traversal", () => {
  const items = Array.from({ length: 20 }, (_, index) => ({ id: index }));
  assert.equal(
    searchContinuation(
      { items, next_offset: null, next_cursor: null },
      { offset: 20 },
    ),
    null,
  );
  assert.equal(searchContinuation({ items }, { offset: 20 }), null);
});

test("opaque server cursor is preferred and sent with canonical zero offset", () => {
  const next = searchContinuation(
    { items: [], next_offset: 137, next_cursor: "opaque-signed-cursor" },
    { offset: 30 },
  );
  assert.deepEqual(next, { offset: 137, cursor: "opaque-signed-cursor" });
  const body = searchRequestBody(criteria, next);
  assert.equal(body.cursor, "opaque-signed-cursor");
  assert.equal(body.offset, 0);
  assert.equal(body.limit, 20);
  assert.equal(body.mode, "keyword");
});

test("cursor-only continuation works without guessing an inspected offset", () => {
  const next = searchContinuation(
    { next_cursor: "cursor-next" },
    { offset: 9, cursor: "cursor-current" },
  );
  assert.deepEqual(next, { offset: 9, cursor: "cursor-next" });
  assert.equal(searchRequestBody(criteria, next).cursor, "cursor-next");
});

test("repeated cursor and non-advancing offsets do not loop", () => {
  const current = { offset: 17, cursor: "same" };
  assert.equal(
    searchContinuation({ next_cursor: "same", next_offset: 17 }, current),
    null,
  );
  assert.equal(searchContinuation({ next_offset: 16 }, current), null);
  assert.equal(searchContinuation({ next_offset: 17 }, current), null);
  assert.equal(searchContinuation({ next_offset: -1 }, current), null);
});

test("invalid continuation metadata never becomes a guessed next page", () => {
  for (const value of [
    null,
    {},
    { next_offset: "20" },
    { next_offset: NaN },
    { next_offset: Infinity },
    { next_offset: 20.5 },
    { next_cursor: "" },
    { next_cursor: "x".repeat(4097) },
  ]) {
    assert.equal(searchContinuation(value, { offset: 0 }), null);
  }
});

test("history stack returns exactly to earlier sparse offsets", () => {
  const initial = initialSearchNavigation(key);
  const second = nextSearchNavigation(initial, { offset: 4 });
  const third = nextSearchNavigation(second, { offset: 93 });
  assert.deepEqual(third.history, [{ offset: 0 }, { offset: 4 }]);
  assert.deepEqual(previousSearchNavigation(third), second);
  assert.deepEqual(previousSearchNavigation(second), initial);
  assert.deepEqual(previousSearchNavigation(initial), initial);
  assert.deepEqual(
    initial.current,
    { offset: 0 },
    "navigation never mutates earlier state",
  );
});

test("history preserves cursor identity on back and clears forward branch", () => {
  const initial = initialSearchNavigation(key);
  const second = nextSearchNavigation(initial, {
    offset: 38,
    cursor: "cursor-38",
  });
  const third = nextSearchNavigation(second, {
    offset: 80,
    cursor: "cursor-80",
  });
  const back = previousSearchNavigation(third);
  const branch = nextSearchNavigation(back, {
    offset: 101,
    cursor: "new-current-authority",
  });
  assert.deepEqual(back.current, { offset: 38, cursor: "cursor-38" });
  assert.deepEqual(branch.history, [
    { offset: 0 },
    { offset: 38, cursor: "cursor-38" },
  ]);
  assert.equal(branch.current.cursor, "new-current-authority");
  assert.equal(nextSearchNavigation(initial, null), initial);
});

test("query, space, tags, owner and MIME each change the result context key", () => {
  const variants = [
    { ...criteria, query: "另一个词" },
    { ...criteria, space_id: "space-b" },
    { ...criteria, tag_ids: ["tag-b"] },
    { ...criteria, owner_id: "owner-b" },
    { ...criteria, mime: "application/pdf" },
  ];
  for (const changed of variants) {
    assert.notEqual(searchCriteriaKey(changed), key);
    assert.deepEqual(
      initialSearchNavigation(searchCriteriaKey(changed)).history,
      [],
    );
    assert.deepEqual(
      initialSearchNavigation(searchCriteriaKey(changed)).current,
      { offset: 0 },
    );
  }
  assert.equal(searchCriteriaKey({ ...criteria, query: " 精确关键词 " }), key);
});

test("submitted filters are sent to backend, never client-side result filtering", () => {
  const body = searchRequestBody(criteria, { offset: 43 });
  assert.deepEqual(body, {
    query: "精确关键词",
    space_id: "space-a",
    tag_ids: ["tag-a"],
    owner_id: "owner-a",
    mime: "text/plain",
    limit: 20,
    offset: 43,
    mode: "keyword",
  });
  const minimal = searchRequestBody({ query: "  search  " }, { offset: 0 });
  assert.deepEqual(minimal, {
    query: "search",
    limit: 20,
    offset: 0,
    mode: "keyword",
  });
  assert.notEqual(
    body.tag_ids,
    criteria.tag_ids,
    "request owns its copied filter array",
  );
});

test("late query/page success, errors and finally cannot update a new generation", () => {
  assert.equal(isCurrentSearchResponse(1, 2, false), false);
  assert.equal(isCurrentSearchResponse(2, 2, true), false);
  assert.equal(isCurrentSearchResponse(2, 2, false), true);
  const oldGeneration = 1;
  let generation = oldGeneration;
  let visible = null;
  generation++;
  if (isCurrentSearchResponse(oldGeneration, generation, false))
    visible = "old sensitive result";
  assert.equal(visible, null);
});

test("SearchResults wires keyed scope reset, AbortController and response guards", () => {
  assert.match(source, /key=\{queryKey\s*\+\s*":"\s*\+\s*run\}/);
  assert.match(source, /controller\.abort\(\)/);
  assert.match(source, /\+\+generation\.current/);
  assert.ok(
    (source.match(/isCurrentSearchResponse\(/g) ?? []).length >= 4,
    "success/catch/finally must all guard current generation",
  );
  assert.doesNotMatch(source, /offset:\s*page\s*\*\s*20/);
  assert.doesNotMatch(source, /items\.length\s*===?\s*20/);
  assert.match(source, /meta\.truncated\s*===\s*true/);
  assert.match(source, /next_offset/);
  assert.match(source, /next_cursor/);
});
