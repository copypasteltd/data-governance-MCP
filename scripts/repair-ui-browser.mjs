/** Native, isolated repair UI acceptance. Never connects to a user browser. */
import fs from "node:fs/promises";
import path from "node:path";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { chromium, expect } from "@playwright/test";
import pg from "../apps/server/node_modules/pg/lib/index.js";

const base = "http://127.0.0.1:3000";
const fixture = JSON.parse(await fs.readFile(".runtime/repair-ui-fixture.json", "utf8"));
const env = JSON.parse(await fs.readFile(".runtime/repair-ui-env.json", "utf8"));
assert.equal(new URL(env.PUBLIC_BASE_URL).origin, base);
const pool = new pg.Pool({ connectionString: env.ADMIN_DATABASE_URL });
const run = randomUUID();
const dir = path.resolve("artifacts/repair-20261202/repair-ui/browser-" + run);
await fs.mkdir(dir, { recursive: true });
const report = { base, run, runtime: process.version, scenarios: [], page_errors: [], external_requests_blocked: 0, contexts_closed: 0, browser_closed: false, grants_seeded: 0,
  limitations: ["Seeded grant metadata is not a real OAuth authorization; root separately validates the real OAuth flow.", "No shared review release or policy/password/role mutation is performed; WD03 business retries are covered by deterministic helper tests.", "Only this test's exact Web session is timestamp-aged; no other session is modified."] };
const secrets = [fixture.tenant.password, fixture.employee.password, fixture.platform.password, env.ADMIN_DATABASE_URL, env.DATABASE_URL];
const redact = value => secrets.reduce((text, secret) => secret ? text.split(secret).join("[redacted]") : text, String(value ?? ""));
const contexts = [];
const seedIds = Array.from({ length: 21 }, (_, i) => "repair-ui-" + run + "-" + i);
let browser;
let page;
let csrf;
let sessionId;
let memberPosts = 0;
const pathname = response => new URL(response.url()).pathname;
const isPost = (response, url) => response.request().method() === "POST" && pathname(response) === url;
async function json(response, label) {
  assert.ok(response.ok(), label + " returned HTTP " + response.status());
  const result = await response.json(); assert.ok(result && "data" in result, label + " invalid envelope"); return result.data;
}
async function shot(name) { const file = path.join(dir, name + ".png"); await page.screenshot({ path: file, fullPage: true }); return path.relative(process.cwd(), file).split(path.sep).join("/"); }
async function scenario(name, work) {
  const result = { name, state: "running" }; report.scenarios.push(result);
  try { Object.assign(result, await work(), { state: "passed" }); console.log("PASS", name); }
  catch (error) { result.state = "failed"; result.error = redact(error.message); console.log("FAIL", name, result.error); try { result.screenshot = await shot("failure-" + report.scenarios.length); } catch {} }
}
try {
  // Metadata-only fixture rows, with no token artifact or external redirect.
  for (const [index, id] of seedIds.entries()) await pool.query("INSERT INTO grant_bindings(id,subject_id,client_id,tenant_id,resource,scopes,credential_version,created_at) SELECT $1,id,$3,$4,$5,$6,credential_version,clock_timestamp()-($7*interval '1 second') FROM accounts WHERE id=$2", [id, fixture.tenant.id, "repair-ui-metadata-" + run, fixture.tenant_id, base + "/mcp", ["knowledge:read"], index]);
  report.grants_seeded = seedIds.length;
  browser = await chromium.launch({ headless: true, executablePath: "C:/Users/carzy/AppData/Local/ms-playwright/chromium-1187/chrome-win/chrome.exe" });
  const context = await browser.newContext({ baseURL: base, viewport: { width: 1440, height: 1000 }, locale: "zh-CN", timezoneId: "Asia/Taipei", serviceWorkers: "block" });
  contexts.push(context);
  await context.route("**/*", async route => {
    const url = route.request().url();
    if (/^https?:/.test(url) && new URL(url).origin !== base) { report.external_requests_blocked++; await route.abort("blockedbyclient"); }
    else await route.continue();
  });
  page = await context.newPage(); page.setDefaultTimeout(15000); page.setDefaultNavigationTimeout(25000);
  page.on("pageerror", error => report.page_errors.push(redact(error.message)));
  page.on("request", request => { if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/member-invitations") memberPosts++; });
  await scenario("native tenant login in a fresh context", async () => {
    await page.goto("/login", { waitUntil: "domcontentloaded" });
    await page.getByLabel("邮箱", { exact: false }).fill(fixture.tenant.email);
    await page.locator('input[name="password"]').fill(fixture.tenant.password);
    const loginResponse = page.waitForResponse(response => isPost(response, "/auth/login"));
    await page.getByRole("button", { name: "登录并继续", exact: true }).click();
    await json(await loginResponse, "login");
    await expect(page.locator("#workspace-main")).toBeVisible();
    const me = await json(await page.request.get("/api/v1/me"), "me");
    assert.equal(me.actor.id, fixture.tenant.id); assert.equal(me.actor.tenant_id, fixture.tenant_id);
    csrf = me.csrf_token; sessionId = me.actor.session_id;
    return { actor_id: me.actor.id, tenant_id: me.actor.tenant_id, session_present: Boolean(sessionId) };
  });
  assert.ok(sessionId, "Login failed: subsequent authenticated scenarios cannot safely run");
  await scenario("PE01 separate Web and OAuth panels use real paginated metadata", async () => {
    await page.goto("/app/profile", { waitUntil: "domcontentloaded" });
    const web = page.locator("section").filter({ has: page.getByRole("heading", { name: "本人 Web 登录会话（独立于 OAuth 授权）", exact: true }) });
    const grants = page.locator("section").filter({ has: page.getByRole("heading", { name: "本人 OAuth / MCP 委托授权", exact: true }) });
    await expect(web).toBeVisible(); await expect(grants).toBeVisible();
    await expect(grants.locator("tbody tr")).toHaveCount(20);
    await expect(grants).toContainText("repair-ui-metadata-" + run);
    await expect(grants).toContainText(fixture.tenant_id); await expect(grants).toContainText(base + "/mcp"); await expect(grants).toContainText("knowledge:read");
    const next = page.waitForResponse(response => pathname(response) === "/api/v1/me/grants" && new URL(response.url()).searchParams.has("cursor"));
    await grants.getByRole("button", { name: "下一页", exact: true }).click();
    const data = await json(await next, "grants cursor page");
    assert.ok(data.items.some(item => seedIds.includes(item.id))); assert.ok(!data.items.some(item => "token" in item || "access_token" in item));
    return { page_two_items: data.items.length, screenshot: await shot("profile-separated-grants") };
  });
  await scenario("PE01 exact seeded grant revocation confirms 204 and status", async () => {
    await page.goto("/app/profile", { waitUntil: "domcontentloaded" });
    const grants = page.locator("section").filter({ has: page.getByRole("heading", { name: "本人 OAuth / MCP 委托授权", exact: true }) });
    await expect(grants.locator("tbody tr")).toHaveCount(20);
    const row = grants.locator("tbody tr").filter({ hasText: "repair-ui-metadata-" + run }).first();
    await row.getByRole("button", { name: "撤销该 OAuth 授权", exact: true }).click();
    const dialog = page.getByRole("dialog"); await expect(dialog.getByRole("heading", { name: "撤销本人 OAuth 委托", exact: true })).toBeVisible();
    const responsePromise = page.waitForResponse(response => response.request().method() === "POST" && pathname(response).startsWith("/api/v1/me/grants/") && pathname(response).endsWith("/revoke"));
    await dialog.getByRole("button", { name: "确认撤销此记录", exact: true }).click();
    const response = await responsePromise; assert.equal(response.status(), 204);
    const originalId = decodeURIComponent(pathname(response).split("/")[5]); assert.ok(seedIds.includes(originalId));
    await expect(dialog).toContainText("服务端已确认此记录撤销");
    const metadata = await json(await page.request.get("/api/v1/me/grants/" + encodeURIComponent(originalId)), "grant status");
    assert.equal(metadata.state, "revoked");
    await dialog.getByRole("button", { name: "关闭", exact: true }).click();
    return { status: response.status(), exact_original_id: originalId, state: metadata.state };
  });
  await scenario("WD01 current reviewer context is rendered without guessed metadata", async () => {
    const queue = await json(await page.request.get("/api/v1/review-queue?limit=20&offset=0&state=queued_review"), "queue");
    const candidate = queue.items?.[0];
    if (!candidate) return { coverage: "no remaining shared candidate; no synthetic release fabricated" };
    await page.goto("/app/reviews", { waitUntil: "domcontentloaded" });
    const preview = page.waitForResponse(response => pathname(response).endsWith("/draft-preview"));
    await page.getByRole("button", { name: "核对与决定", exact: true }).first().click();
    const data = await json(await preview, "review preview");
    assert.ok(data.review_context?.content_hash && data.review_context?.target?.id && data.review_context?.audience_summary);
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText(data.review_context.content_hash);
    await expect(dialog).toContainText(data.review_context.target.name);
    await expect(dialog).toContainText("受众摘要（审核职责 metadata）");
    const release = dialog.getByRole("button", { name: "确认逐项审核决定", exact: true }); await expect(release).toBeDisabled();
    const screenshot = await shot("review-server-context");
    await dialog.getByRole("button", { name: "关闭（保留原键对账）", exact: true }).click();
    return { context_present: true, unchecked_release_disabled: true, owner_confirmation_required: data.review_context.effects.owner_confirmation_required, screenshot };
  });
  await scenario("WD02 current task rows expose only backend allowed recovery actions", async () => {
    const value = await json(await page.request.get("/api/v1/tasks?limit=20&offset=0"), "tasks"); const items = Array.isArray(value) ? value : value.items;
    for (const task of items) { assert.equal(typeof task.task_kind, "string"); assert.ok(Array.isArray(task.allowed_actions)); assert.ok(!("payload" in task)); }
    await page.goto("/app/tasks", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { level: 1, name: "处理任务", exact: true })).toBeVisible();
    if (items.length) { await page.getByRole("button", { name: "详情 / 恢复", exact: true }).first().click(); const dialog = page.getByRole("dialog"); await expect(dialog).toContainText("服务端允许动作"); await dialog.getByRole("button", { name: "关闭对话框", exact: true }).click(); }
    return { actual_task_count: items.length, screenshot: await shot("tasks-capabilities") };
  });
  await scenario("audit list and export preserve identical exact filters and controlled retrieval", async () => {
    await page.goto("/app/audit", { waitUntil: "domcontentloaded" });
    const resource = "repair-ui-empty-" + run;
    await page.getByLabel("资源 ID（精确匹配）", { exact: true }).fill(resource);
    await page.getByLabel("稳定主体 UUID", { exact: true }).fill(fixture.tenant.id);
    const listPromise = page.waitForResponse(response => pathname(response) === "/api/v1/audit-events" && new URL(response.url()).searchParams.get("resource_id") === resource);
    await page.getByRole("button", { name: "按条件查询", exact: true }).click(); const listed = await listPromise; await json(listed, "audit filtered list");
    const expected = { actor_id: fixture.tenant.id, resource_id: resource };
    const exportResponse = page.waitForResponse(response => isPost(response, "/api/v1/audit-exports"));
    await page.getByRole("button", { name: "按当前筛选创建受控审计导出", exact: true }).click();
    const exported = await exportResponse; assert.deepEqual(exported.request().postDataJSON().filters, expected);
    const metadata = await json(exported, "audit export"); assert.deepEqual(metadata.filters, expected);
    let state = metadata.state;
    if (state !== "ready") { const status = await json(await page.request.get(metadata.status_url), "audit original metadata"); state = status.state; }
    const link = page.getByRole("link", { name: "通过受控入口取件（重新鉴权与留痕）", exact: true });
    if (metadata.state === "ready") { await expect(link).toBeVisible(); assert.ok((await link.getAttribute("href")).startsWith("/api/v1/audit-exports/")); }
    return { filter_names: Object.keys(expected), state, screenshot: await shot("audit-identical-scope") };
  });
  await scenario("old current session triggers 428 dialog without replay after password verification", async () => {
    await page.goto("/app/account-access", { waitUntil: "domcontentloaded" });
    const email = "repair-not-created-" + run + "@test.invalid";
    const before = await pool.query("SELECT count(*)::int n FROM account_lifecycle_tokens WHERE created_by=$1 AND recipient_email=$2", [fixture.tenant.id, email]);
    const aged = await pool.query("UPDATE sessions SET reauthenticated_at=clock_timestamp()-interval '10 minutes' WHERE id=$1 AND account_id=$2 AND platform=false RETURNING id", [sessionId, fixture.tenant.id]); assert.equal(aged.rowCount, 1);
    await page.getByLabel("账号邮箱", { exact: false }).fill(email);
    const countBefore = memberPosts;
    const rejected = page.waitForResponse(response => isPost(response, "/api/v1/member-invitations"));
    await page.getByRole("button", { name: "邀请成员加入企业（明确提交）", exact: true }).click();
    const rejection = await rejected; assert.equal(rejection.status(), 428); assert.equal((await rejection.json()).error.code, "REAUTH_REQUIRED");
    const dialog = page.getByRole("dialog"); await expect(dialog.getByRole("heading", { name: "验证当前登录身份", exact: true })).toBeVisible();
    await dialog.getByLabel("当前密码", { exact: false }).fill(fixture.tenant.password);
    const verified = page.waitForResponse(response => isPost(response, "/auth/reauth"));
    await dialog.getByRole("button", { name: "验证身份（不执行原操作）", exact: true }).click();
    const freshness = await json(await verified, "reauth"); assert.ok(freshness.reauthenticated_at && freshness.recent_until);
    await expect(page.getByText("近期身份已验证。原操作没有执行或自动重放；请重新核对当前内容并再次明确确认。", { exact: true })).toBeVisible();
    assert.equal(memberPosts, countBefore + 1, "reauth automatically replayed original mutation");
    const after = await pool.query("SELECT count(*)::int n FROM account_lifecycle_tokens WHERE created_by=$1 AND recipient_email=$2", [fixture.tenant.id, email]); assert.equal(after.rows[0].n, before.rows[0].n);
    await expect(page.locator('input[name="current_password"]')).toHaveCount(0);
    return { challenge_status: rejection.status(), original_mutation_attempts: memberPosts - countBefore, replay_count: 0, created_invitations: 0, screenshot: await shot("reauth-no-replay") };
  });
  await scenario("public reset request returns uniform acceptance and token forms remain body-only", async () => {
    await page.goto("/account/reset-request", { waitUntil: "domcontentloaded" });
    await page.getByLabel("账号邮箱", { exact: false }).fill("repair-absent-" + run + "@test.invalid");
    const resultPromise = page.waitForResponse(response => isPost(response, "/auth/password-reset/request"));
    await page.getByRole("button", { name: "请求账号恢复指引（明确提交）", exact: true }).click();
    const result = await resultPromise; assert.equal(result.status(), 202); assert.equal((await result.json()).data.accepted, true);
    await expect(page.getByText(/请求受理不表示邮件投递完成/)).toBeVisible();
    await page.goto("/account/invitation", { waitUntil: "domcontentloaded" });
    await expect(page.getByLabel("由管理员安全交付的一次性令牌", { exact: false })).toBeVisible();
    assert.equal(new URL(page.url()).search, "");
    await page.goto("/account/reset", { waitUntil: "domcontentloaded" });
    await expect(page.getByLabel("新的登录密码", { exact: false })).toBeVisible();
    const storedKeys = await page.evaluate(() => ({ local: Object.keys(localStorage), session: Object.keys(sessionStorage) }));
    assert.deepEqual(storedKeys, { local: [], session: [] });
    return { request_status: result.status(), browser_storage_keys: storedKeys, screenshot: await shot("account-reset-consume") };
  });
} catch (error) { report.setup_error = redact(error.message); console.log("SETUP FAILED", report.setup_error); }
finally {
  for (const context of contexts) { try { await context.close(); report.contexts_closed++; } catch (error) { report.close_error = redact(error.message); } }
  if (browser) { try { await browser.close(); report.browser_closed = true; } catch (error) { report.close_error = redact(error.message); } }
  try { const cleaned = await pool.query("DELETE FROM grant_bindings WHERE id=ANY($1::text[]) AND subject_id=$2", [seedIds, fixture.tenant.id]); report.grants_cleaned = cleaned.rowCount; } catch (error) { report.cleanup_error = redact(error.message); }
  await pool.end();
  report.passed = report.scenarios.filter(item => item.state === "passed").length;
  report.failed = report.scenarios.filter(item => item.state === "failed").length;
  await fs.writeFile(path.join(dir, "report.json"), JSON.stringify(report, null, 2));
  console.log(JSON.stringify({ report: path.relative(process.cwd(), path.join(dir, "report.json")), passed: report.passed, failed: report.failed, page_errors: report.page_errors, contexts_closed: report.contexts_closed, browser_closed: report.browser_closed, setup_error: report.setup_error }));
  if (report.failed || report.setup_error || report.page_errors.length || !report.browser_closed) process.exitCode = 1;
}
