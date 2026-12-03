/** Real native browser acceptance. Prepared only; launch requires --run after root Ready.
 * Uses only a fresh headless context and root-owned synthetic fixture. Never attaches to the DSH/browser profile.
 * Secrets stay in this process. No fabricated API responses; unknown-response test commits via route.fetch then aborts delivery.
 */
import fs from "node:fs/promises";
import path from "node:path";
import assert from "node:assert/strict";
import { createHmac, randomUUID } from "node:crypto";
import { chromium, expect } from "@playwright/test";
import pg from "../apps/server/node_modules/pg/lib/index.js";
import { spawn } from "node:child_process";

const args = process.argv.slice(2);
const option = (name, fallback) => { const index = args.indexOf(name); return index < 0 ? fallback : args[index + 1]; };
const envPath = option("--env", ".runtime/fullgap-ui-env.json"), fixturePath = option("--fixture", ".runtime/fullgap-ui-fixture.json");
const only = option("--only", "").split(",").filter(Boolean);
assert.ok(only.every(value => ["routes", "tag", "space", "pause", "reauth", "ocr", "layout", "mfa"].includes(value)), "Unknown --only scenario; refusing implicit test omission");
const scenarioIds = { "new routes": "routes", "tag exact": "tag", "space policy": "space", "unknown pause": "pause", "expired recent": "reauth", "OCR independent": "ocr", "responsive native": "layout", "MFA enrollment": "mfa" };
if (!args.includes("--run")) { console.log(JSON.stringify({ state: "prepared_not_launched", launch_requires: "--run after root Ready", env_path: envPath, fixture_path: fixturePath })); process.exit(0); }
const env = JSON.parse(await fs.readFile(envPath, "utf8")), fixture = JSON.parse(await fs.readFile(fixturePath, "utf8"));
const base = "http://127.0.0.1:3000";
assert.equal(new URL(env.PUBLIC_BASE_URL || env.PUBLIC_URL || base).origin, base, "Only root isolated localhost:3000 is authorized");
const actor = fixture.tenant ?? fixture.admin;
assert.ok(actor?.id && actor.email && actor.password && fixture.tenant_id, "Synthetic admin fixture incomplete");
const ids = fixture.targets ?? fixture;
const spaceId = ids.space_id, groupId = ids.group_id, tagId = ids.tag_id;
const emergency = ids.emergency_target ?? fixture.emergency_target ?? (ids.emergency_space_id ? { type: "space", id: ids.emergency_space_id } : null);
const run = randomUUID(), output = path.resolve("artifacts/full-gap-20261202/complete-admin-ui/browser-" + run);
await fs.mkdir(output, { recursive: true });
const report = { run, base, runtime: process.version, started_at: new Date().toISOString(), scenarios: [], api_errors: [], page_errors: [], console_errors: [], request_failures: [], external_requests_blocked: 0, screenshots: [], contexts_closed: 0, browser_closed: false, database_mutations: [], limitations: ["Only root-owned synthetic fixtures are mutated.", "No real cloud, SMTP, external SSO or external model acceptance is inferred.", "MFA secret/recovery stages are never screenshotted or traced.", "The only direct PG write permitted here is aging the exact authenticated synthetic session recent-auth stamp.", "Missing OCR/MFA fixtures are explicitly reported, not fabricated."] };
const secrets = new Set();
function registerSecrets(value, key = "") { if (value && typeof value === "object") for (const [name, child] of Object.entries(value)) registerSecrets(child, name); else if (typeof value === "string" && /password|secret|token|database_url|storage_key|recovery|seed/i.test(key)) secrets.add(value); }
registerSecrets(env); registerSecrets(fixture);
const redact = value => { let text = String(value ?? ""); for (const secret of secrets) if (secret) text = text.split(secret).join("[redacted]"); return text.replace(/((?:password|csrf_token|access_token|refresh_token|otp|secret|recovery_code)["'\s:=]+)[^,\s"'}]+/gi, "$1[redacted]"); };
report.mfa_milestones = [];
const contexts = []; let browser, page, pool, csrf, sessionId, secretStage = false;
let activeScenario = "setup";
const pathname = response => new URL(response.url()).pathname;
const post = (response, name) => response.request().method() === "POST" && pathname(response) === name;
const fixtureId = value => typeof value === "string" && /^[0-9a-f-]{36}$/i.test(value);
async function envelope(response, label) { assert.ok(response.ok(), label + " HTTP " + response.status()); const body = await response.json(); assert.ok(body && Object.hasOwn(body, "data"), label + " invalid envelope"); return body.data; }
async function screenshot(name) {
  assert.equal(secretStage, false, "Secret stage blocks screenshot");
  const sensitive = await page.locator('input[name="otp"], input[name="recovery_code"], input[type="password"]').evaluateAll(elements => elements.some(element => Boolean(element.value)));
  assert.equal(sensitive, false, "Nonempty authentication inputs block screenshot");
  const file = path.join(output, name + ".png"); await page.screenshot({ path: file, fullPage: true });
  const relative = path.relative(process.cwd(), file).split(path.sep).join("/"); report.screenshots.push(relative); return relative;
}
async function scenario(name, work) {
  activeScenario = name; const item = { name, state: "running" }; report.scenarios.push(item);
  const selectedId = Object.entries(scenarioIds).find(([prefix]) => name.startsWith(prefix))?.[1];
  if (only.length && selectedId && !only.includes(selectedId)) { item.state = "not_run"; item.reason = "Explicit targeted rerun selection"; return; }
  try { const result = await work(); Object.assign(item, result); item.state = result?.missing ? "missing" : "passed"; console.log(item.state.toUpperCase(), name); }
  catch (error) { item.state = "failed"; item.error = redact(error.message).slice(0, 2000); console.log("FAIL", name, item.error); if (!secretStage) try { item.screenshot = await screenshot("failure-" + report.scenarios.length); } catch {} }
}
async function freshContext(label) {
  const context = await browser.newContext({ baseURL: base, viewport: { width: 1440, height: 1000 }, locale: "zh-CN", timezoneId: "Asia/Taipei", serviceWorkers: "block", acceptDownloads: false }); contexts.push(context);
  await context.route("**/*", async route => { const value = route.request().url(); if (/^https?:/.test(value) && new URL(value).origin !== base) { report.external_requests_blocked++; await route.abort("blockedbyclient"); } else await route.continue(); });
  const next = await context.newPage(); next.setDefaultTimeout(12000); next.setDefaultNavigationTimeout(20000);
  next.on("pageerror", error => report.page_errors.push({ scenario: activeScenario, context: label, message: redact(error.message).slice(0, 2000) }));
  next.on("console", message => { if (!secretStage && message.type() === "error") report.console_errors.push({ scenario: activeScenario, context: label, message: redact(message.text()).slice(0, 1500) }); });
  next.on("requestfailed", request => report.request_failures.push({ scenario: activeScenario, context: label, method: request.method(), path: new URL(request.url()).pathname, failure: request.failure()?.errorText }));
  next.on("response", response => { if (response.status() >= 400 && new URL(response.url()).origin === base) report.api_errors.push({ scenario: activeScenario, context: label, method: response.request().method(), path: pathname(response), status: response.status() }); });
  return { context, page: next };
}
async function session() { const data = await envelope(await page.request.get("/api/v1/me"), "current session"); assert.equal(data.actor.id, actor.id); assert.equal(data.actor.tenant_id, fixture.tenant_id); sessionId = data.actor.session_id; csrf = data.csrf_token; if (csrf) secrets.add(csrf); return data; }
function totp(secret, step = Math.floor(Date.now() / 30000)) { const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = ""; for (const c of secret.toUpperCase().replace(/=+$/, "")) { const i = alphabet.indexOf(c); assert.ok(i >= 0); bits += i.toString(2).padStart(5, "0"); } const key = Buffer.from((bits.match(/.{8}/g) ?? []).map(v => parseInt(v, 2))); const data = Buffer.alloc(8); data.writeBigUInt64BE(BigInt(step)); const h = createHmac("sha1", key).update(data).digest(), offset = h[h.length - 1] & 15; const value = String((h.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, "0"); secrets.add(value); return value; }
async function exactSyntheticAuthenticatorProof() {
  // Explicit root test authorization: READ this exact synthetic account cipher and key only.
  // The child decrypts with the real product function; only a short-lived OTP crosses its pipe.
  const childCode = [
    'import fs from "node:fs/promises";import path from "node:path";import {pathToFileURL} from "node:url";import{createRequire}from"node:module";',
    'const env=JSON.parse(await fs.readFile(process.argv[1],"utf8")),fixture=JSON.parse(await fs.readFile(process.argv[2],"utf8")),actor=fixture.tenant??fixture.admin;',
    'const req=createRequire(path.resolve("apps/server/package.json"));const pg=await import(pathToFileURL(req.resolve("pg")).href);const{generate}=await import(pathToFileURL(req.resolve("otplib")).href);const{decryptIdentitySecret}=await import(pathToFileURL(path.resolve("apps/server/src/mfa.ts")).href);',
    'const pool=new pg.default.Pool({connectionString:env.ADMIN_DATABASE_URL,max:1});try{const result=await pool.query("SELECT m.secret_cipher,m.revision FROM account_mfa m JOIN accounts a ON a.id=m.account_id JOIN memberships member ON member.account_id=a.id AND member.tenant_id=$2 WHERE m.account_id=$1 AND m.confirmed_at IS NOT NULL AND a.mfa_enabled AND NOT a.disabled AND member.state=$3",[actor.id,fixture.tenant_id,"active"]);if(result.rowCount!==1)throw Error("Exact synthetic MFA record unavailable");const raw=(await fs.readFile(env.STORAGE_MASTER_KEY_FILE,"utf8")).trim();if(!/^[a-fA-F0-9]{64}$/.test(raw))throw Error("Invalid test key format");const secret=decryptIdentitySecret(Buffer.from(raw,"hex"),actor.id,result.rows[0].revision,result.rows[0].secret_cipher);const otp=await generate({secret,epoch:Math.floor(Date.now()/1000),digits:6,period:30,algorithm:"sha1"});process.stdout.write(otp);}finally{await pool.end();}'
  ].join("");
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "--eval", childCode, envPath, fixturePath], { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"] });
    let value = "", failed = false; child.stdout.on("data", chunk => { value += chunk.toString(); if (value.length > 20) { failed = true; child.kill(); } }); child.stderr.resume();
    child.on("error", () => reject(new Error("Synthetic authenticator child could not start")));
    child.on("close", code => { if (!failed && code === 0 && /^[0-9]{6}$/.test(value)) { secrets.add(value); resolve(value); } else reject(new Error("Synthetic authenticator exact-account read failed; no secret output retained")); });
  });
}
async function login(expectMfa = false, proof, alreadyAtLogin = false) {
  if (!alreadyAtLogin) await page.goto("/login", { waitUntil: "domcontentloaded" });
  else assert.equal(new URL(page.url()).pathname, "/login", "Expected the real completed login navigation");
  await page.locator('input[name="email"]').fill(actor.email); await page.locator('input[name="password"]').fill(actor.password);
  const response = page.waitForResponse(value => post(value, "/auth/login")); await page.getByRole("button", { name: "登录并继续", exact: true }).click();
  const data = await envelope(await response, "login"); if (secretStage) report.mfa_milestones.push(data.mfa_required === true ? "password_step_yields_challenge_only" : "password_step_full_session");
  if (expectMfa) { assert.equal(data.mfa_required, true); await expect(page.getByRole("heading", { name: "完成多因素身份验证", exact: true })).toBeVisible(); assert.equal((await page.request.get("/api/v1/me")).status(), 401, "Password alone created a full session"); assert.ok(proof); await page.getByLabel("一次性恢复码", { exact: true }).fill(proof); const complete = page.waitForResponse(value => post(value, "/auth/mfa/complete")); await page.getByRole("button", { name: "完成验证并继续", exact: true }).click(); await envelope(await complete, "MFA login complete"); report.mfa_milestones.push("real_mfa_complete_accepted"); }
  else assert.notEqual(data.mfa_required, true, "Initial fixture unexpectedly requires MFA");
  await expect(page.locator("#workspace-main")).toBeVisible(); await session(); return data;
}
async function ensureRecent() { await page.goto("/app/emergency", { waitUntil: "domcontentloaded" }); await expect(page.getByRole("heading", { name: "紧急暂停控制台", exact: true })).toBeVisible(); await page.waitForLoadState("networkidle"); const start = page.getByRole("button", { name: "完成当前会话再认证", exact: true }); if (await start.isVisible()) { await start.click(); const dialog = page.getByRole("dialog").filter({ has: page.getByRole("heading", { name: "验证当前登录身份", exact: true }) }); await dialog.getByLabel("当前密码", { exact: false }).fill(actor.password); const response = page.waitForResponse(value => post(value, "/auth/reauth")); await dialog.getByRole("button", { name: "验证身份（不执行原操作）", exact: true }).click(); await envelope(await response, "recent authentication"); await expect(dialog).not.toBeVisible(); } }
async function applyImpact(dialog, expectedType, expectedId) {
  await dialog.getByLabel("规则变更原因", { exact: false }).fill("synthetic browser fixture rule verification " + run);
  const planResponse = page.waitForResponse(value => post(value, "/api/v1/rules/impact-plans")); await dialog.getByRole("button", { name: "预览全部历史影响", exact: true }).click();
  const response = await planResponse, body = response.request().postDataJSON(); assert.equal(body.target_type, expectedType); assert.equal(body.target_id, expectedId); if (expectedType === "tag") assert.equal(Object.hasOwn(body.change, "dimension_id"), false);
  const plan = await envelope(response, "rule plan"); assert.equal(plan.impact.complete, true); assert.match(plan.snapshot_digest, /^[a-f0-9]{64}$/);
  const applyButton = dialog.getByRole("button", { name: "确认应用规则变更", exact: true }); await expect(applyButton).toBeDisabled();
  await dialog.getByLabel("我已核对所有条目与前后规则，确认只应用此变更", { exact: false }).check();
  const applyResponse = page.waitForResponse(value => post(value, "/api/v1/rule-impact-plans/" + plan.id + "/apply")); await applyButton.click();
  const applied = await applyResponse; assert.equal(applied.request().postDataJSON().snapshot_digest, plan.snapshot_digest); await envelope(applied, "rule apply"); await expect(dialog).not.toBeVisible();
  return { target_type: expectedType, target_id: expectedId, plan_id: plan.id, actual_http: applied.status(), complete: true };
}
try {
  browser = await chromium.launch({ headless: true, executablePath: option("--chromium", "C:/Users/carzy/AppData/Local/Google/Chrome/Application/chrome.exe") });
  const admin = await freshContext("synthetic-admin"); page = admin.page;
  if (args.includes("--diagnose-login")) {
    await scenario("diagnose real login module delivery only", async () => {
      const navigation = await page.goto("/login", { waitUntil: "networkidle" });
      const scripts = await page.locator("script[src]").evaluateAll(elements => elements.map(element => element.src));
      const resources = [];
      for (const source of scripts) { const response = await page.request.get(source); const value = await response.text(); resources.push({ path: new URL(source).pathname, status: response.status(), mime: response.headers()["content-type"], csp: response.headers()["content-security-policy"] ?? null, bytes: Buffer.byteLength(value), returns_html: value.trimStart().startsWith("<!doctype html>") || value.trimStart().startsWith("<html") }); }
      report.login_diagnostic = { document_status: navigation.status(), csp: navigation.headers()["content-security-policy"] ?? null, resources, root_children: await page.locator("#root").evaluate(element => element.childElementCount), email_field_count: await page.locator('input[name="email"]').count(), screenshot: await screenshot("login-module-diagnostic") };
      assert.equal(report.login_diagnostic.email_field_count, 1, "Real login did not mount; inspect resource MIME and console evidence");
      return report.login_diagnostic;
    });
  } else if (args.includes("--diagnose-mfa-reuse")) {
    secretStage = true;
    await scenario("RED diagnose uncontrolled MFA field reuse without exposing secrets", async () => {
      await page.goto("/login", { waitUntil: "networkidle" });
      await page.locator('input[name="email"]').fill(actor.email); await page.locator('input[name="password"]').fill(actor.password);
      const response = page.waitForResponse(value => post(value, "/auth/login")); await page.getByRole("button", { name: "登录并继续", exact: true }).click();
      const data = await envelope(await response, "MFA diagnostic password step"); assert.equal(data.mfa_required, true);
      await expect(page.getByRole("heading", { name: "完成多因素身份验证", exact: true })).toBeVisible();
      report.mfa_reuse_diagnostic = await page.locator('form').filter({ has: page.getByRole("button", { name: "完成验证并继续", exact: true }) }).evaluate((form, expected) => {
        const otp = form.querySelector('input[name="otp"]'), recovery = form.querySelector('input[name="recovery_code"]');
        return { otp_type: otp.type, otp_length: otp.value.length, otp_pattern_mismatch: otp.validity.patternMismatch, email_in_otp_boolean: otp.value === expected.email, recovery_length: recovery.value.length, password_unchanged_boolean: recovery.value === expected.password };
      }, { email: actor.email, password: actor.password });
      const noSession = await page.request.get("/api/v1/me"); report.mfa_reuse_diagnostic.password_only_me_status = noSession.status(); assert.equal(noSession.status(), 401);
      assert.equal(report.mfa_reuse_diagnostic.email_in_otp_boolean, false, "RED: login email leaked into uncontrolled MFA OTP input");
      assert.equal(report.mfa_reuse_diagnostic.password_unchanged_boolean, false, "RED: login password persisted into recovery input");
      assert.equal(report.mfa_reuse_diagnostic.otp_length, 0, "RED: MFA OTP must start empty");
      return { actual_fields_start_empty: true };
    });
  } else if (args.includes("--verify-mfa-proof")) {
    secretStage = true;
    await scenario("GREEN real MFA challenge proof completes with exact synthetic authenticator", async () => {
      await page.goto("/login", { waitUntil: "networkidle" }); await page.locator('input[name="email"]').fill(actor.email); await page.locator('input[name="password"]').fill(actor.password);
      const passwordResponse = page.waitForResponse(value => post(value, "/auth/login")); await page.getByRole("button", { name: "登录并继续", exact: true }).click(); const challenge = await envelope(await passwordResponse, "MFA password challenge"); assert.equal(challenge.mfa_required, true);
      await expect(page.getByRole("heading", { name: "完成多因素身份验证", exact: true })).toBeVisible(); const form = page.locator("form").filter({ has: page.getByRole("button", { name: "完成验证并继续", exact: true }) });
      const metrics = await form.evaluate(element => { const otp = element.querySelector('input[name="otp"]'), recovery = element.querySelector('input[name="recovery_code"]'); return { otp_length: otp.value.length, otp_pattern_mismatch: otp.validity.patternMismatch, recovery_length: recovery.value.length }; }); report.mfa_clean_fields = metrics; assert.equal(metrics.otp_length, 0); assert.equal(metrics.recovery_length, 0); assert.equal(metrics.otp_pattern_mismatch, false); assert.equal((await page.request.get("/api/v1/me")).status(), 401);
      const otp = await exactSyntheticAuthenticatorProof(); report.mfa_milestones.push("exact_account_cipher_read_verifier_inmemory"); await form.getByLabel("六位验证码", { exact: true }).fill(otp);
      const response = page.waitForResponse(value => post(value, "/auth/mfa/complete")); await form.getByRole("button", { name: "完成验证并继续", exact: true }).click(); const result = await response; await envelope(result, "MFA actual completion"); await expect(page.locator("#workspace-main")).toBeVisible(); const current = await session(); assert.equal(current.actor.id, actor.id); report.mfa_milestones.push("real_mfa_complete_and_me_accepted"); secretStage = false;
      return { full_proof_status: result.status(), authenticated_me_status: 200, actual_account_id: actor.id, no_mfa_db_mutation: true, secrets_screenshotted: false, screenshots_taken: 0 };
    });
  } else {
  await scenario("fresh isolated native login", async () => { await login(); return { actor_id: actor.id, tenant_id: fixture.tenant_id, screenshot: await screenshot("login-complete") }; });
  assert.ok(sessionId, "No authenticated synthetic session; refusing mutations");
  await scenario("new routes real API default-off or safe errors without 422", async () => {
    const routes = ["/app/emergency", "/app/enhancements", "/app/operations", "/app/processing", "/app/automation", "/app/storage-advanced", "/app/enterprise-access", ...(fixtureId(groupId) ? ["/app/groups/" + groupId + "/history"] : [])];
    const inspected = []; for (const route of routes) { const before = report.api_errors.length; await page.goto(route, { waitUntil: "domcontentloaded" }); await expect(page.locator("#workspace-main")).toBeVisible(); await expect(page.locator("#workspace-main")).not.toHaveText(""); await page.waitForLoadState("networkidle"); const errors = report.api_errors.slice(before); assert.ok(!errors.some(error => error.status === 422), "valid route issued schema-invalid request"); inspected.push(route); }
    await page.goto("/app/enhancements"); await expect(page.getByRole("heading", { name: "企业可选增强设置", exact: true })).toBeVisible(); await expect(page.locator("#workspace-main")).toContainText(/关闭|未配置|未提供|FEATURE_NOT_CONFIGURED/);
    return { routes: inspected, group_history_missing: !fixtureId(groupId), screenshot: await screenshot("enhancements-default-off") };
  });
  await scenario("tag exact real impact-plan preview and explicit apply", async () => { if (!fixtureId(tagId)) return { missing: "fixture tag_id absent" }; await ensureRecent(); await page.goto("/app/tags"); const tags = await envelope(await page.request.get("/api/v1/tags?limit=50&offset=0"), "synthetic tag metadata"); const tag = (Array.isArray(tags) ? tags : tags.items).find(value => value.id === tagId); assert.ok(tag, "Exact synthetic tag missing from visible metadata"); const row = page.locator("tbody tr").filter({ has: page.getByRole("cell", { name: tag.name, exact: true }) }); await expect(row).toHaveCount(1); await expect(row).toBeVisible(); await row.getByRole("button", { name: "维护安全含义", exact: true }).click(); const dialog = page.getByRole("dialog"); await dialog.getByLabel("标签名称", { exact: false }).fill(tag.name + " UI"); const result = await applyImpact(dialog, "tag", tagId); return { ...result, screenshot: await screenshot("tag-impact-applied") }; });
  await scenario("space policy exact plan and metadata separation", async () => { if (!fixtureId(spaceId)) return { missing: "fixture space_id absent" }; await ensureRecent(); await page.goto("/app/spaces"); const spaces = await envelope(await page.request.get("/api/v1/spaces?limit=50&offset=0"), "synthetic space metadata"); const space = (Array.isArray(spaces) ? spaces : spaces.spaces ?? spaces.items).find(value => value.id === spaceId); assert.ok(space, "Exact synthetic space missing from visible metadata"); const row = page.locator("tbody tr").filter({ has: page.locator("td:first-child").filter({ hasText: new RegExp("^" + space.name.replace(/[.*+?^$()|[\]\\]/g, "\\$&")) }) }); await expect(row).toHaveCount(1); await row.getByRole("button", { name: "维护 / 策略", exact: true }).click(); const dialog = page.getByRole("dialog"); await dialog.getByLabel("策略中允许 AI 读取", { exact: false }).uncheck(); const result = await applyImpact(dialog, "space", spaceId); return { ...result, screenshot: await screenshot("space-policy-applied") }; });
  await scenario("unknown pause commits once then original-key GET recovers without body replay", async () => {
    if (!emergency || !fixtureId(emergency.id) || !["space", "file", "version", "directory"].includes(emergency.type)) return { missing: "dedicated synthetic emergency_target missing" };
    await ensureRecent(); let posts = 0, intercepted, originalKey; const pattern = base + "/api/v1/emergency-denials";
    const handler = async route => { if (route.request().method() !== "POST") return route.continue(); posts++; originalKey = route.request().headers()["idempotency-key"]; const response = await route.fetch(); assert.ok(response.ok(), "real pause request did not commit"); intercepted = await response.json(); await route.abort("failed"); };
    await page.route(pattern, handler);
    try { await page.getByLabel("暂停目标类型", { exact: false }).selectOption(emergency.type); await page.getByLabel("准确目标 ID", { exact: false }).fill(emergency.id); await page.getByLabel("紧急暂停原因", { exact: false }).fill("synthetic isolated loss test " + run); await page.getByRole("button", { name: "核对范围后紧急暂停", exact: true }).click(); const dialog = page.getByRole("dialog"); await dialog.getByLabel("我已核对准确目标", { exact: false }).check(); await dialog.getByRole("button", { name: "明确确认执行", exact: true }).click(); await expect(dialog).toContainText("结果未知"); assert.equal(posts, 1); assert.ok(intercepted.data.id && originalKey); const statusResponse = page.waitForResponse(value => value.request().method() === "GET" && pathname(value) === "/api/v1/emergency-denials/by-operation/" + originalKey); await dialog.getByRole("button", { name: "只查询原操作状态", exact: true }).click(); const status = await envelope(await statusResponse, "original-key pause status"); assert.equal(status.id, intercepted.data.id); assert.equal(posts, 1); await expect(dialog).toContainText("已暂停"); await dialog.getByRole("button", { name: "关闭（不撤销已提交操作）", exact: true }).click(); return { original_record_id: status.id, pause_post_count: posts, recovery_get_count: 1, state: status.state, screenshot: await screenshot("pause-original-key-recovered") }; }
    finally { await page.unroute(pattern, handler); }
  });
  await scenario("expired recent authentication returns real 428 and never replays after proof", async () => {
    const connectionString = env.ADMIN_DATABASE_URL; if (!connectionString || !emergency) return { missing: "exact-session PG authority or synthetic emergency target absent" };
    await ensureRecent();
    pool = new pg.Pool({ connectionString, max: 1 });
    const aged = await pool.query("UPDATE sessions SET reauthenticated_at=clock_timestamp()-interval '10 minutes' WHERE id=$1 AND account_id=$2 AND tenant_id=$3 AND NOT platform RETURNING id", [sessionId, actor.id, fixture.tenant_id]); assert.equal(aged.rowCount, 1);
    report.database_mutations.push({ operation: "age_exact_session_recent_auth", session_id: sessionId, account_id: actor.id, tenant_id: fixture.tenant_id });
    // Keep the browser's former recent timestamp: the server, not a local UI assumption, must reject the real mutation.
    let mutations = 0; const count = request => { if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/emergency-denials") mutations++; }; page.on("request", count);
    try {
      await page.getByLabel("暂停目标类型", { exact: false }).selectOption(emergency.type); await page.getByLabel("准确目标 ID", { exact: false }).fill(emergency.id); await page.getByLabel("紧急暂停原因", { exact: false }).fill("synthetic stale authentication must not commit " + run); await page.getByRole("button", { name: "核对范围后紧急暂停", exact: true }).click();
      const original = page.getByRole("dialog").filter({ has: page.getByRole("heading", { name: "紧急暂停 · 明确核对", exact: true }) }); await original.getByLabel("我已核对准确目标", { exact: false }).check();
      const deniedResponse = page.waitForResponse(value => post(value, "/api/v1/emergency-denials")); await original.getByRole("button", { name: "明确确认执行", exact: true }).click(); const denied = await deniedResponse; assert.equal(denied.status(), 428); assert.equal((await denied.json()).error.code, "REAUTH_REQUIRED");
      const dialog = page.getByRole("dialog").filter({ has: page.getByRole("heading", { name: "验证当前登录身份", exact: true }) }); await expect(dialog.getByLabel("MFA验证码（已启用时填写）", { exact: false })).toBeVisible(); await expect(dialog.getByLabel("一次性恢复码（与验证码二选一）", { exact: false })).toBeVisible();
      secretStage = true; await dialog.getByLabel("当前密码", { exact: false }).fill(actor.password); const response = page.waitForResponse(value => post(value, "/auth/reauth")); await dialog.getByRole("button", { name: "验证身份（不执行原操作）", exact: true }).click(); await envelope(await response, "expired session reauth"); await expect(dialog).not.toBeVisible(); secretStage = false;
      assert.equal(mutations, 1, "reauth automatically replayed original mutation"); await expect(original.getByLabel("我已核对准确目标", { exact: false })).not.toBeChecked(); await original.getByRole("button", { name: "关闭（不撤销已提交操作）", exact: true }).click();
      return { aged_exact_session_only: true, actual_challenge_status: denied.status(), otp_inputs: true, original_mutation_attempts: mutations, replay_count: 0, screenshot: await screenshot("reauth-safe-complete") };
    } finally { page.off("request", count); }
  });
  await scenario("OCR independent manual verification is not the main confirmation", async () => {
    const queue = await envelope(await page.request.get("/api/v1/review-queue?limit=20&offset=0&state=queued_review"), "review queue"); const candidate = queue.items?.find(value => value.id === ids.ocr_review_id || value.version_id === ids.ocr_version_id); if (!candidate) return { missing: "exact synthetic OCR candidate absent; no release fabricated" };
    await page.goto("/app/reviews"); const row = page.locator("tbody tr").filter({ hasText: ids.ocr_file_name ?? candidate.file_name }); await expect(row).toHaveCount(1);
    const previewResponse = page.waitForResponse(value => pathname(value).endsWith("/draft-preview")); await row.getByRole("button", { name: "核对与决定", exact: true }).click(); const preview = await envelope(await previewResponse, "OCR actual review preview"); assert.equal(preview.review_context.effects.extraction_review.required, true); assert.equal(preview.review_context.effects.extraction_review.method, "ocr");
    const dialog = page.getByRole("dialog"); const independent = dialog.getByLabel("已对照原件核验机器提取文字", { exact: true }); await expect(independent).not.toBeChecked(); await dialog.getByLabel("决定理由", { exact: false }).fill("synthetic verification checks only; do not publish"); await dialog.getByLabel("我已逐项核对内容 hash", { exact: false }).check(); await expect(dialog.getByRole("button", { name: "确认逐项审核决定", exact: true })).toBeDisabled();
    await independent.check(); await expect(dialog.getByRole("button", { name: "确认逐项审核决定", exact: true })).toBeEnabled(); const screenshotPath = await screenshot("ocr-explicit-manual-proof-control");
    const refreshed = page.waitForResponse(value => pathname(value).endsWith("/draft-preview")); await dialog.getByRole("button", { name: "刷新本项受控预览与上下文", exact: true }).click(); await envelope(await refreshed, "OCR exact same snapshot refresh"); await expect(dialog.getByRole("button", { name: "刷新本项受控预览与上下文", exact: true })).toBeEnabled(); await expect(independent).toBeChecked(); await dialog.getByRole("button", { name: "关闭（保留原键对账）", exact: true }).click();
    return { review_id: candidate.id, version_id: candidate.version_id, explicit_manual_control: true, main_checkbox_cannot_replace: true, exact_context_retains_manual_confirmation: true, published: false, screenshot: screenshotPath };
  });
  await scenario("responsive native layout and visible keyboard focus", async () => { const values = []; for (const width of [320, 768, 1440]) { await page.setViewportSize({ width, height: 1000 }); await page.goto("/app/emergency"); await expect(page.getByRole("heading", { name: "紧急暂停控制台", exact: true })).toBeVisible(); const metrics = await page.evaluate(() => ({ width: window.innerWidth, document: document.documentElement.scrollWidth, main: document.querySelector("#workspace-main")?.getBoundingClientRect().width })); assert.ok(metrics.document <= metrics.width + 1, "document horizontal overflow at " + width + ": " + metrics.document); await page.getByLabel("准确目标 ID", { exact: false }).focus(); await page.keyboard.press("Tab"); const focus = await page.evaluate(() => { const element = document.activeElement; const rect = element.getBoundingClientRect(); const style = getComputedStyle(element); return { tag: element.tagName, visible: rect.width > 0 && rect.height > 0, in_viewport: rect.left >= 0 && rect.right <= innerWidth + 1, has_label: Boolean(element.labels?.length || element.getAttribute("aria-label") || element.textContent), outline: style.outlineStyle, box_shadow: style.boxShadow }; }); assert.equal(focus.visible, true); assert.equal(focus.in_viewport, true); assert.equal(focus.has_label, true); values.push({ width, metrics, focus, screenshot: await screenshot("emergency-layout-" + width) }); } return { viewports: values }; });
  await scenario("MFA enrollment and complete login challenge with real proof", async () => {
    if (fixture.allow_mfa_mutation !== true) return { missing: "fixture does not authorize synthetic MFA mutation" };
    await page.setViewportSize({ width: 1440, height: 1000 }); await ensureRecent(); const initialMfa = await envelope(await page.request.get("/auth/mfa/status"), "MFA enrollment capability"); if (initialMfa.enrollment_available !== true) return { missing: "real MFA status reports enrollment unavailable; no backend bypass" }; assert.equal(initialMfa.enabled, false, "Synthetic actor already enrolled; root must provide a fresh authorized actor for repeated enrollment"); await page.goto("/app/enterprise-access"); const setupButton = page.getByRole("button", { name: "生成验证器密钥", exact: true }); await expect(setupButton).toBeVisible();
    secretStage = true; const setupForm = setupButton.locator("xpath=ancestor::form"); await setupForm.getByLabel("当前密码", { exact: false }).fill(actor.password); const setupResponse = page.waitForResponse(value => post(value, "/auth/mfa/setup")); await setupButton.click(); const setup = await envelope(await setupResponse, "MFA setup"); report.mfa_milestones.push("real_setup_accepted"); assert.ok(setup.secret); secrets.add(setup.secret); if (setup.otpauth_uri) secrets.add(setup.otpauth_uri);
    const confirm = page.getByRole("button", { name: "确认启用并撤销旧会话", exact: true }), confirmForm = confirm.locator("xpath=ancestor::form"); await confirmForm.getByLabel("当前密码", { exact: false }).fill(actor.password); await confirmForm.getByLabel("验证器六位验证码", { exact: false }).fill(totp(setup.secret)); const confirmedResponse = page.waitForResponse(value => post(value, "/auth/mfa/confirm")); await confirm.click(); const enabled = await envelope(await confirmedResponse, "MFA confirm"); assert.ok(enabled.recovery_codes?.length); enabled.recovery_codes.forEach(code => secrets.add(code)); const recovery = enabled.recovery_codes[0]; report.mfa_milestones.push("enrollment_confirmed"); const returnedToLogin = page.waitForURL(base + "/login", { waitUntil: "networkidle" }); await page.getByRole("button", { name: "已安全保存，清除并重新登录", exact: true }).click(); await returnedToLogin; report.mfa_milestones.push("one_time_material_cleared_login_document_loaded"); await login(true, recovery, true); report.mfa_milestones.push("challenge_completed"); secretStage = false; const state = await envelope(await page.request.get("/auth/mfa/status"), "MFA enabled state"); assert.equal(state.enabled, true); const storage = await page.evaluate(() => ({ local: Object.keys(localStorage), session: Object.keys(sessionStorage) })); assert.deepEqual(storage, { local: [], session: [] }); return { enrolled: true, password_alone_no_full_session: true, real_recovery_proof_complete: true, secrets_screenshotted: false, browser_storage_empty: true };
  });
  }
} catch (error) { report.setup_error = redact(error.message).slice(0, 2000); console.log("SETUP FAILED", report.setup_error); }
finally {
  for (const context of contexts) try { await context.close(); report.contexts_closed++; } catch (error) { report.close_error = redact(error.message); }
  if (browser) try { await browser.close(); report.browser_closed = true; } catch (error) { report.close_error = redact(error.message); }
  if (pool) await pool.end();
  report.finished_at = new Date().toISOString(); report.passed = report.scenarios.filter(value => value.state === "passed").length; report.failed = report.scenarios.filter(value => value.state === "failed").length; report.missing = report.scenarios.filter(value => value.state === "missing").length;
  const reportPath = path.join(output, "report.json"); await fs.writeFile(reportPath, JSON.stringify(report, null, 2)); console.log(JSON.stringify({ report: path.relative(process.cwd(), reportPath), passed: report.passed, failed: report.failed, missing: report.missing, contexts_closed: report.contexts_closed, browser_closed: report.browser_closed, page_errors: report.page_errors.length }));
  if (report.failed || report.setup_error || report.page_errors.length || !report.browser_closed) process.exitCode = 1;
}
