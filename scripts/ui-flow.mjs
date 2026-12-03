/**
 * Real browser acceptance flow. Run only after the native server is ready.
 * Reads synthetic credentials without logging them. No mocks and no cloud probes.
 * Example: node scripts/ui-flow.mjs --base http://127.0.0.1:3000
 */
import fs from "node:fs/promises";
import path from "node:path";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chromium, expect } from "@playwright/test";

const args = process.argv.slice(2);
const option = (name, fallback) => {
  const at = args.indexOf(name);
  return at >= 0 ? args[at + 1] : fallback;
};
const baseInput = option("--base", "http://127.0.0.1:3000");
const base = baseInput.endsWith("/") ? baseInput.slice(0, -1) : baseInput;
const target = new URL(base);
if (target.protocol !== "http:" || target.hostname !== "127.0.0.1")
  throw new Error(
    "This synthetic test only permits a literal local HTTP server.",
  );
const executable = option(
  "--chromium",
  "C:/Users/carzy/AppData/Local/ms-playwright/chromium-1187/chrome-win/chrome.exe",
);
const fixturePath = option("--fixture", ".runtime/ui-fixture.json");
const runId =
  new Date().toISOString().replace(/[:.]/g, "-") + "-" + process.pid;
const artifactDir = path.resolve("artifacts", "ui-flow", runId);
await fs.mkdir(artifactDir, { recursive: true });
const fixture = JSON.parse(await fs.readFile(fixturePath, "utf8"));
for (const role of ["platform", "tenant", "employee"]) {
  if (!fixture[role]?.email || !fixture[role]?.password)
    throw new Error("Synthetic fixture is missing a required account.");
}
if (!fixture.space_id || !fixture.tenant_id)
  throw new Error("Synthetic fixture requires space_id and tenant_id.");
const secrets = [
  fixture.platform.password,
  fixture.tenant.password,
  fixture.employee.password,
];
function sanitize(input) {
  let result = String(input ?? "");
  for (const secret of secrets)
    if (secret) result = result.split(secret).join("[redacted-secret]");
  return result.replace(
    /((?:access_token|refresh_token|csrf_token|secret_access_key|session_token|password)["'\s:=]+)[^,\s"'}]+/gi,
    "$1[redacted]",
  );
}
function safeUrl(value) {
  try {
    const url = new URL(value);
    return url.origin + url.pathname;
  } catch {
    return sanitize(value);
  }
}
const report = {
  runId,
  started_at: new Date().toISOString(),
  base,
  environment: {
    playwright: "installed workspace @playwright/test",
    chromium_executable: executable,
    browser_version: null,
    headless: true,
    note: "The explicitly selected chromium-1187 may be older than the installed Playwright. No claim of a newer browser.",
  },
  scenarios: [],
  console: [],
  page_errors: [],
  request_failures: [],
  http_errors: [],
  external_requests_blocked: [],
  checkpoints: {},
  limitations: [
    "No real cloud storage call is made.",
    "Screenshots use synthetic fixture data only.",
    "No service availability polling, arbitrary sleeps, or automatic business action retries.",
  ],
};
let browser;
const contexts = new Map();
const pages = new Map();
let currentScenario = "setup";
const diagnosticPromises = new Set();
const track = (p) => {
  diagnosticPromises.add(p);
  void p.finally(() => diagnosticPromises.delete(p)).catch(() => {});
};
function instrument(page, label) {
  page.on("console", (message) => {
    if (["error", "warning"].includes(message.type()))
      report.console.push({
        account: label,
        scenario: currentScenario,
        type: message.type(),
        text: sanitize(message.text()).slice(0, 2500),
      });
  });
  page.on("pageerror", (error) =>
    report.page_errors.push({
      account: label,
      scenario: currentScenario,
      message: sanitize(error.message),
      stack: sanitize(error.stack).slice(0, 3000),
    }),
  );
  page.on("requestfailed", (request) =>
    report.request_failures.push({
      account: label,
      scenario: currentScenario,
      method: request.method(),
      url: safeUrl(request.url()),
      failure: sanitize(request.failure()?.errorText),
    }),
  );
  page.on("response", (response) => {
    if (response.status() < 400) return;
    const entry = {
      account: label,
      scenario: currentScenario,
      method: response.request().method(),
      url: safeUrl(response.url()),
      status: response.status(),
    };
    report.http_errors.push(entry);
    if (
      new URL(response.url()).origin === target.origin &&
      /\/(api|auth|public-api|platform-api)/.test(
        new URL(response.url()).pathname,
      )
    ) {
      track(
        response
          .json()
          .then((body) => {
            if (body?.error)
              Object.assign(entry, {
                code: body.error.code,
                message: sanitize(body.error.message),
                request_id: body.request_id,
              });
          })
          .catch(() => {}),
      );
    }
  });
}
async function contextFor(label, viewport = { width: 1440, height: 1000 }) {
  const context = await browser.newContext({
    baseURL: base,
    viewport,
    locale: "zh-CN",
    timezoneId: "Asia/Taipei",
    acceptDownloads: true,
    serviceWorkers: "block",
  });
  await context.route("**/*", async (route) => {
    const url = route.request().url();
    if (url.startsWith("http:") || url.startsWith("https:")) {
      if (new URL(url).origin !== target.origin) {
        report.external_requests_blocked.push({
          account: label,
          url: safeUrl(url),
        });
        await route.abort("blockedbyclient");
        return;
      }
    }
    await route.continue();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(18000);
  page.setDefaultNavigationTimeout(30000);
  // Mark waiter rejections handled immediately; later awaited failures still fail
  // their scenario, but cannot terminate Node before finally closes the browser.
  const originalResponseWait = page.waitForResponse.bind(page);
  page.waitForResponse = (...args) => {
    const pending = originalResponseWait(...args);
    void pending.catch(() => {});
    return pending;
  };
  const originalEventWait = page.waitForEvent.bind(page);
  page.waitForEvent = (...args) => {
    const pending = originalEventWait(...args);
    void pending.catch(() => {});
    return pending;
  };
  instrument(page, label);
  contexts.set(label, context);
  pages.set(label, page);
  return page;
}
async function shot(page, name, fullPage = true) {
  const output = path.join(artifactDir, name + ".png");
  await page.screenshot({ path: output, fullPage, animations: "disabled" });
  return path.relative(process.cwd(), output).replaceAll("\\", "/");
}
async function jsonResponse(response, context) {
  const body = await response.json().catch(() => null);
  assert.ok(
    response.ok(),
    context +
      " HTTP " +
      response.status() +
      " " +
      sanitize(body?.error?.message ?? ""),
  );
  assert.ok(
    body && Object.hasOwn(body, "data"),
    context + " returned no API envelope",
  );
  return body;
}
const pathname = (response) => new URL(response.url()).pathname;
const isPost = (response, exact) =>
  response.request().method() === "POST" && pathname(response) === exact;
async function scenario(name, fn, { depends = [] } = {}) {
  currentScenario = name;
  const priorFailure = depends.find(
    (dependency) =>
      report.scenarios.find((item) => item.name === dependency)?.status !==
      "passed",
  );
  if (priorFailure) {
    report.scenarios.push({
      name,
      status: "not_run",
      reason: "Required scenario did not pass: " + priorFailure,
    });
    console.log("NOT RUN", name);
    return;
  }
  const start = Date.now();
  try {
    const evidence = await fn();
    report.scenarios.push({
      name,
      status: "passed",
      duration_ms: Date.now() - start,
      evidence,
    });
    console.log("PASS", name);
  } catch (error) {
    const result = {
      name,
      status: "failed",
      duration_ms: Date.now() - start,
      error: sanitize(error.message),
      stack: sanitize(error.stack).slice(0, 4000),
      screenshots: [],
    };
    for (const [label, page] of pages)
      if (!page.isClosed()) {
        try {
          result.screenshots.push(
            await shot(
              page,
              "failure-" + report.scenarios.length + "-" + label,
            ),
          );
        } catch {}
      }
    report.scenarios.push(result);
    console.log("FAIL", name, result.error);
  }
  await fs.writeFile(
    path.join(artifactDir, "report.json"),
    JSON.stringify(report, null, 2),
  );
}
async function uiLogin(label, isPlatform = false) {
  const page = await contextFor(label);
  await page.goto(isPlatform ? "/login?platform=1" : "/login", {
    waitUntil: "domcontentloaded",
  });
  await expect(
    page.getByRole("heading", {
      level: 2,
      name: isPlatform ? "平台管理登录" : "登录企业工作台",
    }),
  ).toBeVisible();
  await page.locator("input[name=email]").fill(fixture[label].email);
  await page.locator("input[name=password]").fill(fixture[label].password);
  const responsePromise = page.waitForResponse((response) =>
    isPost(response, "/auth/login"),
  );
  await page.getByRole("button", { name: "登录并继续", exact: true }).click();
  const login = await jsonResponse(await responsePromise, label + " login");
  const expectedMe = isPlatform ? "/platform-api/v1/me" : "/api/v1/me";
  await expect(page).toHaveURL(
    isPlatform ? /\/admin\/tenants$/ : /\/app\/overview$/,
  );
  if (!isPlatform && !login.data.user?.tenant_id) {
    await expect(
      page.getByRole("heading", { name: "选择企业工作区" }),
    ).toBeVisible();
    const targetTenant = (login.data.tenants ?? []).find(
      (tenant) => (tenant.id ?? tenant.tenant_id) === fixture.tenant_id,
    );
    assert.ok(
      targetTenant,
      "Fixture tenant was not returned as a valid membership",
    );
    const switchResponse = page.waitForResponse((response) =>
      isPost(response, "/auth/tenant"),
    );
    await page
      .getByRole("button", {
        name: targetTenant.name ?? targetTenant.tenant_name,
        exact: true,
      })
      .click();
    await jsonResponse(await switchResponse, label + " tenant switch");
  }
  await expect(page.locator("#workspace-main")).toBeVisible();
  await expect(page.locator("#workspace-main h1").first()).toBeVisible();
  await expect(
    page.getByRole("button", { name: "退出", exact: true }),
  ).toBeVisible();
  const meResponse = await page.request.get(expectedMe);
  const me = await jsonResponse(meResponse, label + " context");
  assert.equal(me.data.actor.email, fixture[label].email);
  if (!isPlatform) assert.equal(me.data.actor.tenant_id, fixture.tenant_id);
  report.checkpoints[label + "_login"] = {
    actor_id: me.data.actor.id,
    tenant_id: me.data.actor.tenant_id,
    roles: me.data.actor.roles,
    platform_admin: me.data.actor.platform_admin,
  };
  return { page, login, me };
}
const publicRoutes = [
  ["/", /让每一份知识/],
  ["/capabilities", /从文件进入/],
  ["/deployment", /同一套能力/],
  ["/developers", /让你的工具/],
  ["/developers/mcp", /标准 MCP 接入/],
  ["/developers/skill", /指引性 skill/],
  ["/developers/extension", /主动式 Chrome 扩展/],
  ["/updates", /产品更新/],
  ["/contact", /一起梳理/],
  ["/privacy", /隐私说明/],
  ["/terms", /使用条款/],
  ["/security", /安全与权限边界/],
];
let file, release;
const unique = "zxui" + Date.now().toString(36);
const fileName = "知序-" + unique + ".txt";
const contents =
  "知序真实端到端验收资料\n唯一检索词：" +
  unique +
  "\n版本、可见范围、访问链。仅合成测试数据，不含真实企业正文。\n";
try {
  browser = await chromium.launch({
    executablePath: executable,
    headless: true,
  });
  report.environment.browser_version = browser.version();
  const publicPage = await contextFor("public");
  for (const [route, heading] of publicRoutes)
    await scenario("public route " + route, async () => {
      const response = await publicPage.goto(route, {
        waitUntil: "domcontentloaded",
      });
      assert.ok(response?.ok(), "Document response was not successful");
      await expect(publicPage.locator("main h1")).toHaveText(heading);
      await expect(publicPage).toHaveTitle(/知序/);
      const overflow = await publicPage.evaluate(() => ({
        width: window.innerWidth,
        body: document.documentElement.scrollWidth,
      }));
      assert.ok(
        overflow.body <= overflow.width + 1,
        "Horizontal overflow: " + JSON.stringify(overflow),
      );
      return {
        title: await publicPage.title(),
        status: response.status(),
        horizontal_overflow: false,
      };
    });
  await scenario("mobile navigation and screenshots", async () => {
    const mobile = await contextFor("mobile", { width: 390, height: 844 });
    await mobile.goto("/", { waitUntil: "domcontentloaded" });
    await expect(mobile.locator("main h1")).toContainText("让每一份知识");
    const home = await shot(mobile, "mobile-home");
    await mobile.getByRole("button", { name: "展开导航", exact: true }).click();
    await mobile
      .getByRole("navigation", { name: "官网导航" })
      .getByRole("link", { name: "产品能力", exact: true })
      .click();
    await expect(mobile).toHaveURL(/\/capabilities$/);
    await expect(mobile.locator("main h1")).toContainText("从文件进入");
    await mobile.goto("/contact", { waitUntil: "domcontentloaded" });
    await expect(mobile.locator("main h1")).toContainText("一起梳理");
    assert.ok(
      await mobile.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
      "Mobile contact horizontal overflow",
    );
    const contact = await shot(mobile, "mobile-contact");
    return { viewport: "390x844", screenshots: [home, contact] };
  });
  await scenario("public demo request real receipt", async () => {
    await publicPage.goto("/contact", { waitUntil: "domcontentloaded" });
    await publicPage.locator("input[name=name]").fill("合成验收联系人");
    await publicPage
      .locator("input[name=email]")
      .fill(unique + "@example.test");
    await publicPage.locator("input[name=company]").fill("知序合成端到端企业");
    await publicPage
      .locator("textarea[name=message]")
      .fill(
        "合成验收：验证公开表单真实保存与回执，不包含真实企业信息。" + unique,
      );
    await publicPage.locator("input[name=consent]").check();
    const responsePromise = publicPage.waitForResponse((response) =>
      isPost(response, "/public-api/v1/demo-requests"),
    );
    await publicPage
      .getByRole("button", { name: "发送演示申请", exact: true })
      .click();
    const response = await jsonResponse(await responsePromise, "demo request");
    assert.ok(response.data.id, "Saved demo request has no stable ID");
    await expect(
      publicPage.getByText("演示申请已由服务端保存", { exact: true }),
    ).toBeVisible();
    return {
      id: response.data.id,
      request_id: response.request_id,
      screenshot: await shot(publicPage, "contact-real-receipt"),
    };
  });
  await scenario("platform login and tenant-cookie isolation", async () => {
    const { page, me } = await uiLogin("platform", true);
    await expect(
      page.getByRole("heading", { level: 1, name: "企业管理" }),
    ).toBeVisible();
    const tenantMe = await page.request.get("/api/v1/me");
    assert.ok(
      [401, 403].includes(tenantMe.status()),
      "Platform cookie unexpectedly authenticated tenant API",
    );
    return {
      platform_admin: me.data.actor.platform_admin,
      tenant_api_status: tenantMe.status(),
      screenshot: await shot(page, "platform-tenants"),
    };
  });
  await scenario(
    "tenant administrator login and platform-cookie isolation",
    async () => {
      const { page, me } = await uiLogin("tenant");
      assert.ok(
        me.data.actor.roles.includes("tenant_admin"),
        "Fixture tenant account is not tenant_admin",
      );
      const platformMe = await page.request.get("/platform-api/v1/me");
      assert.ok(
        [401, 403].includes(platformMe.status()),
        "Tenant cookie unexpectedly authenticated platform API",
      );
      return {
        roles: me.data.actor.roles,
        platform_api_status: platformMe.status(),
        screenshot: await shot(page, "tenant-overview"),
      };
    },
  );
  await scenario("employee login and hidden governance actions", async () => {
    const { page, me } = await uiLogin("employee");
    assert.ok(
      !me.data.actor.roles.includes("tenant_admin"),
      "Fixture employee unexpectedly has tenant_admin",
    );
    await expect(
      page
        .getByRole("navigation", { name: "工作区导航" })
        .getByRole("link", { name: "企业审核", exact: true }),
    ).toHaveCount(0);
    const reviews = await page.request.get("/api/v1/review-queue");
    assert.ok(
      [403, 404].includes(reviews.status()),
      "Employee read enterprise review queue",
    );
    const platformMe = await page.request.get("/platform-api/v1/me");
    assert.ok(
      [401, 403].includes(platformMe.status()),
      "Employee cookie authenticated platform API",
    );
    return {
      roles: me.data.actor.roles,
      review_api_status: reviews.status(),
      screenshot: await shot(page, "employee-overview"),
    };
  });
  await scenario(
    "employee txt upload and snapshot commit via UI",
    async () => {
      const page = pages.get("employee");
      await page.goto("/app/upload?space=" + fixture.space_id, {
        waitUntil: "domcontentloaded",
      });
      await expect(
        page.getByRole("heading", { level: 1, name: "贡献资料" }),
      ).toBeVisible();
      const targetSelect = page.getByRole("combobox", {
        name: "选择有权可写空间",
        exact: true,
      });
      await expect(
        targetSelect.locator('option[value="' + fixture.space_id + '"]'),
      ).toHaveCount(1);
      await targetSelect.selectOption(fixture.space_id);
      await page.getByLabel("选择贡献文件", { exact: true }).setInputFiles({
        name: fileName,
        mimeType: "text/plain",
        buffer: Buffer.from(contents),
      });
      const planPromise = page.waitForResponse((response) =>
        isPost(response, "/api/v1/ingest-plans"),
      );
      await page
        .getByRole("button", { name: "生成并核对上传计划", exact: true })
        .click();
      const plan = await jsonResponse(await planPromise, "ingest plan");
      assert.equal(
        plan.data.items[0].sha256,
        createHash("sha256").update(contents).digest("hex"),
      );
      const completePromise = page.waitForResponse(
        (response) =>
          response.request().method() === "POST" &&
          /^\/api\/v1\/uploads\/[^/]+\/complete$/.test(pathname(response)),
        { timeout: 60000 },
      );
      const partPromise = page.waitForResponse(
        (response) =>
          response.request().method() === "PUT" &&
          /\/parts\/1$/.test(pathname(response)),
      );
      await page
        .getByRole("button", { name: "确认本计划并上传 / 恢复", exact: true })
        .click();
      const part = await partPromise;
      assert.ok(part.ok(), "First binary part failed");
      const complete = await jsonResponse(
        await completePromise,
        "upload complete",
      );
      file = {
        file_id: complete.data.file_id,
        version_id: complete.data.candidate_id ?? complete.data.id,
        plan_id: plan.data.id,
        plan_revision: plan.data.revision,
        file_name: fileName,
      };
      assert.ok(
        file.file_id && file.version_id,
        "Complete response did not identify candidate file/version",
      );
      const commitPromise = page.waitForResponse((response) =>
        isPost(response, "/api/v1/ingest-plans/" + plan.data.id + "/commit"),
      );
      await page
        .getByRole("button", { name: "确认送企业审核", exact: true })
        .click();
      const commit = await jsonResponse(await commitPromise, "commit");
      assert.equal(commit.data.state, "queued_review");
      report.checkpoints.file = file;
      await expect(
        page.getByText("提交已由服务端确认，等待企业审核", { exact: true }),
      ).toBeVisible();
      return {
        ...file,
        request_id: commit.request_id,
        part_number: 1,
        screenshot: await shot(page, "upload-queued-review"),
      };
    },
    { depends: ["employee login and hidden governance actions"] },
  );
  // Independent governance smoke while the uploaded candidate is processing.
  // This is real product work, not an arbitrary delay or service polling loop.
  for(const [route,heading] of [["invitations","有限发现邀请"],["retention","回收站与保留锁"],["trash","回收站与保留锁"],["directories","目录归档"],["handoffs","交接预览与接收"],["declassification","人工核验与独立发布"],["audit-integrity","审计完整性"],["takeovers","个人工作区接管"],["delegations","临时审核委派"]]) {
    await scenario("governance route /app/"+route,async()=>{
      const page=pages.get("tenant"),beforeErrors=report.page_errors.length;
      const response=await page.goto("/app/"+route,{waitUntil:"domcontentloaded"});
      assert.ok(response?.ok(),"Governance document response failed");
      await expect(page.getByRole("heading",{level:1,name:heading,exact:true})).toBeVisible();
      assert.equal(report.page_errors.length,beforeErrors,"Governance route raised a page exception");
      if(route==="declassification") {
        await page.getByRole("button",{name:"创建人工发布审查",exact:true}).click();
        const dialog=page.getByRole("dialog");
        await expect(dialog.getByRole("heading",{name:"人工发布正文与逐来源条件",exact:true})).toBeVisible();
        await expect(dialog.getByLabel("已经人工核验的发布正文",{exact:false})).toBeVisible();
        await dialog.getByRole("button",{name:"关闭对话框",exact:true}).click();
      }
      return {status:response.status(),page_errors:0,screenshot:await shot(page,"governance-"+route)};
    },{depends:["tenant administrator login and platform-cookie isolation"]});
  }
  await scenario(
    "uploader-only pending draft preview",
    async () => {
      const page = pages.get("employee");
      await page.goto("/app/files/" + file.file_id, {
        waitUntil: "domcontentloaded",
      });
      await expect(
        page.getByRole("heading", { level: 1, name: fileName, exact: true }),
      ).toBeVisible();
      const previewButton=page.getByRole("button",{name:"受控预览",exact:true}).first();
      const refreshButton=page.getByRole("button",{name:"刷新处理状态",exact:true});
      // One explicit recovery action is a user workflow, not service polling.
      // If parsing is still pending afterward, the scenario remains a real failure.
      if(await refreshButton.count()) {
        const refreshResponse=page.waitForResponse(response=>pathname(response)==="/api/v1/files/"+file.file_id+"/versions");
        await refreshButton.click();await jsonResponse(await refreshResponse,"explicit version-state refresh");
      }
      await expect(previewButton).toBeVisible();
      await expect(previewButton).toBeEnabled();
      const previewResponse = page.waitForResponse(
        (response) =>
          pathname(response) ===
          "/api/v1/files/" +
            file.file_id +
            "/versions/" +
            file.version_id +
            "/draft-preview",
      );
      await page
        .getByRole("button", { name: "受控预览", exact: true })
        .first()
        .click();
      const preview = await jsonResponse(
        await previewResponse,
        "uploader draft preview",
      );
      assert.ok(
        preview.data.text.includes(unique),
        "Draft preview missing exact uploaded text",
      );
      await expect(page.getByRole("dialog").locator("pre")).toContainText(
        unique,
      );
      return {
        processing_state: preview.data.processing_state,
        security_state: preview.data.security_state,
        version_id: preview.data.version_id,
        screenshot: await shot(page, "uploader-pending-preview"),
      };
    },
    { depends: ["employee txt upload and snapshot commit via UI"] },
  );
  await scenario(
    "enterprise administrator snapshot release via UI",
    async () => {
      const page = pages.get("tenant");
      await page.goto("/app/reviews", { waitUntil: "domcontentloaded" });
      await expect(
        page.getByRole("heading", { level: 1, name: "企业审核", exact: true }),
      ).toBeVisible();
      const row = page.getByRole("row").filter({ hasText: fileName });
      await expect(row).toHaveCount(1);
      await row
        .getByRole("button", { name: "核对与决定", exact: true })
        .click();
      const dialog = page.getByRole("dialog");
      await expect(dialog.locator("pre")).toContainText(unique);
      await dialog
        .getByRole("combobox", { name: /^审核决定/ })
        .selectOption("release");
      await dialog
        .getByLabel("决定理由", { exact: false })
        .fill("合成端到端验收：已核对版本、目标、SHA-256、标签与受众。");
      await dialog.getByRole("checkbox").check();
      const releasePromise = page.waitForResponse((response) =>
        isPost(response, "/api/v1/reviews/" + file.version_id + "/decisions"),
      );
      await dialog
        .getByRole("button", { name: "确认逐项审核决定", exact: true })
        .click();
      release = await jsonResponse(await releasePromise, "enterprise release");
      assert.equal(release.data.state, "released");
      await expect(
        page.getByText("审核决定已由服务端确认", { exact: true }),
      ).toBeVisible();
      return {
        state: release.data.state,
        request_id: release.request_id,
        screenshot: await shot(page, "review-release-receipt"),
      };
    },
    {
      depends: [
        "employee txt upload and snapshot commit via UI",
        "tenant administrator login and platform-cookie isolation",
      ],
    },
  );
  await scenario(
    "released keyword search and accurate version reference",
    async () => {
      const page = pages.get("employee");
      await page.goto("/app/search", { waitUntil: "domcontentloaded" });
      await expect(
        page.getByRole("heading", {
          level: 1,
          name: "检索与引用",
          exact: true,
        }),
      ).toBeVisible();
      await page.getByLabel("关键词", { exact: false }).fill(unique);
      const searchPromise = page.waitForResponse((response) =>
        isPost(response, "/api/v1/search"),
      );
      await page.getByRole("button", { name: "检索", exact: true }).click();
      const result = await jsonResponse(await searchPromise, "released search");
      assert.equal(result.data.retrieval_mode, "keyword");
      const items = Array.isArray(result.data)
        ? result.data
        : (result.data.items ?? []);
      assert.ok(
        items.some(
          (item) =>
            (item.version_id ?? item.citation?.version_id) === file.version_id,
        ),
        "Search did not return released exact version",
      );
      await expect(
        page.getByRole("link", { name: fileName, exact: true }),
      ).toBeVisible();
      return {
        retrieval_mode: result.data.retrieval_mode,
        exact_version_returned: true,
        screenshot: await shot(page, "released-keyword-reference"),
      };
    },
    { depends: ["enterprise administrator snapshot release via UI"] },
  );
  await scenario(
    "controlled original download actual bytes",
    async () => {
      const page = pages.get("employee");
      await page.goto("/app/files/" + file.file_id, {
        waitUntil: "domcontentloaded",
      });
      await expect(
        page.getByRole("heading", { level: 1, name: fileName, exact: true }),
      ).toBeVisible();
      const getContent = page.waitForResponse(
        (response) =>
          response.request().method() === "GET" &&
          /^\/api\/v1\/downloads\/[^/]+\/content$/.test(pathname(response)),
      );
      const downloadEvent = page.waitForEvent("download");
      await page
        .getByRole("button", { name: "下载原件", exact: true })
        .first()
        .click();
      const contentResponse = await getContent;
      assert.ok(contentResponse.ok(), "Controlled original content denied");
      const download = await downloadEvent;
      const saved = path.join(artifactDir, "downloaded-" + unique + ".txt");
      await download.saveAs(saved);
      const actual = await fs.readFile(saved);
      assert.equal(
        createHash("sha256").update(actual).digest("hex"),
        createHash("sha256").update(contents).digest("hex"),
      );
      return {
        bytes: actual.length,
        sha256: createHash("sha256").update(actual).digest("hex"),
        suggested_filename: download.suggestedFilename(),
        controlled_status: contentResponse.status(),
      };
    },
    { depends: ["enterprise administrator snapshot release via UI"] },
  );
  await scenario(
    "audit trail visible with controlled resource filter",
    async () => {
      const page = pages.get("tenant");
      await page.goto("/app/audit", { waitUntil: "domcontentloaded" });
      await expect(
        page.getByRole("heading", { level: 1, name: "访问审计", exact: true }),
      ).toBeVisible();
      await page.getByLabel("资源 ID（精确匹配）", { exact: true }).fill(file.version_id);
      const responsePromise = page.waitForResponse(
        (response) =>
          pathname(response) === "/api/v1/audit-events" &&
          new URL(response.url()).searchParams.get("resource_id") ===
            file.version_id,
      );
      await page
        .getByRole("button", { name: "按条件查询", exact: true })
        .click();
      const result = await jsonResponse(await responsePromise, "audit trail");
      const items = Array.isArray(result.data)
        ? result.data
        : (result.data.items ?? []);
      assert.ok(
        items.length,
        "No scoped audit events returned for uploaded/released version",
      );
      assert.ok(
        items.some(
          (item) =>
            String(item.action).includes("review") ||
            String(item.action).includes("download") ||
            String(item.action).includes("preview"),
        ),
        "Audit lacks a relevant controlled operation",
      );
      return {
        returned_events: items.length,
        actions: [...new Set(items.map((item) => item.action))],
        screenshot: await shot(page, "audit-version-events"),
      };
    },
    { depends: ["enterprise administrator snapshot release via UI"] },
  );
  await scenario("settings exact AI channel policy panel smoke",async()=>{
    const page=pages.get("tenant"),beforeErrors=report.page_errors.length;
    const channelResponse=page.waitForResponse(response=>pathname(response)==="/api/v1/channels"&&response.request().method()==="GET");
    await page.goto("/app/settings",{waitUntil:"domcontentloaded"});
    await expect(page.getByRole("heading",{level:1,name:"企业设置",exact:true})).toBeVisible();
    const channel=await jsonResponse(await channelResponse,"channel policy read");
    const heading=page.getByRole("heading",{level:2,name:"外部 AI 精确渠道准入",exact:true});
    await expect(heading).toBeVisible();
    const panel=heading.locator("..").locator("..");
    await expect(panel.getByText(/AI 总开关：/)).toBeVisible();
    await expect(panel.getByLabel("获准客户端 ID",{exact:false})).toBeVisible();
    await expect(panel.getByRole("button",{name:"保存当前企业渠道准入",exact:true})).toBeDisabled();
    assert.equal(report.page_errors.length,beforeErrors,"Channel panel raised a page error");
    return {mode:channel.data.mode,require_ai_client_approval:channel.data.require_ai_client_approval,ai_enabled:channel.data.ai_enabled,submitted:false,screenshot:await shot(page,"settings-channel-policy")};
  },{depends:["tenant administrator login and platform-cookie isolation"]});
  await scenario("released file retagging panel smoke without copying",async()=>{
    const page=pages.get("tenant"),beforeErrors=report.page_errors.length,mutations=[];
    const observe=request=>{if(request.method()==="POST"&&new URL(request.url()).pathname.includes("tagging-plans"))mutations.push(safeUrl(request.url()));};
    page.on("request",observe);
    try {
      await page.goto("/app/files/"+file.file_id,{waitUntil:"domcontentloaded"});
      await expect(page.getByRole("heading",{level:1,name:fileName,exact:true})).toBeVisible();
      const heading=page.getByRole("heading",{level:2,name:"标签重分类：新候选与企业重审",exact:true});await expect(heading).toBeVisible();
      const panel=heading.locator("..").locator("..");
      await expect(panel.getByText(/重分类不修改原字节、不替换正式指针/)).toBeVisible();
      await panel.getByLabel("拟定的新标签 ID 集合",{exact:false}).fill("00000000-0000-4000-8000-000000000001");
      await panel.getByLabel("重分类理由",{exact:false}).fill("仅表单smoke，不提交计划或复制。");
      await expect(panel.getByRole("button",{name:"只生成重分类影响计划",exact:true})).toBeVisible();
      await expect(panel.getByLabel("原重分类计划 ID",{exact:false})).toBeVisible();
      assert.equal(mutations.length,0,"Retag smoke must not create plans or copy candidates");
      assert.equal(report.page_errors.length,beforeErrors,"Retag panel raised a page error");
      return {file_id:file.file_id,source_version_id:file.version_id,submitted:false,tagging_post_requests:0,screenshot:await shot(page,"file-retagging-form-no-submit")};
    }finally{page.off("request",observe);}
  },{depends:["enterprise administrator snapshot release via UI"]});
  await scenario(
    "storage connection configuration form without cloud call",
    async () => {
      const page = pages.get("tenant");
      await page.goto("/app/storage", { waitUntil: "domcontentloaded" });
      await expect(
        page.getByRole("heading", {
          level: 1,
          name: "存储与对象桶",
          exact: true,
        }),
      ).toBeVisible();
      await page
        .getByRole("button", { name: "添加企业连接", exact: true })
        .click();
      const dialog = page.getByRole("dialog");
      await expect(
        dialog.getByRole("heading", {
          name: "连接企业自己的对象桶",
          exact: true,
        }),
      ).toBeVisible();
      const provider = dialog.getByRole("combobox", { name: /^Provider/ });
      await provider.selectOption("r2");
      await expect(
        dialog.getByLabel("R2 Account ID", { exact: false }),
      ).toBeVisible();
      await provider.selectOption("oss");
      await expect(dialog.getByLabel("Region", { exact: false })).toBeVisible();
      await provider.selectOption("s3");
      await dialog
        .getByLabel("连接名称", { exact: false })
        .fill("未提交的合成连接");
      await dialog
        .getByLabel("Bucket", { exact: false })
        .fill("synthetic-not-submitted");
      await dialog
        .getByLabel("Region", { exact: false })
        .fill("ap-southeast-1");
      const id = dialog.getByLabel("Access Key ID", { exact: false });
      const secret = dialog.getByLabel("Secret Access Key", { exact: false });
      assert.equal(await id.getAttribute("type"), "password");
      assert.equal(await secret.getAttribute("type"), "password");
      const screenshot = await shot(page, "storage-configuration-no-secret");
      await dialog.getByRole("button", { name: "取消", exact: true }).click();
      await expect(page.getByRole("dialog")).toHaveCount(0);
      assert.ok(
        !report.external_requests_blocked.length,
        "Unexpected external network attempt",
      );
      return {
        providers: ["r2", "oss", "s3"],
        credential_inputs_masked: true,
        submitted: false,
        cloud_requests: 0,
        screenshot,
      };
    },
    { depends: ["tenant administrator login and platform-cookie isolation"] },
  );
} catch (error) {
  report.fatal = {
    message: sanitize(error.message),
    stack: sanitize(error.stack).slice(0, 4000),
  };
  console.log("FATAL", report.fatal.message);
} finally {
  for (const [label, context] of contexts) {
    try {
      await context.close();
    } catch (error) {
      (report.cleanup_errors ??= []).push({
        label,
        message: sanitize(error.message),
      });
    }
  }
  if (browser)
    try {
      await browser.close();
    } catch (error) {
      (report.cleanup_errors ??= []).push({
        label: "browser",
        message: sanitize(error.message),
      });
    }
  await Promise.allSettled([...diagnosticPromises]);
  report.finished_at = new Date().toISOString();
  report.summary = {
    passed: report.scenarios.filter((s) => s.status === "passed").length,
    failed: report.scenarios.filter((s) => s.status === "failed").length,
    not_run: report.scenarios.filter((s) => s.status === "not_run").length,
    console_errors: report.console.filter((e) => e.type === "error").length,
    page_errors: report.page_errors.length,
    request_failures: report.request_failures.length,
    http_errors: report.http_errors.length,
  };
  await fs.writeFile(
    path.join(artifactDir, "report.json"),
    JSON.stringify(report, null, 2),
  );
  const markdown = [
    "# Native Chromium UI acceptance",
    "",
    "Run: " + runId,
    "Browser: " + report.environment.browser_version,
    "Base: " + base,
    "",
    "| Scenario | Result | Evidence / error |",
    "| --- | --- | --- |",
    ...report.scenarios.map(
      (s) =>
        "| " +
        s.name.replaceAll("|", "/") +
        " | " +
        s.status +
        " | " +
        (s.error ?? s.reason ?? JSON.stringify(s.evidence ?? {}))
          .replaceAll("|", "/")
          .replaceAll("\n", " ")
          .slice(0, 600) +
        " |",
    ),
    "",
    "## Console / request diagnostic coverage",
    JSON.stringify(report.summary, null, 2),
    "",
    "No real cloud probes. Browser and every owned context were closed.",
  ];
  await fs.writeFile(path.join(artifactDir, "summary.md"), markdown.join("\n"));
  console.log(
    "REPORT",
    path.relative(process.cwd(), path.join(artifactDir, "report.json")),
  );
  console.log("SUMMARY", JSON.stringify(report.summary));
  if (report.fatal || report.summary.failed || report.summary.not_run)
    process.exitCode = 1;
}
