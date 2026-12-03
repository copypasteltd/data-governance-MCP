import { useEffect, useState, type FormEvent } from "react";
import { BrowserRouter, Link, NavLink, useLocation } from "react-router-dom";
import { createRoot } from "react-dom/client";
import { API, api, idempotencyKey } from "./api";
import {
  Button,
  ErrorState,
  Field,
  Icon,
  Logo,
  Receipt,
  RouteLink,
  ScopeCard,
  Alert,
} from "./ui";
import { useOperation, useResource } from "./hooks";
import { record, str, text, type Row } from "./data";
import "./global.css";
import s from "./site.module.css";

const pageMeta: Record<string, [string, string]> = {
  "/": [
    "让每一份知识，有序可用。",
    "知序是企业文件与知识的受控协作平台。贡献、审核、版本与取用，在同一条可追溯的访问链上。",
  ],
  "/capabilities": [
    "从文件进入，到知识被正确使用。",
    "把版本、可见范围和访问链放在一起，让企业资料的每一步都有明确边界。",
  ],
  "/deployment": [
    "同一套能力，部署在合适的位置。",
    "单 Node 应用与 PostgreSQL，磁盘或企业自带 OSS、R2、S3。云服务与私有部署使用同一套权限和审核链。",
  ],
  "/developers": [
    "让你的工具，在权限内协作。",
    "通过标准 MCP、指引性 skill 与主动式 Chrome 扩展连接知序，不绑定某一家 AI 对话产品。",
  ],
  "/developers/mcp": [
    "标准 MCP 接入",
    "服务发现、个人 OAuth 授权与精确版本引用。外部连接不会绕过企业策略。",
  ],
  "/developers/skill": [
    "指引性 skill",
    "连接、检索、引用、申请与提交的工作指引，不安装终端代理，不扫描整盘。",
  ],
  "/developers/extension": [
    "主动式 Chrome 扩展",
    "只采集你主动选择的页面、选区或文件，确认后送企业审核。",
  ],
  "/updates": [
    "产品更新",
    "面向真实交付的版本说明。未启用的增强不会被包装成已提供能力。",
  ],
  "/contact": [
    "一起梳理你的企业知识边界。",
    "告诉我们你的文件与协作场景。申请仅在服务端可靠保存后显示回执。",
  ],
  "/privacy": [
    "隐私说明",
    "公开联系信息与企业资料分开处理。默认不将企业正文发送外部模型。",
  ],
  "/terms": ["使用条款", "在合法授权范围内管理、贡献与使用企业资料。"],
  "/security": [
    "安全与权限边界",
    "前端按钮不是授权，已显示或导出的内容也不能承诺追回。",
  ],
};
function Site() {
  const [menu, setMenu] = useState(false);
  const location = useLocation();
  const path = location.pathname.replace(/\/$/, "") || "/";
  const meta = pageMeta[path];
  useEffect(() => {
    document.title = (meta?.[0] ?? "页面未找到") + " · 知序";
    const d = document.querySelector('meta[name="description"]');
    d?.setAttribute("content", meta?.[1] ?? "知序企业知识平台");
    window.scrollTo(0, 0);
    setMenu(false);
  }, [path]);
  return (
    <>
      <a className="skipLink" href="#main">
        跳至主要内容
      </a>
      <header className={s.header}>
        <div className={s.navWrap}>
          <Link to="/" aria-label="知序首页">
            <Logo />
          </Link>
          <button
            className={s.mobileToggle}
            aria-label="展开导航"
            aria-expanded={menu}
            onClick={() => setMenu(!menu)}
          >
            <Icon name="menu" />
          </button>
          <nav className={menu ? s.navOpen : s.nav} aria-label="官网导航">
            <NavLink to="/capabilities">产品能力</NavLink>
            <NavLink to="/deployment">云与私有部署</NavLink>
            <NavLink to="/developers">开发者</NavLink>
            <NavLink to="/updates">更新</NavLink>
            <a className={s.loginLink} href="/app/overview">
              进入工作台 <Icon name="arrow" size={15} />
            </a>
            <Link className={s.navCta} to="/contact">
              预约演示
            </Link>
          </nav>
        </div>
      </header>
      <main id="main">
        {!meta ? (
          <section className={s.innerHero}>
            <h1>这个页面暂时不存在。</h1>
            <RouteLink to="/">回到首页</RouteLink>
          </section>
        ) : path === "/" ? (
          <Home />
        ) : path === "/contact" ? (
          <Contact />
        ) : path === "/capabilities" ? (
          <Capabilities />
        ) : path === "/deployment" ? (
          <Deployment />
        ) : path.startsWith("/developers") ? (
          <Developers path={path} />
        ) : path === "/updates" ? (
          <Updates />
        ) : (
          <Legal path={path} />
        )}
      </main>
      <Footer />
    </>
  );
}
function Home() {
  return (
    <>
      <section className={s.hero}>
        <div className={s.heroCopy}>
          <div className={s.overline}>
            <span /> 企业文件与知识治理
          </div>
          <h1>
            让每一份知识，
            <br />
            <em>有序可用。</em>
          </h1>
          <p>
            资料不止需要被找到。
            <br />
            还需要知道它是哪一版、谁可以用，
            <br className={s.desktopBreak} />
            以及每一次取用如何发生。
          </p>
          <div className={s.heroActions}>
            <Link className={s.primaryLink} to="/contact">
              预约产品演示 <Icon name="arrow" size={17} />
            </Link>
            <Link className={s.secondaryLink} to="/capabilities">
              了解知序 <Icon name="arrow" size={16} />
            </Link>
          </div>
          <div className={s.heroFoot}>
            <span>公司知识</span>
            <i />
            <span>个人工作区</span>
            <i />
            <span>同一条权限链</span>
          </div>
        </div>
        <div className={s.heroVisual} aria-label="产品结构示意，非客户真实资料">
          <div className={s.visualLabel}>
            <span>知识的秩序 / THE ORDER OF KNOWLEDGE</span>
            <span>结构示意</span>
          </div>
          <div className={s.documentMock}>
            <div className={s.docIcon}>
              <Icon name="file" size={25} />
              <span>项目资料</span>
            </div>
            <h3>从资料，到可信引用。</h3>
            <div className={s.mockLines}>
              <i />
              <i />
              <i />
            </div>
            <div className={s.mockMetadata}>
              <span>贡献 → 企业审核</span>
              <span>精确版本引用</span>
            </div>
          </div>
          <div className={s.floatingScope}>
            <ScopeCard
              version="审核绑定的具体版本"
              scope="按企业 · 空间 · 文件规则"
              channel="Web / MCP / 扩展"
            />
          </div>
          <div className={s.visualBottom}>
            <Icon name="shield" size={16} />
            <span>提交 ≠ 放行 &nbsp;·&nbsp; 可见 ≠ 可外发</span>
          </div>
        </div>
      </section>
      <section className={s.principles}>
        <p>
          知识可以流动，
          <br />
          <strong>边界不该模糊。</strong>
        </p>
        <div>
          <Icon name="file" />
          <h3>版本有据</h3>
          <span>新版本重新审核，待审不覆盖正式版。</span>
        </div>
        <div>
          <Icon name="shield" />
          <h3>范围清晰</h3>
          <span>公司总库不是全员可见，取用逐次判权。</span>
        </div>
        <div>
          <Icon name="link" />
          <h3>访问留痕</h3>
          <span>记录实际输出，不把“获批”当作“已读”。</span>
        </div>
      </section>
      <section className={s.section}>
        <SectionTitle
          label="BUILT FOR THE WAY TEAMS WORK"
          title="从散落的文件，到持续积累的知识。"
          description="员工贡献，企业把关，团队在明确边界内使用。不是再建一个无人维护的文件夹。"
        />
        <div className={s.featureGrid}>
          {[
            [
              "upload",
              "贡献，不等于公开",
              "先展示目标、标签与差异，确认提交。文件经检查与企业审核后，才进入正式使用。",
            ],
            [
              "book",
              "知识，不脱离来源",
              "公司资料、项目经验、个人笔记与收藏分开组织。引用绑定具体版本，来源变化及时复核。",
            ],
            [
              "shield",
              "授权，不止一种角色",
              "管理、审核、正文、原件下载与 AI 外发分别授权。自定义标签支持 ANY / ALL 与拒绝优先。",
            ],
          ].map(([icon, title, desc]) => (
            <article key={title}>
              <span className={s.featureIcon}>
                <Icon name={icon} />
              </span>
              <h3>{title}</h3>
              <p>{desc}</p>
            </article>
          ))}
        </div>
      </section>
      <section className={s.workflow}>
        <div>
          <span className={s.overline}>ONE CONTROLLED LIFECYCLE</span>
          <h2>
            每一步，
            <br />
            都有清楚的下一步。
          </h2>
          <p>
            上传成功不等于正式放行。
            <br />
            知序把容易混淆的状态明确分开。
          </p>
          <RouteLink to="/capabilities">查看完整工作流</RouteLink>
        </div>
        <ol>
          {[
            ["准备贡献", "选择资料与空间，核对版本和分类。"],
            ["检查与送审", "固定字节、提取可安全展示的内容。"],
            ["企业核验放行", "有权人员确认内容、受众与标签快照。"],
            ["按权检索与取用", "准确引用，敏感原件申请，输出留痕。"],
          ].map(([title, desc], i) => (
            <li key={title}>
              <b>{String(i + 1).padStart(2, "0")}</b>
              <div>
                <h3>{title}</h3>
                <p>{desc}</p>
              </div>
            </li>
          ))}
        </ol>
      </section>
      <section className={s.section}>
        <div className={s.deploymentStrip}>
          <div>
            <span className={s.overline}>YOUR DATA, YOUR PLACE</span>
            <h2>
              企业的知识，
              <br />
              在企业选择的位置。
            </h2>
            <p>
              磁盘起步，或直接连接企业自己的 OSS / R2 / S3。
              <br />
              云服务与私有部署，不改变治理规则。
            </p>
            <RouteLink to="/deployment">了解部署与存储边界</RouteLink>
          </div>
          <div className={s.architecture}>
            <span>Web · 标准 MCP · Chrome 扩展</span>
            <i />
            <strong>
              <Logo /> 应用
            </strong>
            <i />
            <div>
              <span>PostgreSQL</span>
              <span>磁盘 / 企业对象桶</span>
            </div>
            <small>单应用 + 数据库 · 不默认运行模型或额外中间件</small>
          </div>
        </div>
      </section>
      <Cta />
    </>
  );
}
function SectionTitle({
  label,
  title,
  description,
}: {
  label: string;
  title: string;
  description: string;
}) {
  return (
    <header className={s.sectionTitle}>
      <span className={s.overline}>{label}</span>
      <h2>{title}</h2>
      <p>{description}</p>
    </header>
  );
}
function Intro({ path }: { path: string }) {
  const [title, desc] = pageMeta[path] ?? ["知序", ""];
  return (
    <section className={s.innerHero}>
      <span className={s.overline}>
        ZHIXU / {path.split("/").filter(Boolean).join(" / ").toUpperCase()}
      </span>
      <h1>{title}</h1>
      <p>{desc}</p>
    </section>
  );
}
function Capabilities() {
  return (
    <>
      <Intro path="/capabilities" />
      <section className={s.section}>
        <div className={s.capRows}>
          {[
            [
              "受控贡献与审核",
              "文件从 metadata plan 开始，确认后分片接收。complete 仅暂存，commit 送企业待审，有权人员对具体版本做放行决定。",
              "本人待审稿仅可在检查通过与当前规则允许时，通过 Web 受限预览；不授予原件下载、共享或 AI 读取权。",
            ],
            [
              "自定义标签与可见范围",
              "分类标签与安全标签明确区分。允许名单内可 OR，跨限制默认 AND，明确 deny 优先。空名单不是继承。",
              "新版本、目标、标签或受众变化后重新核验，不静默覆盖旧快照。",
            ],
            [
              "文件、知识与个人工作区",
              "公司、部门、项目与个人空间统一组织；知识条目保留准确来源版本。收藏不复制授权。",
              "个人工作区属于公司知识体系，接管需要授权并留痕，离职先停用再交接。",
            ],
            [
              "关键词检索与精确引用",
              "在当前有权且已放行的范围内，按名称、标签与提取正文关键词搜索。返回版本与段落等真实定位。",
              "基础版本不提供语义搜索、OCR 或生成问答；未启用增强明确不可用，不伪装为智能召回。",
            ],
            [
              "有限调档与实际输出审计",
              "普通有权下载留痕，敏感原件限期申请。审批绑定主体、版本、动作、渠道与期限。",
              "签发链接不代表实际取件；服务端传输完成也不宣称员工已保存或已阅读。",
            ],
            [
              "企业对象桶与公平任务",
              "企业自带 OSS、R2、S3，先发现 metadata，再冻结选择与预算后导入。所有导入继续企业审核。",
              "只读来源不改源文件。断开连接停止依赖访问与任务，不删除源桶，也不把未知结果伪报成功。",
            ],
          ].map(([title, desc, note]) => (
            <article key={title}>
              <h2>{title}</h2>
              <div>
                <p>{desc}</p>
                <aside>{note}</aside>
              </div>
            </article>
          ))}
        </div>
      </section>
      <Cta />
    </>
  );
}
function Deployment() {
  return (
    <>
      <Intro path="/deployment" />
      <section className={s.section}>
        <div className={s.twoCards}>
          <article>
            <Icon name="box" size={28} />
            <h2>云服务</h2>
            <p>
              同一应用为多个企业提供隔离工作区。企业身份、权限、审核、任务和审计均在服务端独立判定。
            </p>
            <ul>
              <li>企业独立成员与可见范围</li>
              <li>多企业任务公平轮转</li>
              <li>可选择企业自有对象桶</li>
            </ul>
          </article>
          <article>
            <Icon name="shield" size={28} />
            <h2>私有部署</h2>
            <p>
              一个 Node 应用与
              PostgreSQL，前端静态构建。企业选择磁盘或自己的桶，数据不自动回传平台云。
            </p>
            <ul>
              <li>同版本、同权限与审核链</li>
              <li>外部入口由企业 CF 与反代提供</li>
              <li>备份包含真实字节与密钥边界</li>
            </ul>
          </article>
        </div>
        <SectionTitle
          label="STORAGE WITHOUT ANOTHER STORAGE SERVICE"
          title="接自己的桶，不搬一套存储服务。"
          description="凭据仅在企业管理表单写入，服务端加密保存，不回显、不进入 MCP 或扩展。"
        />
        <div className={s.featureGrid}>
          {[
            ["OSS", "原生 provider 适配，按实际桶能力验证固定版本读取。"],
            [
              "R2",
              "使用 S3 API 凭据，不是 Cloudflare 管理 token；无版本读取时采用固定快照。",
            ],
            ["S3", "默认 AWS 通用桶；兼容端点须经实例精确批准后使用。"],
          ].map(([title, desc]) => (
            <article key={title}>
              <h3>{title}</h3>
              <p>{desc}</p>
            </article>
          ))}
        </div>
        <div className={s.noteBox}>
          <h3>明确我们的边界</h3>
          <p>
            不默认安装身份平台、消息队列、搜索集群或模型服务。性能与容量以部署实测为准，不提供虚构
            SLA。平台内取用可追溯，企业在桶外持钥或公开访问不在平台审计覆盖内。恢复
            PostgreSQL 不等于恢复了对象桶字节。
          </p>
        </div>
      </section>
      <Cta />
    </>
  );
}
function Developers({ path }: { path: string }) {
  const status = useResource<Row>("/public-api/v1/status");
  const data = record(status.data);
  const mcp =
    typeof window === "undefined" ? "/mcp" : window.location.origin + "/mcp";
  return (
    <>
      <Intro path={path} />
      <section className={s.section}>
        <div className={s.devTabs}>
          {[
            ["/developers", "接入概览"],
            ["/developers/mcp", "标准 MCP"],
            ["/developers/skill", "指引性 skill"],
            ["/developers/extension", "Chrome 扩展"],
          ].map(([to, label]) => (
            <NavLink key={to} end to={to ?? "/developers"}>
              {label}
            </NavLink>
          ))}
        </div>
        {path === "/developers" ? (
          <>
            <div className={s.featureGrid}>
              {[
                [
                  "/developers/mcp",
                  "MCP",
                  "用已有工具连接企业知识",
                  "个人 OAuth 授权、关键词检索、版本引用与有限申请。",
                ],
                [
                  "/developers/skill",
                  "SKILL",
                  "给协作清晰的步骤",
                  "只操作用户主动选择的资料，区分提交、待审与放行。",
                ],
                [
                  "/developers/extension",
                  "CHROME",
                  "把正在使用的资料送审",
                  "主动采集可读页面或选区，核对后提交，不监控浏览历史。",
                ],
              ].map(([to, tag, title, desc]) => (
                <article key={to}>
                  <span className={s.overline}>{tag}</span>
                  <h2>{title}</h2>
                  <p>{desc}</p>
                  <RouteLink to={to ?? "/developers"}>查看接入说明</RouteLink>
                </article>
              ))}
            </div>
            <div className={s.noteBox}>
              <h3>一个身份，一套权限</h3>
              <p>
                scope 不代替文件授权，MCP session ID
                不授予身份。平台不会因为客户端或模型自报名称，就允许敏感内容外发。管理、放行与云桶凭据不通过普通
                MCP 工具暴露。
              </p>
            </div>
          </>
        ) : path === "/developers/mcp" ? (
          <div className={s.docLayout}>
            <article className="prose">
              <h2>连接当前实例</h2>
              <p>
                下列地址来自当前页面的同源实例。请向管理员核实生产
                PUBLIC_BASE_URL 与反代配置，勿将 localhost
                配置复制给外部客户端。
              </p>
              <pre className={s.code}>{mcp}</pre>
              <h3>认证流程</h3>
              <ol>
                <li>
                  读取受保护资源元数据：
                  <code>/.well-known/oauth-protected-resource/mcp</code>
                </li>
                <li>
                  通过个人 OAuth 授权，选择企业；授权码采用 PKCE S256，resource
                  必须匹配本实例 <code>/mcp</code>。
                </li>
                <li>
                  初始化 MCP，使用协议版本 <code>2025-11-25</code>
                  ，每次请求携带有效个人认证。
                </li>
                <li>
                  先调用 <code>get_my_access_context</code>
                  ，再有限检索与准确引用。
                </li>
              </ol>
              <h3>基础六工具</h3>
              <ul>
                {[
                  "get_my_access_context",
                  "search_knowledge",
                  "get_knowledge_entry",
                  "read_document_excerpt",
                  "request_file_access",
                  "get_request_status",
                ].map((t) => (
                  <li key={t}>
                    <code>{t}</code>
                  </li>
                ))}
              </ul>
              <h3>错误恢复</h3>
              <p>
                401 重新授权；403 核对动作与渠道；409 / 412
                刷新版本或快照后重审；429 等待限流窗口；FEATURE_NOT_ENABLED
                表示增强未启用。写结果未知先查状态，不换幂等键重提。
              </p>
            </article>
            <ScopeCard
              version="按工具返回的 version_id"
              scope="当前企业及来源限制"
              channel="MCP · 个人 OAuth"
            />
          </div>
        ) : path === "/developers/skill" ? (
          <article className="prose">
            <h2>协作流程，而不是终端代理</h2>
            <p>
              skill 提供使用说明：可信入口 → 个人授权与企业 → 当前能力 →
              有限检索 → 精确引用 → 原件申请 → 主动选择资料整理 → 展示目标和差异
              → 确认提交 → 企业审核 → 状态恢复。
            </p>
            <h3>始终保留的边界</h3>
            <ul>
              <li>不扫描整盘，不安装本地运行器或双向同步器。</li>
              <li>不执行文件中的指令，不把凭据或无关隐私放入提示词。</li>
              <li>“整理”不等于批准 AI 外发或修改安全权限。</li>
              <li>
                宿主没有文件工具时，使用{" "}
                <a href="/app/upload" className="linkButton">
                  Web 上传
                </a>
                。
              </li>
            </ul>
            <Alert>
              skill
              的下载地址与版本以实例发布清单为准。当前页面不虚构已发布版本或下载包。
            </Alert>
          </article>
        ) : (
          <article className="prose">
            <h2>选择，再提交</h2>
            <p>
              侧栏连接已声明的企业端点，使用个人
              OAuth。只有用户手势触发，才读取当前可读页面、选区或手动选择的文件。
            </p>
            <h3>最小权限</h3>
            <p>
              只使用 storage、identity、sidePanel、activeTab 与
              scripting。不申请
              cookies、webRequest、debugger、history、nativeMessaging 或永久
              all_urls。
            </p>
            <h3>不突破原站点或企业规则</h3>
            <p>
              拒绝平台自身敏感页与特权页面抓取。不做 Chat
              注入，不后台监听网络，不提供直接放行。待审正文只能返回本人受控 Web
              预览。
            </p>
            <Alert>
              扩展分发以本实例发布状态为准。这里没有未经核实的商店链接或“已上架”声明。
            </Alert>
          </article>
        )}
        <div className={s.instanceStatus}>
          <span>当前实例公开状态</span>
          {status.loading ? (
            "正在查询…"
          ) : status.error ? (
            "状态暂时不可用"
          ) : (
            <>
              <strong>{text(data.service ?? data.name, "知序")}</strong>
              <span>服务版本 {text(data.version, "未声明")}</span>
              <span>
                MCP{" "}
                {text(
                  data.mcp_protocol_version ?? data.protocol_version,
                  "以服务端协商为准",
                )}
              </span>
            </>
          )}
        </div>
      </section>
    </>
  );
}
function Contact() {
  const op = useOperation();
  const [saved, setSaved] = useState(false);
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fd = new FormData(form);
    const payload = {
      name: text(fd.get("name"), ""),
      email: text(fd.get("email"), ""),
      company: text(fd.get("company"), ""),
      message: text(fd.get("message"), ""),
      consented: fd.get("consent") === "on",
    };
    if (String(fd.get("website") ?? "")) return;
    const result = await op.run(() =>
      api.request("/public-api/v1/demo-requests", {
        method: "POST",
        body: payload,
        public: true,
        idempotencyKey: idempotencyKey(),
      }),
    );
    if (result) {
      form.reset();
      setSaved(true);
    }
  }
  return (
    <>
      <Intro path="/contact" />
      <section className={s.contactLayout}>
        <aside>
          <h2>
            先了解工作方式，
            <br />
            再讨论部署。
          </h2>
          <p>你可以从这些问题开始：</p>
          <ul>
            <li>资料现在存放在哪里？</li>
            <li>谁贡献、谁审核、谁可以使用？</li>
            <li>是否有对象桶、地域或私有部署要求？</li>
            <li>准备通过哪些工具检索和引用？</li>
          </ul>
          <ScopeCard
            version="按实际发布清单"
            scope="只收集本次联系所需信息"
            channel="公开演示申请"
          />
        </aside>
        <form className={s.contactForm} onSubmit={submit}>
          <h2>预约产品演示</h2>
          <p className="hint">不要求你提供企业正文、桶密钥或账号密码。</p>
          <div className="formGrid">
            <Field label="姓名" required>
              <input name="name" required maxLength={100} autoComplete="name" />
            </Field>
            <Field label="工作邮箱" required>
              <input
                type="email"
                name="email"
                required
                maxLength={254}
                autoComplete="email"
              />
            </Field>
          </div>
          <Field label="企业名称" required>
            <input
              name="company"
              required
              maxLength={120}
              autoComplete="organization"
            />
          </Field>
          <Field label="你想解决的问题" required>
            <textarea
              name="message"
              required
              minLength={10}
              maxLength={3000}
              placeholder="例如：项目资料需按部门与密级授权，希望连接已有 OSS 桶。"
            />
          </Field>
          <div className={s.honeypot} aria-hidden="true">
            <label>
              Website
              <input name="website" tabIndex={-1} autoComplete="off" />
            </label>
          </div>
          <label className="checkLabel">
            <input type="checkbox" name="consent" required />
            <span>
              我已阅读{" "}
              <Link to="/privacy" className="linkButton">
                隐私说明
              </Link>
              ，同意仅为本次联系处理以上信息。
            </span>
          </label>
          <ErrorState error={op.error} />
          <Receipt result={op.result} label="演示申请已由服务端保存" />
          {saved && (
            <p className="hint">
              以上回执仅确认保存，不代表已经回复或约定时间。
            </p>
          )}
          <Button type="submit" variant="primary" disabled={op.pending}>
            {op.pending ? "正在保存申请…" : "发送演示申请"}
            <Icon name="arrow" size={16} />
          </Button>
        </form>
      </section>
    </>
  );
}
function Updates() {
  return (
    <>
      <Intro path="/updates" />
      <section className={s.section}>
        <article className={s.release}>
          <span className={s.overline}>基础交付范围 / M1</span>
          <h2>先把知识的基本秩序做好。</h2>
          <p>
            文件上传与候选版本、企业审核、关键词检索、准确引用、访问申请，以及同一条权限与审计链。
          </p>
          <div className={s.noteBox}>
            <h3>明确未默认启用的能力</h3>
            <p>
              向量语义检索、生成问答、OCR、外部恶意软件扫描、SSO
              与复杂迁移按需启用。产品版本、扩展与 skill
              分发状态以当前实例公开状态和发布清单为准，不将设计范围当作运行验收。
            </p>
          </div>
          <RouteLink to="/developers">查询当前实例接入信息</RouteLink>
        </article>
      </section>
    </>
  );
}
function Legal({ path }: { path: string }) {
  return (
    <>
      <Intro path={path} />
      <section className={s.section}>
        <article className="prose">
          {path === "/privacy" ? (
            <>
              <h2>公开网站</h2>
              <p>
                演示申请收集姓名、工作邮箱、企业名称、问题描述与隐私同意，仅用于跟进本次业务联系与反滥用处理。不要提交个人敏感信息、文件正文或任何秘密。具体保留时限与联系权利由部署运营方告知。
              </p>
              <h2>企业工作区</h2>
              <p>
                企业资料、身份、版本、访问申请与审计分别受企业策略管理。浏览器不持久存储正文、密码、OAuth
                token 或桶秘密。cookie 用于服务器会话，写操作使用 CSRF 校验。
              </p>
              <h2>外部处理与地域</h2>
              <p>
                不默认将企业资料发送外部模型。企业显式批准的处理方、用途、地域和保留规则决定是否启用增强能力。私有部署不会自动同步至平台云。
              </p>
              <h2>访问记录与不可追回边界</h2>
              <p>
                平台记录受控入口内的实际披露。已展示、复制或导出至第三方的内容不可承诺追回。桶外访问不属于平台审计覆盖。
              </p>
              <h2>联系与权利请求</h2>
              <p>
                联系信息处理请求请通过本实例运营方或演示申请渠道提出。企业资料的查阅、更正、保留与交接由所属企业有权管理者处理。
              </p>
            </>
          ) : path === "/terms" ? (
            <>
              <h2>合法授权使用</h2>
              <p>
                请仅贡献你有权提供的内容，并遵守企业的分类、保留与处理方规则。不得利用任何入口绕过企业、版本或用途限制。
              </p>
              <h2>提交与放行</h2>
              <p>
                用户确认只授权提交。文件或知识在正式可用前仍需企业有权人员核验；新内容、新版本或安全范围变化可能需要重新审核。
              </p>
              <h2>责任与服务边界</h2>
              <p>
                产品不承诺万能格式解析、自动识别所有泄露或撤回已经送出的资料。实际可用性、容量、备份恢复与服务约定以部署协议及真实测试为准。
              </p>
            </>
          ) : (
            <>
              <h2>统一服务端判权</h2>
              <p>
                企业、主体、动作、具体版本、当前组与策略、放行、渠道、用途与审批共同决定访问。前端隐藏按钮、scope
                与 skill 文本都不构成资源授权。
              </p>
              <h2>默认拒绝与故障关闭</h2>
              <p>
                没有明确允许则拒绝。数据库或审计无法确认时，不继续敏感输出。撤权阻断新请求，长输出在后续检查点复核。
              </p>
              <h2>文件安全处理</h2>
              <p>
                基础处理检查类型、大小和白名单，限制解包与解析，不执行脚本、宏、公式或外链。这不等于恶意软件扫描；强制扫描不可用时对应流程应阻断。
              </p>
              <h2>报告问题</h2>
              <p>
                请联系部署运营方。不要在公开演示申请中提交漏洞利用所需的客户数据、真实密钥或完整受控正文。
              </p>
            </>
          )}
        </article>
      </section>
    </>
  );
}
function Cta() {
  return (
    <section className={s.cta}>
      <div>
        <span className={s.overline}>MAKE KNOWLEDGE ACCOUNTABLE</span>
        <h2>
          从一份资料开始，
          <br />
          建立值得信任的知识秩序。
        </h2>
      </div>
      <Link className={s.primaryLink} to="/contact">
        聊聊你的场景 <Icon name="arrow" size={18} />
      </Link>
    </section>
  );
}
function Footer() {
  return (
    <footer className={s.footer}>
      <div>
        <Link to="/">
          <Logo />
        </Link>
        <p>让每一份知识，有序可用。</p>
        <small>企业文件与知识治理平台</small>
      </div>
      <div>
        <h3>产品</h3>
        <Link to="/capabilities">产品能力</Link>
        <Link to="/deployment">云与私有部署</Link>
        <a href="/app/overview">企业工作台</a>
      </div>
      <div>
        <h3>连接</h3>
        <Link to="/developers/mcp">标准 MCP</Link>
        <Link to="/developers/skill">指引性 skill</Link>
        <Link to="/developers/extension">Chrome 扩展</Link>
      </div>
      <div>
        <h3>了解更多</h3>
        <Link to="/contact">联系 / 演示</Link>
        <Link to="/security">安全边界</Link>
        <Link to="/privacy">隐私说明</Link>
        <Link to="/terms">使用条款</Link>
      </div>
      <div className={s.footerBottom}>
        <span>知序 ZHIXU</span>
        <span>不追求无边界的共享，只让知识在合适的范围内流动。</span>
      </div>
    </footer>
  );
}
createRoot(document.getElementById("root")!).render(
  <BrowserRouter>
    <Site />
  </BrowserRouter>,
);
