import { Suspense, lazy, useEffect, useState, type FormEvent } from "react";
import {
  BrowserRouter,
  Link,
  NavLink,
  Navigate,
  Route,
  Routes,
  useLocation,
  useNavigate,
} from "react-router-dom";
import { createRoot } from "react-dom/client";
import { api, mutate } from "./api";
import { text, roleLabels, str } from "./data";
import { useOperation } from "./hooks";
import { SessionProvider, useSession } from "./session";
import { Reauthentication } from "./reauthentication";
import {
  Alert,
  Button,
  Empty,
  ErrorState,
  Field,
  Icon,
  Loading,
  Logo,
} from "./ui";
import "./global.css";
import s from "./dashboard.module.css";
const Overview = lazy(() => import("./pages/overview"));
const Files = lazy(() => import("./pages/files"));
const Upload = lazy(() => import("./pages/upload"));
const Reviews = lazy(() => import("./pages/reviews"));
const Search = lazy(() => import("./pages/search"));
const Reference = lazy(()=>import("./pages/reference"));
const Knowledge = lazy(() => import("./pages/knowledge"));
const Spaces = lazy(() => import("./pages/spaces"));
const Organization = lazy(() => import("./pages/organization"));
const Storage = lazy(() => import("./pages/storage"));
const Governance = lazy(() => import("./pages/governance"));
const Profile = lazy(() => import("./pages/profile"));
const AccountAccess = lazy(() => import("./pages/account-access"));
const Lifecycle=lazy(()=>import("./pages/lifecycle").then(m=>({default:m.GovernanceLifecyclePage})));
const Declassification=lazy(()=>import("./pages/declassification"));
const GovernanceFinal=lazy(()=>import("./pages/governance-final"));
const Admin = lazy(() => import("./pages/admin"));
const EmergencyConsole=lazy(()=>import("./pages/emergency-console"));
const GroupHistory=lazy(()=>import("./pages/group-history"));
const EnhancementSettings=lazy(()=>import("./pages/enhancement-settings"));
const OperationCenter=lazy(()=>import("./pages/operation-center"));
const ProcessingTools=lazy(()=>import("./pages/processing-tools"));
const AutomationCenter=lazy(()=>import("./pages/automation-center"));
const StorageAdvanced=lazy(()=>import("./pages/storage-advanced"));
const EnterpriseAccess=lazy(()=>import("./pages/enterprise-access"));
const SsoLoginForm=lazy(()=>import("./pages/enterprise-access").then(m=>({default:m.SsoLoginForm})));

type Item = {
  path: string;
  label: string;
  icon: string;
  action?: string;
  roles?: string[];
};
const sections: { title: string; items: Item[] }[] = [
  {
    title: "工作空间",
    items: [
      { path: "overview", label: "工作总览", icon: "grid" },
      { path: "files", label: "文件资料", icon: "file" },
      { path: "search", label: "检索与引用", icon: "search" },
      { path: "knowledge", label: "知识条目", icon: "book" },
      { path: "upload", label: "贡献资料", icon: "upload" },
      {path:"operations",label:"操作恢复中心",icon:"clock"},
      {path:"processing",label:"有据问答与处理",icon:"search"},
      {path:"automation",label:"定时归档与告警",icon:"clock"},
    ],
  },
  {
    title: "治理与协作",
    items: [
      {
        path: "reviews",
        label: "企业审核",
        icon: "shield",
        action: "review",
        roles: ["tenant_admin", "operator", "publisher"],
      },
      { path: "spaces", label: "空间管理", icon: "box" },
      {path:"emergency",label:"紧急安全暂停",icon:"shield",roles:["tenant_admin"]},
      {path:"enhancements",label:"企业增强配置",icon:"settings",roles:["tenant_admin"]},
      {path:"storage-advanced",label:"存储增强与取回",icon:"box",roles:["tenant_admin"]},
      {path:"enterprise-access",label:"身份与多因素",icon:"shield"},
      {
        path: "tags",
        label: "标签与规则",
        icon: "tag",
        action: "manage",
        roles: ["tenant_admin", "operator", "space_manager"],
      },
      {
        path: "members",
        label: "企业成员",
        icon: "users",
        action: "manage",
        roles: ["tenant_admin"],
      },
      {
        path: "groups",
        label: "部门与项目组",
        icon: "users",
        action: "manage",
        roles: ["tenant_admin"],
      },
      {
        path: "storage",
        label: "存储与对象桶",
        icon: "box",
        action: "storage",
        roles: ["tenant_admin"],
      },
      { path: "tasks", label: "处理任务", icon: "clock" },
      { path: "access", label: "调档申请", icon: "link" },
      { path:"invitations",label:"有限发现邀请",icon:"link" },
      { path:"directories",label:"目录归档",icon:"box" },
      { path:"retention",label:"回收与保留",icon:"shield",roles:["tenant_admin"] },
      { path:"declassification",label:"脱敏独立发布",icon:"shield",roles:["tenant_admin"] },
      {path:"audit-integrity",label:"审计校验与冻结",icon:"shield",roles:["tenant_admin","auditor"]},
      {path:"takeovers",label:"个人工作区接管",icon:"users",roles:["tenant_admin"]},
      {path:"delegations",label:"审核职责委派",icon:"users",roles:["tenant_admin","operator","publisher"]},
      {
        path: "audit",
        label: "访问审计",
        icon: "shield",
        action: "audit",
        roles: ["tenant_admin", "auditor"],
      },
      {
        path: "handoffs",
        label: "资产交接",
        icon: "users",
        action: "manage",
        roles: ["tenant_admin"],
      },
      {
        path: "settings",
        label: "企业设置",
        icon: "settings",
        action: "manage",
        roles: ["tenant_admin"],
      },
    ],
  },
];
function Login() {
  const session = useSession();
  const location = useLocation();
  const navigate = useNavigate();
  const op = useOperation();
  const platform =
    location.pathname.startsWith("/admin") ||
    new URLSearchParams(location.search).get("platform") === "1";
  useEffect(()=>{if(new URLSearchParams(location.search).get("mfa")==="1")void session.restoreMfa().catch(()=>{});},[location.search]);
  async function completeMfa(event:FormEvent<HTMLFormElement>){event.preventDefault();const form=event.currentTarget,fd=new FormData(form),otp=String(fd.get("otp")||""),recovery=String(fd.get("recovery_code")||"");form.reset();await op.run(async()=>{await session.completeMfa(otp,recovery);const returnTo=new URLSearchParams(location.search).get("returnTo");if(returnTo&&new RegExp("^/oidc/interaction/[A-Za-z0-9_-]{1,128}$").test(returnTo))window.location.assign(returnTo);else navigate(platform?"/admin/tenants":"/app/overview",{replace:true});return{request_id:"",data:{authenticated:true}};});}
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const email = String(fd.get("email") ?? ""),
      password = String(fd.get("password") ?? "");
    e.currentTarget.reset();
    await op.run(async () => {
      const authenticated=await session.login(email,password,platform);
      if(!authenticated)return{request_id:"",data:{mfa_required:true}};
      const returnTo = new URLSearchParams(location.search).get("returnTo");
      if (
        returnTo &&
        /^\/oidc\/interaction\/[A-Za-z0-9_-]{1,128}$/.test(returnTo)
      ) {
        window.location.assign(returnTo);
      } else
        navigate(platform ? "/admin/tenants" : "/app/overview", {
          replace: true,
        });
      return { request_id: "", data: {mfa_required:false} };
    });
  }
  return (
    <div className={s.loginPage}>
      <a href="/" className={s.loginLogo}>
        <Logo />
      </a>
      <div className={s.loginIntro}>
        <span>ZHIXU WORKSPACE</span>
        <h1>
          知识有序，
          <br />
          协作有界。
        </h1>
        <p>
          用你的企业账号继续。
          <br />
          每一份资料，只在合适的范围内流动。
        </p>
        <div>版本 · 可见范围 · 访问链</div>
      </div>
      {session.mfaChallenge?<form key="mfa-challenge" className={s.loginForm} onSubmit={completeMfa}><span className={s.eyebrow}>MULTI-FACTOR CHECK</span><h2>完成多因素身份验证</h2><p>密码已验证。请输入验证器验证码或一次性恢复码，二选一。未完成前没有完整登录会话。</p><Field label="六位验证码"><input name="otp" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} autoComplete="one-time-code" autoFocus/></Field><Field label="一次性恢复码"><input name="recovery_code" type="password" autoComplete="off" maxLength={100}/></Field><ErrorState error={op.error}/><Button type="submit" variant="primary" disabled={op.pending}>{op.pending?"正在验证…":"完成验证并继续"}</Button><Button onClick={()=>session.cancelMfa()} disabled={op.pending}>取消并重新登录</Button><small>验证码只随本次同源请求提交，不写入浏览器存储。</small></form>:<form key="password-login" className={s.loginForm} onSubmit={submit}>
        <span className={s.eyebrow}>
          {platform ? "PLATFORM ADMIN" : "ENTERPRISE WORKSPACE"}
        </span>
        <h2>{platform ? "平台管理登录" : "登录企业工作台"}</h2>
        <p>使用管理员为你开通的账号，没有默认密码。</p>
        <Field label="邮箱" required>
          <input
            type="email"
            name="email"
            autoComplete="username"
            required
            maxLength={254}
          />
        </Field>
        <Field label="密码" required>
          <input
            type="password"
            name="password"
            autoComplete="current-password"
            required
            maxLength={256}
          />
        </Field>
        <ErrorState error={op.error} />
        <Button type="submit" variant="primary" disabled={op.pending}>
          {op.pending ? "正在验证身份…" : "登录并继续"}
          <Icon name="arrow" size={16} />
        </Button>
        <small>会话使用同源 Cookie。浏览器不保存你的密码或 OAuth token。</small>
        <Link to="/account/reset-request" className={s.loginAlternate}>忘记密码 / 安全恢复账号</Link>
        <Link to="/account/invitation" className={s.loginAlternate}>接受管理员安全交付的邀请</Link>
        <a
          href={platform ? "/login" : "/login?platform=1"}
          className={s.loginAlternate}
        >
          {platform ? "企业成员登录" : "平台管理入口"}
        </a>
        <a href="/contact" className={s.loginAlternate}>
          需要开通企业？联系部署运营方
        </a>
      </form>}
      {!platform&&!session.mfaChallenge&&<Suspense fallback={<Loading/>}><SsoLoginForm/></Suspense>}
    </div>
  );
}
function TenantPicker() {
  const session = useSession();
  const op = useOperation();
  return (
    <div className={s.contextPicker}>
      <Logo />
      <h1>选择企业工作区</h1>
      <p>切换会重新验证成员资格，不会携带上一企业的资料。</p>
      <ErrorState error={op.error} />
      {session.tenants.length ? (
        <div className={s.tenantCards}>
          {session.tenants.map((t) => (
            <Button
              key={str(t, "id")}
              onClick={() =>
                void op.run(async () => {
                  await session.switchTenant(str(t, "id"));
                  return { request_id: "", data: {} };
                })
              }
              disabled={op.pending}
            >
              <Icon name="box" />
              {text(t.name)}
              <Icon name="arrow" />
            </Button>
          ))}
        </div>
      ) : (
        <Empty
          title="尚未加入企业"
          description="请联系管理员添加成员资格，平台管理权限不会自动授予企业资料权限。"
        />
      )}
      <Button onClick={() => void session.logout()}>退出登录</Button>
    </div>
  );
}
function Shell() {
  const session = useSession();
  const location = useLocation();
  const navigate = useNavigate();
  const [mobile, setMobile] = useState(false);
  const op = useOperation();
  const platform = location.pathname.startsWith("/admin");
  useEffect(() => {
    setMobile(false);
    const item = sections
      .flatMap((s) => s.items)
      .find((i) => location.pathname.startsWith("/app/" + i.path));
    document.title =
      (platform ? "平台管理" : (item?.label ?? "个人账户")) + " · 知序";
  }, [location.pathname]);
  if (session.loading) return <Loading label="正在验证当前会话…" />;
  if (!session.actor) return <Login />;
  if (platform && !session.actor.platform_admin)
    return (
      <div className={s.contextPicker}>
        <ErrorState
          error={
            new Error("当前身份不是平台管理员。企业权限不授予平台管理能力。")
          }
        />
        <Link to="/app/overview">返回企业工作区</Link>
      </div>
    );
  if (!platform && !session.actor.tenant_id) return <TenantPicker />;
  const currentTenant = session.tenants.find(
    (t) => str(t, "id") === session.actor?.tenant_id,
  );
  async function switchTo(id: string) {
    await op.run(async () => {
      await session.switchTenant(id);
      navigate("/app/overview");
      return { request_id: "", data: {} };
    });
  }
  return (
    <div className={s.shell}>
      <a className="skipLink" href="#workspace-main">
        跳至主要内容
      </a>
      {mobile && (
        <button
          className={s.backdrop}
          aria-label="关闭导航"
          onClick={() => setMobile(false)}
        />
      )}
      <aside className={s.sidebar + (mobile ? " " + s.sidebarOpen : "")}>
        <a href="/" className={s.brand}>
          <Logo />
        </a>
        <div className={s.workspaceType}>
          <span />
          {platform ? "平台运营控制台" : "企业知识工作区"}
        </div>
        <nav className={s.sideNav} aria-label="工作区导航">
          {platform ? (
            <div>
              <span className={s.navHeading}>平台管理</span>
              <NavLink to="/admin/tenants">
                <Icon name="box" />
                企业管理
              </NavLink>
              <NavLink to="/admin/demo-requests">
                <Icon name="users" />
                演示申请
              </NavLink>
            </div>
          ) : (
            sections.map((section) => (
              <div key={section.title}>
                <span className={s.navHeading}>{section.title}</span>
                {section.items
                  .filter(
                    (item) =>
                      !item.action || session.can(item.action, item.roles),
                  )
                  .map((item) => (
                    <NavLink key={item.path} to={"/app/" + item.path}>
                      <Icon name={item.icon} size={18} />
                      {item.label}
                    </NavLink>
                  ))}
              </div>
            ))
          )}
        </nav>
        <div className={s.sideBottom}>
          <Icon name="shield" size={16} />
          <span>
            {platform ? "租户管理不授客户正文权" : "当前权限 · 服务端逐次判定"}
          </span>
          <a href="/developers">
            帮助与接入 <Icon name="arrow" size={14} />
          </a>
        </div>
      </aside>
      <div className={s.mainShell}>
        <header className={s.topbar}>
          <Button
            variant="ghost"
            className={s.menuButton}
            aria-label="展开工作区导航"
            aria-expanded={mobile}
            onClick={() => setMobile(!mobile)}
          >
            <Icon name="menu" />
          </Button>
          {platform ? (
            <span className={s.tenantLabel}>平台管理 · 独立作用域</span>
          ) : (
            <label className={s.tenantSelect}>
              <span>当前企业</span>
              <select
                aria-label="切换当前企业"
                value={session.actor.tenant_id ?? ""}
                onChange={(e) => void switchTo(e.target.value)}
                disabled={op.pending}
              >
                {session.tenants.map((t) => (
                  <option key={str(t, "id")} value={str(t, "id")}>
                    {text(t.name)}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div className={s.topActions}>
            {!platform && (
              <Link to="/app/search" aria-label="搜索企业资料">
                <Icon name="search" />
              </Link>
            )}
            {session.actor.platform_admin && (
              <a href={platform ? "/app/overview" : "/admin/tenants"}>
                {platform ? "企业工作区" : "平台管理"}
              </a>
            )}
            <Link to="/app/profile" className={s.userLink}>
              <span>
                {session.actor.name?.slice(0, 1) ||
                  session.actor.email.slice(0, 1).toUpperCase()}
              </span>
              <div>
                <strong>{session.actor.name || session.actor.email}</strong>
                <small>
                  {platform
                    ? "平台管理员"
                    : session.actor.roles
                        .map((r) => roleLabels[r] ?? r)
                        .join(" · ")}
                </small>
              </div>
            </Link>
            <Button
              variant="ghost"
              onClick={() =>
                void op.run(async () => {
                  await session.logout();
                  return { request_id: "", data: {} };
                })
              }
              disabled={op.pending}
            >
              退出
            </Button>
          </div>
        </header>
        <main id="workspace-main" className={s.main} key={session.generation}>
          <ErrorState error={op.error} />
          <Suspense fallback={<Loading />}>
            <Routes>
              <Route path="/app/overview" element={<Overview />} />
              <Route path="/app/emergency" element={<EmergencyConsole/>}/>
              <Route path="/app/groups/:id/history" element={<GroupHistory/>}/>
              <Route path="/app/enhancements" element={<EnhancementSettings/>}/>
              <Route path="/app/operations" element={<OperationCenter/>}/>
              <Route path="/app/processing" element={<ProcessingTools/>}/>
              <Route path="/app/automation" element={<AutomationCenter/>}/>
              <Route path="/app/storage-advanced" element={<StorageAdvanced/>}/>
              <Route path="/app/enterprise-access" element={<EnterpriseAccess/>}/>
              <Route path="/app/files" element={<Files />} />
              <Route path="/app/files/:id" element={<Files />} />
              <Route path="/app/upload" element={<Upload />} />
              <Route path="/app/reviews" element={<Reviews />} />
              <Route path="/app/search" element={<Search />} />
              <Route path="/app/references" element={<Reference/>}/>
              <Route path="/app/knowledge/*" element={<Knowledge />} />
              <Route path="/app/spaces" element={<Spaces />} />
              <Route
                path="/app/members"
                element={<Organization kind="members" />}
              />
              <Route
                path="/app/groups"
                element={<Organization kind="groups" />}
              />
              <Route path="/app/storage" element={<Storage />} />
              {["tags", "tasks", "access", "audit", "settings"].map(
                (kind) => (
                  <Route
                    key={kind}
                    path={"/app/" + kind}
                    element={<Governance kind={kind} />}
                  />
                ),
              )}
              {(["invitations","handoffs","retention","trash","directories"] as const).map(mode=><Route key={mode} path={"/app/"+mode} element={<Lifecycle mode={mode}/>}/>)}
              <Route path="/app/declassification" element={<Declassification/>}/>
              {(["audit-integrity","takeovers","delegations"] as const).map(mode=><Route key={mode} path={"/app/"+mode} element={<GovernanceFinal mode={mode}/>}/>)}
              <Route path="/app/profile" element={<Profile />} />
              <Route path="/app/account-access" element={<AccountAccess />} />
              <Route path="/admin/:section" element={<Admin />} />
              <Route
                path="/app"
                element={<Navigate to="/app/overview" replace />}
              />
              <Route
                path="/admin"
                element={<Navigate to="/admin/tenants" replace />}
              />
              <Route
                path="*"
                element={
                  <Empty
                    title="未找到这个工作区页面"
                    action={
                      <Link to={platform ? "/admin/tenants" : "/app/overview"}>
                        返回总览
                      </Link>
                    }
                  />
                }
              />
            </Routes>
          </Suspense>
          <footer className={s.workspaceFooter}>
            <span>
              知序 ·{" "}
              {platform
                ? "平台与企业职责分离"
                : text(currentTenant?.name, "当前企业")}
            </span>
            <span>仅展示当前身份有权访问的资料</span>
          </footer>
        </main>
      </div>
    </div>
  );
}
function App() {
  const location = useLocation();
  if (location.pathname.startsWith("/account/")) return <Suspense fallback={<Loading />}><AccountAccess key={location.pathname} /></Suspense>;
  return location.pathname === "/login" ? <Login /> : <Shell />;
}
createRoot(document.getElementById("root")!).render(
  <BrowserRouter>
    <SessionProvider>
      <App />
      <Reauthentication />
    </SessionProvider>
  </BrowserRouter>,
);
