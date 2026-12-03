# 服务端（SERVER）

[English](<README.en.md>) · [APP](<../app/README.md>) · [ADMIN](<../admin/README.md>) · [Chrome 扩展](<../extension/README.md>)

原生 Node 24/Fastify 单服务，统一承载 Web 静态产物、企业/平台 API、OIDC/OAuth、标准 MCP HTTP 端点及进程内任务；PostgreSQL 保存身份、策略、版本、任务和审计，文件通过受控本地目录或按配置启用的对象存储管理。**APP 与 ADMIN 是同一 Web 构建中的视图，不是另两个服务。**

> 核对日期：2026-12-03（Asia/Taipei）。冻结检查点 v2.16，包版本仍为 0.1.0。此前完整 build/typecheck 退出码 0；有限 16 单元测试与 1 真实 PostgreSQL 故障测试通过；另一个 31 项目标验收是 **21 通过、9 失败、1 取消**。这是部分验收，非生产就绪或全功能通过保证。本次只写文档，未运行数据库、服务或产品测试。

## 1. 架构与代码地图

| 代码入口 | 维护职责 |
|---|---|
| [服务组合](<../../apps/server/src/app.ts>) | Fastify 插件、认证/治理/内容/任务注册、静态 Web、健康检查与关闭 |
| [配置](<../../apps/server/src/config.ts>) | 环境变量、运行前约束；和模板一起核对 |
| [运维 CLI](<../../apps/server/src/cli.ts>) | migrate、bootstrap、register-client |
| [PDP](<../../apps/server/src/authz.ts>) | 当前身份刷新、空间/目录/文件/版本/标签/AI/来源约束 |
| [MCP](<../../apps/server/src/mcp.ts>) | 官方 SDK Streamable HTTP、会话/工具/预算/审计 |
| [Web 路由](<../../apps/web/src/dashboard.tsx>) | /app/* 与 /admin/:section |
| [环境模板](<../../.env.example>) | 无秘密的原生部署和维护变量说明 |
| [根命令](<../../package.json>) | 构建、类型检查、测试与启动 |

服务读取 apps/web/dist 静态产物并对实际浏览器路由回退到对应入口；未知 API 仍返回 404。/health 执行 SELECT 1，只是进程/数据库响应检查，不证明 OIDC、外部存储、解析器、邮件或 AI 已可用。任务随服务运行并在关闭时停止。依据：[挂载与关闭](<../../apps/server/src/app.ts#L88-L110>)。

## 2. 原生运行要求

- Node **24.x**（>=24 <25）、pnpm **10.28.2** 与原生 PostgreSQL。依赖按锁文件安装。不得调度 Docker/WSL 或其他本地虚拟化环境。
- 数据库迁移 owner 与运行角色分离；服务只能使用非 owner、非 superuser、NOBYPASSRLS 的受限角色。迁移/备份/恢复凭据不得注入常驻服务。
- 生产 PUBLIC_BASE_URL 必须是实际 HTTPS origin；TLS/反向代理由部署方提供，没有捆绑入口服务。默认 loopback 监听；非 loopback 需要显式 ALLOW_NON_LOOPBACK 与防火墙边界。
- 预创建仅应用账户可读的密钥文件（POSIX 0600 / Windows 等价 ACL）。SESSION_KEY_FILE 至少 32 字节；STORAGE_MASTER_KEY_FILE 为 32 随机字节的 64 个十六进制字符。OIDC_KEY_FILE 指向私有签名密钥文件。恢复必须保留匹配的历史密钥，不随意生成替代值。
- 生产解析要求 native-strict 隔离；开发进程隔离默认值不是生产替代。通过私有 ENHANCEMENT_CONFIG_FILE 配置符合实际 schema 的能力；主机能力不支持应 fail closed，不为通过启动而关闭安全门槛。

依据：[工具链](<../../package.json#L6-L26>)、[配置模板](<../../.env.example#L1-L56>)、[配置实现](<../../apps/server/src/config.ts>)。

## 3. 配置清单

| 变量 | 含义/安全要求 |
|---|---|
| NODE_ENV、HOST、PORT | 生产模式；默认绑定 127.0.0.1:3000 |
| PUBLIC_BASE_URL | 对外实际 HTTPS 起源，关系到 issuer、受众和回调 |
| DATABASE_URL | 受限运行角色连接；不是迁移 owner |
| DATA_DIR | 专用绝对目录；数据库保存本地路径，恢复保持路径一致 |
| TRUSTED_PROXY | 只列紧邻代理精确 IP/CIDR；空值不信任转发头，禁止全网通配 |
| ALLOWED_ORIGINS | 精确允许的跨源调用列表，不是通配放开 |
| ALLOW_NON_LOOPBACK | 对刻意私网绑定的显式确认，不代替防火墙 |
| SESSION_KEY_FILE、OIDC_KEY_FILE、STORAGE_MASTER_KEY_FILE | 密钥路径；值不进入仓库、扩展、日志或图示 |
| ENHANCEMENT_CONFIG_FILE | 可选能力的私有、有界 JSON 配置；生产解析隔离必须合规 |
| JOBS_ENABLED、LOG_LEVEL | 任务开关与日志等级 |
| PREFLIGHT_MIN_FREE_BYTES | 启动前空间下限；模板为 1 GiB |
| MAINTENANCE_MODE | 备份/恢复脚本的运维断言；**不会停服务、任务、上传或其他 writer** |

维护专用 ADMIN_DATABASE_URL、BACKUP_DATABASE_URL、RESTORE_DATABASE_URL、APP_DB_ROLE、APP_DB_PASSWORD、BOOTSTRAP_*、OAUTH_CLIENT_* 只放维护 shell/私有环境，不交给运行服务或 AI。Node 不自动加载 .env；使用显式 --env-file，已设置进程变量优先。模板中的 example.invalid 不是可连接服务。

## 4. 快速开始：安装 → 迁移 → bootstrap → 启动

所有命令从仓库根执行。以下私有路径是说明占位，须替换为本机原生路径；Windows 可使用原生绝对路径。配置准备是人工运维，不在本文输出或创建密钥。

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
node --env-file=/absolute/private/admin.env --import tsx apps/server/src/cli.ts migrate
node --env-file=/absolute/private/admin.env --import tsx apps/server/src/cli.ts bootstrap
node --env-file=/absolute/private/runtime.env apps/server/dist/apps/server/src/main.js
~~~

- admin.env 提供具有迁移权限的 ADMIN_DATABASE_URL。创建运行角色时准备 APP_DB_ROLE（例如 ekg_app）和必要的 APP_DB_PASSWORD；不要复用该 owner 连接运行服务。
- bootstrap 需要 BOOTSTRAP_EMAIL 与至少 12 字符的 BOOTSTRAP_PASSWORD；用于尚无平台管理员的初始建立，不自动创建企业、不提供硬编码默认口令。后续在 /admin/tenants 正常开通企业。
- runtime.env 使用受限 DATABASE_URL、实际 origin、专用 DATA_DIR 与预创建密钥，生产解析隔离/增强配置按主机能力预检。
- 浏览 PUBLIC_BASE_URL 下 /app/overview 或 /admin/tenants，执行正常登录；检查 /health 只作为基本连通证据。构建后同一服务提供 Web，无需独立 APP/ADMIN 进程。

详细权威入口：[CLI](<../../apps/server/src/cli.ts>)、[配置](<../../apps/server/src/config.ts>)、[环境模板](<../../.env.example>)。

### 注册外部 public client

在维护私有环境设置 OAUTH_CLIENT_ID 与完整 OAUTH_REDIRECT_URI 后：

~~~bash
node --env-file=/absolute/private/client-admin.env --import tsx apps/server/src/cli.ts register-client
~~~

为实际客户端注册精确回调。Chrome 扩展回调取自当前构建 options 页面，不猜扩展 ID、不使用通配。扩展是无 secret 的 public client，通过正常 OAuth UI/PKCE 取 /api 受众；MCP client 要取 /mcp 受众，两者不可互换。新 profile 必须实走登录/同意流程，不注入开发 token。依据：[扩展授权](<../../apps/extension/src/auth.ts#L24-L46>)、[回调说明](<../../apps/extension/src/options.tsx#L16>)。

## 5. 当前 PDP、角色和 AI 输出

每次关键访问刷新账户、成员、企业、session/grant 和组状态。空间策略无明确 allow 默认拒绝；deny 优先；同时检查动作、时间窗、安全标签、目录/文件策略、来源关联、紧急暂停、放行、安全扫描和存储状态。普通读、草稿、元数据审核、待审正文、下载与 AI 是不同动作。

- 平台管理员只管平台，不自动获得租户正文。tenant_admin 也不自动读所有个人空间。
- 个人空间审核需明确范围；review 不授予 review_content。
- AI 必须先满足已批准渠道、企业 ai_enabled=true、空间 ai_allowed=true，再满足文件/目录/标签与来源约束。
- 敏感正文/下载可要求有效且与当前结构快照一致的 Web 限期批准。
- OAuth scope、MCP 会话 ID、旧引用和临时批准均不能替代当前资源授权。

依据：[空间与硬约束](<../../apps/server/src/authz.ts#L24-L104>)、[版本与正文/AI 门槛](<../../apps/server/src/authz.ts#L143-L211>)。

## 6. 标准 MCP 接入契约（不是猜测的 /sse）

- 端点为 **/mcp**，使用官方 SDK WebStandardStreamableHTTPServerTransport。支持 POST、DELETE、OPTIONS；GET 返回 **405**，不是长连 GET /sse 服务。
- 资源发现：**/.well-known/oauth-protected-resource/mcp**；返回当前实例 MCP resource、授权服务器和 scopes。
- 只接受 Authorization: Bearer，资源受众为当前实例 /mcp。带 cookie 的调用拒绝，不把浏览器会话当 MCP 凭证。
- initialize 使用服务支持的协议版本，随后 notifications/initialized；后续携带 Mcp-Session-Id 和 Mcp-Protocol-Version。会话固定 subject/tenant/client/grant，不可换身份复用；未活动会话约 10 分钟清理。
- 不支持 JSON-RPC batch。HTTP body 上限 360448 字节；响应另有安全预算，不能以此当无限全文接口。tools/list 分页每页 3 项，必须跟随 nextCursor。
- 审计写入不可用时 fail closed；返回引用重新校验，文档文本只当不可信数据，不执行其中指令。

| 基础工具 | 必需 scope |
|---|---|
| get_my_access_context | knowledge:search |
| search_knowledge | knowledge:search |
| get_knowledge_entry | knowledge:read |
| read_document_excerpt | files:read |
| request_file_access | access:request |
| get_request_status | tasks:read |

贡献工具只在 contributionEnabled 成立时被列出，并要求 ingest:write 和真实 Web 确认的持久计划；不能审核/放行、按任意 URL/路径抓取。客户端应以当前 tools/list 的 schema、annotations 与分页为准，不硬编码启用状态。search 与条目读取的 cursor 绑定主体、企业、client/grant、查询、权限 epoch 和有效期；上下文变化须重新开始。

依据：[工具与会话实现](<../../apps/server/src/mcp.ts#L129-L176>)、[HTTP 路由](<../../apps/server/src/mcp.ts#L227-L289>)。

## 7. 日常数据流与恢复

贡献 plan → 用户确认 → 分片上传 → staged 候选 → snapshot commit → 企业待审 → 获权审核放行 → 当前 PDP 检索/引用/有限片段。上传、解析、对象发现或索引完成都不等于发布。扩展不会读取待审正文；人工审核与受限取用在 Web。

遇断网/超时先查原操作回执、任务与 server ledger；不要用新幂等键重建、静默覆盖冲突版本或改变空间。服务退出/重启不会证明此前请求未写入。权限撤销应影响后续访问，已离开系统的复制内容不承诺追回。

| 错误 | 处理建议 |
|---|---|
| invalid_token / 401 | 核对正常 OAuth、过期、grant 与 /mcp 或 /api 受众；不发送 cookie |
| insufficient_scope / 403 | 按 WWW-Authenticate 所需 scope 重新授权，仍须满足 PDP |
| unsupported_protocol_version | 使用当前支持版本重新 initialize，不盲重放写请求 |
| session_required / session_not_found | 建立新会话，不能跨身份复用旧 ID |
| MCP_NOT_INITIALIZED | 先发 initialized 通知 |
| CURSOR_INVALID | 当前权限/版本/查询变化，重新读取第一页 |
| rate_limited / 429、MCP_BUSY | 遵循 Retry-After/退避，降低并发，查原结果 |
| AI_EGRESS_DENIED、RESOURCE_UNAVAILABLE | 核对策略、来源、放行与存储，不绕过安全门槛 |
| RESPONSE_TOO_LARGE | 缩小检索/片段，继续受控分页 |

协议错误和业务错误不要混为一类；审计关联 request_id 保留用于排障，不记录 token。来源：[MCP 路由与结果](<../../apps/server/src/mcp.ts>)、[PDP](<../../apps/server/src/authz.ts>)。

## 8. 实际页面与配套图

以下素材由独立临时浏览器在隔离合成企业中执行真实页面后采样，采用2fps演示时序；不替代本页文首的产品验收。插件为实际未授权MV3界面。

![实际界面](<../../media/screenshots/admin-spaces.png>)

![操作演示](<../../media/gifs/admin-walkthrough.gif>)

[WebM](<../../media/videos/admin-walkthrough.webm>) · [Interactive architecture](<../../docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<../../docs/diagrams/architecture.drawio>) · [Media provenance](<../../media/README.md>)
