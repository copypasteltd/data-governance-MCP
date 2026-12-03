# 知序 · 企业文件权限与知识管理 MCP

[English](<README.en.md>) · [文档导航](<guides/docs/README.md>) · [维护与发布](<MAINTAINING.md>) · [变更记录](<CHANGELOG.md>)

把企业文件、知识条目与外部 AI 取用放在同一套可审核的权限边界内。员工通过工作台贡献、检索与引用资料；企业管理员维护成员、空间和策略并放行候选版本；MCP 客户端与 Chrome 扩展沿用当前身份和相同业务权限。

**当前为 v2.16 部分验收源码快照。** 冻结基线为 c9da4f92ac66938779020f9d6cbf127369612c0f。发布 README、分支和演示媒体不会将它变成 GA 或全部验收通过。当前结果见[公开验证摘要](<docs/validation/README.md>)与[机器可读快照](<docs/validation/current-status.json>)。

## 从哪里开始

- 部署与集成：先读本页原生启动，再看[服务指南](<guides/server/README.md>)。
- 企业员工：看[APP 指南](<guides/app/README.md>)；平台与企业管理者看[ADMIN 指南](<guides/admin/README.md>)。
- Chrome 使用者：看[扩展指南](<guides/extension/README.md>)。
- 范围与验收依据：看[需求文档](<docs/需求文档.md>)和[产品开发文档](<docs/产品开发文档.md>)。

## 产品预览

![APP 文件资料示意](<media/screenshots/app-library.png>)

![平台企业管理示意](<media/screenshots/admin-platform-tenants.png>)

![实际 MV3 扩展未认证设置状态](<media/screenshots/extension-options.png>)

![APP 演示流程](<media/gifs/app-walkthrough.gif>)

APP／ADMIN 图片及流程动图使用合成演示数据，用于理解界面与路径，动图时间仅作示意，不是验收测试或真实客户运行证据。扩展图片展示实际 MV3 的**未认证状态**，不代表 OAuth、采集或线上连通已通过。实际媒体及采样录屏已随本次发布提供；功能声明仍以源码和公开验证摘要为准。

## 功能与边界

| 能力 | 当前设计与源码范围 | 使用边界 |
| --- | --- | --- |
| 文件贡献与版本 | 分片上传、候选版本、提取、企业审核、正式版本 | 新版本单独审核，不覆盖已放行版本 |
| 多维权限 | 企业／成员／组、空间／目录／文件、标签 ANY／ALL、deny 优先 | 自由标签不直接授权，服务端逐请求判定 |
| 知识检索与引用 | 字段、标签、关键词与正文片段，准确版本与来源定位 | 未放行或失效来源不得披露 |
| 来源交集与脱敏 | 多来源派生物继承各来源限制；独立脱敏审批 | 无法安全分离时停出，原件仍独立授权 |
| 企业存储 | 本地磁盘，企业自带 OSS／R2／S3 桶适配 | 连接、版本稳定性与真实供应商需另验 |
| 审计与恢复 | 披露前审计、请求关联、任务状态与有限重试 | 不承诺 FS+PG 原子性、全副本擦除或零中断 |
| 外部 MCP | 官方 SDK、OAuth、六个受限工具 | 不开放放行、任意下载或云密钥工具 |
| Chrome MV3 | 主动采集、侧栏、设置与 OAuth 客户端 | 非商店正式发布；业务链另行验收 |
| 可选增强 | SSO／MFA／SCIM、OCR、语义检索、有据问答、归类等 | 默认关闭；受控端点、企业用途许可与当前权限均须满足 |

平台管理员负责建企与平台运维，不因身份自动读取企业正文。企业管理员与操作员按本企业职责审核；空间管理、审核预览、正式阅读、原件下载、AI 取用和审计导出分别授权。本人待审预览仅在受限个人区整理，不向其他员工或外部 MCP 开放。

## 一个仓库，一套部署

~~~mermaid
flowchart LR
  U[浏览器 APP / ADMIN] --> N[一个 Fastify Node 应用]
  E[Chrome MV3 扩展] --> N
  M[OAuth MCP 客户端] --> N
  P[用户提供的 CF / 反向代理] --> N
  N --> D[(PostgreSQL 17)]
  N --> F[磁盘 / 企业 OSS・R2・S3]
  N --> W[有界短命解析子进程]
~~~

APP 与 ADMIN 使用[同一 Dashboard 入口](<apps/web/src/dashboard.tsx>)和同一前端构建，不是两套独立服务。官网也在同一 Web 工程；[扩展](<apps/extension/package.json>)是独立 MV3 客户端。REST、OAuth/OIDC、MCP、任务与存储由[同一服务入口](<apps/server/src/app.ts>)注册。

| 源码位置 | 职责 |
| --- | --- |
| [Web](<apps/web/package.json>) | 官网、APP、ADMIN 构建 |
| [Server](<apps/server/package.json>) | API、身份、MCP、任务、存储 |
| [Contracts](<packages/contracts/package.json>) | DTO、业务规则与共享权限边界 |
| [扩展](<apps/extension/package.json>) | MV3 service worker、侧栏、options |
| [环境模板](<.env.example>)／[CLI](<apps/server/src/cli.ts>) | 配置、迁移、首次平台账号、OAuth 客户端注册 |

## 原生快速启动

要求 **Node 24.x、pnpm 10.28.2、原生 PostgreSQL 17**，从仓库根目录运行。无需 Docker、WSL、VM、独立队列、搜索集群或常驻模型服务。先创建专用数据库与迁移 owner，再让 CLI 创建／授权受限运行角色；运行角色必须非表 owner、NOSUPERUSER、NOBYPASSRLS。

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
~~~

从[环境模板](<.env.example>)准备三个受限私有环境文件。以下路径为占位符，替换为本机绝对路径；不要把密码放进命令历史。Node 不自动加载 .env，已有进程环境变量优先于 --env-file。

| 私有环境 | 只放入该阶段所需配置 |
| --- | --- |
| private-migration.env | ADMIN_DATABASE_URL、APP_DB_ROLE、首次 APP_DB_PASSWORD |
| private-bootstrap.env | 初始化数据库连接、BOOTSTRAP_EMAIL、BOOTSTRAP_PASSWORD（至少 12 字符）、可选 BOOTSTRAP_NAME |
| private-runtime.env | DATABASE_URL（受限账号）、PUBLIC_BASE_URL、DATA_DIR、密钥路径、精确代理配置 |

~~~bash
node --env-file=/absolute/private-migration.env --import tsx apps/server/src/cli.ts migrate
node --env-file=/absolute/private-bootstrap.env --import tsx apps/server/src/cli.ts bootstrap
node --env-file=/absolute/private-runtime.env scripts/preflight.mjs
node --env-file=/absolute/private-runtime.env apps/server/dist/apps/server/src/main.js
~~~

bootstrap 创建**首次平台管理员**，已有平台管理员时拒绝重复初始化，不直接创建企业管理员。启动后登录 /login，进入 /admin/tenants 创建企业并按界面配置企业管理成员；企业成员再进入 /app，选择企业后开始贡献与审核。角色操作见[ADMIN 指南](<guides/admin/README.md>)。

生产配置至少确认以下内容，完整检查以[配置源码](<apps/server/src/config.ts>)与[环境模板](<.env.example>)为准。

- PUBLIC_BASE_URL 是反代后的真实 HTTPS origin；默认 HOST=127.0.0.1、PORT=3000，非回环绑定需显式确认及防火墙。
- DATA_DIR 为源码及静态目录之外的绝对路径；当前数据库保存本地绝对路径，恢复需保持相同 DATA_DIR。
- SESSION_KEY_FILE 使用随机秘密；OIDC_KEY_FILE 为 ES256 私有 JWKS；STORAGE_MASTER_KEY_FILE 恰为 32 随机字节的 64 位十六进制文本。预先生成并限制服务账号读取；恢复使用匹配历史密钥。
- TRUSTED_PROXY 只填直接代理的准确地址／网段，ALLOWED_ORIGINS 使用准确 origin。身份、API 和 MCP 响应不被缓存，保留 Authorization、Cookie、Origin 及 MCP 头。
- 常驻服务不得持有迁移 owner、bootstrap 密码或备份 owner 凭据；--skip-db 仅配置检查，不等于部署就绪。

本地开发可用 NODE_ENV=development 与 http://127.0.0.1:3000；生产必须使用自己的 HTTPS 入口并通过原生严格解析隔离预检。源码存在隔离配置不等于目标系统已验收。Linux 模板见[原生服务模板](<deploy/ekg.service>)。

## MCP 与扩展接入

MCP 入口为 origin/mcp；issuer 为 origin/oidc，资源发现为 /.well-known/oauth-protected-resource/mcp。客户端使用预注册准确回调、Authorization Code + PKCE S256，并在授权中选择企业。MCP token audience 是 origin/mcp，业务 API audience 是 origin/api，不可混用。注册命令从私有环境读取数据库连接、OAUTH_CLIENT_ID、OAUTH_REDIRECT_URI：

~~~bash
node --env-file=/absolute/private-client.env --import tsx apps/server/src/cli.ts register-client
~~~

协议 2025-11-25、JSON-RPC 2.0 通过 POST /mcp 返回 JSON 或 SSE；合法 OPTIONS 预检为 204，关闭 session 的 DELETE 为 204，未提供独立 GET 流时 GET 为 405。session ID 仅路由，不能代替身份。先 initialize／initialized，再 tools/list 与 tools/call；当前只声明 tools capability，**不声明 MCP resources/list 发现能力**。

| 工具 | scope／用途 |
| --- | --- |
| get_my_access_context | knowledge:search；当前企业与本人权限概况 |
| search_knowledge | knowledge:search；已放行知识检索 |
| get_knowledge_entry | knowledge:read；有限知识 sections |
| read_document_excerpt | files:read；准确版本、片段与引用 |
| request_file_access | access:request；申请访问，不代批准 |
| get_request_status | tasks:read；本人或职责内状态 |

扩展构建后在 Chrome 开发者模式加载输出目录；生产端点由 EKG_EXTENSION_PROFILES 精确配置。根据实际安装取得 chrome.identity.getRedirectURL('oauth2') 后注册，不能复用别人的扩展 ID。token 仅在受信任 chrome.storage.session，浏览器重启需重新授权。详见[扩展指南](<guides/extension/README.md>)；[指引 skill](<skills/enterprise-guide/SKILL.md>)不绕过企业放行。

## 资源、验证与已知限制

常驻部分只有一个 Node 应用和 PostgreSQL；提取为有界短命子进程，云适配按需加载，基础模式不要求 GPU 或本地模型。CPU、RSS、磁盘与延迟取决于格式、并发、正文量及外部端点；历史测量不构成容量或 SLA。部署前按自身数据量验证磁盘、备份、隔离与任务限额。

| 冻结快照的验证 | 结果与解释 |
| --- | --- |
| 独立重建 install／build／typecheck | exit 0；离线 frozen 安装复用核对过的隔离依赖，不是空依赖全新安装 |
| 同模块生命周期及路径单测 | 16 pass，0 fail；有限单测，不累计完整 AT |
| 真实 PG backend-loss 检查 | 1 pass；直接等待回调、同模块实例窗口 |
| 最近 31 项定向回归 | **21 pass／9 fail／1 cancelled**；仍未通过 |

未完项包括 extras 父测试超时及 G12 引用扫描 statement_timeout；同模块 guard 不覆盖其他进程／worker／重复模块、detached writer、OS 崩溃或 FS+PG 原子性。完整 60 AT、35 项总体目标、Linux 严格隔离实测、真实三云／CF／远机／供应商／商店、真实模型质量与生产 SLA 均未宣告完成。2026-12-03 的路线图与工期估计是规划，不是 GA 承诺。

[开发文档第 14 节](<docs/产品开发文档.md#14-源码交付与实际验证>)保留历史叙述。14.xx 中部分路径属于未公开本地验证材料，在 GitHub 不可用；对外核验使用[公开快照](<docs/validation/README.md>)，不要以旧轮次通过替代本轮失败。

## 分支、协作与支持

唯一 origin：git@github.com:copypasteltd/data-governance-MCP.git。main／docs／app／admin／extension／server 均保留完整源码，分别是全貌、文档、员工端、管理端、扩展与服务端阅读视角，不是独立仓库或服务。入口见[文档导航](<guides/docs/README.md>)，未来更新按[维护清单](<MAINTAINING.md>)同步并更新[变更记录](<CHANGELOG.md>)。

常规问题通过[GitHub Issues](<https://github.com/copypasteltd/data-governance-MCP/issues>)提供版本、步骤与脱敏 request_id；安全问题遵循[安全报告说明](<SECURITY.md>)。协作见[贡献说明](<CONTRIBUTING.md>)。公开可读本身不授予额外许可，使用与贡献需遵守权利人的授权。

## 配套图与演示

[Interactive Archify](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Estimated roadmap](<docs/diagrams/roadmap.mmd>) · [Media gallery](<media/README.md>)

![Architecture](<docs/diagrams/architecture-preview.png>)
