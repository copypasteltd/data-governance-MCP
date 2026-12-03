> 此分支是完整源码的阅读视角，不是独立服务。 [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [English](<README.en.md>)

# 企业工作台（APP）

[English](<README.en.md>) · [服务端部署](<guides/server/README.md>) · [治理与平台管理](<guides/admin/README.md>) · [Chrome 扩展](<guides/extension/README.md>)

企业成员通过当前企业身份贡献、审核、检索与引用资料。APP 是同一个 React/Vite Web 构建中的 **/app/** 视图，不是独立进程，也不是绕过权限的文件浏览器。

> 文档核对日期：2026-12-03（Asia/Taipei）。本文是冻结源码的使用说明，不是新一轮验收报告。v2.16 为交付检查点，包内版本仍为 0.1.0。

**验收边界：**此前全量 build / typecheck 退出码为 0；有限的 16 项单元测试及 1 项真实 PostgreSQL 故障测试通过；另一个 31 项目标验收为 **21 通过、9 失败、1 取消**，不是 31 项全通过。本次仅编写文档，没有重新运行产品、数据库或浏览器测试。

## 1. 架构与边界

浏览器 → 同源 Node/Fastify → PostgreSQL（身份、策略、版本与任务）及受控文件存储。服务端同时提供 Web 静态构建、API、MCP 和进程内任务；外部对象桶、解析器与 AI 供应商属于按配置启用的能力，不能从菜单出现推断已可用。APP 与平台管理共用 Web 产物，分别使用企业与平台会话语义。

依据：[真实路由与导航](<apps/web/src/dashboard.tsx#L64-L153>)、[Web 静态挂载与健康检查](<apps/server/src/app.ts#L103-L110>)。

## 2. 页面地图

| 路径 | 用途 | 使用注意 |
|---|---|---|
| /app/overview | 工作总览 | 先核对当前企业与身份 |
| /app/files、/app/files/:id | 文件、版本与详情 | 能看元数据不意味着能下载原件 |
| /app/upload | 贡献资料 | 确认目标与内容后提交；完成上传不等于发布 |
| /app/search、/app/references | 检索、受控引用 | 精确版本引用仍会重新鉴权 |
| /app/knowledge/* | 知识条目 | 仍受底层来源和版本约束 |
| /app/reviews | 企业审核 | tenant_admin / operator / publisher 还须满足审核范围 |
| /app/operations、/app/tasks | 操作恢复、处理任务 | 未知结果先查原操作，不重复创建 |
| /app/processing、/app/automation | 有据处理、定时归档与告警 | 取决于增强能力、权限与运行配置 |
| /app/access、/app/invitations | 调档与有限发现 | 申请或邀请不是永久内容授权 |
| /app/spaces、/app/directories | 空间与目录归档 | 策略可向目录与文件继续收紧 |
| /app/profile、/app/account-access、/app/enterprise-access | 账户、连接与 MFA | 换企业后重新核对上下文 |

完整注册见[路由表](<apps/web/src/dashboard.tsx#L464-L513>)；不要编造 /app/library 或独立 APP 服务端口。

## 3. 权限为什么不是“有角色就能读”

服务端 PDP 会刷新成员、会话和组状态，再检查企业、空间、文件、目录继承、安全标签、策略有效期、显式拒绝、版本放行/安全/存储状态及紧急暂停。无明确允许规则默认不通过。目录循环或深度异常也会阻断访问。

- tenant_admin 管治理，不获得所有个人空间正文的通行证。个人空间审核需要明确范围。
- review 是治理/元数据能力；review_content 才能在受控条件下预览待审正文。上传者草稿预览也有独立限制。
- AI 输出需有效授权渠道、企业 ai_enabled=true、空间 ai_allowed=true；文件/目录的拒绝、标签与来源限制仍有效。OAuth scope 不是文件授权。
- 下载与正文取用可要求有效的限期 Web 批准，批准快照须仍与当前结构一致。平台管理员不会自动继承这些能力。

依据：[空间与策略检查](<apps/server/src/authz.ts#L24-L104>)、[版本、审核与 AI 门槛](<apps/server/src/authz.ts#L143-L211>)。

## 4. 日常工作流

### 首次进入
1. 使用管理员提供的真实实例 origin，打开 /app/overview；完成正常登录及可能的 MFA。
2. 选择已经加入的企业；未加入企业时联系企业管理员，不通过 URL 参数伪造企业。
3. 在总览确认企业、角色，再进入资料或贡献页面。菜单隐藏只改善体验，最终权限由服务端决定。

### 贡献 → 放行 → 引用
1. 选择允许写入的空间，选择文件并核对来源、内容、版本意图与摘要。
2. 提交形成候选/任务；检查回执和任务状态，不把上传成功描述为审核通过。
3. 本企业有职责且有范围的审核人员处理放行、退回或拒绝；待审正文不应进入 MCP 或扩展检索。
4. 在检索页按当前权限查找已放行资料，打开精确版本引用。权限撤销后，旧引用也不能作为永久访问凭据。
5. 如需下载敏感原件，按 Web 调档流程申请，核对有效期与批准动作。

### 操作结果未知
断网、页面关闭或超时不证明写入失败。先进入 /app/operations 或 /app/tasks 查询原操作/回执；保留关联号，不换幂等键重投、不静默覆盖新版本。用户已复制出的内容不能承诺远程追回。

## 5. 原生快速开始

要求 Node 24.x、pnpm 10（锁定 10.28.2）、原生 PostgreSQL；不需要也不调度 Docker/WSL。先按[服务端说明](<guides/server/README.md>)建立非 owner、非 superuser、NOBYPASSRLS 的运行角色，准备私有配置、历史一致的密钥、迁移与 bootstrap。

在仓库根目录，完成配置后：

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
node --env-file=/absolute/private/ekg.env apps/server/dist/apps/server/src/main.js
~~~

示例私有路径请替换为本机路径；Windows 支持原生绝对路径。Node 不自动加载 .env。访问配置的 PUBLIC_BASE_URL 下 /app/overview；/health 只说明数据库连通与进程响应，不证明所有功能通过。不要另起“APP 服务”期待替换当前产物。脚本来源：[工作区命令](<package.json#L6-L26>)、[配置模板](<.env.example>)。

## 6. 错误与恢复

| 代码/现象 | 解释 | 正确处理 |
|---|---|---|
| SESSION_EXPIRED / 401 | 会话或 grant 已失效 | 正常重新登录，同企业查询原操作 |
| ACCESS_REVOKED | 企业、成员或身份已暂停 | 联系管理员，勿反复刷新绕过 |
| RESOURCE_UNAVAILABLE / 404 | 缺权限、未放行或资源不可用 | 不据此推断文件不存在；核对批准与来源 |
| REVIEW_SCOPE_REQUIRED | 审核角色无当前资源范围 | 请求明确授权或职责委派 |
| AI_EGRESS_DENIED | AI 渠道/企业/空间门槛未满足 | 管理员核对策略，不移除标签绕过 |
| ACCESS_APPROVAL_REQUIRED | 内容/原件需要当前有效批准 | 在 Web 重新申请并等待处理 |
| MANDATORY_SCANNER_UNAVAILABLE | 企业强制扫描尚未满足 | 修复扫描链路后正常重试处理 |

这些名称来自[当前授权实现](<apps/server/src/authz.ts>)，不是对每个 UI 异常的穷举。

## 7. 测试与维护

~~~bash
pnpm typecheck
pnpm build
pnpm test
~~~

执行前确认使用隔离测试数据库与非生产资料；具体接受范围见文首，不将新增文档当作复验。维护入口：[工作台路由](<apps/web/src/dashboard.tsx>)、[授权 PDP](<apps/server/src/authz.ts>)、[服务挂载](<apps/server/src/app.ts>)。新增页面必须同时核对导航可见性、服务端权限、错误恢复与源版本引用。

## 8. 实际页面与配套图

以下素材由独立临时浏览器在隔离合成企业中执行真实页面后采样，采用2fps演示时序；不替代本页文首的产品验收。插件为实际未授权MV3界面。

![实际界面](<media/screenshots/app-library.png>)

![操作演示](<media/gifs/app-walkthrough.gif>)

[WebM](<media/videos/app-walkthrough.webm>) · [Interactive architecture](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Media provenance](<media/README.md>)
