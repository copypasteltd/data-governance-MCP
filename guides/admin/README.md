# 治理与平台管理（ADMIN）

[English](<README.en.md>) · [APP](<../app/README.md>) · [服务端](<../server/README.md>)

**先区分两层管理：** /admin/* 是平台运营视图；/app/* 内的企业治理只作用于当前企业。两者共享同一 React/Vite Web 产物、同一 Node 服务与 PostgreSQL，不是独立 ADMIN 微服务。

> 核对日期：2026-12-03（Asia/Taipei）。v2.16 是交付检查点，包版本仍为 0.1.0。本次只写文档，没有重新运行产品测试。此前完整 build/typecheck 退出码 0；有限 16 单元 + 1 真实 PostgreSQL 故障测试通过；另一个 31 项目标验收为 **21 通过 / 9 失败 / 1 取消**，不可写成全通过。

## 1. 实际入口与职责

| 入口 | 身份/用途 | 不代表什么 |
|---|---|---|
| /admin/tenants | 独立平台管理员会话；开通、启停企业，分配初始管理员与配额 | 不获得客户正文、待审预览或企业放行权 |
| /admin/demo-requests | 平台演示申请与跟进 | 保存回执不表示已经回复联系人 |
| /app/members、/app/groups | tenant_admin 管成员、部门与项目组 | 组管理不自动授权所有资料 |
| /app/spaces、/app/directories | 企业空间与目录治理 | 不能覆盖来源/文件显式拒绝 |
| /app/reviews | tenant_admin / operator / publisher 的企业审核 | 角色之外仍须审核范围 |
| /app/tags | tenant_admin / operator / space_manager 的标签与规则入口 | 菜单可见不等于任意资源 manage |
| /app/storage、/app/storage-advanced | tenant_admin 的存储、对象桶与增强取回 | 不把对象桶密钥给成员、扩展或 AI |
| /app/audit、/app/audit-integrity | tenant_admin / auditor 的审计与校验 | 审计角色不是正文读取权 |
| /app/emergency、/app/retention、/app/declassification | 企业安全暂停、回收保留、脱敏独立发布 | 暂停不保证已复制内容可追回 |
| /app/takeovers、/app/delegations、/app/handoffs | 接管、审核职责委派、资产交接 | 不能跳过当前 PDP |

表中企业角色来自[导航声明](<../../apps/web/src/dashboard.tsx#L79-L150>)，不是所有后端动作的完整授权矩阵；最终以服务端 PDP 为准。平台页只显式区分 tenants 与 demo-requests，不应把任意 /admin/:section 解释为新增功能。来源：[平台页面](<../../apps/web/src/pages/admin.tsx#L20-L36>)、[实际路由](<../../apps/web/src/dashboard.tsx#L464-L513>)。

## 2. 角色、PDP 与 AI 门槛

1. 平台会话必须具有 platform_admin；未授权时 Web 明确拒绝进入 /admin。平台管理权不自动创建企业成员资格。
2. tenant_admin、space_manager、operator、publisher、maintainer、employee、auditor 具有不同治理职责；空间 manage/review、普通 read/write 是不同动作。
3. freshActor 刷新账户、企业、成员、会话/grant 与组；显式 deny 优先，策略须在有效期内，有明确 allow，再满足标签、目录继承与版本安全状态。
4. 个人空间审核需要明确范围；review 元数据检查与 review_content 正文检查分开。平台运营人员不可冒充本企业审核人员。
5. AI 需批准渠道 + 企业 ai_enabled=true + 空间 ai_allowed=true；拒绝、标签与来源约束不因管理员身份、OAuth scope 或暂时批准而消失。

来源：[工作台会话门槛](<../../apps/web/src/dashboard.tsx#L289-L317>)、[授权实现](<../../apps/server/src/authz.ts#L12-L104>)、[版本/AI 门槛](<../../apps/server/src/authz.ts#L180-L211>)。

## 3. 平台正常流程

### 开通企业
1. 使用正常平台登录进入 /admin/tenants，核对“平台管理”上下文。生产环境不能使用开发 token 或默认密码。
2. 填企业名称、稳定 slug、初始管理员邮箱与姓名；如需设置密码，表单要求至少 12 字符，并通过安全渠道交付。
3. 提交到 /platform-api/v1/tenants；核对服务端回执后刷新列表。slug 只是稳定标识，不是访问授权。
4. 让企业初始管理员通过正常登录进入其企业，再配置成员、空间与存储；平台页面没有客户文件列表或原件入口。

### 调整状态与配额
从当前企业行打开“状态 / 配额”，核对记录与当前 revision 后 PATCH /platform-api/v1/tenants/:id。停用会阻断企业入口与排队委托任务，不删除合法审计，也不会直接删除源桶。冲突后重新读取，不静默覆盖别人修改。依据：[企业创建与修订表单](<../../apps/web/src/pages/admin.tsx#L83-L160>)。

### 演示申请
进入 /admin/demo-requests，查看独立保存的公开联系信息与处理状态。服务端确认后才更新跟进状态；“保存”不等于已发邮件或已联系。依据：[演示申请页面](<../../apps/web/src/pages/admin.tsx#L167-L208>)。

## 4. 企业治理正常流程

1. 在 /app/overview 确认企业；用 /app/members、/app/groups 建立成员与组，逐项最小授权。
2. 设置空间、目录与安全标签；对个人空间、范围委派和临时取用单独核对。先观察策略影响再做高风险变更。
3. 存储凭据仅在受控管理员 Web 输入，服务端保存；成员只选 space_id。对象发现/导入不等于自动放行。
4. 在 /app/reviews 按职责审核；先核对来源、扫描/处理状态、标签和内容版本，再决定放行/退回/拒绝。
5. 在 /app/audit 与恢复中心检查关联号、当前状态和证据。紧急暂停后的恢复要重新校验，不恢复已撤销 grant。

来源：[导航](<../../apps/web/src/dashboard.tsx#L79-L150>)、[策略与范围](<../../apps/server/src/authz.ts>)、[存储凭据边界说明](<../../apps/extension/src/options.tsx#L22>)。

## 5. 配置与原生快速开始

使用 Node 24.x、pnpm 10.28.2 与原生 PostgreSQL，按[服务端手册](<../server/README.md>)配置私有环境、密钥和受限数据库角色。平台初始 bootstrap 是运维动作，不从 UI 注入任意平台角色，也不自动创建企业。

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
node --env-file=/absolute/private/ekg.env apps/server/dist/apps/server/src/main.js
~~~

从配置 PUBLIC_BASE_URL 进入 /admin/tenants，使用 bootstrap 后的正常平台账号。Node 不自动读 .env；不另起 ADMIN 服务、不使用 Docker/WSL。配置参照[环境模板](<../../.env.example>)；命令参照[工作区脚本](<../../package.json#L6-L26>)。

## 6. 错误、恢复与审计

- 非 platform_admin：回到正确登录上下文；企业管理员不能自升为平台管理员。
- SESSION_EXPIRED / ACCESS_REVOKED：正常重新认证或联系负责管理员；先查原操作状态。
- REVIEW_SCOPE_REQUIRED：获取明确审核范围/委派，不修改策略放大为全库可读。
- RESOURCE_UNAVAILABLE：可能是拒绝、未放行、安全/存储/来源限制；404 不能证明不存在。
- AI_EGRESS_DENIED：核对渠道、企业和空间三个门槛；不通过换 token/去标签规避。
- revision 冲突或网络结果未知：保留 request/correlation ID，刷新原记录与回执，再做新决定，不改幂等键盲重投。

当前名称与逻辑见[授权实现](<../../apps/server/src/authz.ts>)；平台表单使用当前 revision，见[状态更新](<../../apps/web/src/pages/admin.tsx#L121-L160>)。

## 7. 测试与维护入口

可用根命令 pnpm typecheck、pnpm build、pnpm test；使用隔离数据库与合成身份，未经授权不可对生产企业演练停用/删除/接管。本次未执行这些命令。完整验收仍是文首的部分结果。

维护从[真实路由](<../../apps/web/src/dashboard.tsx>)、[平台 UI](<../../apps/web/src/pages/admin.tsx>)、[服务挂载](<../../apps/server/src/app.ts>)和[当前 PDP](<../../apps/server/src/authz.ts>)开始；角色显示文字不代替授权规则。

## 8. 实际页面与配套图

以下素材由独立临时浏览器在隔离合成企业中执行真实页面后采样，采用2fps演示时序；不替代本页文首的产品验收。插件为实际未授权MV3界面。

![实际界面](<../../media/screenshots/admin-platform-tenants.png>)

![操作演示](<../../media/gifs/admin-walkthrough.gif>)

[WebM](<../../media/videos/admin-walkthrough.webm>) · [Interactive architecture](<../../docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<../../docs/diagrams/architecture.drawio>) · [Media provenance](<../../media/README.md>)
