# Chrome MV3 扩展

[English](<README.en.md>) · [APP](<../app/README.md>) · [服务端与 OAuth 注册](<../server/README.md>)

主动选择资料、检索受控引用、查看任务回执的 Chrome 侧栏。它是个人 API 授权客户端，不复用网页 cookie，不是全站爬虫、后台采集器或原件下载代理。**未宣称 Chrome Web Store 已上架或已签名。**

> 核对日期 2026-12-03（Asia/Taipei）；包版本 0.1.0，冻结检查点 v2.16。本次文档未运行扩展或浏览器验收。此前完整 build/typecheck 退出码 0；有限 16 单元 + 1 真实 PG 故障测试通过；31 项目标验收仍为 **21 通过、9 失败、1 取消**。

## 1. 组成与数据流

| 入口 | 责任 |
|---|---|
| [worker](<../../apps/extension/src/worker.ts>) | MV3 service worker：端点、身份、trusted storage、消息校验、API、恢复状态 |
| [options](<../../apps/extension/src/options.tsx>) | 已批准 profile、个人授权、精确回调与隐私说明 |
| [sidepanel](<../../apps/extension/src/sidepanel.tsx>) | 检索引用 / 主动贡献 / 任务回执三个页签 |
| [OAuth 实现](<../../apps/extension/src/auth.ts>) | discovery、授权码 + PKCE S256、回调 state、刷新和撤销 |

侧栏 → worker → 同一实例 Node API → PostgreSQL/文件存储。Web APP/ADMIN 仍是同一服务承载的 Web 产物；扩展不运行数据库，也不拥有企业放行权。

## 2. 授权与端点

- profile 在构建时批准，界面不能任意添加 origin。开发构建仅批准 http://127.0.0.1:3000；生产必须重新构建精确起源清单。
- discovery 是 /oidc/.well-known/openid-configuration；发行者 endpoint 限制在当前 profile 起源与 /oidc/ 路径。
- 这是 public client，**没有 client secret**。通过 Chrome identity 正常 UI 登录、同意页选企业，PKCE S256 和精确回调匹配；不得用开发 token 注入新 profile。
- 在“连接与隐私”复制当前构建的完整 chrome.identity.getRedirectURL('oauth2') 给管理员注册；扩展 ID 变化就要核对回调，不能注册通配。
- 资源受众是实例 **/api**，不是 /mcp。scope 为 offline_access、knowledge:search、knowledge:read、files:read、access:request、tasks:read、files:write、ingest:write；scope 仍不代替资源 PDP。
- access/refresh token 只在 worker 保管的 trusted storage.session，不进入 local/sync、页面或 content script。浏览器重启需重登；refresh 绑定原 grant、企业和 API 受众，最长 8 小时，失败/未知结果需重新授权。

依据：[OAuth](<../../apps/extension/src/auth.ts#L3-L46>)、[连接与隐私](<../../apps/extension/src/options.tsx#L14-L21>)、[worker 状态](<../../apps/extension/src/worker.ts#L28-L80>)。

## 3. 原生构建与安装

需要 Node 24.x、pnpm 10.28.2；依赖从仓库根安装，不在扩展目录独立安装。后端另需原生 PostgreSQL，按[服务端指南](<../server/README.md>)准备，不使用 Docker/WSL。

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
~~~

生产构建前，使用本机 shell 将 EKG_EXTENSION_PROFILES 设置为下面的 JSON（占位域名不是可用服务）：

~~~json
[{"id":"corp","label":"企业实例","publicBase":"https://knowledge.example.invalid","clientId":"ekg-extension"}]
~~~

~~~bash
pnpm --filter @ekg/extension build:production
~~~

在企业政策允许的 Chrome 开发模式中加载该扩展构建的 dist 已解压目录。管理员为实际扩展 ID 注册精确回调与 public client。打开选项页核对“生产配置构建”、profile 起源和回调，然后用正常 OAuth UI 登录。企业分发还需自己的权限审批、隐私告知、签名/侧载政策和回滚备案；构建成功不代表商店发布。依据：[构建分发说明](<../../apps/extension/src/options.tsx#L21>)、[根工具链](<../../package.json#L6-L13>)。

## 4. 正常使用逻辑

### 检索与引用
1. 打开侧栏，核对 profile、本人和当前企业；选择“检索引用”。
2. 搜索本人有权限的已放行资料；部分结果没有有效受控引用时会隐藏并显示 partial 提示。
3. 复制引用前 worker 再解析引用；复制的是标题、精确版本和受控 URI，**不含正文**。打开时仍重新鉴权。
4. 原件下载、待审预览和受限取用回到 Web 办理，不能从侧栏绕过。

### 主动贡献
1. 主动选择本地文件，或点击一次采集当前网页的选区/主 frame DOM；先检查来源 URL、预览与 partial 覆盖提示。
2. 选择服务端返回的可写收件空间；仅元数据生成 plan。更新已有文件时还要核对 file_id 与 base version。
3. 核对目标、文件名、大小、SHA-256、版本意图和 plan revision，明确确认后才传输。
4. 256 KiB 分片以 ≤32 KiB 消息块传到 worker；complete 只是 staged 候选，commit 绑定 snapshot 修订进入企业待审。
5. 在任务回执查看结果，审核/退回与本人受限预览在 Web；扩展没有放行按钮，也不请求待审正文。

依据：[侧栏工作流](<../../apps/extension/src/sidepanel.tsx#L19-L51>)、[提交边界](<../../apps/extension/src/options.tsx#L19-L20>)。

## 5. 采集权限与隐私

使用 storage、identity、sidePanel、activeTab + scripting；仅用户本次点击时执行一次隔离采集。无常驻 content script、永久 all_urls、网络/历史监听；不申请 cookies、webRequest、history、debugger 或 nativeMessaging。不会绕过站点登录、抓附件、自动粘贴到聊天或执行文档指令。平台自身起源和 localhost 应用拒采集，已有平台资料使用受控引用。来源 URL 只是来源，不授权服务端抓取。依据：[隐私与权限](<../../apps/extension/src/options.tsx#L18-L19>)。

PDP 仍检查当前成员/组、显式拒绝、标签、目录/文件、放行/安全/存储状态和紧急暂停。通过 API 的身份不自动获得 AI 权限；AI 输出另外需要批准渠道、企业 ai_enabled、空间 ai_allowed。依据：[当前 PDP](<../../apps/server/src/authz.ts#L24-L104>)、[AI 门槛](<../../apps/server/src/authz.ts#L180-L211>)。

## 6. 限额、错误与恢复

| 条件 | 当前客户端界限/动作 |
|---|---|
| 单消息 | ≤512 KiB；文字块 ≤32 KiB |
| 网页采集文字 | 总 ≤2 MiB，partial 不是完整页面保证 |
| 文件/批次 | ≤100 MiB / 10 项，并发 2；企业更严配额优先 |
| LOGIN_REQUIRED / TOKEN_EXPIRED | 正常重登原企业，先查原上传 |
| CONTEXT_CHANGED | 切 profile/主体/企业后旧请求结果丢弃，重新核对 |
| CONFIRM_REQUIRED / SNAPSHOT_CHANGED | 旧确认失效，重新读取计划、预览和确认 |
| UNTRUSTED_SENDER / INVALID_MESSAGE | 不接受页面伪造或无效消息，不关闭校验绕过 |

worker 休眠、断网或超时后，先查**原服务端 ledger**。恢复必须本人、原企业、原 plan/hash、合法未过期租约；重新选择同名/大小/hash 的原 File 并确认。恢复不延长租约，不换幂等键重建、不改投其他空间、不静默覆盖冲突。暂停不会撤回已发请求或删除已提交版本。切 profile/退出清理本地上下文；若远端撤销未确认，在原实例 Web 连接中心核对撤销。依据：[恢复逻辑](<../../apps/extension/src/sidepanel.tsx#L24-L49>)、[worker](<../../apps/extension/src/worker.ts#L54-L100>)、[限额说明](<../../apps/extension/src/options.tsx#L20>)。

## 7. 测试、维护与发布边界

根命令 pnpm typecheck、pnpm build、pnpm test 是建议验证入口，不是本次已执行结果。新 profile 必须用新浏览器配置的正常 UI OAuth 验证登录、同意、企业绑定、检索与撤销；不能用已有 token 证明首次安装流程。生产 host_permissions/connect-src 随批准 profile 重建，禁止远程代码。

维护优先检查[worker](<../../apps/extension/src/worker.ts>)、[OAuth](<../../apps/extension/src/auth.ts>)、[options](<../../apps/extension/src/options.tsx>)及[sidepanel](<../../apps/extension/src/sidepanel.tsx>)；不得把服务器秘密放到扩展包中。

## 8. 实际页面与配套图

以下素材由独立临时浏览器在隔离合成企业中执行真实页面后采样，采用2fps演示时序；不替代本页文首的产品验收。插件为实际未授权MV3界面。

![实际界面](<../../media/screenshots/extension-sidepanel.png>)

![操作演示](<../../media/gifs/extension-walkthrough.gif>)

[WebM](<../../media/videos/extension-walkthrough.webm>) · [Interactive architecture](<../../docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<../../docs/diagrams/architecture.drawio>) · [Media provenance](<../../media/README.md>)
