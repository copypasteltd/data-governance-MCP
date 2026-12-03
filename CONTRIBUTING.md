# 贡献与问题反馈

[English](<CONTRIBUTING.en.md>) · [总览](<README.md>) · [维护清单](<MAINTAINING.md>)

欢迎围绕已有授权范围反馈问题或提交可审阅改动。公开源码不自动授予再许可、商业使用或重分发权；请先确认权利人授权。本仓库不凭贡献说明创造开源许可证或 CLA。

## 提交问题

普通问题使用[GitHub Issues](<https://github.com/copypasteltd/data-governance-MCP/issues>)。提供分支／提交、Node／pnpm／PG 版本、最小复现、预期与实际结果、脱敏 request_id。不要上传数据库、原件、token、密码、Cookie、云桶凭据或真实企业资料。漏洞按[安全说明](<SECURITY.md>)私下报告。

## 修改之前

先读[需求文档](<docs/需求文档.md>)、[开发文档](<docs/产品开发文档.md>)与[当前验证状态](<docs/validation/README.md>)。优先在 main 的独立工作分支实现；不要分别在 app／admin 等阅读视角修出六套业务逻辑。APP／ADMIN 共用 Web 构建，MCP／REST／扩展共用服务端用例与权限。

本地采用原生 Node24、pnpm10.28.2、PG17，不调度 Docker／WSL／VM。测试使用专用合成数据和独立测试库，owner 只用于夹具准备，不修改真实企业数据库。

## 保留的业务约束

- 平台管理员不自动读取租户正文；审核、正式阅读、下载与 AI 取用分别授权。
- 候选版本需企业放行；本人受限预览不变成他人可读或 MCP 可读。
- deny 优先、层级限制和多来源交集不得在 UI、API 或 MCP 绕过。
- AI／增强默认关闭，端点已配置不代表企业准入或真实供应商验收。
- 秘密不入 Git，未知业务写结果先查状态，不换幂等键盲重试。

## 验证与 PR

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
~~~

根据实际改动运行必要测试；PG 集成必须配置专用 TEST_DATABASE_URL 和 TEST_ADMIN_DATABASE_URL。缺 PG 的 skip 不是通过。文档或低影响改动检查中英文配对、可用链接和准确声明，不添加仅重复实现的测试。

PR 说明写清具体问题、最终行为、范围与兼容性、实际检查及剩余限制。对失败、取消和未跑检查如实记录；当前 31 项 21／9／1 不能写为全绿。涉及行为／配置／验证变更时同步指南、[变更记录](<CHANGELOG.md>)与公开验证摘要。

历史 14.xx 证据不覆盖、不改写为新结论。演示素材标明合成数据和认证状态。不得为通过测试放宽生产权限、预算或删除断言。

合并与六分支同步由维护者按[发布流程](<MAINTAINING.md>)进行；不提交 Git 凭据，不强推，也不自动创建定时发布任务。
