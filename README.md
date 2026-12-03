> 此分支是完整源码的阅读视角，不是独立服务。 [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [English](<README.en.md>)

# 文档与源码导航

[English](<README.en.md>) · [项目总览](<README.md>) · [维护清单](<MAINTAINING.md>)

本入口面向部署者、企业管理员、员工与集成开发者。docs 分支保留全部原始源码，仅更换根阅读入口；它不是删去应用的文档镜像，也不独立部署。

## 阅读顺序

| 需要做什么 | 入口 |
| --- | --- |
| 理解业务目标、权限与验收范围 | [需求文档](<docs/需求文档.md>) |
| 理解架构、协议、部署与当前增量 | [产品开发文档](<docs/产品开发文档.md>) |
| 原生部署、API 与 MCP | [Server](<guides/server/README.md>) |
| 员工贡献、检索、引用 | [APP](<guides/app/README.md>) |
| 平台建企与企业治理 | [ADMIN](<guides/admin/README.md>) |
| MV3 加载与 OAuth | [Extension](<guides/extension/README.md>) |
| 当前公开验证结果 | [验证摘要](<docs/validation/README.md>)／[状态 JSON](<docs/validation/current-status.json>) |

## 两份正式文档与公开导航

正式需求和开发依据仍为上表两份中文文档。新增指南、双语 README、验证摘要及文档索引是本次公开发布明确允许的导航材料，不将历史规划写成已交付功能。正式文档中第 14.xx 节的旧结果按当时版本解释，历史证据文字保留。

其中部分历史证据位于未公开本地材料，在 GitHub 无法打开。公开阅读应使用[验证快照](<docs/validation/README.md>)；不存在的本地证据不是通过证明，也不应改成想象中的公开链接。

## 当前状态

v2.16 冻结源码基线 c9da4f92ac66938779020f9d6cbf127369612c0f：独立构建及类型检查 exit 0，16 项有限单测与 1 项真实 PG backend-loss 检查通过；最近 31 项仍为 **21 pass／9 fail／1 cancelled**。不是全部 35 项目标或完整 60 AT 完成。

APP／ADMIN 同属一个 Web 构建；扩展在独立 MV3 工程，API／OAuth／MCP／任务同属一个 Node 服务。默认增强与 AI 关闭。生产原生隔离、真实三云、CF、外部供应商、商店和容量 SLA 保持待验。2026-12-03 规划不是 GA 日期。

## 分支视角

main 是全貌；docs 是文档；app 是员工；admin 是管理；extension 是浏览器客户端；server 是部署与协议。全部保留完整源码，唯一 origin 为 git@github.com:copypasteltd/data-governance-MCP.git。

每个视角的双语根 README 从对应指南生成，移动到根目录时归一化源码、媒体和文档相对链接。维护者按[发布步骤](<MAINTAINING.md>)将同一 main 更新传播到全部视角，避免六套源码分叉。

## 维护与反馈

- 功能、配置或验证变化同步更新中英文说明和[变更记录](<CHANGELOG.md>)。
- 截图与动图标明合成数据与演示性质；实际扩展未认证画面不能代替授权验收。
- 提问提供版本、步骤和脱敏 request_id；遵循[贡献说明](<CONTRIBUTING.md>)和[安全报告](<SECURITY.md>)。

文档发布与源码公开不隐含额外使用许可；授权范围由权利人决定。
