# Publication estimate / 仓库发布准备估算

**ESTIMATE / 估算** — start 2026-12-03, Asia/Taipei. The 3–5 calendar-day window covers repository documentation, companion diagrams, media, artifact verification and an authorized push. Earliest review-ready checkpoint: 2026-12-06; optional review/repair and push window ends 2026-12-08. These are planning assumptions, not recorded completion or a GA commitment.

**估算**：以 2026-12-03、Asia/Taipei 为起点，3–5 个日历日仅覆盖仓库文档、配套图表、媒体、产物核验和获得授权后的推送。最早可供评审日期为 2026-12-06；评审修订及推送预留至 2026-12-08。日期是计划假设，不表示任务已完成或承诺 GA。

## Critical path / 关键路径

Scope and source evidence (1 day) → docs and editable diagrams (1 day, parallel with media) → offline verification (1 day) → earliest review-ready. The longer publication path adds one day for review/repair and one day for the push window after an authorization checkpoint. The checkpoint is an assessment of whether authorization exists, not an automatic approval or a dated promise that somebody will approve.

范围与源码证据（1 日）→ 文档及可编辑图（1 日，与媒体并行）→ 离线核验（1 日）→ 最早可供评审。较长路径另预留 1 日评审修订、1 日授权后的推送窗口。授权检查点只核对授权是否具备，并不代表自动批准或承诺某人届时批准。

## Open product gates / 未完成的产品门槛

| Gate / 门槛 | Status and scheduling rule / 状态与排期规则 |
| --- | --- |
| Product item 31 regression / 产品31项定向回归 | Pending; no full production pass claim. Start/end require an agreed regression scope and authorized environment. / 待完成，不宣称生产全量通过；须先确认回归范围及授权环境。 |
| Archiver sibling drain / 归档器同级任务排空 | Pending targeted evidence; do not infer cross-host fencing from local behavior. / 待专项证据，不从本地行为推导跨主机围栏。 |
| Full acceptance tests / 全量 AT | Pending separately authorized execution and retained results. / 待单独授权执行并保留结果。 |
| Linux / Linux 原生验证 | Pending authorized native host; no virtualization is scheduled. / 待获授权的原生主机；未安排虚拟化。 |
| External provider and publication gates / 外部提供方与发布门槛 | Authorization needed; no external dates or GA date assigned. / 需要授权，不虚构外部完成日期或 GA 日期。 |

Only open-gate inventory and an authorization review are dated in the chart. The chart does not place unapproved test executions or external work on a calendar. Local .ics events are tentative, transparent, all-day estimates; no actual scheduled task or calendar integration was created.

图中仅为门槛登记和授权评审估算日期；尚未获准的测试执行及外部操作未被擅自排期。本地 .ics 为暂定、透明、全天估算事件；未创建系统定时任务或接入日历。

## Risks, buffers and flexibility / 风险、缓冲与弹性

- Renderer availability: the Draw.io CLI and Graphviz were unavailable. Editable XML passed structural/semantic checks; the limited local SVG rendition was subsequently rendered in Chromium and visually reviewed. It remains a local rendition, not a native Draw.io export. / Draw.io CLI与Graphviz不可用；可编辑XML通过结构/语义检查，有限SVG后续由Chromium渲染并完成视觉核对，仍不是Draw.io原生导出。
- Mermaid verification: the initial bounded grammar/dependency check was followed by a successful Mermaid11 parse and browser render. See [final validation](<validation-summary.json>) and [preview](<roadmap-preview.png>). / 有界语法/依赖检查后，已通过Mermaid11实际解析与浏览器渲染，见[最终验证](<validation-summary.json>)和[预览](<roadmap-preview.png>)。
- Media can run in parallel with docs after evidence scope is settled. Reducing polish can use the three-day review-ready path; keep source/claim verification on that path. / 证据范围确认后媒体可与文档并行；减少美化可采用三日评审路径，但仍保留源码和声明核验。
- The one-day review buffer covers modest label, link or packaging repairs. Product regressions, Linux or external providers may exceed the publication window and receive a separate plan only after authorization. / 一日评审缓冲覆盖小型标签、链接或打包修订；产品回归、Linux 或外部提供方可能超出此窗口，获授权后另行排期。

## Architecture caption and evidence / 架构图说明与证据

The source view shows Node 24 and one Fastify process mounting APIs, MCP, static web output and jobs. React APP/admin and the Chrome MV3 extension are client surfaces. Shared PDP checks and tenant FORCE RLS are separate logical controls. Local blob files and configured S3/OSS/R2 use the storage layer; provider-specific capabilities differ. Optional AI defaults OFF. PostgreSQL 17 is the user-specified native deployment target, not a queried runtime version.

源码视图展示 Node 24 和一个 Fastify 进程挂载 API、MCP、静态 Web 产物与任务。React APP/admin 与 Chrome MV3 扩展是客户端入口。共享 PDP 校验和租户 FORCE RLS 是不同的逻辑控制。本地文件及配置后的 S3/OSS/R2 通过存储层访问，提供方能力并不相同。可选 AI 默认关闭。PostgreSQL 17 是用户指定原生部署目标，并非运行时版本查询结果。

Directly inspected six source files: `package.json` (Node engine); `apps/server/src/app.ts` (buildApp, mounts 65–100, static web 104–107, jobs 109–110); `apps/server/src/config.ts` (DATA_DIR and DB config); `packages/contracts/src/index.ts` (storage providers at 11); `apps/server/src/storage/adapters.ts` (S3/OSS classes, factory at 78–94); `migrations/001_initial.sql` (local paths at 20–25, FORCE RLS at 48–50, jobs 47 and 62–69). Lead-reviewed pointers, distinguished in IR provenance: `authz.ts` around assertVersion, `enhancement-config.ts` defaults, web package React, extension build MV3.

本图为源码支持的逻辑架构，不证明部署、产品验收或安全认证；不宣称全部 35 项完成、第 31 项生产全量通过、安全擦除或跨主机围栏。

Structural validation found zero errors, zero node overlaps and zero through-node edges; one internal-storage / optional-AI connector crossing remains. Semantic validation exited successfully. / 结构校验为零错误、零节点重叠、零穿越节点；内部存储与可选 AI 连线仍有一处交叉。语义校验成功退出。

## Artifacts / 产物

- [Editable architecture / 可编辑架构](architecture.drawio) and [Diagram IR](architecture.ir.json).
- [Architecture SVG / 架构 SVG](architecture.svg): limited offline XML rendition, not a native Draw.io export.
- [Mermaid Gantt / 甘特源码](roadmap.mmd), [resolved estimate dates / 依赖展开日期](roadmap-resolved.json), [optional local calendar / 可选本地日历](publication-estimate.ics).
- [Renderer receipt / 渲染回执](renderer-receipt.json), [structural validation / 结构校验](drawio-structural-validation.txt), [semantic validation / 语义校验](drawio-semantic-validation.json).
