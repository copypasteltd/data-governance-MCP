# Companion diagrams / 配套图表

Source-backed, editable architecture and an explicitly estimated publication roadmap. / 源码支持的可编辑架构与明确标注为估算的发布准备路线图。

| Artifact / 产物 | Purpose / 用途 |
| --- | --- |
| [Architecture source / 架构源文件](architecture.drawio) | Native editable draw.io XML / 原生可编辑 XML |
| [Diagram IR / 图语义模型](architecture.ir.json) | 13 nodes, 12 relationships, source provenance / 13 节点、12 关系及来源 |
| [Architecture SVG / 架构图](architecture.svg) | Limited offline XML rendition; not a native Draw.io export / 有限离线 XML 绘制，非 Draw.io 原生导出 |
| [Mermaid Gantt / 甘特源码](roadmap.mmd) | 3–5 calendar-day publication estimate / 3–5 日历日发布准备估算 |
| [Planning assumptions / 计划假设](planning-assumptions.md) | Bilingual captions, critical path, risks and open product gates / 双语说明、关键路径、风险与产品未完成门槛 |
| [Resolved roadmap dates / 依赖展开日期](roadmap-resolved.json) | Date/dependency validation evidence / 日期与依赖检查证据 |
| [Local estimate calendar / 本地估算日历](publication-estimate.ics) | 12 tentative all-day events; optional import only / 12 个暂定全天事件，仅供自行导入 |
| [Renderer receipt / 渲染回执](renderer-receipt.json) | Export limits, checks and artifact hashes / 导出限制、检查与哈希 |
| [Structural validation / 结构校验](drawio-structural-validation.txt) | Zero errors; one connector crossing / 零错误，一处连线交叉 |
| [Semantic validation / 语义校验](drawio-semantic-validation.json) | Offline architecture rule report / 离线架构规则报告 |
| [Authoring and bounded checks / 生成及有界检查](author-and-check.py) | Reproduce local XML rendition, date checks and inert .ics / 复现本地 XML 绘制、日期检查与静态日历 |

All dates are estimates anchored at 2026-12-03 in Asia/Taipei. Earliest review-ready: 2026-12-06; longer window: 2026-12-08. No GA date is assigned. The targeted31 regression suite remains unpassed, archiver sibling drain, full AT, Linux and external-provider authorization remain open. / 所有日期均以 Asia/Taipei 的 2026-12-03 为锚点估算；最早可供评审 12-06，较长窗口至 12-08；不承诺 GA。31项定向回归、归档同级任务排空、全量 AT、Linux 及外部提供方授权仍待完成。

Initial authoring receipt: no browser, GUI, virtualization, DB or scheduler was used by the subtask. Later root browser rendering is recorded below. / 初始子任务回执未运行浏览器、GUI、虚拟化、DB或定时任务；随后主代理浏览器检查见下节。

## Final publication artifacts / 最终发布产物

- [Interactive Archify](<interactive-architecture.html>) · [source candidate](<interactive-architecture.candidate.json>) · [preview](<architecture-preview.png>)
- [Editable Draw.io](<architecture.drawio>) · [limited SVG rendition](<architecture.svg>) · [browser preview](<drawio-preview.png>)
- [Mermaid Gantt source](<roadmap.mmd>) · [rendered SVG](<roadmap.svg>) · [preview](<roadmap-preview.png>) · [estimate assumptions](<planning-assumptions.md>)
- [Final validation summary](<validation-summary.json>)

Archify validate/deliver/check/browser-check passed against source commit c9da4f92ac66938779020f9d6cbf127369612c0f. Root visually inspected architecture-preview, drawio-preview and roadmap-preview. Draw.io native CLI was unavailable; the editable XML passed structural/semantic checks and SVG uses a limited offline renderer, not a native Draw.io export. Mermaid11 parsed/rendered the Gantt in an isolated browser after the earlier bounded grammar checks.

Archify四个自动门已通过；主代理另行检查了三张预览图。Draw.io无原生CLI，XML通过结构/语义检查，SVG为有限离线渲染；甘特图后续已由Mermaid11在隔离浏览器中实际解析/渲染。图表与估算均不是产品验收结论，不承诺GA/SLA。早期子任务回执中的“未运行浏览器/未解析Mermaid”只描述该次子任务，不覆盖随后主代理检查。
