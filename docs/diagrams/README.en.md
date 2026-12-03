# Companion diagrams

[中文](<README.md>)

Editable source-backed architecture and an explicitly estimated publication roadmap.

## Final publication artifacts / 最终发布产物

- [Interactive Archify](<interactive-architecture.html>) · [source candidate](<interactive-architecture.candidate.json>) · [preview](<architecture-preview.png>)
- [Editable Draw.io](<architecture.drawio>) · [limited SVG rendition](<architecture.svg>) · [browser preview](<drawio-preview.png>)
- [Mermaid Gantt source](<roadmap.mmd>) · [rendered SVG](<roadmap.svg>) · [preview](<roadmap-preview.png>) · [estimate assumptions](<planning-assumptions.md>)
- [Final validation summary](<validation-summary.json>)

Archify validate/deliver/check/browser-check passed against source commit c9da4f92ac66938779020f9d6cbf127369612c0f. Root visually inspected architecture-preview, drawio-preview and roadmap-preview. Draw.io native CLI was unavailable; the editable XML passed structural/semantic checks and SVG uses a limited offline renderer, not a native Draw.io export. Mermaid11 parsed/rendered the Gantt in an isolated browser after the earlier bounded grammar checks.

Archify四个自动门已通过；主代理另行检查了三张预览图。Draw.io无原生CLI，XML通过结构/语义检查，SVG为有限离线渲染；甘特图后续已由Mermaid11在隔离浏览器中实际解析/渲染。图表与估算均不是产品验收结论，不承诺GA/SLA。早期子任务回执中的“未运行浏览器/未解析Mermaid”只描述该次子任务，不覆盖随后主代理检查。
