# Changelog

[简体中文](<CHANGELOG.md>) · [Overview](<README.en.md>) · [Maintenance](<MAINTAINING.en.md>)

This log separates source changes, verification outcomes and documentation publication. v2.16 identifies a delivery snapshot; the [root package metadata](<package.json>) remains 0.1.0. It is not an npm production release claim.

## Unreleased

Record future authorized changes here with affected behavior/protocols, migrations, compatibility and actual checks. Do not predeclare completion or convert roadmap dates into release dates.

## 2026-12-03 · v2.16 partial acceptance publication

- Organize bilingual entries, role guides, maintenance/contribution/security guidance and public validation around frozen main baseline c9da4f92ac66938779020f9d6cbf127369612c0f.
- main/docs/app/admin/extension/server use one origin, retain full source, and change only the audience focused root entry.
- Navigation additions do not replace the two formal requirements/development documents. Historical 14.xx records remain; private evidence paths are not public download links.
- APP/ADMIN share one Web build; the MV3 extension builds separately. Media uses synthetic data with authentication and acceptance limitations stated.
- This entry describes publication content and does not by itself prove a remote push, production deployment or accepted release.

- Added13actual synthetic UI screenshots,4WebM and4GIF walkthroughs plus70sanitized response metadata entries. Sampling is up to2fps; timing is not performance evidence.
- All four Archify gates passed. Editable Draw.io XML/limited SVG and a Mermaid-rendered estimated Gantt are included; root inspected all three previews. Initial authoring receipts remain historical; see [final diagram verification](<docs/diagrams/validation-summary.json>).
- All six branches were published with atomic non-force pushes and remote readback. [Publication](<scripts/publication-branches.mjs>) and [checks](<scripts/publication-check.mjs>) support future synchronized updates.

## v2.16 · Same module batch lifetime guard

Within one JavaScript isolate and loaded module instance, a normalized dataDir/tenant/batch key prevents same-key re-entry while the directly awaited callback and transaction tail remain unsettled. Ownership persists through errors and commit/rollback/connection release, then is released.

Finite checks: 16 lifetime/path unit checks passed; one real PostgreSQL backend termination check passed. The real test paused before invoking rename and observed the old callback after its PG lock disappeared. It did not observe an already submitted OS rename remaining pending. Independent install/build/typecheck exited 0 using verified isolated dependencies, not an empty dependency installation.

**The latest 31 checks remain 21 pass / 9 fail / 1 cancelled.** The extras parent timeout and G12 statement_timeout remain. New helper checks do not replace that suite. No cross-process fencing, detached-writer quiescence, FS+PG atomicity, secure erasure, full 60 AT or complete 35-item objective is claimed. See [public validation](<docs/validation/README.en.md>) and the [development account](<docs/产品开发文档.md#1422-v216同模块批量包回调生命周期守卫2026-12-03>).

## Historical index

- v2.15: known download package retention/cleanup exclusion and exact-version vector cleanup; see [section 14.21](<docs/产品开发文档.md#1421-v215本地派生物保留批量包生命周期与向量清理2026-12-03>).
- v2.14 and earlier: retain each version's facts and limitations in [section 14](<docs/产品开发文档.md#14-源码交付与实际验证>); do not add historical tests into current acceptance.

Update this log and its Chinese pair for later changes. Pushing files does not alter historical outcomes.
