> This branch is a full-source reading perspective, not a separate service. [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [中文](<README.md>)

# Documentation and source navigation

[简体中文](<README.md>) · [Project overview](<README.en.md>) · [Maintenance](<MAINTAINING.en.md>)

This entry serves operators, enterprise administrators, employees and integration developers. The docs branch preserves all raw source and changes its reading entry point. It is not a source-stripped documentation mirror or an independent deployment.

## Reading order

| Task | Entry |
| --- | --- |
| Business goals, permissions, acceptance scope | [Requirements](<docs/需求文档.md>) |
| Architecture, protocols, setup, incremental status | [Development document](<docs/产品开发文档.md>) |
| Native deployment, API and MCP | [Server](<guides/server/README.en.md>) |
| Employee contribution, search, citations | [APP](<guides/app/README.en.md>) |
| Platform tenant creation and enterprise governance | [ADMIN](<guides/admin/README.en.md>) |
| MV3 loading and OAuth | [Extension](<guides/extension/README.en.md>) |
| Current public verification | [Summary](<docs/validation/README.en.md>) / [status JSON](<docs/validation/current-status.json>) |

## Canonical documents and publication guides

The two Chinese requirements and development documents remain the formal authority. Guides, bilingual READMEs, the validation summary and documentation index are explicitly permitted navigation additions for this publication. They do not convert planned behavior into delivered features. Historical 14.xx text remains evidence about its own version.

Some historical references name private local evidence unavailable on GitHub. Use the [public snapshot](<docs/validation/README.en.md>) for accessible verification. Unavailable evidence is not a pass and should not be replaced with invented public links.

## Current status

The v2.16 source is frozen at c9da4f92ac66938779020f9d6cbf127369612c0f. Independent build and typecheck exited 0; 16 finite unit checks and one real PostgreSQL backend-loss check passed. The latest 31-item regression is **21 pass / 9 fail / 1 cancelled**. The overall 35-item objective and complete 60 AT remain incomplete.

APP and ADMIN share one Web build. The extension is a separate MV3 project. API/OAuth/MCP/jobs share one Node service. Optional enhancements and AI default to off. Production native isolation, real cloud/CF/providers/store environments and capacity SLA remain unaccepted. Planning dated 2026-12-03 is not a GA date.

## Branch perspectives

main provides the overview; docs the documentation; app the employee experience; admin administration; extension the browser client; server deployment and protocols. Every branch preserves complete source. The only origin is git@github.com:copypasteltd/data-governance-MCP.git.

Each bilingual root entry comes from its corresponding guide. When promoted to the root, source, media and document links are normalized. Follow the [publication procedure](<MAINTAINING.en.md>) to propagate one main update to all perspectives without divergent source copies.

## Maintenance and feedback

- Update both languages and the [changelog](<CHANGELOG.en.md>) when behavior, configuration or validation changes.
- Label synthetic demonstration data and illustrative media; an unauthenticated extension image is not authorization acceptance.
- Report version, reproduction and redacted request_id; follow [contribution](<CONTRIBUTING.en.md>) and [security reporting](<SECURITY.en.md>) guidance.

Publication and source visibility do not imply additional usage rights; the rights holder determines permission.
