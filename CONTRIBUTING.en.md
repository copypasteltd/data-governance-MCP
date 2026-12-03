# Contributing and issue reports

[简体中文](<CONTRIBUTING.md>) · [Overview](<README.en.md>) · [Maintenance](<MAINTAINING.en.md>)

Report issues or submit reviewable changes within the rights holder's authorization. Source visibility does not automatically grant relicensing, commercial use or redistribution rights. This guide does not create an open source license or CLA.

## Reporting a problem

Use [GitHub Issues](<https://github.com/copypasteltd/data-governance-MCP/issues>) for ordinary issues. Include branch/commit, Node/pnpm/PG versions, minimal steps, expected/actual results and a redacted request_id. Do not upload databases, originals, tokens, passwords, cookies, bucket credentials or real enterprise data. Report vulnerabilities privately following [security guidance](<SECURITY.en.md>).

## Before changing code

Read the [requirements](<docs/需求文档.md>), [development document](<docs/产品开发文档.md>) and [current validation](<docs/validation/README.en.md>). Implement from main on a dedicated work branch. Do not maintain separate business logic on audience branches. APP/ADMIN share a Web build; MCP/REST/extension reuse server use cases and authorization.

Use native Node24, pnpm10.28.2 and PG17 without Docker/WSL/VM scheduling. Tests require synthetic data and dedicated databases. Owner access is for fixture preparation, not customer database changes.

## Business constraints to preserve

- Platform administration does not automatically grant tenant content access. Review, released reading, download and AI use are distinct permissions.
- Candidates need enterprise approval. Personal restricted previews do not become available to other users or MCP.
- Preserve deny precedence, hierarchical restrictions and source intersections across UI, API and MCP.
- AI/enhancements default to off. Configured endpoints do not establish enterprise approval or provider acceptance.
- Keep secrets out of Git. Check status after an uncertain write instead of blindly retrying with a new idempotency key.

## Checks and pull requests

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
~~~

Run meaningful checks appropriate to the change. PG integration uses dedicated TEST_DATABASE_URL and TEST_ADMIN_DATABASE_URL. Skipping for missing PG is not a pass. For documentation or low-impact edits check language pairs, links and accurate claims; avoid tests that merely repeat implementation.

Describe the concrete problem, final behavior, scope/compatibility, actual checks and remaining limits. Record failures, cancellations and unrun checks honestly. The current 31-item 21/9/1 result is not green. Update guides, the [changelog](<CHANGELOG.en.md>) and public validation when behavior/configuration/verification changes.

Preserve historical 14.xx evidence instead of rewriting it into new conclusions. Label synthetic media and authentication states. Do not weaken production permissions/budgets or delete assertions to pass tests.

Maintainers merge and synchronize six branches using the [publication workflow](<MAINTAINING.en.md>). Do not commit Git credentials, force push or create scheduled publication tasks automatically.
