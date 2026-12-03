# Zhixu · Enterprise File Permissions and Knowledge MCP

[简体中文](<README.md>) · [Documentation](<guides/docs/README.en.md>) · [Maintenance](<MAINTAINING.en.md>) · [Changelog](<CHANGELOG.en.md>)

Keep enterprise files, knowledge entries, and external AI access within one reviewable permission boundary. Employees contribute, search, and cite material through the workspace. Enterprise administrators manage members, spaces, policies, and candidate approval. MCP clients and the Chrome extension use the same current identity and business permissions.

**This is the v2.16 partial acceptance source snapshot**, frozen at c9da4f92ac66938779020f9d6cbf127369612c0f. Publishing documentation, branches, or media does not establish GA or full acceptance. See the [public validation summary](<docs/validation/README.en.md>) and [machine readable snapshot](<docs/validation/current-status.json>).

## Start here

- Deployment and integration: follow native setup below, then the [server guide](<guides/server/README.en.md>).
- Employees: use the [APP guide](<guides/app/README.en.md>); platform and enterprise administrators: use the [ADMIN guide](<guides/admin/README.en.md>).
- Chrome: use the [extension guide](<guides/extension/README.en.md>).
- Scope and acceptance authority: read the [requirements](<docs/需求文档.md>) and [development document](<docs/产品开发文档.md>), currently in Chinese.

## Product preview

![APP library demonstration](<media/screenshots/app-library.png>)

![Platform tenant management demonstration](<media/screenshots/admin-platform-tenants.png>)

![Actual MV3 extension options in an unauthenticated state](<media/screenshots/extension-options.png>)

![APP walkthrough](<media/gifs/app-walkthrough.gif>)

APP and ADMIN previews use synthetic demonstration data. Walkthrough timing is illustrative; the media is not an acceptance test or customer evidence. The extension image shows the actual MV3 **unauthenticated state**, without establishing OAuth, capture, or production connectivity. Media is published alongside documentation; source and validation evidence determine feature claims.

## Features and boundaries

| Capability | Design and source scope | Boundary |
| --- | --- | --- |
| Contribution and versions | Chunked uploads, candidates, extraction, enterprise review, released versions | Each new version requires review |
| Permissions | Enterprise/member/group, space/directory/file, ANY/ALL labels, deny precedence | Free labels do not grant access; the server checks each request |
| Search and citations | Fields, labels, keywords, excerpts, exact version and source locators | Unreleased or invalid sources cannot be disclosed |
| Lineage and declassification | Derived content inherits the intersection of source restrictions | Stop inseparable output; originals retain independent authorization |
| Enterprise storage | Local disk and enterprise supplied OSS/R2/S3 buckets | Connection and provider behavior require separate verification |
| Audit and recovery | Audit before disclosure, request correlation, task state and bounded retries | No FS+PG atomicity, complete erasure, or uninterrupted operation claim |
| External MCP | Official SDK, OAuth, six restricted tools | No release, arbitrary download, or cloud secret tools |
| Chrome MV3 | Active capture, side panel, options, OAuth client | Not a published store release; end to end behavior requires acceptance |
| Optional enhancements | SSO/MFA/SCIM, OCR, semantic retrieval, grounded answers, classification | Off by default; controlled endpoints, enterprise purpose approval, and current permissions required |

Platform administration does not automatically grant enterprise content access. Tenant administrators and operators review within their duties. Management, review preview, released reading, original download, AI use, and audit export are distinct permissions. An author's pending preview stays within their restricted personal area and is not exposed to other employees or external MCP.

## One repository, one deployment

~~~mermaid
flowchart LR
  U[Browser APP / ADMIN] --> N[One Fastify Node application]
  E[Chrome MV3] --> N
  M[OAuth MCP client] --> N
  P[Operator CF / reverse proxy] --> N
  N --> D[(PostgreSQL 17)]
  N --> F[Disk / enterprise OSS R2 S3]
  N --> W[Bounded short lived parser processes]
~~~

APP and ADMIN share the [Dashboard entry](<apps/web/src/dashboard.tsx>) and Web build. They are not separate services. The public site belongs to the same Web project; the [extension](<apps/extension/package.json>) is a distinct MV3 client. REST, OAuth/OIDC, MCP, jobs, and storage are registered by the [same application](<apps/server/src/app.ts>).

| Source | Responsibility |
| --- | --- |
| [Web](<apps/web/package.json>) | Public site, APP and ADMIN |
| [Server](<apps/server/package.json>) | API, identity, MCP, jobs, storage |
| [Contracts](<packages/contracts/package.json>) | DTOs, business rules, shared authorization |
| [Extension](<apps/extension/package.json>) | MV3 worker, side panel, options |
| [Environment example](<.env.example>) / [CLI](<apps/server/src/cli.ts>) | Configuration, migrations, initial platform account, OAuth registration |

## Native quickstart

Use **Node 24.x, pnpm 10.28.2, and native PostgreSQL 17** from the repository root. Docker, WSL, VMs, separate queues, search clusters, and resident model services are unnecessary. First create a dedicated database and migration owner. The CLI creates/grants the restricted runtime role, which must be a non-owner, NOSUPERUSER, NOBYPASSRLS role.

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
~~~

Prepare three restricted private environment files from the [example](<.env.example>). Paths below are placeholders for actual absolute host paths. Keep passwords out of command history. Node does not load .env automatically; existing process variables take precedence over --env-file.

| Private environment | Stage specific values |
| --- | --- |
| private-migration.env | ADMIN_DATABASE_URL, APP_DB_ROLE, initial APP_DB_PASSWORD |
| private-bootstrap.env | Initialization database connection, BOOTSTRAP_EMAIL, BOOTSTRAP_PASSWORD (at least 12 characters), optional BOOTSTRAP_NAME |
| private-runtime.env | Restricted DATABASE_URL, PUBLIC_BASE_URL, DATA_DIR, key paths, precise proxy configuration |

~~~bash
node --env-file=/absolute/private-migration.env --import tsx apps/server/src/cli.ts migrate
node --env-file=/absolute/private-bootstrap.env --import tsx apps/server/src/cli.ts bootstrap
node --env-file=/absolute/private-runtime.env scripts/preflight.mjs
node --env-file=/absolute/private-runtime.env apps/server/dist/apps/server/src/main.js
~~~

Bootstrap creates the **initial platform administrator**, refuses a repeated bootstrap when one exists, and does not create a tenant administrator. Sign in at /login, create an enterprise at /admin/tenants, and configure its management members through the UI. Members then enter /app and select their enterprise before contributing and reviewing. See the [ADMIN guide](<guides/admin/README.en.md>).

Check production configuration against the [loader](<apps/server/src/config.ts>) and [example](<.env.example>):

- PUBLIC_BASE_URL must be the actual external HTTPS origin. Defaults are HOST=127.0.0.1 and PORT=3000. Non-loopback binding requires explicit acknowledgement and firewall protection.
- DATA_DIR is an absolute path outside source/static assets. Local paths are stored absolutely in the database; restore currently requires the same DATA_DIR.
- SESSION_KEY_FILE holds a random secret; OIDC_KEY_FILE is a private ES256 JWKS; STORAGE_MASTER_KEY_FILE contains exactly 32 random bytes encoded as 64 hexadecimal characters. Pre-create restricted key files and preserve matching historical keys for restore.
- TRUSTED_PROXY names exact immediate proxy addresses/networks; ALLOWED_ORIGINS uses exact origins. Do not cache identity/API/MCP responses. Preserve Authorization, Cookie, Origin and MCP headers.
- Do not give the running service owner credentials, bootstrap passwords, or backup owner access. A --skip-db preflight is only a configuration check.

Local development may use NODE_ENV=development and http://127.0.0.1:3000. Production requires an actual HTTPS origin and successful native strict parser isolation preflight. Configuration code is not target host acceptance evidence. See the [native Linux service template](<deploy/ekg.service>).

## MCP and extension integration

The endpoint is origin/mcp; the issuer is origin/oidc; protected resource discovery is /.well-known/oauth-protected-resource/mcp. Use an exactly registered callback, Authorization Code with PKCE S256, and enterprise selection. MCP tokens use audience origin/mcp; business API tokens use origin/api. They are not interchangeable. Registration reads the database connection, OAUTH_CLIENT_ID and OAUTH_REDIRECT_URI from a private environment:

~~~bash
node --env-file=/absolute/private-client.env --import tsx apps/server/src/cli.ts register-client
~~~

Protocol 2025-11-25 uses JSON-RPC 2.0 over POST /mcp with JSON or SSE responses. Valid OPTIONS preflight returns 204, session closing DELETE returns 204, and GET returns 405 when no independent GET stream is provided. Session IDs route requests and do not authenticate users. Perform initialize/initialized, then tools/list and tools/call. The current capability is tools; **MCP resources/list discovery is not declared**.

| Tool | Scope and purpose |
| --- | --- |
| get_my_access_context | knowledge:search; current enterprise and personal access overview |
| search_knowledge | knowledge:search; released knowledge search |
| get_knowledge_entry | knowledge:read; bounded entry sections |
| read_document_excerpt | files:read; exact versions, excerpts and citations |
| request_file_access | access:request; requests access without approving it |
| get_request_status | tasks:read; own or duty scoped status |

Load the extension build output in Chrome developer mode. EKG_EXTENSION_PROFILES configures exact production endpoints. Register the callback from the actual installation's chrome.identity.getRedirectURL('oauth2'); do not reuse another installation's ID. Tokens stay in trusted chrome.storage.session and browser restart requires authorization again. Read the [extension guide](<guides/extension/README.en.md>) and [client guidance skill](<skills/enterprise-guide/SKILL.md>); neither bypasses enterprise approval.

## Resources, validation, and known limitations

One Node application and PostgreSQL remain resident. Extraction uses bounded short lived processes; cloud adapters load on demand; baseline operation needs no GPU or local model. CPU, RSS, disk and latency depend on formats, concurrency, text volume and external endpoints. Historical measurements are not capacity guarantees or an SLA. Validate storage, backup, isolation and task limits against your own workload.

| Frozen snapshot check | Result and interpretation |
| --- | --- |
| Independent install/build/typecheck | Exit 0; offline frozen install reused verified isolated dependencies, not an empty dependency installation |
| Same module lifetime and path units | 16 pass, 0 fail; finite units, not additive AT coverage |
| Real PostgreSQL backend loss | 1 pass; directly awaited callback in one loaded module instance |
| Latest 31 targeted regressions | **21 pass / 9 fail / 1 cancelled**, still incomplete |

Open issues include an extras parent timeout and G12 reference scan statement_timeout. The guard does not cover other processes/workers/duplicate modules, detached writers, OS crashes or FS+PG atomicity. The full 60 AT, overall 35-item objective, native Linux isolation, real cloud/CF/remote/provider/store environments, real model quality and production SLA remain unaccepted. Roadmaps and estimates dated 2026-12-03 are planning, not GA commitments.

[Development section 14](<docs/产品开发文档.md#14-源码交付与实际验证>) preserves historical accounts. Some 14.xx references point to private local evidence unavailable on GitHub. Use the [public snapshot](<docs/validation/README.en.md>) for accessible evidence; historical passes do not replace current failures.

## Branches, collaboration, support

The sole origin is git@github.com:copypasteltd/data-governance-MCP.git. main/docs/app/admin/extension/server each retain the full source and offer an audience specific entry point, not independent repositories or services. See [documentation navigation](<guides/docs/README.en.md>), the [maintenance checklist](<MAINTAINING.en.md>) and [changelog](<CHANGELOG.en.md>) for future updates.

For routine support, use [GitHub Issues](<https://github.com/copypasteltd/data-governance-MCP/issues>) with a version, reproduction and redacted request_id. Follow [security reporting](<SECURITY.en.md>) for vulnerabilities and [contribution guidance](<CONTRIBUTING.en.md>) for changes. Public visibility itself does not grant additional rights; use and contribution require the rights holder's authorization.

## Companion diagrams and demonstrations

[Interactive Archify](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Estimated roadmap](<docs/diagrams/roadmap.mmd>) · [Media gallery](<media/README.md>)

![Architecture](<docs/diagrams/architecture-preview.png>)
