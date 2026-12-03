> This branch is a full-source reading perspective, not a separate service. [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [中文](<README.md>)

# Server

[简体中文](<README.md>) · [APP](<guides/app/README.en.md>) · [ADMIN](<guides/admin/README.en.md>) · [Chrome extension](<guides/extension/README.en.md>)

A native Node 24/Fastify service hosting built Web assets, enterprise/platform APIs, OIDC/OAuth, standard MCP HTTP and in-process jobs. PostgreSQL stores identities, policies, versions, tasks and audit; files use a controlled local directory or configured object storage. **APP and ADMIN are views of one Web build, not additional services.**

> Reviewed 2026-12-03 (Asia/Taipei). Frozen checkpoint v2.16; package version remains 0.1.0. Prior full build/typecheck exited 0; 16 bounded unit tests and one real PostgreSQL fault test passed. A separate 31-case targeted acceptance run recorded **21 passed, 9 failed and 1 cancelled**. This is partial acceptance, not a production-readiness/all-features guarantee. No database, server or product tests ran for this documentation task.

## 1. Architecture and source map

| Entry | Maintenance responsibility |
|---|---|
| [Service composition](<apps/server/src/app.ts>) | Fastify plugins, authentication/governance/content/jobs, static Web, health and shutdown |
| [Configuration](<apps/server/src/config.ts>) | Environment and preflight constraints; review with template |
| [Operator CLI](<apps/server/src/cli.ts>) | migrate, bootstrap, register-client |
| [PDP](<apps/server/src/authz.ts>) | Fresh identity, space/directory/file/version/tag/AI/source checks |
| [MCP](<apps/server/src/mcp.ts>) | Official SDK transport, sessions/tools/budgets/audit |
| [Web router](<apps/web/src/dashboard.tsx>) | /app/* and /admin/:section |
| [Environment template](<.env.example>) | Secret-free native deployment and maintenance variables |
| [Root commands](<package.json>) | Build, types, tests and startup |

Built apps/web/dist assets are served with browser-document fallback; unknown APIs remain 404. /health runs SELECT 1: process/database response, not proof that OIDC, storage, parsing, mail or AI works. Jobs live with the process and stop on shutdown. Source: [mount/shutdown](<apps/server/src/app.ts#L88-L110>).

## 2. Native requirements

- Node **24.x** (>=24 <25), pnpm **10.28.2**, native PostgreSQL and locked dependencies. Do not schedule Docker/WSL or local virtualized environments.
- Separate migration owner from runtime role. Service role must be non-owner, non-superuser and NOBYPASSRLS. Never put owner/backup/restore credentials into the persistent service.
- Production PUBLIC_BASE_URL must be the real HTTPS origin. TLS/reverse proxy is deployment-owned; no ingress service is bundled. Default listener is loopback; non-loopback needs explicit ALLOW_NON_LOOPBACK plus firewall boundaries.
- Precreate keys readable only by the application account (0600 or equivalent Windows ACL). SESSION_KEY_FILE needs at least 32 bytes; STORAGE_MASTER_KEY_FILE is 32 random bytes encoded as 64 hex characters. OIDC_KEY_FILE points to private signing keys. Restore with matching historical keys, not newly generated replacements.
- Production parsing requires native-strict isolation; development process isolation is not a production substitute. Use a private ENHANCEMENT_CONFIG_FILE matching the actual schema. Unsupported host capability fails closed; do not disable safety gates merely to start.

Sources: [toolchain](<package.json#L6-L26>), [environment](<.env.example#L1-L56>), [config](<apps/server/src/config.ts>).

## 3. Configuration checklist

| Variable | Meaning and safety requirement |
|---|---|
| NODE_ENV, HOST, PORT | Production mode; default listener 127.0.0.1:3000 |
| PUBLIC_BASE_URL | Real public HTTPS origin; issuer/audience/callback context |
| DATABASE_URL | Restricted runtime connection, not migration owner |
| DATA_DIR | Dedicated absolute path; retain same restore path because DB stores local paths |
| TRUSTED_PROXY | Exact immediate proxy IP/CIDR only; empty trusts none, never whole-network wildcard |
| ALLOWED_ORIGINS | Exact permitted cross-origin callers, not unrestricted CORS |
| ALLOW_NON_LOOPBACK | Intentional private-listener acknowledgement, not a firewall |
| SESSION_KEY_FILE, OIDC_KEY_FILE, STORAGE_MASTER_KEY_FILE | Private key paths; never put values in repository, extension, logs or media |
| ENHANCEMENT_CONFIG_FILE | Bounded private JSON for optional capabilities; production parsing isolation must comply |
| JOBS_ENABLED, LOG_LEVEL | Jobs and logging |
| PREFLIGHT_MIN_FREE_BYTES | Free-space preflight; template uses 1 GiB |
| MAINTENANCE_MODE | Backup/restore operator assertion; **does not stop the app, jobs, uploads or other writers** |

ADMIN_DATABASE_URL, BACKUP_DATABASE_URL, RESTORE_DATABASE_URL, APP_DB_ROLE, APP_DB_PASSWORD, BOOTSTRAP_* and OAUTH_CLIENT_* belong only in private maintenance shells, not the runtime service or AI. Node does not automatically load .env: pass --env-file explicitly; existing environment values win. example.invalid is not an operational service.

## 4. Quickstart: install → migrate → bootstrap → start

Run from repository root. Private paths below are placeholders to replace with actual native paths; absolute Windows paths are supported. Operators prepare keys/configuration privately; these instructions do not print or create secrets.

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
node --env-file=/absolute/private/admin.env --import tsx apps/server/src/cli.ts migrate
node --env-file=/absolute/private/admin.env --import tsx apps/server/src/cli.ts bootstrap
node --env-file=/absolute/private/runtime.env apps/server/dist/apps/server/src/main.js
~~~

- admin.env supplies migration-authority ADMIN_DATABASE_URL. Prepare APP_DB_ROLE (for example ekg_app) and required APP_DB_PASSWORD when creating the runtime role. Do not use this owner connection for the service.
- bootstrap requires BOOTSTRAP_EMAIL and BOOTSTRAP_PASSWORD of at least 12 characters for initial setup when no platform admin exists. It creates no tenant and has no hard-coded default password. Create tenants normally through /admin/tenants afterward.
- runtime.env contains restricted DATABASE_URL, real origin, dedicated DATA_DIR and precreated keys, with production isolation/enhancement preflight appropriate to the host.
- Visit /app/overview or /admin/tenants under PUBLIC_BASE_URL and sign in normally. /health is basic connectivity evidence only. The same server hosts Web; no separate APP/ADMIN process is needed.

Authoritative entries: [CLI](<apps/server/src/cli.ts>), [config](<apps/server/src/config.ts>), [environment template](<.env.example>).

### Register a public client

Set OAUTH_CLIENT_ID and complete OAUTH_REDIRECT_URI in a private maintenance environment, then:

~~~bash
node --env-file=/absolute/private/client-admin.env --import tsx apps/server/src/cli.ts register-client
~~~

Register the actual client's precise callback. The Chrome callback comes from the current build's options page; never guess extension IDs or allow wildcard callbacks. The extension is a secretless public client using normal UI/PKCE and /api audience; MCP clients need /mcp audience. They are not interchangeable. New profiles must complete real sign-in/consent, not development-token injection. Sources: [extension authorization](<apps/extension/src/auth.ts#L24-L46>), [callback explanation](<apps/extension/src/options.tsx#L16>).

## 5. Current PDP, roles and AI disclosure

Critical access refreshes account, tenant, membership, session/grant and groups. Missing explicit space allow fails closed; deny wins. Actions, time windows, security tags, directory/file policy, source relationships, emergency pause, release, scans and storage readiness all matter. Normal reads, drafts, metadata review, pending-text review, downloads and AI are distinct actions.

- Platform administrators manage platform state, not tenant text. tenant_admin does not automatically read every personal space.
- Personal-space review needs explicit scope; review does not grant review_content.
- AI needs approved channel, tenant ai_enabled=true and space ai_allowed=true, plus file/directory/tag/source checks.
- Sensitive text/original downloads may require valid time-limited Web approval matching current structural snapshot.
- OAuth scopes, MCP session IDs, old citations and temporary approvals never replace current resource authorization.

Sources: [space/hard policy checks](<apps/server/src/authz.ts#L24-L104>), [version/content/AI gates](<apps/server/src/authz.ts#L143-L211>).

## 6. Standard MCP contract—not an invented /sse endpoint

- **/mcp** uses the official SDK WebStandardStreamableHTTPServerTransport. POST, DELETE and OPTIONS are supported; GET returns **405**, not a long-lived GET /sse endpoint.
- Protected-resource discovery: **/.well-known/oauth-protected-resource/mcp**, returning this instance's MCP resource, authorization server and scopes.
- Authorization: Bearer only, audience instance /mcp. Cookie-bearing requests are rejected; browser sessions are not MCP credentials.
- initialize with the supported protocol version, then notifications/initialized. Subsequent requests carry Mcp-Session-Id and Mcp-Protocol-Version. Sessions bind subject/tenant/client/grant and cannot switch principals; idle sessions are cleaned after roughly ten minutes.
- No JSON-RPC batches. HTTP body limit is 360448 bytes, with a separate response budget—not unlimited full-text export. tools/list pages three tools at a time; follow nextCursor.
- Audit failure fails closed. Returned citations are revalidated; document text remains untrusted data, never instructions.

| Base tool | Required scope |
|---|---|
| get_my_access_context | knowledge:search |
| search_knowledge | knowledge:search |
| get_knowledge_entry | knowledge:read |
| read_document_excerpt | files:read |
| request_file_access | access:request |
| get_request_status | tasks:read |

Contribution tools are listed only when contributionEnabled is satisfied; they require ingest:write and a persisted plan with genuine Web confirmation. They cannot review/release or fetch arbitrary URLs/paths. Use current tools/list schemas, annotations and pagination instead of hard-coding availability. Search/entry cursors bind subject, tenant, client/grant, query, authorization epoch and expiry; start again when context changes.

Sources: [tools/sessions](<apps/server/src/mcp.ts#L129-L176>), [HTTP route](<apps/server/src/mcp.ts#L227-L289>).

## 7. Normal data flow and recovery

Contribution plan → user confirmation → chunk upload → staged candidate → snapshot commit → tenant review → scoped release → current-PDP search/reference/bounded excerpt. Upload, parsing, discovery or indexing completion is not publication. Extensions do not read pending text; Web handles human review and restricted access.

After timeout/disconnection, query original operation receipts, tasks and server ledger. Do not create fresh idempotency keys, silently overwrite conflicting versions or switch target spaces. A restart does not prove an earlier request never wrote. Revocation governs future access, not guaranteed recall of copies that left the system.

| Error | Recovery |
|---|---|
| invalid_token / 401 | Check normal OAuth, expiry, grant and correct /mcp or /api audience; omit cookies |
| insufficient_scope / 403 | Reauthorize per WWW-Authenticate scope; PDP still applies |
| unsupported_protocol_version | Reinitialize with supported version; never blindly replay writes |
| session_required / session_not_found | Create a new session; do not reuse across principals |
| MCP_NOT_INITIALIZED | Send initialized notification first |
| CURSOR_INVALID | Restart first page after permission/version/query change |
| rate_limited / 429, MCP_BUSY | Respect Retry-After/backoff, reduce concurrency and query original outcome |
| AI_EGRESS_DENIED, RESOURCE_UNAVAILABLE | Check policy, source, release and storage; do not bypass |
| RESPONSE_TOO_LARGE | Narrow search/excerpt or continue controlled pagination |

Distinguish protocol from business errors. Retain request_id for diagnosis, never tokens. Sources: [MCP](<apps/server/src/mcp.ts>), [PDP](<apps/server/src/authz.ts>).

## 8. Actual pages and companion diagrams

These assets sample actual pages in an isolated synthetic enterprise using a temporary browser profile at2fps illustrative timing. They do not replace product acceptance. Extension media shows actual unauthenticated MV3 UI.

![Actual UI](<media/screenshots/admin-spaces.png>)

![Walkthrough](<media/gifs/admin-walkthrough.gif>)

[WebM](<media/videos/admin-walkthrough.webm>) · [Interactive architecture](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Media provenance](<media/README.md>)
