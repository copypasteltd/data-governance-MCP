> This branch is a full-source reading perspective, not a separate service. [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [中文](<README.md>)

# Enterprise workspace (APP)

[简体中文](<README.md>) · [Server deployment](<guides/server/README.en.md>) · [Governance and platform admin](<guides/admin/README.en.md>) · [Chrome extension](<guides/extension/README.en.md>)

Members contribute, review, search and cite material within their current tenant. APP is the **/app/** view in the shared React/Vite Web build—not a separate service or an unrestricted file browser.

> Source review date: 2026-12-03 (Asia/Taipei). This is a guide to the frozen source, not a new acceptance report. v2.16 is a delivery checkpoint; the package version remains 0.1.0.

**Acceptance boundary:** the previous full build and typecheck exited 0; a bounded set of 16 unit tests and one real PostgreSQL fault test passed. A separate 31-case targeted acceptance run recorded **21 passed, 9 failed and 1 cancelled**—not 31 passes. This documentation work did not rerun the product, database or browser tests.

## 1. Architecture and boundaries

Browser → same-origin Node/Fastify → PostgreSQL for identity, policies, versions and jobs, plus controlled file storage. The server hosts built Web assets, APIs, MCP and in-process jobs. Object stores, parsers and AI providers are conditional capabilities; a visible menu does not establish that an integration is configured or operational. Enterprise and platform views share Web artifacts but have distinct session semantics.

Sources: [navigation](<apps/web/src/dashboard.tsx#L64-L153>), [static asset mount and health check](<apps/server/src/app.ts#L103-L110>).

## 2. Actual page map

| Path | Purpose | Important boundary |
|---|---|---|
| /app/overview | Workspace summary | Verify tenant and identity first |
| /app/files, /app/files/:id | Files and versions | Metadata visibility does not grant original download |
| /app/upload | Contribution | Upload completion is not release |
| /app/search, /app/references | Search and controlled citations | Opening exact-version citations rechecks permission |
| /app/knowledge/* | Knowledge entries | Source/version constraints remain effective |
| /app/reviews | Enterprise review | Eligible roles also need review scope |
| /app/operations, /app/tasks | Recovery and processing jobs | Query original receipts before retrying |
| /app/processing, /app/automation | Grounded processing and scheduled archiving/alerts | Requires enabled, authorized capabilities |
| /app/access, /app/invitations | Access requests and limited discovery | Neither is permanent content permission |
| /app/spaces, /app/directories | Spaces and directory archiving | Child policies may impose additional restrictions |
| /app/profile, /app/account-access, /app/enterprise-access | Account, connections and MFA | Recheck context after changing tenant |

See the [registered routes](<apps/web/src/dashboard.tsx#L464-L513>); do not invent /app/library or a separate APP port.

## 3. Roles are not content entitlements

The server PDP refreshes membership, sessions and groups, then checks tenant, space, file, inherited directories, security tags, time windows, explicit deny rules, released/safe/available version state and emergency suspensions. Missing explicit allow rules fail closed; invalid directory ancestry also blocks access.

- tenant_admin is a governance role, not unrestricted access to personal-workspace text. Personal-space review needs an explicit scope.
- review is a metadata/governance action; review_content is the separate controlled pending-content action. Uploader draft preview has its own restrictions.
- AI disclosure requires an approved channel, tenant ai_enabled=true and space ai_allowed=true. File/directory denies, tags and source constraints still apply; an OAuth scope is not document permission.
- Content or original downloads may require a valid time-limited Web approval whose snapshot still matches current structure. Platform administrators do not inherit these rights.

Sources: [space/policy checks](<apps/server/src/authz.ts#L24-L104>), [version, review and AI gates](<apps/server/src/authz.ts#L143-L211>).

## 4. Normal workflows

### First sign-in
1. Open /app/overview on the actual origin supplied by your administrator; complete ordinary sign-in and any MFA challenge.
2. Choose a tenant you belong to. If none exists, contact its administrator; URL parameters do not create membership.
3. Confirm tenant and roles before browsing or contributing. Navigation visibility is only UX; the server decides authorization.

### Contribute → release → cite
1. Choose a writable target space; inspect the selected content, source, version intent and summary.
2. Submit and inspect candidate/job receipts. An accepted upload is not approved publication.
3. A scoped reviewer in that tenant releases, returns or rejects the candidate. Pending text must not become ordinary MCP/extension retrieval content.
4. Search authorized released material and open a precise-version citation. Revoked access invalidates use of an old reference; the URI is not a permanent credential.
5. Request sensitive original downloads through Web, checking permitted actions and expiry.

### An operation has an unknown result

A network timeout or closed page does not prove a write failed. Query the original operation in /app/operations or /app/tasks and retain its correlation ID. Do not replace idempotency keys, silently overwrite a later version or promise to retract text that a user already copied.

## 5. Native quickstart

Use Node 24.x, pnpm 10 (pinned 10.28.2) and native PostgreSQL; no Docker/WSL is needed or scheduled. Follow the [server guide](<guides/server/README.en.md>) for a non-owner, non-superuser, NOBYPASSRLS runtime role, private configuration, stable keys, migrations and bootstrap. From repository root after that preparation:

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
node --env-file=/absolute/private/ekg.env apps/server/dist/apps/server/src/main.js
~~~

Replace the private path with your actual native path, including an absolute Windows path where appropriate. Node does not automatically read .env. Visit /app/overview under PUBLIC_BASE_URL. /health checks process/database response—not end-to-end readiness. A second “APP service” will not replace this build. Sources: [workspace scripts](<package.json#L6-L26>), [environment template](<.env.example>).

## 6. Contract errors and recovery

| Code/symptom | Meaning | Recovery |
|---|---|---|
| SESSION_EXPIRED / 401 | Session or grant expired | Sign in normally, then query the original operation in the same tenant |
| ACCESS_REVOKED | Tenant/member/identity suspended | Contact the administrator; do not bypass by refreshing |
| RESOURCE_UNAVAILABLE / 404 | Not authorized, not released or unavailable | Do not infer nonexistence; verify approval and source state |
| REVIEW_SCOPE_REQUIRED | Role lacks resource review scope | Obtain explicit scope or valid delegation |
| AI_EGRESS_DENIED | AI channel/tenant/space gate failed | Administrator checks policy; do not strip tags |
| ACCESS_APPROVAL_REQUIRED | Current content/original approval required | Request it in Web and await review |
| MANDATORY_SCANNER_UNAVAILABLE | Mandatory scan not satisfied | Repair the scan capability and retry normal processing |

Names come from the [current PDP implementation](<apps/server/src/authz.ts>); the table is not every possible UI error.

## 7. Tests and maintenance

~~~bash
pnpm typecheck
pnpm build
pnpm test
~~~

Use an isolated test database and non-production data before running tests. The acceptance limits at the top still apply; documentation is not retesting. Maintenance entry points: [workspace router](<apps/web/src/dashboard.tsx>), [PDP](<apps/server/src/authz.ts>), [server composition](<apps/server/src/app.ts>). New pages need aligned navigation, backend authorization, recovery and source-version citation behavior.

## 8. Actual pages and companion diagrams

These assets sample actual pages in an isolated synthetic enterprise using a temporary browser profile at2fps illustrative timing. They do not replace product acceptance. Extension media shows actual unauthenticated MV3 UI.

![Actual UI](<media/screenshots/app-library.png>)

![Walkthrough](<media/gifs/app-walkthrough.gif>)

[WebM](<media/videos/app-walkthrough.webm>) · [Interactive architecture](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Media provenance](<media/README.md>)
