> This branch is a full-source reading perspective, not a separate service. [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [中文](<README.md>)

# Governance and platform administration (ADMIN)

[简体中文](<README.md>) · [APP](<guides/app/README.en.md>) · [Server](<guides/server/README.en.md>)

**Separate the two control planes:** /admin/* is platform operations; tenant governance remains under /app/*. Both use the same React/Vite Web build, Node service and PostgreSQL—not separate ADMIN microservices.

> Reviewed 2026-12-03 (Asia/Taipei). v2.16 is a delivery checkpoint; package version is still 0.1.0. No product tests were rerun for these docs. Prior full build/typecheck exited 0; 16 bounded unit tests and one real PostgreSQL fault test passed. A separate 31-case targeted run had **21 passes / 9 failures / 1 cancellation**, not a clean pass.

## 1. Actual entry points and responsibilities

| Entry | Identity and purpose | Does not imply |
|---|---|---|
| /admin/tenants | Separate platform-admin session; tenant creation, state, initial admin and quota | Customer text, pending preview or enterprise release rights |
| /admin/demo-requests | Platform demo-request tracking | A saved receipt does not mean a reply was sent |
| /app/members, /app/groups | tenant_admin membership and organizational groups | Group control is not unrestricted document access |
| /app/spaces, /app/directories | Tenant space and directory governance | Cannot override explicit source/file restrictions |
| /app/reviews | tenant_admin / operator / publisher review | Eligible role still needs review scope |
| /app/tags | tenant_admin / operator / space_manager navigation | Menu visibility is not unrestricted manage permission |
| /app/storage, /app/storage-advanced | tenant_admin storage and object-store administration | Never hand bucket keys to members, extension or AI |
| /app/audit, /app/audit-integrity | tenant_admin / auditor audit and integrity views | Auditing is not document-content permission |
| /app/emergency, /app/retention, /app/declassification | Safety pause, retention and independently released redaction | Cannot retract content already copied |
| /app/takeovers, /app/delegations, /app/handoffs | Takeover, review delegation and asset handoff | Cannot bypass the current PDP |

Tenant role entries come from [navigation declarations](<apps/web/src/dashboard.tsx#L79-L150>), not a complete backend authorization matrix. The platform page explicitly distinguishes tenants and demo-requests; arbitrary /admin/:section values do not establish additional features. Sources: [platform page](<apps/web/src/pages/admin.tsx#L20-L36>), [routes](<apps/web/src/dashboard.tsx#L464-L513>).

## 2. Roles, PDP and AI gates

1. The platform session requires platform_admin. Platform control does not automatically create tenant membership.
2. tenant_admin, space_manager, operator, publisher, maintainer, employee and auditor have distinct responsibilities; manage/review and normal read/write are different actions.
3. freshActor refreshes account, tenant, membership, session/grant and groups. Explicit deny wins; policies need valid time windows, explicit allow, tag/directory constraints and safe version state.
4. Personal-space review needs explicit scope. Metadata review and review_content are separate. Platform operators cannot impersonate tenant reviewers.
5. AI requires an approved channel, tenant ai_enabled=true and space ai_allowed=true. Denies, tags and source restrictions remain effective regardless of admin status, OAuth scope or temporary approval.

Sources: [session gate](<apps/web/src/dashboard.tsx#L289-L317>), [policy checks](<apps/server/src/authz.ts#L12-L104>), [version/AI gates](<apps/server/src/authz.ts#L180-L211>).

## 3. Platform workflows

### Create a tenant
1. Sign in normally at /admin/tenants and verify platform context. Do not use development tokens or default passwords in production.
2. Enter name, stable slug and initial administrator email/name. If setting a password, the form requires at least 12 characters; distribute it securely.
3. Submit to /platform-api/v1/tenants and inspect the server receipt before refreshing. A slug is an identifier, not authorization.
4. The enterprise administrator signs in normally and configures membership, spaces and storage. This platform page has no customer file list or original-document entry.

### Change state or quota

Open the selected tenant row, verify its identity/current revision, then PATCH /platform-api/v1/tenants/:id. Disabling blocks tenant entry and queued delegated tasks; it does not erase lawful audit history or directly delete source buckets. Refresh after conflict rather than overwriting another operator. Source: [creation and revision-aware forms](<apps/web/src/pages/admin.tsx#L83-L160>).

### Process a demo request

Use /admin/demo-requests for separately stored contact information and tracking status. Update only after server confirmation; saving does not establish an email was sent or a person contacted. Source: [demo-request page](<apps/web/src/pages/admin.tsx#L167-L208>).

## 4. Tenant governance workflow

1. Verify tenant at /app/overview. Establish members/groups using least privilege.
2. Configure spaces, directories and security tags. Check personal-space scope, delegation and temporary content access separately; inspect impact before high-risk policy changes.
3. Enter storage credentials only through controlled administrator Web UI; the server holds them and employees choose only space_id. Discovery/import is not automatic release.
4. Review within your scope, checking source, scan/processing state, tags and exact version before release, return or rejection.
5. Inspect correlation IDs, current state and evidence through audit and recovery views. After a safety pause, revalidate; do not resurrect revoked grants.

Sources: [navigation](<apps/web/src/dashboard.tsx#L79-L150>), [PDP](<apps/server/src/authz.ts>), [storage secret boundary](<apps/extension/src/options.tsx#L22>).

## 5. Configuration and native quickstart

Use native Node 24.x, pnpm 10.28.2 and PostgreSQL. Follow the [server guide](<guides/server/README.en.md>) for private environment, keys and restricted runtime database role. Initial platform bootstrap is an operator action, not arbitrary role injection through UI, and does not create a tenant.

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
node --env-file=/absolute/private/ekg.env apps/server/dist/apps/server/src/main.js
~~~

Open /admin/tenants under PUBLIC_BASE_URL and use the normally authenticated bootstrap account. Node does not load .env automatically. Do not start a separate ADMIN service or use Docker/WSL. Sources: [environment template](<.env.example>), [scripts](<package.json#L6-L26>).

## 6. Errors, recovery and audit

- Not platform_admin: return to the proper sign-in context; tenant administrators cannot promote themselves.
- SESSION_EXPIRED / ACCESS_REVOKED: reauthenticate normally or contact the responsible administrator; query original operation state first.
- REVIEW_SCOPE_REQUIRED: obtain explicit scope/delegation; do not broaden the whole library to avoid a check.
- RESOURCE_UNAVAILABLE: may indicate denial, pending release, safety/storage/source constraints; 404 is not proof of absence.
- AI_EGRESS_DENIED: check all three channel/tenant/space gates, not alternative tokens or removed tags.
- Revision conflict or unknown network outcome: retain request/correlation ID, reread original record/receipt and decide again. Do not blindly resubmit with a new idempotency key.

Sources: [PDP](<apps/server/src/authz.ts>), [revision-aware platform update](<apps/web/src/pages/admin.tsx#L121-L160>).

## 7. Tests and maintenance

Root commands are pnpm typecheck, pnpm build and pnpm test. Use isolated databases and synthetic identities; never disable, delete or take over production tenants without authorization. None ran for this documentation task. The partial acceptance results above remain the release boundary.

Start maintenance with the [router](<apps/web/src/dashboard.tsx>), [platform UI](<apps/web/src/pages/admin.tsx>), [server composition](<apps/server/src/app.ts>) and [PDP](<apps/server/src/authz.ts>). Role display labels do not replace authorization rules.

## 8. Actual pages and companion diagrams

These assets sample actual pages in an isolated synthetic enterprise using a temporary browser profile at2fps illustrative timing. They do not replace product acceptance. Extension media shows actual unauthenticated MV3 UI.

![Actual UI](<media/screenshots/admin-platform-tenants.png>)

![Walkthrough](<media/gifs/admin-walkthrough.gif>)

[WebM](<media/videos/admin-walkthrough.webm>) · [Interactive architecture](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Media provenance](<media/README.md>)
