> This branch is a full-source reading perspective, not a separate service. [main](https://github.com/copypasteltd/data-governance-MCP/tree/main) · [中文](<README.md>)

# Chrome MV3 extension

[简体中文](<README.md>) · [APP](<guides/app/README.en.md>) · [Server and OAuth registration](<guides/server/README.en.md>)

A Chrome side panel for deliberate contribution, controlled-reference search and task receipts. It uses personal API authorization, not website cookies. It is not a crawler, background collector or original-download proxy. **No Chrome Web Store publication or signing is claimed.**

> Reviewed 2026-12-03 (Asia/Taipei); package 0.1.0, frozen checkpoint v2.16. No extension/browser acceptance was rerun here. Previous full build/typecheck exited 0; 16 bounded unit tests and one real PG fault test passed. The 31-case targeted run remains **21 passed, 9 failed, 1 cancelled**.

## 1. Components and data flow

| Entry | Responsibility |
|---|---|
| [worker](<apps/extension/src/worker.ts>) | MV3 service worker: endpoint, identity, trusted storage, message validation, API and recovery |
| [options](<apps/extension/src/options.tsx>) | Approved profiles, personal authorization, precise callback and privacy |
| [sidepanel](<apps/extension/src/sidepanel.tsx>) | Search references / contribute / task receipts |
| [OAuth](<apps/extension/src/auth.ts>) | Discovery, authorization code + PKCE S256, callback state, refresh and revocation |

Panel → worker → instance Node API → PostgreSQL/file storage. APP and ADMIN still share the server-hosted Web build. The extension runs no database and cannot release enterprise material.

## 2. Authorization and endpoints

- Profiles are approved at build time; the UI cannot add arbitrary origins. Development builds approve only http://127.0.0.1:3000. Production needs a rebuilt precise origin list.
- Discovery uses /oidc/.well-known/openid-configuration; issuer endpoints must stay on the selected profile origin under /oidc/.
- This is a public client with **no client secret**. Use normal Chrome identity UI sign-in, consent/tenant selection, PKCE S256 and exact callback matching. Never inject a development token into a new profile.
- Copy the complete chrome.identity.getRedirectURL('oauth2') displayed in Connections & Privacy for administrator registration. A changed extension ID requires callback review; no wildcards.
- Audience is instance **/api**, not /mcp. Requested scopes: offline_access, knowledge:search, knowledge:read, files:read, access:request, tasks:read, files:write, ingest:write. Scopes do not replace resource PDP.
- Worker-held access/refresh tokens stay in trusted storage.session, not local/sync, web pages or content scripts. Browser restart requires sign-in. Refresh remains bound to original grant/tenant/API audience, for at most eight hours; expiry, failure or uncertain outcome requires reauthorization.

Sources: [OAuth](<apps/extension/src/auth.ts#L3-L46>), [connection/privacy UI](<apps/extension/src/options.tsx#L14-L21>), [worker state](<apps/extension/src/worker.ts#L28-L80>).

## 3. Native build and installation

Use Node 24.x and pnpm 10.28.2. Install dependencies from repository root, not separately inside the extension. The backend additionally needs native PostgreSQL; see the [server guide](<guides/server/README.en.md>). No Docker/WSL is used.

~~~bash
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
~~~

Before a production build, set EKG_EXTENSION_PROFILES in your native shell to this JSON, replacing the non-operational example origin:

~~~json
[{"id":"corp","label":"Corporate instance","publicBase":"https://knowledge.example.invalid","clientId":"ekg-extension"}]
~~~

~~~bash
pnpm --filter @ekg/extension build:production
~~~

Load the extension build's unpacked dist directory in Chrome developer mode only where enterprise policy permits. Register the actual extension ID's exact callback as a public client. Verify production-build label, profile origin and callback, then sign in through normal OAuth UI. Enterprise distribution still requires permissions/privacy review, signing or sideload policy and rollback records; building is not store publication. Sources: [distribution UI](<apps/extension/src/options.tsx#L21>), [toolchain](<package.json#L6-L13>).

## 4. Normal workflows

### Search and cite
1. Open the panel and verify profile, person and tenant; choose reference search.
2. Search authorized released material. Results without valid controlled references are hidden with a partial-coverage notice.
3. Before copying, resolve the reference again. Clipboard content contains title, exact version and controlled URI, **not document text**. Opening still reauthorizes.
4. Use Web for original downloads, pending-content preview and restricted access approvals.

### Deliberate contribution
1. Select local files or explicitly capture selection/main-frame DOM once. Review source URL, preview and partial-coverage notice.
2. Choose a server-provided writable target; create a plan using metadata only. Updates also require file_id/base version.
3. Verify target, name, size, SHA-256, version intent and plan revision, then explicitly confirm before transfer.
4. Transfer 256 KiB parts through worker messages of at most 32 KiB. complete produces only a staged candidate; commit binds a snapshot revision and sends it for enterprise review.
5. Inspect task receipts. Web handles review/return and limited uploader preview. The extension neither releases material nor requests pending text.

Sources: [panel flow](<apps/extension/src/sidepanel.tsx#L19-L51>), [submission boundary](<apps/extension/src/options.tsx#L19-L20>).

## 5. Capture permissions and privacy

Uses storage, identity, sidePanel and activeTab + scripting. One isolated capture is injected only after the user's current action. No persistent content script, permanent all_urls or network/history monitoring; no cookies, webRequest, history, debugger or nativeMessaging. It does not bypass login, fetch attachments, paste into chat or execute document instructions. Platform origins and localhost apps are refused; use controlled references for existing platform material. A source URL does not authorize server fetching. Source: [permissions/privacy](<apps/extension/src/options.tsx#L18-L19>).

PDP still checks current membership/groups, explicit deny, tags, directories/files, released/safety/storage state and emergency pause. API identity does not imply AI entitlement: AI also needs approved channel, tenant ai_enabled and space ai_allowed. Sources: [PDP](<apps/server/src/authz.ts#L24-L104>), [AI gates](<apps/server/src/authz.ts#L180-L211>).

## 6. Limits, errors and recovery

| Condition | Current client bound/action |
|---|---|
| Message | ≤512 KiB; text blocks ≤32 KiB |
| Captured text | Total ≤2 MiB; partial does not mean complete page coverage |
| Files/batch | ≤100 MiB / 10 items, concurrency 2; stricter tenant quota wins |
| LOGIN_REQUIRED / TOKEN_EXPIRED | Sign in normally to original tenant, then query original upload |
| CONTEXT_CHANGED | Old results discarded after profile/person/tenant change; verify again |
| CONFIRM_REQUIRED / SNAPSHOT_CHANGED | Reread plan, preview and reconfirm |
| UNTRUSTED_SENDER / INVALID_MESSAGE | Reject forged/invalid messages; do not disable validation |

After worker suspension, disconnection or timeout, inspect the **original server ledger**. Recovery requires same person, tenant, plan/hash and valid unexpired lease; reselect the original File with matching name/size/hash and confirm. Recovery does not extend a lease. Do not replace idempotency keys, reroute to another space or silently overwrite conflicts. Pausing cannot retract requests already sent or erase committed versions. Profile changes/logout clear local context. If remote revocation is unconfirmed, check/revoke in the original instance's Web connection center. Sources: [recovery](<apps/extension/src/sidepanel.tsx#L24-L49>), [worker](<apps/extension/src/worker.ts#L54-L100>), [limits](<apps/extension/src/options.tsx#L20>).

## 7. Tests, maintenance and distribution boundary

Root pnpm typecheck, pnpm build and pnpm test are suggested checks, not new results. A new profile needs real first-install validation through normal OAuth UI: sign-in, consent, tenant binding, search and revocation. Existing tokens cannot prove that flow. Production host_permissions/connect-src are rebuilt from approved profiles; no remote code.

Maintain [worker](<apps/extension/src/worker.ts>), [OAuth](<apps/extension/src/auth.ts>), [options](<apps/extension/src/options.tsx>) and [sidepanel](<apps/extension/src/sidepanel.tsx>); never bundle server secrets.

## 8. Actual pages and companion diagrams

These assets sample actual pages in an isolated synthetic enterprise using a temporary browser profile at2fps illustrative timing. They do not replace product acceptance. Extension media shows actual unauthenticated MV3 UI.

![Actual UI](<media/screenshots/extension-sidepanel.png>)

![Walkthrough](<media/gifs/extension-walkthrough.gif>)

[WebM](<media/videos/extension-walkthrough.webm>) · [Interactive architecture](<docs/diagrams/interactive-architecture.html>) · [Editable Draw.io](<docs/diagrams/architecture.drawio>) · [Media provenance](<media/README.md>)
