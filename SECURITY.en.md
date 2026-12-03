# Security guidance and private reporting

[简体中文](<SECURITY.md>) · [Overview](<README.en.md>) · [Contributing](<CONTRIBUTING.en.md>)

v2.16 is a partial acceptance snapshot. It does not establish production security certification, GA, a completed audit or fixed remediation deadlines. See [public validation](<docs/validation/README.en.md>) for known outcomes and limits; publishing source does not change them.

## Reporting channel

Do not put exploit details, enterprise data or secrets in public issues. Prefer the repository's [private vulnerability reporting entry](<https://github.com/copypasteltd/data-governance-MCP/security/advisories/new>) when enabled by maintainers. If unavailable, use an existing private rights-holder/maintainer contact. If none is known, a public issue may request a private contact without vulnerability details. This file invents no email address, bounty program, response SLA or supported-version promise.

Include the affected commit/component, minimal synthetic reproduction, required privileges, expected/actual boundary, impact, redacted request_id and suggested correction. Test only environments you own or are explicitly authorized to assess. Do not access other enterprises, unknown processes, production data or external providers.

## Current security boundaries

- The server checks current actor, enterprise, action, space/directory/file restrictions, lineage and release state. Applicable denies take precedence.
- Platform management, enterprise review, reading, downloads, AI use and audit export are distinct permissions. Hidden UI controls are not access enforcement.
- Derived knowledge uses source permission intersections. Source withdrawal or restriction changes require review; restoration does not automatically republish content.
- AI/external enhancements default to off. Administrators approve purpose, data categories and current permissions. A client is not an independent authorization authority.
- OAuth uses precise issuer/audience/callback and PKCE. An MCP session ID does not replace a token. API and MCP audiences are not interchangeable.

## Deployment secrets and maintenance

Use the [environment example](<.env.example>) to prepare restricted external configuration. The runtime PG role must be non-owner, NOSUPERUSER and NOBYPASSRLS. Isolate migration/bootstrap credentials from the service. Restrict SESSION/OIDC/STORAGE key access to the service account and preserve them separately; restore with matching historical keys and the same DATA_DIR.

Trust exact immediate proxies and allowed origins. Do not directly expose internal PG/application ports. Disable caching for identity/API/MCP and sensitive responses. Logs and issue attachments must exclude tokens, cookies, passwords, cloud secrets and default full text. Revoke/rotate exposed credentials before coordinated cleanup; deleting a Git file cannot retract leaked secrets.

Actually stop writers/jobs before backup: MAINTENANCE_MODE is not a service-stop switch. Backup outputs contain sensitive data and scripts do not encrypt them. Use restricted storage and separate encryption; enterprise bucket versions/retention require separate management.

## Limited guarantees

The same-module guard protects directly awaited callbacks, finally and transaction tails in one loaded module instance. It does not establish quiescence of other processes/workers/duplicate modules/detached writers. FS and PG are not atomic. There is no secure-erasure, complete-copy-inventory, OS crash recovery or already-delivered-byte retraction guarantee.

The current 31-item result is 21 pass/9 fail/1 cancelled. Finite units and a real PG check do not replace full AT or Linux/cloud/CF/provider/store/capacity acceptance. Attach new evidence to fixes and propagate them across source perspectives using the [maintenance workflow](<MAINTAINING.en.md>).
