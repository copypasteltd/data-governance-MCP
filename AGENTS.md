# Repository collaboration rules

- Keep a single native Node 24 application plus PostgreSQL. Do not invoke Docker, WSL or local VMs.
- Update Chinese and English README pairs, relevant guides, diagrams/media and both CHANGELOG files when behavior, configuration, UX or validation changes. Preserve partial/failed/unrun results.
- `main` is the source of truth. `docs`, `app`, `admin`, `extension` and `server` are generated full-source perspectives, not independent applications. Do not edit their product source separately.
- Use `node scripts/publication-check.mjs`, then commit main, `node scripts/publication-branches.mjs prepare`, and inspect each branch before an authorized `push`. Never force push.
- Only publish synthetic demo media and sanitized validation summaries. No environment files, passwords, tokens, key files, production databases, private runtime directories or personal browser profiles.
- Close owned browser pages/contexts and normally stop owned test services after capture. Do not close user tabs or unrelated processes.
- Future authorized updates include synchronized documentation, media where changed, release notes and remote readback. Do not create unattended schedules.
