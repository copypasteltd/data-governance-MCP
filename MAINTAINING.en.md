# Maintenance and branch publication

[简体中文](<MAINTAINING.md>) · [Overview](<README.en.md>) · [Changelog](<CHANGELOG.en.md>)

Reuse this checklist when the user explicitly requests a future update. It creates no schedule, continuous watcher or unattended auto-push permission. The currently authorized publication can complete within its agreed scope without asking again for the same authorization.

## Fixed conventions

- Sole origin: git@github.com:copypasteltd/data-governance-MCP.git.
- main/docs/app/admin/extension/server retain complete source, with different root reading perspectives.
- APP and ADMIN share one Web bundle; extension is the MV3 client; server is the Node backend of the same deployment.
- Publication worktrees live outside the original directory, for example beneath D:/dev/copypaste/data-governance-MCP-publication/.
- The initial v2.16 baseline c9da4f92ac66938779020f9d6cbf127369612c0f remains partially accepted after upload.

## Repeatable update procedure

1. Record the requested change, expected scope, current main and six remote refs. Check publication worktrees for unrelated edits and preserve existing user work.
2. Complete the authorized change on main. Check the formal [requirements](<docs/需求文档.md>) and [development document](<docs/产品开发文档.md>); attach evidence to behavior and status claims.
3. Update affected guides, root entries and the [changelog](<CHANGELOG.en.md>) in both languages. Preserve historical 14.xx evidence; append current results without rewriting past conclusions.
4. Run relevant checks. Source changes need suitable build/typecheck/finite tests; documentation changes need links, language pairs, Markdown and media checks. Record not-run, failure, cancellation, skip and dependency reuse; overlapping counts are not additive AT coverage.
5. Publish a redacted summary in the [validation directory](<docs/validation/README.en.md>) and [status JSON](<docs/validation/current-status.json>). Remove secrets, user data and absolute host paths while preserving partial results.
6. Commit an explicit, reviewable path list on main. Label synthetic data, illustrative timing and actual authentication states; demonstration media is not acceptance evidence.
7. Prepare docs/app/admin/extension/server on temporary branches from the new main commit. Replace each root README and English pair with its corresponding [guide](<guides/docs/README.en.md>), normalizing root relative links. Inherit all other source from main.
8. Compare each prepared commit with the old remote perspective tip. If that tip is already an ancestor of main, use the prepared commit directly. Otherwise merge normally to retain the old tip as an ancestor, resolve root README differences, and commit. Never force or overwrite remote-only work.
9. Compare all six prepared refs: source, formal documents and validation must match main except for intended root entries. Verify each ref descends from its previous remote tip and check links/media.
10. Push the six exact refs in one atomic, non-force operation within the authorized scope. If rejected or advanced remotely, read the new state and integrate again. Do not force or silently switch to separate pushes.
11. Read remote refs and verify all six exact commits. Record public links and results. Publication success does not change product acceptance.

Atomic push form; replace placeholders with the reviewed local refs:

~~~bash
git push --atomic origin prepared-main:refs/heads/main prepared-docs:refs/heads/docs prepared-app:refs/heads/app prepared-admin:refs/heads/admin prepared-extension:refs/heads/extension prepared-server:refs/heads/server
~~~

Never store Git passwords, tokens or private keys in documentation, scripts or URLs. Reuse operator configured authentication; do not modify unknown global Git settings for publication.

## Operations and acceptance

Use native Node 24/pnpm 10/PG17, without Docker/WSL/VM scheduling. Run migrations in an isolated owner environment and keep the service on a restricted role. Actually stop writers before backup: MAINTENANCE_MODE is only an operator assertion. Restore with the same DATA_DIR and matching historical keys. Do not automatically roll migrations back or regenerate keys to repair a restore.

The current 31-item result is 21 pass/9 fail/1 cancelled. Sixteen unit checks and one real PostgreSQL check establish only a finite same-module boundary. Future pass claims require new evidence; roadmap estimates are not GA or SLA commitments. See [security guidance](<SECURITY.en.md>).

## Repository tooling

~~~bash
node scripts/publication-check.mjs
# Commit reviewed main documentation/source changes first.
node scripts/publication-branches.mjs plan
node scripts/publication-branches.mjs prepare
# Inspect all worktrees; push only within the authorized update scope.
node scripts/publication-branches.mjs push
node scripts/publication-branches.mjs verify
~~~
