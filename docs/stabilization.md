# Release stabilization plan

Baseline cd5b5fb. Freeze product scope until the candidate has passed its checks. Keep the proxy usable with every optional integration off. Hold publishing and live cutovers for an explicit release decision.

See the [Mac and Ubuntu validation report](stabilization-validation.md) for the final revision, corrections, measured limits and remaining release decisions.

## Work in dependency order

1. **Make configuration changes safe.** Resolve one file path across boot, save, restore and handoff. Check the revision under the write lock, including across restarts. Refresh editors when opened and preserve dirty drafts. Preview all affected sections including secrets by name only. Reject live changes to startup-only state and unsafe conversions. Check same-tab Sites → Config, concurrent writes, history and invalid listeners.
2. **Preserve route ownership.** Record generated route identity alongside the config. Update only managed fields. Refuse ambiguous adoption or destructive cleanup. Test manual collisions, metadata edits, hostname removal, policy retention, deletion and partial failure.
3. **Repair TLS, health and cache correctness.** Verify identity, validity, key and chain before publication. Commit private certificate data durably first. Isolate peer health by service and probe policy, expire removed rows. Separate cache generations and representations, including concurrent fills and rollback. Use real local origins and failure fixtures.
4. **Make automation trustworthy.** Admit CI runs only after durable acceptance and persist claims before launch. Bind approvals to fixed inputs, handle retention, limit simultaneous jobs and keep log tails bounded. Track healthy Stack revisions separately from desired changes. Require readiness, route success and recovery before declaring success. Bound engine commands outside locks. Keep existing applications and volumes intact on failure.
5. **Tighten operational behavior.** Check startup, diagnostics, handoff, migration composition, deployment limits, workload sampling, dropped logs, browser workflow and short desktop views. Keep polling bounded. Document exactly which guarantees the application provides and how to recover.
6. **Prepare distribution.** Update dependency locks, separate production and demo credentials, identify builds, include licensing and reproducible package inputs. Treat the admin interface, engine socket and CI workspace as privileged. Keep automatic updates and CI off by default.
7. **Validate after implementation.** Build from a clean candidate snapshot on macOS and native Ubuntu. Run locked workspace, TypeScript, real browser, reliability, engine and migration fixtures in disposable directories. Compare closed, hidden and visible console load and run a mixed soak. Collect failures before fixing and rerun affected suites. Verify cleanup and record unsupported or untested cases. No external publishing, changes to real services or destructive engine cleanup.

## Exit criteria

Every reproduced failure has a regression check. Rejected writes preserve state. Successful changes survive restart. Each rollback restores the selected revision. Build and platform reports identify the source. No unreviewed security matches, skipped environments counted as passes, silent storage failures or claims of zero downtime. Initial compressed console JS and CSS stay below 120 KiB. Hidden views issue zero periodic requests. Investigate repeatable visible-console p99 regression above 5%.
