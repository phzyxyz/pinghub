# Release notes

## Stabilization candidate

- Config edits and history restores check the revision from the last read. Use the quoted `revision` from `GET /api/config` as the `If-Match` header. Missing and stale revisions return 428 and 412. Reload after restart. The browser keeps unsaved changes until you discard or apply them.
- Explicit config files must already exist. The CLI takes precedence over `PINGHUB_CONFIG`. Keep one instance per data directory. Startup-only changes to the admin address and certificate store require an offline edit.
- Generated routes retain middleware and operator settings. Resolve legacy routes without ownership metadata manually before reattaching them. Back up the data directory first.
- Health checks now distinguish services sharing an origin. Configuration changes start a new response cache generation. Certificate replacement validates names, time and key before committing one restricted record.
- CI/CD remains opt-in. Finish or cancel outstanding work before changing a pipeline or its context. Stored pending work without verifiable inputs is interrupted during upgrade. Review before retrying. The runner executes trusted local code. An approval records the workspace digest and Git HEAD when present. A changed workspace blocks directly dependent jobs. The check covers up to 20,000 entries and 128 MiB. Use a dedicated workspace with stable inputs. Concurrent file changes during execution remain possible.
- Consolidate native and Compose service groups in Deployments. Retain healthy revisions and protect externally managed projects. Remove framework recipes, the inference demo, standalone TCP checks and cluster management from the release.
- Respect the selected listener, query, client IP and sample headers in route explanations. Keep Traefik rule priority when translating file-provider configurations.
- The production Compose template uses a file secret, a dedicated user and no demo backend. Check existing volume ownership and secret readability by UID 10001 before upgrade. The separate demo uses its own data volume.
- Only plain HTTP proxy configurations without managed workloads support manual socket handoff. Use supervised restarts for other configurations. Automatic updating is disabled.

### Upgrade rehearsal

Stop edits and active jobs. Make an offline copy of the full data directory, the effective configuration and any external certificate storage. Include volumes through database-native backups. Start the new binary against an isolated copy with distinct ports and external integrations disabled. Verify diagnostics, routes, certificates, restore, history and process ownership before moving traffic. If verification fails, stop the candidate and restore the previous binary and matching snapshot. Avoid running two controllers against the same data.
