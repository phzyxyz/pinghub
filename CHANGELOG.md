# Release notes

## 0.1.0-rc.3

This candidate is for controlled testing on a single host. It remains under evaluation. Back up state and review the upgrade steps before trying it with existing workloads.

### What to try

- Connect an existing app, preview routing and inspect workload traffic and logs. Public HTTPS requires a reachable domain and a configured public issuer. The demo uses a private CA.
- Set up the dashboard owner and a recovery method. Test passkeys, administrator MFA enforcement, session revocation, access restrictions and the activity log before enabling a restrictive policy.
- Preview Docker or Podman routes and migrations. Review unsupported rules before any live cutover. Container management, discovery, plugin collection and the built-in pipeline runner require explicit setup.
- [Verify the release signature](docs/releases.md) before extracting a native archive or Docker bundle. Filenames include the version and short commit. The signed digest covers the package and its full embedded revision.

### Dependency decisions for RC3

- The lockfile includes the [url origin parsing fix](https://rustsec.org/advisories/RUSTSEC-2026-0592.html). The Linux workflow checks the Rust and dashboard lockfiles.
- Keep the four maintenance warnings visible during this candidate. Allow the exact versions below for isolated evaluation only. Reopen the decision on a version change, new advisory or promotion beyond RC3. No standing advisory exceptions were added.
- The runtime image uses Debian 13 slim with available upgrades and the curl backport. Keep prebuilt Docker distribution on hold until the exact per-platform images and matching source bundles have been checked. Compare findings against [Debian](https://security-tracker.debian.org/tracker/) and the [upstream curl version list](https://curl.se/docs/vulnerabilities.html). Record exceptions by digest. A missing vendor fix does not by itself make a finding safe.

| Dependency | RC3 decision and follow-up |
| --- | --- |
| [chrono 0.4.45](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | Keep scheduling behavior intact. Test time zones, retries and restarts before changing the scheduler. Pingora also depends on it. |
| [derivative 2.2.0](https://rustsec.org/advisories/RUSTSEC-2024-0388.html) | Track the build-time macro through Pingora. Recheck on the next upstream update. |
| [rustls-pemfile 2.2.0](https://rustsec.org/advisories/RUSTSEC-2025-0134.html) | Retain the tested certificate parser for this trial. Test replacement against chain, key and rotation fixtures and review the Pingora dependency. |
| [unsafe-libyaml 0.2.11](https://rustsec.org/advisories/RUSTSEC-2024-0449.html) | Restrict testing to trusted configuration files. Prioritize parser replacement tests across routes, saved history, imports and pipeline definitions. |

### Limits

The dashboard is privileged. Keep it private. Preview checks do not guarantee uninterrupted cutovers. The Hostinger example uses recorded data in offline tests. Live provider behavior, public certificate renewals and Windows Server need separate validation. The archive signatures do not provide OS code signing.

### Configuration and operational changes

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
