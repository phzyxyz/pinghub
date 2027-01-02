# Release notes

## [0.2.3](https://github.com/phzyxyz/pinghub/releases/tag/v0.2.3)

### Operational reliability

- System and Insights distinguish host resources from Linux cgroup v2 usage. CPU readings respect visible quotas and CPU sets. Memory shows the group limit or shared capacity.
- Review the reasons a running instance needs a supervised restart before transferring listeners. Monitor collection prioritizes cancellation when a pending change is withdrawn.

### Migration and packaging

- Include Apache `Listen` directives with the virtual hosts during import. Preserve private bindings and stop on ambiguous listeners or catch-all targets.
- Attach Tomcat through one standard plain HTTP connector. Resolve dynamic ports, offsets, remote targets and custom handlers manually.
- Check monitor metadata, duplicates and host compatibility before listing packages. The native archives include the operations and monitor review guides.

## [0.2.2](https://github.com/phzyxyz/pinghub/releases/tag/v0.2.2)

### Security and recovery

- Reject noncanonical API key digests and unsupported fields in Caddy migration input. Review any rejected configuration before importing it again.
- Validate snapshot identifiers before restoring state and apply private file checks during recovery.

### Proxy reliability

- Return HTTP 504 for upstream timeouts. Keep connections with a zero lifetime out of the reuse pool and handle out-of-range clock readings when formatting HTTP dates.

## [0.2.1](https://github.com/phzyxyz/pinghub/releases/tag/v0.2.1)

### Reliability

- Exit as soon as services finish draining during a graceful restart. Long connections can still use the full grace period. The first upgrade from 0.2.0 still uses the old shutdown behavior.
- Let in-flight administrative changes finish if the browser disconnects. Prevent competing monitor writers during HTTP listener handoff. Use a [supervised restart](docs/phase-1-maintenance.md) to keep active monitors and their history.

### Private state and webhooks

- Reject linked deployment and history directories, noncanonical snapshot names and multiply linked private files. Keep the state directory under the operator's exclusive control.
- Omit certificate file paths from demo guidance and TLS startup errors. Limit CI webhooks to 2 MiB and accept only empty or JSON object payloads after signature verification.

## [0.2.0](https://github.com/phzyxyz/pinghub/releases/tag/v0.2.0)

### Monitoring

- Review a signed monitor, test a reading and approve recurring collection separately. Inspect publisher identity and permissions, restrict trust and roll back a monitor update.
- Choose from eleven built-in monitors. The [optional companion](docs/operations-monitors.md) collects container, disk, database, Cloudflare and Uptime Kuma metrics. Schedule it separately for alerts and recovery messages. Sources and destinations start off.
- [Build a feed](docs/monitor-author.md) and verify fixtures offline. The plugin API and eight installed monitor limit are unchanged.

### Reliability

- Separate active checks from transport faults. Report delayed probes, lost telemetry and delivery failures.
- Keep configuration writes and activation together if an administrator disconnects. Recheck new application revisions before retiring the previous destination.

### Upgrade notes

Back up configuration and private state. Review [monitor policies](docs/plugins.md) and run `pinghubctl plugins doctor` before enabling a package. Pause active monitors for live handoff. Stop the companion schedule separately to suspend notifications. Existing proxy routes need no plugin setup.

## [0.1.5](https://github.com/phzyxyz/pinghub/releases/tag/v0.1.5)

### Security fixes

- Isolate live upgrade files in a unique directory beside the configuration. On Unix, restrict the directory to its owner and pass listener descriptors only to the replacement process. Keep startup diagnostics out of dashboard error messages.
- Read configuration history through the private file reader. On Unix, reject symbolic links and hard-linked snapshots before reading them or changing their permissions.
- Validate image and file CDN origins and encode each asset path segment. Preserve literal characters in filenames and keep preview settings separate from the path.
- Generate a fresh WebSocket handshake nonce for each migration check.

### Before upgrading

For live upgrades, give the daemon write access to its configuration directory and restrict access to trusted administrators and the service account. For a read-only configuration mount, use your service manager to restart Pinghub. If a replacement fails, check the daemon logs. When upgrading from 0.1.3 or earlier, also follow the [storage credential instructions](docs/runtime.md#storage-credentials-and-upgrades) for 0.1.4.

## [0.1.4](https://github.com/phzyxyz/pinghub/releases/tag/v0.1.4)

### Action required for storage and signed downloads

**Upgrading preserves your storage secret.** If Pinghub 0.1.3 or earlier generated it, rotate it after the upgrade and update every bearer and SigV4 client. Independently provisioned secrets need no replacement solely for this change. Reissue all earlier signed file and image links and purge older protected responses from any caches. Review the [upgrade and recovery steps](docs/runtime.md#storage-credentials-and-upgrades) before switching traffic.

### Security fixes

- Generate storage secrets with operating system randomness. Preserve the current key if rotation fails. Require recent identity verification to reveal a storage secret.
- Enforce the supported SigV4 scope and timestamp window. Scope signed downloads to the file or image catalog, prevent caching of protected content and restrict directory listings.
- Hide API key prefixes in the editor and preserve distinct saved keys. Reject empty credentials and unresolved placeholders before applying a configuration.
- Protect private state during replacement and remove reserved daemon secrets from inherited child environments. Review any jobs that previously relied on these variables and configure their application credentials explicitly.

## [0.1.3](https://github.com/phzyxyz/pinghub/releases/tag/v0.1.3)

- Queue HTTP connections during startup and report container readiness only when the configured listeners are active. Check a real application route before cutover.
- Keep container locale settings isolated from the host and verify the shipped character converters and libraries during assembly.
- Give ready WebSocket and gRPC streams a turn during sustained HTTP contention on single-core Linux. Preserve socket ownership and avoid idle wake tracking.
- Reduce HTTP header copies and idle allocations. Keep early CONNECT bytes and reject unsolicited protocol switches.
- Strip client-supplied identity values when using forward authentication. Reject unsafe routing, connection and framing headers in the trusted response list.
- Resolve overlapping routes by score and use the router name only to break ties. Review [overlapping routes and trusted headers](docs/operations.md#check-overlapping-routes-before-upgrading) before upgrading.
- Update YAML parsing, local schedules, log timestamps and TLS certificate loading. Retain existing configuration and log formats.

## 0.1.2

- Build native Linux packages against glibc 2.34 and check all three binaries before packaging. See [Linux compatibility](docs/releases.md#linux-compatibility).
- Offer [local HTTPS trust](docs/local-https.md) with consent during a fresh interactive demo. Inspect or remove client trust with `pinghubctl trust` and `pinghubctl untrust`. Renew legacy local site certificates for strict TLS clients while retaining the original CA.
- Serve signed certificate status for local HTTPS so Windows curl can verify Pinghub sites with revocation checks enabled.

- Ask for a second factor only after verifying the dashboard password. Sign-in and protected changes share six-digit entry, password visibility controls and a separate recovery option. Setup and account settings use a larger QR code. CLI authentication stays compatible.

- Refresh the private database catalog with PostgreSQL 18.7 and 19.0, pgvector 1.0.0 for both, MySQL 9.7 LTS and 26.10 Innovation, Valkey 9.2.2 and Qdrant 1.20.4. Existing deployments retain their versions and storage paths.
- The dashboard now requires an administrator session for `/metrics` by default. Forwarding a loopback console through a proxy could previously expose monitoring data. Operators with private local Prometheus collectors should review the [scraper migration](docs/first-use.md#prometheus-access) before upgrading.
- Keep TCP and HTTP/3 listener ownership visible to Apply during startup to avoid intermittent port conflicts.
- Show where to find the server setup code and distinguish it from six-digit email and authenticator codes before submitting the form.
- Clarified YAML-only operation, shared client addresses at gateways and private dashboard recovery. Cloudflare remains optional.

## 0.1.1

- The dashboard now includes PNG and multi-size ICO favicons, an Apple touch icon and a web app manifest. All icons are embedded and work without an internet connection.
- The dashboard and static hosting now serve icon and manifest files with the correct media types. Browsers requesting `/favicon.ico` receive the icon instead of the dashboard HTML.

The configuration format is unchanged. Keep the existing data directory and start the new binary with the same configuration. Confirm the running version after restarting and refresh any open dashboard tabs. See [upgrade and recovery](docs/operations.md#stabilization-and-recovery).

## 0.1.0

Pinghub’s first release targets single-host installations. Start on a local machine and review the management access and backup instructions before connecting existing workloads.

### Getting started

- Connect an existing app, preview routing and inspect workload traffic and logs. Public HTTPS requires a reachable domain and a configured public issuer. The demo uses a private CA.
- Set up the dashboard owner and a recovery method. Test passkeys, administrator MFA enforcement, session revocation, access restrictions and the activity log before enabling a restrictive policy.
- Preview Docker or Podman routes and migrations. Review unsupported rules before any live cutover. Container management, discovery, plugin collection and the built-in pipeline runner require explicit setup.
- [Verify the release signature](docs/releases.md) before extracting a native archive. Filenames include the version and short commit. The signed digest covers the package and its full embedded revision.

### Dependency review for 0.1.0

- The lockfile includes the [url origin parsing fix](https://rustsec.org/advisories/RUSTSEC-2026-0592.html). The Linux workflow checks the Rust and dashboard lockfiles.
- Four locked Rust dependencies carry maintenance warnings. The table records why the first native build retains them. Recheck at the next release, on a version change or on a new advisory. Keep all audit checks enabled.
- The runtime image uses Debian 13 slim with available upgrades and the curl backport. Keep prebuilt Docker distribution on hold until the exact per-platform images and matching source bundles have been checked. Compare findings against [Debian](https://security-tracker.debian.org/tracker/) and the [upstream curl version list](https://curl.se/docs/vulnerabilities.html). Record exceptions by digest. A missing vendor fix does not by itself make a finding safe.

| Dependency | Decision and follow-up |
| --- | --- |
| [chrono 0.4.45](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) | Keep scheduling behavior intact. Test time zones, retries and restarts before changing the scheduler. Pingora also depends on it. |
| [derivative 2.2.0](https://rustsec.org/advisories/RUSTSEC-2024-0388.html) | Track the build-time macro through Pingora. Recheck on the next upstream update. |
| [rustls-pemfile 2.2.0](https://rustsec.org/advisories/RUSTSEC-2025-0134.html) | Retain the tested certificate parser for this release. Test replacement against chain, key and rotation fixtures and review the Pingora dependency. |
| [unsafe-libyaml 0.2.11](https://rustsec.org/advisories/RUSTSEC-2024-0449.html) | Only import configuration and pipeline files from trusted operators. Prioritize parser replacement tests across routes, saved history, imports and pipeline definitions. |

### Limits

The dashboard is privileged. Keep it private. Preview checks do not guarantee uninterrupted cutovers. The Hostinger example uses recorded data in offline tests. Live provider behavior, public certificate renewals and long-running Windows service deployments need separate validation. The archive signatures do not provide OS code signing.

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
