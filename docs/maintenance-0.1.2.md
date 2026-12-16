# Pinghub 0.1.2 maintenance review

16 December 2026 · local candidate based on 69575d4 · feature freeze

## Release decision

Keep 0.1.1 available. Native validation and disposable signing rehearsals passed for the local candidate. A release still needs final review, a pilot and production signing. No installer, tag, release archive or website points to 0.1.2. The pilot on Ubuntu runs the published 0.1.1 build. Its access controls and the candidate's new metrics checks were verified separately.

## What changed

| Finding | Resolution | Scope and trade-off |
| --- | --- | --- |
| A management listener on loopback can sit behind a gateway. Its bind address alone cannot establish that a metrics request is local. | Require an administrator session by default. Permit anonymous local scraping only with the explicit [collector setting](first-use.md#prometheus-access), loopback bind and peer, and a compatible origin and recovery configuration. | Existing private collectors need a configuration change. Never forward a listener with this opt-in enabled. |
| People confused the first-use code with the email or authenticator PIN. | Keep the one-time proof of server ownership. Label the expected length, show optional service and container instructions and catch malformed input before submitting it. | No additional account or third-party service required. Password and recovery code handling are unchanged. |
| Applying config during listener startup could encounter a port already held by the same process. | Cover socket adoption and registration with the locks used by staging. Release the UDP claim on shutdown. | Limited to listener changes. No extra work on the request path. |
| The Qdrant lab assumed the host could reach a private container bridge. | Run the existing private-engine check inside the database container for Docker as well as Podman. | The test performs a real insert and vector query. It does not assert host access to a private IP. |

## Two ways to operate

**Without Cloudflare.** A Mac smoke test used one private directory and the same YAML to run the published 0.1.1 binary, the local 0.1.2 daemon and 0.1.1 again. Each routed traffic before owner setup and returned HTTP 401 for unauthenticated configuration reads. The dashboard stayed on loopback. The proxy identified itself as `pinghub` on HTTP responses. The dashboard emitted no Server header. This was a restart test with no configured account or business data.

**With Cloudflare.** The Ubuntu pilot uses an outbound tunnel to the loopback dashboard, exact HTTPS origin, secure cookies, an application-specific Access policy for one mailbox, connector audience validation, a separate metrics denial and a final 404 rule. The connector and daemon were active and enabled at boot. Unauthenticated dashboard, config and metrics requests redirected to Access. The private configuration endpoint required authentication. The operator created the owner and enrolled a separate authenticator. Recovery codes were issued. The separate policy requiring MFA for future administrators remains an owner decision after confirming a backup. No real credentials are included in these tests.

Dashboard network rules, history and lockouts see the direct peer. Multiple users behind a connector can share that peer. Maintain per-client limits at the gateway. Application proxy trust rules do not grant trust on the management listener. Keep emergency SSH access independent of the gateway. No external identity provider is required for direct operation. The UI and API currently share a listener, which still starts in YAML-only use.

## Earlier development checks and limitations

Mac arm64, locked Cargo development profile, production Vite assets, disposable test data and loopback fixtures. Counts include targeted retests of the affected paths, not a single all-green run on one binary.

| Check | Result |
| --- | --- |
| Workspace | Final 411 passed, no ignored tests. Includes HTTP, HTTP/3, gRPC, TLS, routes, middleware, storage, processes and lifecycle checks. |
| First use | All seven checks passed on the final rerun. Rejected Apply also preserved the active listener and history. |
| Local accounts | 11 cases covered, including roles, MFA, recovery, session revocation, network policy and access history. Three timeouts passed in a smaller rerun with the system PEM bundle. Final metrics and browser setup checks passed again with the ordinary trust configuration. |
| Reliability | 27 cases passed together. A separate FastAPI environment passed the remaining two- and four-worker test, including worker replacement. |
| Browser | 53 Chromium console checks and 11 end-to-end checks passed. The updated setup test includes narrow layout, six-digit input rejection, authenticator enrollment and a virtual passkey. Entry assets measured 105.95 KiB gzip against 120 KiB. |
| Docker | Seven deployment cases covered after correcting the Qdrant fixture. The other cases covered application rollback, an existing image, PostgreSQL, pgvector, MySQL and Valkey. |
| Migration | Eight Compose cases covered after retesting two failures. Exercised Nginx, Caddy, Apache HTTP Server and Traefik. The separate Tomcat test used an HTTP fixture. |
| Plugins and release tooling | Five plugin tests including the browser and WebAssembly, ten disposable signature checks, nine license fixtures and the workspace license check passed. No live provider credentials were used. |
| Dependencies | Cargo audit reported no known vulnerable dependencies and flagged chrono, derivative, rustls-pemfile and unsafe-libyaml as unmaintained. Both npm lockfile audits reported zero advisories. Review replacement paths separately. No runtime dependency was added. |
| Website | Installer checks, lint, types and 50 Chromium/WebKit checks passed using the existing export and its matching browser cache. Website source and deployment remained unchanged. |

A busy Mac produced a native certificate-store I/O failure in Pingora and a Docker control timeout during rollback. Both migration checks passed on isolated reruns. The timeout correctly surfaced as recovery required. A passing rerun does not establish reliable recovery under resource exhaustion. Keep certificate verification enabled. The controlled retests below cover both cases. The earlier UDP conflict passed on retry before the listener change and cannot be attributed conclusively to the observed registration gap.

## Native release validation

The tested source was `4546a93d03a6ab5e6db97f5388c42d71e6c9a2ef`. Each machine built locked release binaries and the production dashboard, which measured 106.53 KiB compressed against the 120 KiB limit. The only subsequent test change, `f3917d8`, selects the two database dropdowns by accessible role and name. No application binary changed for this retest.

| Platform | Rust workspace | Reliability | First use | Security | Plugins | Chromium UI | End to end |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| macOS arm64 | 412 | 28 | 7 | 11 | 5 | 53 | 11 |
| Ubuntu 26.04.1 x86-64 | 412 | 28 | 7 | 11 | 5 | 53 | 11 |
| Windows 11 Home Single Language x64 | 414 | 27 | 7 | 11 | 5 | 53 | 11 |

Counts are passes across the main runs and targeted retests. FastAPI ran separately with a temporary interpreter on each computer, covering two and four Uvicorn workers and replacement. Windows skipped one POSIX-only PATH isolation check. The new PostgreSQL review test timed out on the original text locator on macOS and Windows. The complete UI suite passed on all three with the corrected locator, including switching to pgvector, selecting PostgreSQL 18.7 and inspecting its private Compose export.

Each local archive passed extraction, manifest and file hash checks, version checks for all three executables and the offline Hostinger example. Each archive receipt verified with a disposable P-256 key. Appending bytes to the archive failed verification as expected. The keys and rehearsal packages were discarded.

## Controlled retests

Each machine ran an independent native release proxy, local Node origin and loopback load client. The client offered 1,000 requests/s for 120 seconds with up to 16 keep-alive sockets, 256-byte responses, 32 KiB responses and periodic one-second streams. The table gives request latency from dispatch, followed by p99 including client scheduling delay. This was a regression check on shared lab machines. It does not measure production capacity or compare different servers.

| Platform | Completed | Errors | Shed | p95 (ms) | p99 (ms) | Scheduled p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| macOS | 120,000 | 0 | 0 | 1.10 | 2.95 | 7.65 |
| Ubuntu | 120,000 | 0 | 0 | 2.20 | 2.50 | 8.25 |
| Windows | 120,000 | 0 | 0 | 6.85 | 9.50 | 20.35 |

During traffic, separate temporary instances on the same machine exercised role changes, network-policy recovery and mandatory MFA promotion. On Mac and Ubuntu the failed-stage and failed-live-verification cases also passed against disposable Nginx Compose projects. After failed verification the job reported reverting, reached reverted and served the original response. The certificate-store failure and control timeout did not recur. No certificate file override was set. The test does not simulate full host exhaustion or measure uninterrupted service on the listener moving between proxies.

The last reliability cases finished after the first load window on macOS and Ubuntu. A second 50-second window on each repeated rejected Apply, stack rollback and Tomcat attachment rollback while the client remained active. Both completed 50,000 requests with no errors or shedding. Their p99 figures were 1.90 and 2.55 ms respectively. Windows finished those cases during its first window. Its Docker engine was offline, so the Compose handoff cases have no native Windows result. The Tomcat test uses an HTTP fixture.

## Database and migration coverage

Ubuntu Docker exercised all seven deployment cases including the separate digest-pinned Python service, application readiness and rollback. The [private catalog](operations.md#private-infrastructure) defaults to the first version in each list. New choices use pinned multi-architecture image indexes. Existing healthy revisions keep their recorded digests. There is no automatic database upgrade.

| Service | Versions exercised on Docker | Checks |
| --- | --- | --- |
| PostgreSQL | 19.0, 18.7, 17 | SQL write, recreate and read, workload counters, removal, restore and confirmed purge |
| pgvector | 1.0.0 on PostgreSQL 19 and 18, pg17 | Extension creation, nearest-neighbor query before and after recreation, workload counters |
| MySQL Community | 9.7.4.1 LTS, 26.10.0.1 Innovation, 8.4 | Application account creates, writes and reads a table |
| Qdrant | 1.20.4 and 1.16.3 | Authenticated collection creation, insert and vector query |
| Valkey | 9.2.2 Alpine and 8.1 Alpine | Anonymous request denied, authenticated write and read after recreation |

The lab checked private host port bindings. PostgreSQL 16 and pg16 were covered by export tests only. Engine access was opt-in. Podman was absent on Ubuntu, so the new choices have Compose export coverage but no live Podman result. Custom digest overrides require the operator to verify the image version and data directory. No production volumes were used.

All eight Ubuntu migration cases passed, including Nginx, Caddy, Traefik and Apache HTTP Server, changed source, both failure paths and restart during cutover. Temporary lab data and deployment volumes were removed. The Ubuntu MySQL 8.4 tag was restored and all pre-existing image digests were accounted for.

## First-use layout review

Chromium compared the published 0.1.1 and the candidate in both themes on disposable accounts. At 1366 × 768 and 1920 × 1080, the authenticator card was 780 × 401 px, the QR code 180 × 180 px, and the six-digit field 512 px wide. The buttons occupy the same width as the QR code, just 12 px below it. This places the final action under the scanning step, away from the verification field. The initial owner form also requires vertical scrolling at 1024 × 600. The candidate adds setup guidance and retains the authenticator layout. A separate design pass can align the field and actions, improve the scan area and preserve compact layouts for short windows.

## Release boundary

No production signing, publication, website move or candidate VPS rollout occurred. The pilot remains on 0.1.1. Keep a separate approval for the public traffic switch. The controlled checks establish behavior for the measured workloads only.
