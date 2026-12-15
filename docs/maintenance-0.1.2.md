# Pinghub 0.1.2 maintenance review

16 December 2026 · local candidate based on 69575d4 · feature freeze

## Release decision

Keep 0.1.1 available. The candidate requires release builds and platform validation before distribution. No installer, tag, release archive or website points to 0.1.2. The pilot on Ubuntu runs the published 0.1.1 build. Its access controls and the candidate's new metrics checks were verified separately.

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

## Evidence and limitations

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

A busy Mac produced a native certificate-store I/O failure in Pingora and a Docker control timeout during rollback. Both migration checks passed on isolated reruns. The timeout correctly surfaced as recovery required. A passing rerun does not establish reliable recovery under resource exhaustion. Keep certificate verification enabled. Repeat those cases under controlled load before promotion. The earlier UDP conflict passed on retry before the listener change and cannot be attributed conclusively to the observed registration gap.

Remaining release work includes native Ubuntu and Windows candidate builds, release-mode retests, signed package rehearsal and a pilot on the candidate. No public traffic switch, dashboard disable switch, blanket MFA default or new forwarded-header trust was introduced. This review covers functional behavior, configuration, dependencies and deployment readiness. It does not certify the absence of security issues.
