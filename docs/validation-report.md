# Pinghub validation report

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

## Docker discovery, DNS-01 and diagnostics

The merged Docker discovery release passed a real container smoke test on macOS. The preview left the configuration and routing unchanged. Approval published the route. The discovered route and an unrelated manual route continued serving after the Docker inventory endpoint stopped responding. Pinghub restarted and restored the approved route while that endpoint was still unreachable.

The DNS-01 and diagnostics branch passed 378 locked workspace tests and 46 standard browser checks on macOS. In a separate native release fixture, Pebble read the hook's TXT value and issued a wildcard certificate. The TLS client trusted the test CA and reached the proxied application with a matching subdomain. A failed TXT cleanup survived a restart and retried the same value. A subsequent failed renewal removed its TXT value and retained the original certificate. [Pebble test CA](https://github.com/letsencrypt/pebble)

The diagnostics fixture checked authenticated access, build versions, bound HTTP listeners, certificate status, reachable and unavailable upstreams, disk space, and disabled Docker discovery. It downloaded the redacted report, confirmed that opening the page did not run checks, and exercised both themes at five window sizes from 1440 × 900 to 390 × 844. Initial compressed console assets measured about 116.3 KiB. Public DNS provider validation and native Windows and Linux validation of these changes remain pending.

The lab campaign exercised migration, deployments, workload telemetry, dashboard controls, and proxy protocol regressions. The desktop previews used live requests against the demo proxy. Production services were outside the campaign.

## Native builds and reliability

| Platform | Evidence |
|---|---|
| macOS | The locked workspace suite passed 343 tests, and the final targeted admin suite passed 9. Real gRPC, the TLS tunnel, mTLS client identity rotation, and OCSP passed. A native same-binary handoff continued serving the original HTTP listener after the first process exited. |
| Windows | The native MSVC build and workspace suite passed 347 tests. The final targeted admin suite passed 9. The native control-plane lab verified rejected Apply on an occupied port, disabled CI, the bounded request inspector, and Tomcat connector attachment and rollback. The Windows service fixture verified stop, disable, rollback, and restoration of delayed automatic startup. |
| Ubuntu 26.04.1 LTS | The locked workspace suite passed 344 tests. All four native control-plane scenarios passed, including per-worker request attribution and replacement with two and four Uvicorn workers. |

The native Windows Tomcat connector fixture uses a local HTTP origin. A separate native Pinghub test imported the connector of Apache Tomcat 11.0.29 and served the same JSP before and after adding the Pinghub route. Rollback preserved the running JVM. The benchmark runs Tomcat with a Java forwarding servlet.

The Windows service fixture used a dedicated loopback-only test service. The 125 ms cutover probe detected no interruption in that run. A shorter gap could fall between probes.

## Migration compatibility and recovery

| Source | First-release scope | Lab checks |
|---|---|---|
| Nginx | Supported reverse proxy blocks, effective includes, listeners, host/path routing, upstreams, redirects, headers and TLS references | Compose cutover and rollback, changed source, staging failure, failed production verification, and restart recovery |
| Caddy | Supported effective JSON, basic reverse proxy handlers, or a Caddyfile adapted by the configured Caddy executable | Compose cutover and rollback |
| Traefik | Supported explicit entrypoints and file-provider routes, services and middleware | Compose cutover and rollback |
| Apache HTTP Server | Dedicated proxy virtual hosts, upstreams and HTTPS when the configuration can be translated | Compose cutover and rollback |
| Tomcat | One plain HTTP connector attached behind Pinghub | Native attachment and rollback, with the original application endpoint continuously available |

The code blocks automatic takeover when source control is unverified, listeners differ, certificates are missing, or a configured feature cannot be translated. Dynamic Traefik discovery, arbitrary Caddy modules, and Apache application runtime migration remain outside automatic takeover. The operator guide specifies the supported directives and source-registration options.

Estimated interruption on the reviewed loopback probe was 142 ms for Nginx, 185 ms for Caddy, 1,164 ms for Apache HTTP Server, and 1,484 ms for Traefik. The Apache fixture required `mod_unixd` for its `User` directive, then passed its targeted cutover and rollback retest.

Ubuntu systemd user-service cutover and rollback also passed. The original enabled startup policy was restored. The sampling probe observed no gap in that service fixture.

The Caddy TLS lab blocked the first preview for its missing certificate. After installing a valid certificate, the staged and production probes verified the private CA and an SSE stream. Cutover sampled 285 ms of interruption, and rollback restored the old HTTPS endpoint.

## Deployments and workload telemetry

The native lab verified connecting an existing HTTP origin, attaching its route after readiness, and publishing its workload view with engine access off. The catalog supports managed releases by image digest, Compose export, and existing service registration. Managed database configurations preserve named volumes and publish no host ports. Application versions with isolated readiness endpoints preserve the previous revision until successful route attachment.

| Workload | Validation criteria |
|---|---|
| PostgreSQL and pgvector | Passed on Docker. SQL and vector queries succeeded. PostgreSQL data survived container recreation on Docker and rootless Podman. The database exposed transaction counters and published no host ports on either engine. |
| MySQL Community | Passed real SQL with the database kept private. |
| Qdrant | Passed a real vector write and search over the private endpoint. |
| Web app revisions | Docker passed initial revision, replacement readiness, stable host routing, and rollback to the original digest. Rootless Podman passed image-digest deployment, automatic loopback port assignment, readiness, and proxied HTTP delivery. |
| MERN with external MongoDB | Passed the exported lockfile-based build, routed React + Express, and a real write to a separate private MongoDB container. |
| FastAPI | Passed with two and four Uvicorn workers, worker-specific request attribution through the exporter, and process replacement. |
| Engine access | Packaged Pinghub exported a runnable private PostgreSQL Compose bundle with engine access off. Explicit Docker access produced a healthy sibling database with no published ports and a verified SQL query. Rootless Podman 5.7.0 ran with its Compose provider under a disposable Ubuntu container. |

The Podman Compose provider has different output and arguments for container and port lookup. The final build uses engine commands with Compose project and service labels to find a running container and read its loopback binding. It actively checks database readiness when Podman runs without a systemd health timer. The final Ubuntu Docker retest passed all five deployment scenarios after this change.

Engine-specific metrics require a source that reports them. Pinghub obtains PostgreSQL and pgvector transaction counters from the engine when enabled. Other engines can expose counters through an approved metrics exporter. Worker request attribution requires the same upstream identity or process labels that Pinghub can observe.

Generated Dockerfiles built and served real React, Vue, Nuxt, FastAPI, Express, and Angular + Express projects from pinned Linux images and language lockfiles. These builds ran on the Mac’s Linux container engine. The native supervisor also launched a real Rust HTTP workload. Pinghub served it through the configured route and reported its requests, PID, and memory.

## Dashboard review

Chromium passed 40 checks, including all console sections in both themes at 360 CSS pixels. WebKit and native Ubuntu Firefox opened every section. The System chart switched traffic modes, accepted keyboard navigation, gave exact readings from live samples, handled a 360-pixel touch viewport, and stopped polling while hidden. The navigation and core controls displayed a visible keyboard focus indicator. A separate check verified the four main pages at 200% zoom in both themes. The migration review and history persisted across a page refresh. The console drove a Tomcat attachment, verified approval gating, displayed the ordered activity, rolled back, and displayed a failed staging probe in both themes. Deployments rendered a private PostgreSQL bundle. Pipeline, project, site, certificate, router and access log controls ran against the local daemon. The end-to-end suite passed all 11 application checks. A killed CI worker was recorded as interrupted, an unsuccessful promotion reported failure, and retention preserved run ID monotonicity.

Initial JavaScript and CSS compressed to approximately 109.2 KiB (111.8 kB), within the 120 KiB target. The browser icon is a 240-byte gzipped local SVG. The System graph uses the real one-second sample series, with visual interpolation between samples. The CPU and memory instruments read host counters. Detailed views load on demand.

The follow-up UI review found a shared CSS rule that overrides the Topology grid, inconsistent units in Quotas, and keyboard focus indicators that are difficult to see on form fields. These findings are open for the separately scoped UI polish.

## Benchmark setup

Ubuntu 26.04.1 LTS, Linux 7.0.0-44-generic, Intel Core i5-1235U. Docker containers used a CPU quota equivalent to two logical cores and a 768 MiB memory limit each. The load driver ran on the same host over IPv4 loopback. All proxy configurations used the same Node HTTP/1.1 origin and disabled ordinary access logging. The load consisted of 95% 256-byte and 5% 32 KiB responses. Each candidate received a 10-second warm-up and three 45-second runs at 1,500 offered requests per second, in a seeded randomized order. Figures are medians across the three runs, except memory, which is the highest sampled Docker-reported working set. CPU percentages are Docker's total for the container, where 100% equals one busy logical core.

| Server | Served requests | Errors | p95 | p99 | Median CPU | Peak sampled memory |
|---|---:|---:|---:|---:|---:|---:|
| Pinghub | 202,500 | 0 | 2.55 ms | 2.90 ms | 56.83% | 13.46 MiB |
| Nginx | 202,500 | 0 | 2.35 ms | 2.65 ms | 28.53% | 6.21 MiB |
| Caddy | 202,500 | 0 | 2.55 ms | 3.10 ms | 60.86% | 18.00 MiB |
| Traefik | 202,500 | 0 | 2.45 ms | 2.80 ms | 54.97% | 25.14 MiB |
| Tomcat with Java forwarding servlet | 202,500 | 0 | 2.60 ms | 3.15 ms | 101.54% | 202.50 MiB |

Nginx used the least CPU and memory and had the lowest p99 under this test. Pinghub had the second-lowest measured memory, with p99 between Traefik and Caddy. All five reached the offered rate. The single offered rate does not establish each server's saturation point. TLS, HTTP/2, HTTP/3, cache behavior, and high fan-out need their own comparisons. The Tomcat servlet buffers each response and is a workload comparison for Java forwarding.

## Console overhead and mixed soak

The scripted hidden test uses a controlled visibility change in headless Chromium. The final build tests added the latest console assets while keeping the same offered rate.

The mixed soak retains the same proxy and origin processes over twelve five-minute load windows. It adds a one-second SSE session every thousandth request. The runner reconnects between windows. The test records completed requests, errors by type, p95/p99, and sampled Docker CPU, memory and I/O. Cutover, deployment and CI build effects are measured in independent windows so their effects can be compared to idle control-plane windows.

### Final console build

| Mode | Admin requests in 45 s | Successful requests / s | Errors | p95 | p99 |
|---|---:|---:|---:|---:|---:|
| Closed | 0 | 1,500.00 | 0 | 2.60 ms | 2.95 ms |
| Visible | 14 | 1,500.00 | 0 | 2.55 ms | 2.85 ms |
| Hidden | 0 | 1,500.00 | 0 | 2.60 ms | 2.90 ms |
| Visible | 14 | 1,500.00 | 0 | 2.60 ms | 2.90 ms |
| Closed | 0 | 1,500.00 | 0 | 2.65 ms | 2.95 ms |

The median visible p99 changed by -2.5% compared with the median closed p99. The investigation threshold was a repeatable increase above 5%.

### Mixed soak

The runner recorded 60 minutes and 5,400,000 attempted requests. 54 failed (0.0010%). The load generator shed 0. Across the timed windows p95 ranged from 2.55 to 2.60 ms and p99 from 2.85 to 2.90 ms. The median sampled CPU was 56.80% and peak sampled memory was 17.79 MiB.

Request errors recorded by the load generator were 54 ECONNRESET/0.

| Elapsed | Requests | Errors | p95 | p99 | CPU | Peak memory |
|---:|---:|---:|---:|---:|---:|---:|
| 5 min | 450,000 | 0 | 2.60 ms | 2.90 ms | 57.94% | 17.04MiB |
| 10 min | 450,000 | 0 | 2.60 ms | 2.90 ms | 57.53% | 17.02MiB |
| 15 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 56.76% | 17.52MiB |
| 20 min | 450,000 | 54 | 2.60 ms | 2.90 ms | 56.28% | 17.72MiB |
| 25 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 57.55% | 17.62MiB |
| 30 min | 450,000 | 0 | 2.55 ms | 2.90 ms | 56.30% | 17.53MiB |
| 35 min | 450,000 | 0 | 2.55 ms | 2.90 ms | 56.69% | 17.58MiB |
| 40 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 56.97% | 17.58MiB |
| 45 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 56.48% | 17.4MiB |
| 50 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 56.60% | 17.57MiB |
| 55 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 57.11% | 17.79MiB |
| 60 min | 450,000 | 0 | 2.55 ms | 2.85 ms | 56.84% | 17.71MiB |

The late-run snapshot recorded 172 writable container-layer bytes and 0 restarts.
The same snapshot counted 10 established proxy TCP connections.

A focused native Ubuntu retest ran two additional mixed windows at 1,500 requests per second. Each window completed 180,000 requests without errors or load shed, with p99 at 2.75 ms and 2.70 ms. The client used connection pools capped at 128 and 64 sockets. The observed peaks were 29 and 18 open sockets.

A separate concurrent SSE check verified the configured per-IP connection limit. All 64 simultaneous streams completed. When 96 connected from the same IP, 64 completed and 32 closed before receiving a response. This identifies one condition that can produce resets. The original soak did not capture the connection count at the time of its 54 resets, so their cause remains unconfirmed.

### Control-plane work under load

The load driver exercised a stable, unrelated proxy route while each operation ran. The latency figures cover the entire 45-second window, including time after the operation finished. CPU, connection and memory samples were taken from the native Pinghub process. CPU uses 100 kernel ticks per second on this host. A fully busy logical core is 100%.

| Operation | Job finished | Errors | p95 | p99 | Process CPU | Peak RSS | Peak connections | Data grew by |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| idle-before | — | 0 | 2.45 ms | 2.75 ms | 76.61% | 35.43 MiB | 24 | 0 B |
| migration | 2.81 s | 0 | 2.45 ms | 2.75 ms | 77.59% | 38.23 MiB | 15 | 4,096 B |
| deployment | 23.96 s | 0 | 2.40 ms | 2.75 ms | 70.94% | 39.22 MiB | 15 | 1,998 B |
| ci | 2.81 s | 0 | 2.50 ms | 2.80 ms | 76.04% | 39.54 MiB | 15 | 4,354,774 B |
| idle-after | — | 0 | 2.50 ms | 2.75 ms | 79.84% | 40.10 MiB | 22 | 0 B |

## Lab cleanup

The campaign removed its temporary workspaces, test containers, networks, volumes, and service registrations across macOS, Ubuntu, and Windows. One packaged fixture left root-owned files, which were removed from its dedicated directories. An earlier Windows fixture refused a normal stop, so its verified fixture process was stopped and the service registration was confirmed absent. The source, built console assets, screenshots, and this report were retained.

## Scoped source overrides

The later source-override campaign verified the listener, request admission, and route rate policies on native macOS. Live checks covered the finite shared ceiling, ordinary policy outside the range, trusted PROXY and forwarded identities, expiry, Observe mode, IP deny middleware, preview, named counters, and audited Apply and restore with open connections. Separate live requests exercised PROXY attribution on HTTP/2 over TLS and socket-peer attribution over IPv6. The HTTP/3 regression test confirmed matching and counting a request on its original path. Connection overrides cover TCP. The changed-IP QUIC transition was outside the live checks. The Ubuntu lab was offline during this campaign.

A Windows LAN client opened six connections for each policy state. The default limit admitted one, the Windows IP override admitted three, and disabling the rule returned admissions to one. The named counters recorded three admissions and three shared-cap rejections during enforcement.

The macOS workspace suite passed 364 tests. The console regression suite passed 46 browser checks, including Firefox and WebKit smoke checks, and 11 end-to-end checks. The source override editor passed in both themes at 1440×900, 1024×600, 900×900, 850×430, and 390×844 in Chromium, with additional narrow-window coverage in Firefox and WebKit. An isolated Firefox profile let its browser run without changing the user's profile. The initial gzip-compressed JavaScript and CSS measured 115.32 KiB against the 120 KiB budget.

### Native release comparison

The archived RC2 binary and the candidate ran on the same Mac with the same native origin and offered load. Each configuration served four shuffled 15-second windows at 1,600 requests per second. It delivered 96,000 requests per configuration with zero errors or load shedding. The mixed workload included small responses, 32 KiB responses, and periodic SSE. The candidate miss and match configurations enabled overrides at the connection, request admission, and rate checkpoints. Results are medians across the four windows. Process CPU is relative to one logical core.

| Configuration | Throughput | p95 | p99 | Scheduled p99 | Median CPU | Median peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| RC2 | 1,600 req/s | 1.63 ms | 2.65 ms | 7.35 ms | 28.40% | 34.51 MiB |
| Candidate, no overrides | 1,600 req/s | 1.65 ms | 2.65 ms | 7.40 ms | 27.70% | 34.70 MiB |
| Candidate, rules miss | 1,600 req/s | 1.60 ms | 2.50 ms | 7.35 ms | 27.55% | 34.00 MiB |
| Candidate, rules match | 1,600 req/s | 1.55 ms | 2.43 ms | 7.30 ms | 28.25% | 34.16 MiB |

These HTTP/1.1 windows showed no repeatable p99 increase above 5%. They cover a small policy set on one native host. HTTP/2 and HTTP/3 coverage in this campaign was functional.
