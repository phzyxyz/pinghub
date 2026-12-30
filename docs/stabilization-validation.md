# Pinghub release review follow-up

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

12 December 2026 · macOS arm64 and Ubuntu 26.04.1 x86-64

**Decision.** Keep this build in local qualification. All publishing, merge and signing decisions remain open. OIDC, automatic self-update and database-specific routing remain deferred. The [stabilization plan](stabilization.md) starts at `cd5b5fb`. The final application is `25138d627dce6206854928763d363affe3852323`. The full campaign, including the hour-long runs, used `1df5a3c411e8c53f36a0469ea16ead9001ea38cd`. The only subsequent product change enables TCP_NODELAY on the hosting service. The other changes are test fixtures and evidence. The final builds used isolated snapshots whose 170 tracked file hashes matched the source checkout. No live server cutover was performed.

## Review findings and proof

| Review item | Change and observed result | Remaining boundary |
|---|---|---|
| 1 · Stale Config | Fresh reads on entry, revision preconditions under the write lock, rejected stale edits and restores, protected drafts. Sites → Config retained the generated route through Apply. Missing precondition gave 428. Stale edits returned 412 including after restart. | Other API clients must read `revision` and send a quoted `If-Match`. |
| 2 · Generated routes | Configuration records host and upstream ownership. A note edit retained middleware, clearing the hostname detached its route, a collision left manual state and traffic intact. | Review older unmarked routes manually. A content write and a route attachment are separate operations. An attachment failure is reported and can need repair. |
| 3 · Certificates | Import checks the key, names, validity and supplied chain. A wrong name and an unwritable destination failed without publishing. A valid certificate survived an abrupt restart. | Client trust in an operator-supplied CA still needs verification. No public CA issuance was requested. |
| 4 · Config path | CLI selection, save, history, restore and restart use the specified file. With `primary.yaml` selected, the neighboring `config.yaml` stayed byte-identical. | Explicit paths must exist. Separate instance data directories are required. |
| 5 · Origin health | Probe state follows service and policy. Healthy and failing paths on one origin diverged. Removed services disappeared from overview. A canceled request no longer marks the backend unhealthy or retries it. | An endpoint without an active probe has no verified probe result. |
| 6 · Preview | The preview covers additional configuration sections, protects secret values, and can preview restores. The admin bind change appeared in the diff and returned 409 on live Apply. An unchanged Nginx export round trip retained the effective config. | Use an offline edit for the admin address or first certificate store. Conversions outside the supported subset can be refused. |
| 7 · Cache | Route, scheme, config generation and encoding scope the key. Real origin gzip, identity, repeated identity, and Apply produced distinct representations and new-generation misses. | The extra variants trade some hit rate for correctness. A new generation starts cold. |
| 8 · CI admission | Failed counter write never ran. An idempotent retry returned the same run. Failed approval stayed held. Failed completion was interrupted after reboot. A blocked claim stayed queued, then ran once. | CI remains off by default. Configure history retention and size host capacity for trusted jobs. The tests injected file errors. Full disks and power loss remain untested. |
| 9 · CI approval | Definition includes context and destination. Edits and deletion were rejected during active work. Changing a local input failed the consuming job without creating its marker. Reruns require fresh approval. | Approval fingerprints are bounded to 20,000 entries and 128 MiB, with Git HEAD when applicable. The tree is checked at the hold and before direct dependents. A shared directory remains mutable during execution. Use isolated trusted workspaces. |
| 10 · Stack recovery | Native deployments returned the response from A, then B, then A. A further rollback failed without changing traffic. Saved ports stay fixed through replacement. | Process and TCP readiness have narrower meaning than an application health transaction. No Kubernetes cluster was used. |
| 11 · Production install | Missing secret refused. Two isolated Compose starts, including recreation, verified file-backed login, UID 10001, loopback-only admin publication, no demonstration upstream, CI and discovery off, and Compose export mode. | A peer on the bridge can reach the container's admin listener. Isolate that network. Only grant explicit engine access to trusted administration processes. |
| 12 · Dependencies | Updated locks and tested stored and Deflate ZIP uploads for Sites, Image CDN and File CDN. See the audit below. | Other ZIP compression methods are outside this candidate. Image package scanning and notice review remain distribution work. |
| 13 · Package identity | Extracted native daemon and CLI, version checks, manifest file hashing, About revision and production image startup all used the same application commit. | Local unsigned archives. No public tag, notarization, package publication or signed provenance. |

## Native and browser runs on 1df5a3c

| Check | Mac | Ubuntu |
|---|---|---|
| Locked Rust workspace on Rust 1.97.1 | 389 passed, 0 ignored | 389 passed, 0 ignored |
| Locked release build, npm clean install, TypeScript, Vite | Passed | Passed |
| Initial JS + CSS, gzip default, 120 KiB ceiling | 120,376 bytes, 117.55 KiB | 120,532 bytes, 117.71 KiB |
| Extracted binary regression suite | 17 passed plus the separate ZIP import test | 17 passed plus the separate ZIP import test |
| Chromium | 44 checks plus 11 end-to-end | 44 checks plus 11 end-to-end |
| WebKit | All-section smoke passed | Not run |
| Firefox | Profile launch failed, including with a new profile directory | 44 checks passed |
| Plain HTTP replacement under load | 37 requests, zero observed failures | 40 requests, zero observed failures |
| Backup and restore | Isolated RC2 state → candidate → RC2 from snapshot | Candidate → candidate from snapshot |

The native suite included real HTTP/3 and gRPC traffic, HTTP/2 routing, WebSocket, SSE, TLS tunnel, client certificate, policy, storage, logging, hosting, supervisor and workflow tests. Both systems ran FastAPI with two and four Uvicorn workers, matched individual request counts with process IDs and replaced a worker. The Tomcat connector test used a live HTTP fixture with connector configuration. It did not start a JVM. The browser suite covers 22 sections, both themes, keyboard navigation, desktop resizing, narrow layouts, route controls, deployment review, pipeline approvals and Config. The numbers count assertions reported by the browser harness without the contrast measurement line.

A held admin port prevented startup without changing the file. Diagnostics correctly warned about low free space on both test volumes. On the isolated plain HTTP configuration the listener, config write, stack recovery and upstream checks passed. Inactive integrations were marked skipped. The manual handoff test verified the replacement admin endpoint and traffic after retiring the parent. It used the same executable on new management ports. It does not establish general in-place binary upgrades or automatic post-handoff failback.

## Ubuntu engine runs on 1df5a3c

| Source | Observed interruption | Verified path |
|---|---:|---|
| Apache HTTP Server | 1,062 ms | Compose cutover, traffic, rollback |
| Caddy | 144 ms | Compose cutover, traffic, rollback |
| Nginx | 219 ms | Compose cutover, traffic, rollback |
| Traefik | 1,958 ms | Compose cutover, traffic, rollback |

The eight migration cases also covered an edited source, failed staging, rollback after failed live verification and a killed controller during cutover. Interruption is the job's probe observation for one trial. Host service managers and heterogeneous real-world configurations remain separate qualifications.

All seven Docker deployment tests passed. These covered application readiness and revision rollback, PostgreSQL durability after recreation, MySQL operations, pgvector and Qdrant queries, authenticated Valkey and local CPU model inference with an authenticated request. Database tests checked private ports and persistent volumes. Rootless Podman 5.7.0 with podman-compose 1.5.0 passed PostgreSQL recreation and Valkey. The Podman tools and storage were isolated to the lab.

Real Docker and rootless Podman private bridges each passed preview and approval, ten requests with the engine endpoint disconnected, then ten more after restarting Pinghub with the endpoint still unavailable. The Docker test disconnected only Pinghub's path to the socket. The Podman test stopped the disposable API service. The Podman restart included a forced termination. Neither test shut down the host engine or reassigned the approved application IP.

## Failures found during qualification

- The ZIP library changed its name API. Importers now propagate name decoding errors.
- The original gzip test expected an identity response to populate a gzip hit. It now checks a new fill, then a hit and a decoded response. The lane fixture waits for the traffic listener after the management bind moved earlier.
- A real native Stack exposed a readiness signal that ordinary processes never sent, followed by port reassignment during restart. Both were repaired and the live response was checked after every step.
- The Mac HTTP/3 GET test failed twice in the full suite. Its single-use origin could close with bytes still unread. It now reads the complete request. Both platforms passed the workspace and two further 165-test proxy runs after that fixture change. The later builds passed the full workspace again.
- During the first Apache test the handoff finished but the next request failed with 503. Closing clients could trigger upstream retries and passive health failures. A new regression failed on both machines before repair and passed on both afterwards. All eight migration tests then passed.
- An initial Ubuntu supervisor listener timeout passed isolated repeats. The local port check now uses a bounded connect without spawning a thread. A console selector was ambiguous and the demo port probe could trip on recently closed sockets. Both fixtures were corrected. Missing Podman runtime helpers and user-bus configuration were resolved in the disposable environment.

## Dependency review

The RustSec audit used database `9af89d8dc6de67777f9d58b78106c8add835ea2b` and returned zero vulnerability matches across 401 locked dependencies. The reviewed baseline had twelve matches. Both npm audits reported zero vulnerabilities. Locked versions include Pingora 0.9.1, Tokio 1.54.1, serde_json 1.0.157, zip 9.9.0, zstd 0.13.6 and 0.14.3, and zstd-safe 7.4.2 and 8.2.0.

Four unmaintained notices remain for release review. The table identifies the affected subsystem and suggested follow-up as of 12 December 2026. No maintainer exception has been approved.

| Dependency | Scope | Follow-up |
|---|---|---|
| chrono 0.4.45 | Supervisor, CI, Pingora | Keep scheduling and time-zone tests when replacing it. |
| derivative 2.2.0 | Build-time macro through Pingora | Track the upstream migration. |
| rustls-pemfile 2.2.0 | Certificate parsing and Pingora TLS | Qualify a maintained parser with the existing certificate fixtures. |
| unsafe-libyaml 0.2.11 | serde_yaml | Rehearse parser replacement against saved configs, histories, manifests and pipelines. |

## Native package performance on 1df5a3c

These are same-host measurements on each computer. The client, Node origin and daemon shared the machine. Each HTTP/1.1 keep-alive window offered 1,500 requests/s. The generator dispatched every 4 ms with up to 128 outstanding requests. It checked response status and length. Independent origin counters tracked receipt, completed writes and early disconnects. The normal mix was 95% 256 bytes and 5% 32 KiB. TLS and multiplexing were measured separately.

**Dashboard comparison.** Each row summarizes three 40-second windows, 180,000 attempts per row. The order rotated across windows. Latencies are the median window percentiles in 0.05 ms buckets from dispatch. CPU is a mean for the daemon alone, with 100% equal to one core. macOS used sampled `ps` values and Ubuntu used process CPU ticks. RSS is the largest sample. The browser counter includes `/api/overview` requests during each measured window. Headless Chromium kept the page visible in the background, so the harness exercised the visibility-change handler with an emulated hidden state.

| Platform | Dashboard | p95 ms | p99 ms | CPU | RSS MiB | Overview requests | Errors or shed |
|---|---|---:|---:|---:|---:|---:|---:|
| Mac | Closed | 1.20 | 1.50 | 34.69% | 36.59 | 0 | 0 |
| Mac | Hidden | 1.20 | 1.45 | 35.80% | 36.44 | 0 | 0 |
| Mac | Visible | 1.25 | 1.50 | 34.98% | 36.16 | 39 | 0 |
| Ubuntu | Closed | 2.50 | 2.80 | 83.90% | 44.89 | 0 | 0 |
| Ubuntu | Hidden | 2.50 | 2.80 | 83.56% | 44.63 | 0 | 0 |
| Ubuntu | Visible | 2.50 | 2.80 | 83.02% | 44.64 | 39 | 0 |

The visible-to-closed median p99 change was 0% at this precision on each platform. No repeatable increase above the 5% investigation threshold appeared. All 1,080,000 candidate requests reached the origin and completed. The test directories showed zero net growth in the measured windows. These runs do not establish maximum capacity.

**Previous package.** In a separate matched Mac RC2 run, median p99 was 1.65 ms closed, 1.35 ms hidden and 1.45 ms visible. The final closed window had 132 connection resets. The origin saw 59,868 of 60,000 requests in that window. The other eight had no errors. The missing requests did not reach the instrumented origin. There is insufficient evidence to assign a cause or claim that this candidate resolves the earlier intermittent resets. No comparable native Ubuntu RC2 archive was available.

### One-hour mixed runs

Each daemon served twelve successive 300-second windows. One in 1,000 requests opened a one-second event stream. Of the rest, 49 per 1,000 total requests read 32 KiB and 950 read 256 bytes. Access logging and CI were off and there was no browser. The harness made one overview call after each window. Latencies below are medians of the twelve window percentiles, with the worst p99 shown separately. Neither host showed net growth in its test directory.

| Host | Offered | Completed | Reset | Skipped by generator | Successful requests/s | p95 / p99 ms | Worst p99 ms | Mean CPU | Peak RSS MiB |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| Mac | 5,400,000 | 5,399,859 | 131 | 10 | 1,499.96 | 1.20 / 1.45 | 1.55 | 38.09% | 39.28 |
| Ubuntu | 5,400,000 | 5,400,000 | 0 | 0 | 1,500.00 | 2.45 / 2.75 | 2.80 | 85.59% | 43.59 |

The scheduled p99, including the time waiting for dispatch, was 6.60 ms on Mac and 7.85 ms on Ubuntu. The independent origins counted exactly the completed requests, with no mid-response disconnects. Across 120 samples per host, the Mac daemon had 84–171 open descriptors and 23–110 established TCP sockets. Ubuntu had 85–108 and 24–47 respectively. These process-wide samples include upstream sockets. The final samples had 88 descriptors and 27 established sockets on Mac and 90 descriptors and 29 established sockets on Ubuntu.

The initial harness expected protection totals on `/api/overview`. The raw data preserves the lookup errors. Separate sampling of all 19 cumulative `/metrics` protection counters began after the first window and continued through the last. All counters started at zero in that sample series. Only `connections_per_ip` rose, by 131 on Mac between seconds 3,200 and 3,215. That matches the 131 resets in window 11. Its generator ran 91.18 ms late, reached 128 outstanding operations and skipped ten. Every other window on both hosts completed without an error or skipped request.

### Separate workloads

The original load generator could open up to 128 HTTP/1.1 sockets from a single IP. Each additional test offered 30,000 requests over 20 seconds except for log rotation, which offered 54,000 over 36 seconds. Both TLS modes used an imported certificate verified by the client. HTTP/2 used one multiplexed TLS connection. Each operation ran on the same daemon serving the measured route. CPU and memory are daemon measurements. The interval includes time before and after the operation.

| Host and activity | p95 / p99 ms | CPU | Peak RSS MiB | Result |
|---|---|---:|---:|---|
| Mac HTTP | 1.25 / 1.45 | 37.54% | 34.61 | All completed |
| Mac HTTPS | 1.45 / 1.75 | 35.08% | 41.86 | All completed |
| Mac HTTP/2 | 1.45 / 1.70 | 34.28% | 36.69 | All completed |
| Mac CI | 1.20 / 1.45 | 32.69% | 38.39 | Five local Rust builds and output verified |
| Mac log rotation | 1.25 / 1.50 | 44.55% | 39.55 | 54,000 records across two files |
| Ubuntu HTTP | 2.55 / 2.85 | 81.55% | 34.26 | All completed |
| Ubuntu HTTPS | 2.90 / 3.30 | 77.84% | 41.80 | 33 resets, 29,967 origin completions |
| Ubuntu HTTP/2 | 2.85 / 3.30 | 74.61% | 42.60 | All completed |
| Ubuntu CI | 2.50 / 2.85 | 81.57% | 44.57 | Five local Rust builds and output verified |
| Ubuntu log rotation | 2.50 / 2.80 | 92.41% | 45.53 | 54,000 records across two files |
| Ubuntu deployment | 2.45 / 2.75 | 75.23% | 46.60 | Private PostgreSQL 17 ready in 5.93 seconds |
| Ubuntu migration | 2.55 / 2.90 | 80.41% | 47.38 | Nginx cutover and rollback completed in 1.32 seconds |

Both logging trials added 14,585,400 bytes to the daemon directory, with zero recorded drops or write errors. CI, log rotation, deployment and migration had no request errors or generator shedding. The migration row measures the existing route while a different service changes hands. The interruption estimates for the transferred service are in the engine table.

### Why the client saw resets

Pinghub's default allows 64 simultaneous TCP connections per IP. A delayed dispatch or a burst of initial TLS handshakes could exceed that with one client opening up to 128 sockets. On Ubuntu TLS the initial peak was 97 pending and 33 resets. A second TLS run recorded 115 pending, 51 resets and exactly 51 per-IP refusals. The original 33 are consistent with the same mechanism. The first TLS run had no per-window protection counter.

To isolate the cause we delayed one dispatch by about 74 ms on each computer. The two profiles kept the same 1,500 requests/s target and 128 pending limit. Only the client socket pool changed.

| Host | Socket pool | Completed of 30,000 | Per-IP refusals | Resets | Skipped |
|---|---:|---:|---:|---:|---:|
| Mac | 128 | 29,943 | 57 | 57 | 0 |
| Mac | 48 | 30,000 | 0 | 0 | 0 |
| Ubuntu | 128 | 29,919 | 64 | 64 | 17 |
| Ubuntu | 48 | 29,997 | 0 | 0 | 3 |

The controlled delay confirms the per-IP budget explains the reset pattern. It does not identify what delayed the original Mac dispatch. The test driver now defaults to 48 sockets on every target, counts outstanding operations and dispatch delay separately, retains queueing time in latency, and still counts every skipped operation. Set `PINGHUB_LAB_SOCKETS=128` to restore the original stress profile. Production protection limits are unchanged. Hosts with many legitimate clients behind one address should review their actual source identity and concurrent session needs before rollout.

The undelayed 48-socket mixed and TLS retests each passed 30,000 requests per machine with zero resets, skipped requests or protection events. The initial capped TLS fixture sent TLS to a plaintext port on both systems and produced protocol errors on all 30,000 attempts each. Those runs are invalid and retained in the raw replay records. The corrected TLS retest used the secure listener and checked origin completion.

The updated repository generator ran for another five minutes per host at 1,500 requests/s. Both runs used the original mixed distribution and the same package with 48 sockets and a limit of 128 pending requests. Both completed 450,000 requests without a reset, skip or protection event. The driver also accepted the 128-socket profile and rejected out-of-range, non-integer and malformed settings. These are targeted retests. The original hour above remains the full-duration result.

| Host | p95 ms | p99 ms | Peak pending | Largest dispatch delay ms |
|---|---:|---:|---:|---:|
| Mac | 1.30 | 2.10 | 108 | 35.51 |
| Ubuntu | 2.50 | 2.80 | 28 | 10.20 |

See the [per-window results](stabilization-performance.json) for both platforms.

### Static file transfers

An archive installed 2,048 distinct 1 KiB files and a 16 MiB file into a disposable site. The client read the small files with eight concurrent connections, then downloaded the larger file eight times with two connections. Every response was compared byte for byte through the public route on loopback. Elapsed time includes local verification. These short checks exercise integrity and the file path.

| Platform | Archive import | 2,048 small files | Eight 16 MiB downloads |
|---|---:|---:|---:|
| Mac | 0.128 s | 0.130 s | 0.064 s |
| Ubuntu | 0.059 s | 10.892 s | 0.115 s |

## Final file-serving fix and targeted retests on 25138d6

Separate reads of the headers and first small response body isolated the delay on Ubuntu. Across 36 requests the median wait after headers was 40.682 ms directly on the hosting server and 40.781 ms through Pinghub. The hosting listener now sets TCP_NODELAY on each accepted socket. A unit test checks two separate connections. The change leaves proxy buffering, client limits and disk storage untouched.

| Platform and trial | 2,048 small files | Eight 16 MiB downloads | Median body wait direct | Median body wait proxied |
|---|---:|---:|---:|---:|
| Mac · first | 0.120 s | 0.066 s | 0.032 ms | 0.023 ms |
| Mac · repeat | 0.120 s | 0.068 s | 0.022 ms | 0.010 ms |
| Ubuntu · first | 0.280 s | 0.128 s | 0.012 ms | 0.014 ms |
| Ubuntu · repeat | 0.267 s | 0.115 s | 0.005 ms | 0.016 ms |

All byte comparisons passed. These are loopback results against recently uploaded files. They do not measure uncached disk throughput.

The final source passed all 390 locked workspace tests on each host. Each extracted package passed all 18 reliability cases, 44 Chromium checks and 11 end-to-end checks. Mac passed the additional WebKit section smoke. The Ubuntu repeat initially lacked the Firefox executable. Restoring Playwright Firefox 157.0 in the temporary lab directory allowed all 44 checks to run and pass. The rebuilt Docker image again refused a missing secret and passed two isolated starts as UID 10001. CI and discovery remained disabled. The earlier hour-long and engine matrices remain evidence for `1df5a3c`. The targeted retests cover the final hosting change.

## Artifact identity and release boundary

The first three archives are the final candidate. The last three are preserved with the full campaign in `campaign-1df5a3c`. The local kit includes the validation files and CycloneDX 1.5 inventories for the two Rust targets and the UI lockfile. The Linux runtime package list contains 107 entries. Both native manifests identify identical source and lockfiles. Each hashes 701 files. The build used Node 26.5.0 on Mac and 24.18.0 on Ubuntu. The image build used the Node, Rust and Debian digests in `deploy/Dockerfile`. Docker Engine 29.1.3 and Compose 5.3.0 ran on Ubuntu.

| Unsigned archive | SHA-256 verified locally |
|---|---|
| `pinghub-25138d627dce-darwin-arm64.tar.gz` | `24da7f41cc1f5e5262ae444b1f63334f04b6f05dd3b3af028ea1fd7addce55a5` |
| `pinghub-25138d627dce-linux-x86_64.tar.gz` | `64e91e66db25abef30192549c351f95389c02a59c6dde61a68bceff4330a49bd` |
| `pinghub-25138d627dce-linux-amd64.docker.tar.gz` | `625eac919f6be6345934e2bd60d0144284cab4fad5270a3f8cbb514dc3473ecc` |
| `pinghub-1df5a3c411e8-darwin-arm64.tar.gz` | `2a72d93a5a9b9561b4a42539c660296e736d43492be509c97ed2f62be9c971f1` |
| `pinghub-1df5a3c411e8-linux-x86_64.tar.gz` | `d51638bcb5cef2be84680d0002b78f07865b8550c5272f8b3c6845b6dec4cde8` |
| `pinghub-1df5a3c411e8-linux-amd64.docker.tar.gz` | `644647880eba9ef669607dd324babb3d740c4a03f42c43adbeb957376c049ede` |

This evidence supports a controlled Mac and Ubuntu trial. Keep public distribution on hold for a reviewed release identifier, dependency notices and image review, and signing with a release identity. Checksums alone do not authenticate the publisher. The workspace still emits compiler warnings and `cargo fmt --all -- --check` reported formatting differences. A repository-wide formatting rewrite was outside this stabilization batch.

The temporary work directories, engine fixtures and build containers were removed. The Ubuntu Docker image listing matched the saved pre-run listing after cleanup. The local archives, raw validation evidence and inventories were retained.

The two-host campaign does not qualify native Windows, Kubernetes, a live production DNS provider, public CA renewal, power-loss recovery, automatic upgrades or an external network. The other protocol checks were functional. There is no saturation curve, per-protocol hour-long latency series, or new competitor ranking here. Recheck those workloads before making corresponding performance claims. See the [upgrade notes](../CHANGELOG.md) and [operations guide](operations.md) before installing against existing data.
