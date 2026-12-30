# Deployment workflow validation

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

## First-release cleanup

13 December 2026 · `release-deployment-cleanup` · implementation `2a9ec23` · base `e48b6eb`

[Deployment scope](deployment-plan.md) · [Operator guide](operations.md#deployments)

The feature freeze remains in effect. The first pass ran against an isolated source archive. The correction batch used the same revised archive on both machines. After the corrections, both machines repeated the optimized Rust workspace tests, production UI build, browser suites, eight affected reliability checks and the two HTTP rollout tests. The migration and private Docker database results below are from the full campaign. No production service was switched or upgraded.

| Check | macOS 27.2.1 arm64 | Ubuntu 26.04.1 x86_64 |
| --- | --- | --- |
| Locked optimized daemon and CLI, TypeScript, Vite | Passed | Passed |
| Rust workspace, optimized | 391 passed, 0 ignored | 391 passed, 0 ignored |
| Reliability | 26 passed initially, 8 targeted checks passed after fixes | 26 passed initially, 8 targeted checks passed after fixes |
| Dashboard | 46 Chromium, 11 end-to-end, WebKit smoke passed | 46 Firefox passed |
| Docker deployments | 7 scenarios covered on OrbStack, both affected tests passed on rerun | 7 scenarios covered on Docker Engine, both affected tests passed on rerun |
| Rootless Podman | Exercised on Ubuntu | 6 applicable suite tests and 2 additional lifecycle checks passed |
| Migration | 8 passed | 8 passed |
| Initial gzip level 6 JS and CSS | 115,833 bytes, 113.12 KiB | 115,833 bytes, 113.12 KiB |

The reliability rerun included two new cases, unsupported records and a missing readiness tool. Six existing cases ran again. The combined campaign covered 28 distinct reliability cases per platform. The build still emits dead-code and test-only unused-import warnings.

### What changed during validation

- The Docker registry fixture still requested Express. It failed with HTTP 400 on both hosts. It now submits the same Node server as a generic image on port 3000. Both reruns exercised a revision change, rollback, failed publication, scoped external publishing, stop and restart, a worker secret reference and a two-service Compose update and rollback.
- The first rootless Podman run could not start its DNS helper. A temporary tool path then prevented systemd health checks and omitted curl. The isolated Ubuntu installation used its own storage and helpers, direct DNS helper startup and a per-test environment for transient health checks. A standalone PostgreSQL Compose probe reached healthy before the final rerun. No system-wide Podman installation was made.
- The missing curl exposed an unnecessary 60-second wait. HTTP readiness and manual checks now share one probe. A missing executable produces a specific diagnostic. The regression test checks the failure within eight seconds and verifies the existing route still serves.
- The service editor used too much height at laptop widths. Command arguments and the working directory now expand on demand. The group editor and deployment preview were exercised in both themes at desktop, short, square and phone sizes. Separate Chromium and Firefox checks verified the downloaded Compose override, inventory filtering, edits and inert registration.

### Coverage and limits

- Docker and rootless Podman ran a generic Python HTTP image, PostgreSQL 17, pgvector on PostgreSQL 17, MySQL 8.4, Qdrant 1.16.3 and Valkey 8.1. The fixtures exercised real queries, vector search, credentials, unpublished database ports, storage retention and confirmed removal. The temporary registry test is Docker-specific and skipped in Podman. Two additional Podman checks verified an application environment change and rollback at one digest, plus a private background worker with a secret reference.
- A group name collision fails without replacing a plan. A group remains inactive until explicitly applied. Native group members appear once in the inventory. Missing or invalid Compose ownership markers block management. Existing unsupported deployment files are preserved and counted. There is no conversion of pre-release records. Unsupported host catalog runtimes require manual review before startup.
- Routing checks covered selected and unrestricted listeners, query parameters, client address, sample headers, historical log context, default and explicit Traefik priorities and ambiguous ties. The simulator checks current routing rules only.
- Migration ran real Nginx, Caddy, Apache HTTP Server and Traefik proxies, plus changed-source, failed-stage, failed-verification and daemon-restart cases. Tomcat attachment was exercised through the connector fixture in the reliability suite. On the Mac, the Docker proxy reached the same loopback origin through `host.docker.internal` and its native export used loopback. These are single lab measurements of the job's reported interruption. A zero reading means no interruption was measured at that resolution.

| Source | Mac interruption | Ubuntu interruption |
| --- | ---: | ---: |
| Nginx | 105 ms | 220 ms |
| Caddy | 0 ms | 231 ms |
| Apache HTTP Server | 1,072 ms | 1,181 ms |
| Traefik | 1,137 ms | 1,574 ms |

The campaign did not measure production throughput, run a long soak, test Windows, or exhaust every supported database version. Docker container, network, image and volume inventories matched their starting values on both hosts. The isolated Podman store and pause process, temporary binaries, test state and build directories were removed. Shared tool caches were left alone.

### Build identity

| Item | Identifier |
| --- | --- |
| Source tree | `717eb2618038734c39fe1b770372356317c66a9b` |
| Source archive SHA-256 | `1c7fba8e3ec44ffd6bc166ce76c2f8d75460c86ffeefd6b42337e5715f6b75c2` |
| Mac daemon SHA-256 | `b3b257560a22c2c3e541f511442591273253eb48fd97b5d74149a48f3cf99367` |
| Ubuntu daemon SHA-256 | `228117d4317dd128eb60a36c94ae5c65a610be0b200d486c7ca0024003f2c91e` |

---

## Earlier deployment workflow validation

The following historical run predates the first-release cleanup. Its compatibility observations apply only to the earlier branch.

12 December 2026 · branch `deployment-workflows` · base `f3240cf`

[Operator guide](operations.md#deployments) · [Implementation plan](deployment-plan.md)

## Scope

The review covered the four deployment entry points, ownership of running services, the new release controls, compatibility with an existing pipeline, and the container and native providers. The proxy request path has no new deployment hooks. Built-in CI and managed container execution remain opt-in. Existing framework combinations and cluster records can still be read. New installations use generic images, built sites, prepared commands and private infrastructure.

## Native builds and control plane

| Check | macOS 27.2.1 arm64 | Ubuntu 26.04.1 x86_64 |
| --- | --- | --- |
| Rust 1.97.1 locked release build | Passed | Passed |
| Locked Rust workspace | 390 passed | 390 passed |
| Release daemon reliability | 23 passed + 1 concurrency test | 23 passed + 1 concurrency test |
| TypeScript and production UI | Passed | Passed |
| Browser against the release daemon | Chromium 46 checks, 11 end-to-end checks, WebKit smoke | Firefox 46 checks |

The reliability suite used isolated loopback listeners and temporary catalogs. The concurrent publishing check was run separately on each platform. Two clients submitted different archives for the same revision. Exactly one succeeded, the rejected client received a conflict, the winning content served, and rotating the key invalidated the prior credential.

- A real React/Vite production build published from its output directory through `scripts/publish.py`. The proxy returned the original HTML and the host returned matching JavaScript. Invalid archives and stale requests left the site online. A repeat publication was idempotent. Restart and rollback restored the expected files.
- Registration previewed a prepared Node service, left it stopped until requested, then routed real HTTP to it. Disconnect removed the route and left the service answering. FastAPI was exercised with two and four workers, including worker replacement in the four-worker configuration. A native stack advanced and rolled back.
- Admin and deployment variables were absent from test jobs and native processes. Deactivated CI, approval, cancellation and queue recovery were exercised by the existing reliability and workspace checks.
- The deployment preview was checked at 1440×900, 1024×600, 850×430, 900×900, 640×840 and 375×812 in both themes. Tests checked for horizontal overflow and verified that preview did not save a deployment. The initial JavaScript and CSS measured **113.90 KiB** using gzip level 6. The deployment page remains lazy-loaded.

## Real container workloads

Ubuntu ran Docker 29.1.3 with Docker Compose 5.3.0, and rootless Podman 5.7.0 with podman-compose 1.5.0. Podman and its helpers were unpacked under a disposable user directory. Netavark used its direct DNS helper path because the isolated namespace could not reach the user service manager. These results cover that setup.

| Workload | Docker | Rootless Podman | Evidence |
| --- | --- | --- | --- |
| Generic Python HTTP image | Pass | Pass on retest | Configurable port 4123, command and environment, readiness path, loopback routing, health sample and removal |
| PostgreSQL 17 | Pass | Pass | Insert, recreate, remove while retaining data, reject incorrect purge confirmation, restore and read the original row, then confirm deletion. The project volume and credentials were removed. |
| PostgreSQL with pgvector | Pass | Pass | Enable extension and query nearest vector. PostgreSQL transaction counters were available with metrics enabled. |
| MySQL Community 8.4 | Pass | Pass on retest | Application login and create, insert and select over TCP |
| Qdrant | Pass | Pass on retest | Authenticated collection creation, upsert and vector search |
| Valkey | Pass | Pass | Reject unauthenticated client and retain a key across recreation |
| CPU inference example | Pass | Pass | Reject unauthenticated request and return a generated chat response |
| Node application, worker and two-service stack | Pass | Outside this fixture | Temporary registry, two pinned images, route switch, rollback, scoped publisher, wrong repository and stale revision refusal, missing digest recovery, stop, start, restart and removal. A worker consumed a secret by reference. An isolated generated Compose stack advanced, rolled back and was deleted. |

Every private infrastructure fixture inspected the actual container port bindings and required no published ports. Storage and rollback checks concern the tested revisions only. Restoring a container image does not reverse a schema migration.

## Findings and retests

- Two proxy tests failed during the first concurrent Ubuntu run. Both passed in subsequent complete workspace runs with bounded Rust test parallelism. The original failures were a 502 and a timeout. The underlying cause was not isolated.
- The isolated Podman installation initially lacked a discoverable signature policy and port helper. Configuring the packaged policy and exposing `rootlessport` in the temporary helper directory fixed the startup failures. The generic HTTP scenario passed independently on the same release binary.
- The rootless Qdrant address was inaccessible from the host. The lab now sends the request within the private network. The MySQL client looked for a different socket than the server created. Both the Pinghub readiness check and the lab query now use an authenticated TCP connection.
- The final tests use generated credentials and local fixtures. No hosted CI provider, production registry credential, Windows host, legacy Kubernetes cluster, cross-host rollout, performance soak or destructive database upgrade was exercised. WebKit coverage was a smoke check. The optional preset list was reviewed as defaults, without building every framework.
- Docker image inventory matched its starting state. No fixture containers, volumes or networks remained. The isolated rootless store and Ubuntu lab directory were removed. The Mac scratch directory was moved to Trash. Normal local build outputs were retained.

## Reproduction

Build the UI before building the daemon. Use a disposable lab with free loopback ports and an approved engine. Set `PINGHUB_BIN` to the absolute release binary. The Docker app fixture also needs the registry and Node base images. Configure the browser dependencies for each host, `PINGHUB_FASTAPI_PYTHON` for worker tests, and `PINGHUB_LAB_PYTHON_IMAGE` to a Python 3 registry digest for the generic image. Set `PINGHUB_LAB_AI=true` only for the model download test. Check skipped cases in the output.

```sh
(cd ui && npm ci && ./node_modules/.bin/tsc --noEmit && npm run build)
cargo build --locked --release -p pinghubd
cargo test --workspace --locked --no-fail-fast -- --test-threads=4
export PINGHUB_BIN="$PWD/target/release/pinghubd"
python3 scripts/lab-reliability.py -v
python3 scripts/lab-browser.py chromium e2e webkit-smoke
python3 scripts/lab-browser.py firefox
PINGHUB_LAB_ENGINE=docker python3 scripts/lab-deployments.py -v
PINGHUB_LAB_ENGINE=podman python3 scripts/lab-deployments.py -v
```
