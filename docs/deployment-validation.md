# Deployment workflow validation

This historical run predates the [first-release cleanup](deployment-plan.md). Compatibility observations below apply to that earlier branch.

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
