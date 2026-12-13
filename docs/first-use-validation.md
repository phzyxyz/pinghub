# First use and console access validation

13 December 2026 · branch `release-first-use-security` · [acceptance plan](first-use-plan.md) · [operator guide](first-use.md)

**Mac and Ubuntu passed the checks below. Native Windows remains unverified.** This work started from `fd4d12f` on the monitoring plugin branch. It includes that branch’s earlier commits. No merge, public deployment or production certificate order took place.

## What was tested

| Check | macOS arm64 | Ubuntu 26.04.1 x86-64 |
| --- | --- | --- |
| Locked Rust release and workspace | 403 passed | 403 passed |
| TypeScript and production UI | Passed | Passed |
| Initial JS and CSS, gzip level 9 | 105.01 KiB | 105.01 KiB |
| Chromium dashboard | 51 passed | 51 passed |
| Other browsers | WebKit smoke passed | 51 Firefox checks passed |
| End-to-end | 11 passed | 11 passed |
| First-use and access fixtures | 6 passed | 6 passed |
| Real five-minute verification window | Passed | Passed |
| Reliability | 28 passed | 28 passed |
| Monitoring plugins, including browser and Wasm | 5 passed | 5 passed |
| Docker proxy migration and recovery | 8 passed | 8 passed |
| Docker deployments | 6 passed initially, 1 passed on rerun | 6 passed initially, 1 passed on rerun |

The two initial assets were 96,820 bytes of JS and 10,706 bytes of CSS compressed individually. The ceiling is 122,880 bytes. Help, Routes and specialized hosting pages load on demand. Browser checks include hidden-tab telemetry, keyboard navigation, light and dark themes, 850 × 430, 900 × 900 and 1024 × 600 windows, and widths from 320 to 1920 px. No throughput comparison or production soak was performed in this campaign.

The empty-installation journey signed in as an observer, checked the request allowlist, reloaded a protected deep link, signed out, then signed in with an administrator password and authenticator code. It attached a disposable HTTP origin using a working health path, checked private issuance, followed the owning deployment from Routes, reloaded, disconnected and verified the original app still returned HTTP 200. A separate test verified an HTTP 404 on the wrong readiness path leaves the original configuration revision intact. Public ACME was previewed only. No public DNS, trusted-browser validation or provider account was used.

The access tests cover bad secret files, one-time code reuse, logout, session rotation, same-origin enforcement and restricted endpoints. The 301-second check confirmed a protected write received HTTP 428 before mutation. Reauthentication retired the old cookie, and retrying with the new cookie and original revision succeeded. Idle and absolute boundaries were exercised with simulated instants. The browser challenge test used a simulated first HTTP 428 and a real reauthentication endpoint.

Native fixtures included FastAPI with two and four workers and worker replacement, CI/CD, generated route ownership, config history, deployment rollback, certificate identity and a Tomcat connector fixture. Docker scenarios covered PostgreSQL, pgvector, MySQL, Qdrant, Valkey, application rollback and a Python HTTP image. The four proxy cutovers used isolated Docker Compose projects. Interruption measurements are individual local observations and include service control overhead.

| Source | Mac | Ubuntu |
| --- | ---: | ---: |
| Nginx | 80 ms | 190 ms |
| Caddy | 46 ms | 158 ms |
| Apache HTTP Server | 1,077 ms | 1,201 ms |
| Traefik | 3,157 ms | 1,570 ms |

## Findings and retests

- Help search consumed Escape and the existing resize test targeted an immutable name. Escape now closes Help and restores focus. The test edits a rule and verifies persistence while resizing.
- Linux exposed a wrapped primary navigation row and Firefox rejected an unescaped hyphen in a pattern. The four main links now stay on one row. Migration is under Proxy and Pipelines stays under Runtime.
- The route editor could consume the access-log handoff on an intermediate render. Clearing stale configuration during navigation fixed the lost result. The end-to-end case passed on both hosts.
- Docker supplied an abbreviated Python digest. The fixture now expands the official repository name to `docker.io/library/python` and keeps the digest. The previously rejected managed deployment passed on both hosts.
- The second TypeScript pass caught a missing callback type. After the annotation, type checks passed and a fresh Vite build had byte-identical assets on both hosts.

The initial pass used `3df52cf`. After fixes, `4865f40` passed the locked builds and full Rust workspace, browser suites, first-use checks, six affected reliability tests and the Python deployment rerun. The final source update at `53069cd` added the type annotation and expanded the empty-installation journey, which passed on both hosts. The earlier plugin, migration and unaffected deployment and reliability results were retained. Tests used disposable data and the existing console was left running. No extra Docker containers, volumes or image IDs remained against the pre-test inventories.

## Remaining coverage

The saved Windows SSH target timed out or reported no route from the Mac and was unreachable through Ubuntu. No Windows build or native tests were run for this branch. Prior Windows results and cross-compilation cannot qualify this revision. A Windows run should use a separate checkout, native Rust/MSVC, locked UI and Rust builds, workspace tests and platform-compatible console, access and daemon fixtures. The Linux Docker tests do not establish native Windows behavior.

Rootless Podman, real Hostinger access, public certificate issuance, real Windows Server and a study with new developers are outside the verified results. The setup and help improvements still need independent usability feedback.
