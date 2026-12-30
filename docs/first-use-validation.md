# First use and console access validation

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

13 December 2026 · branch `release-first-use-security` · [acceptance plan](first-use-plan.md) · [operator guide](first-use.md)

## Final review and local merge

The review covered the first-use console, the access changes, the inherited monitoring plugin commits and the native packaging path. `main` advanced from `9af599a` to `b76e453` by fast-forward. The builds below use that exact source revision. The validation report and a subsequent packaging-only correction leave the tested binaries unchanged.

| Release check | macOS arm64 | Ubuntu 26.04.1 x86-64 | Windows 11 Home Single Language x64, build 26300 |
| --- | --- | --- | --- |
| Locked release and Rust workspace | 403 passed on rerun | 403 passed | 407 passed with MSVC |
| TypeScript and production assets | Passed | Passed | Passed |
| Initial JS and CSS, gzip level 9 | 105.01 KiB | 105.01 KiB | 105.18 KiB |
| First use and console access | 7 passed | 7 passed | 7 passed |
| Monitoring plugins, browser and Wasm | 5 passed | 5 passed | 5 passed |
| Reliability | 28 passed | 28 passed | 27 passed, 1 POSIX-only skip |
| Chromium dashboard | 51 passed | 51 passed | 51 passed |
| End-to-end | 11 passed | 11 passed | 11 passed |
| Additional browser | WebKit smoke passed | 51 Firefox checks passed | Chromium only |
| Verified native archive and post-merge smoke | Passed | Passed | Passed |

The native Windows machine ran the daemon, CLI, monitor runner, Python workers and browser directly. The only skipped reliability case isolates PATH to simulate a missing curl executable. That check passed on Mac and Ubuntu. The Windows certificate fixture initially lacked OpenSSL on PATH. The rerun used the Git for Windows copy in the lab process only. The pipeline artifact fixture used Unix `printf`. It now uses a command available in both default shells and verifies the marker after trimming line endings and whitespace. All three systems ran the queue recovery fixture and FastAPI with two and four Uvicorn workers. The four-worker run verified replacement of a stopped worker.

The Windows screenshots reviewed at 850 × 430 and 1024 × 600 kept the primary navigation on one row. The service editor put the destination before advanced controls. The reverse proxy form needed vertical scrolling on the shorter laptop viewport. Browser checks exercised both themes and resizing with forms open.

The first Mac workspace run at `b76e453` missed two OCSP timing assertions during concurrent validation. All six OCSP tests passed in three consecutive runs of the same test binary. The complete workspace then passed twice, with four test threads and again at the original concurrency. No assertions or timeouts were relaxed. The failures coincided with high host load. Their exact cause remains unconfirmed. The proxy implementation was unchanged in this merge.

Sign-in and reauthentication requests now have a separate 64 KiB limit and return JSON errors for oversized and malformed input. A real 301-second check on each platform at `97683f4` verified the pending write was refused without a revision change, then succeeded after identity confirmation and session rotation. The subsequent sign-in edit changed how rejected JSON is reported. The final seven-test suite includes both credential endpoints.

The release script now selects native executable names and includes the setup guide, linked operator documents, publishing helper and unsigned Hostinger source files. Packaging verified the file hashes, build identifiers and offline provider fixture. After the merge, each host unpacked its own archive, verified the checksum, 721 manifest entries and 26 local documentation links, then exercised the packaged daemon, CLI and runner. The smoke covered a viewer and an administrator using an authenticator, proxy connection with a private issuer, route inspection, disconnection with the origin still responding, credential request limits, missing provider credentials and navigation through every console section in Chromium.

A final cross-platform check found that macOS `shasum` read the CR in a Windows checksum file as part of the archive name. The actual archive digest matched. The release script now writes LF-terminated bytes before signing. The updated checksum writer passed a native Windows fixture. The unsigned Windows checksum was regenerated without changing the archive, and a full Mac repack produced identical bytes. All three checksum files passed `shasum -a 256 -c` on the Mac.

The earlier Docker and cutover results below come from the initial campaign. Temporary lab processes and working directories were removed. The existing Mac console was left running. No live provider account, public ACME order, production VPS deployment, published package or new performance soak was involved.

## Initial campaign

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

The initial campaign could not reach the Windows lab. The final review used the new address and verified the machine identity before running the native tests above. Windows Server and Windows container workloads remain untested.

This campaign did not cover rootless Podman, live Hostinger access, public certificate issuance or a study with new developers. The setup and help improvements still need independent usability feedback.
