# Dashboard security validation

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

Test date 13 December 2026. Source revision `89fc4fa1e4ddfa9fc826681b9b7e677eb32657cb` on `dashboard-security`, based on `1368a6f`. See the [implementation plan](dashboard-security-plan.md) and [operator guide](first-use.md#management-access).

## Results

All three hosts used native release executables, clean UI installs, locked Cargo dependencies, disposable data directories and loopback listeners. TypeScript, Vite and release builds passed on each host. No deployed instance, personal account or live identity provider was involved.

| Check | macOS 27.2.1 arm64 | Ubuntu 26.04.1 LTS x64 | Windows 11 Home Single Language x64, build 26300 |
|---|---:|---:|---:|
| Rust workspace | 405 passed | 405 passed | 409 passed |
| Local dashboard access | 6/6 | 6/6 | 6/6 |
| First use | 7/7 | 7/7 | 7/7 |
| Plugins including Wasm and browser | 5/5 | 5/5 | 5/5 |
| Reliability | 28/28 | 28/28 | 27 passed, 1 skipped |
| Chromium dashboard | 52/52 | 52/52 | 52/52 |
| End to end | 11/11 | 11/11 | 11/11 |
| Additional browser | WebKit smoke passed | Firefox 52/52 | — |
| Initial JS and CSS, gzip level 9 | 105.44 KiB | 105.44 KiB | 105.60 KiB |
| Daemon file on disk | 42.48 MiB | 50.63 MiB | 38.65 MiB |

The Windows skip is the POSIX-only missing-readiness-tool fixture. It depends on isolating PATH. Both Unix machines ran it. Native Windows Server was not available.

## What was exercised

- **Setup and persistence.** A fresh console required its current setup code. An unused code expired after restart. The local owner survived a restart. Stored credentials included an Argon2id hash. The fixture checked Unix file permissions. Supplying a host-managed password continued to skip setup.
- **Authenticator and recovery.** Setup and later enrollment both worked. The browser used an authenticator code and one of ten recovery codes. Tests checked single use across restarts, regeneration and removal. On macOS an independent decoder read the rendered QR image and matched its issuer, label, seed, digits and period. The decoder was a test tool only.
- **Sessions and history.** Revocation invalidated the selected session. Viewer access was limited to personal sessions and events. Successful and failed sign-ins persisted across restart. Unit tests covered the 256-event limit, expiry and authenticator replay. On each OS a real 301-second wait triggered confirmation before a write, kept the revision unchanged until confirmation and rotated the session on success.
- **Passkeys.** Chromium used a virtual CTAP2 authenticator with user verification. The tests added, used and removed a credential. On macOS a registered credential survived daemon restart and confirmed a recovery-code replacement after the five-minute window elapsed. A separate browser run used a configured HTTPS origin with local TLS termination and a temporary test certificate. That run accepted the test certificate in its isolated browser context.
- **Accounts.** A new viewer had to replace a temporary password before viewing System. Tests covered switching roles, protected owner operations, reset, deletion, session invalidation, host-managed credentials and monitoring restrictions. A password change invalidated an unfinished authenticator enrollment.
- **Recovery.** On each platform a malformed account file prevented startup. Restoring the fixture backup restored access and preserved the recovery-code count.
- **Layout.** All four account sections were checked for horizontal overflow in both themes at 1440×900, 1024×600, 900×900, 850×430 and 390×844. The browser captured the sign-in and user-management pages at 850 and 1024 pixels wide. The general dashboard suite also visited Account security.

## Packaging and resource use

Each local unsigned package passed archive checksum, revision and manifest verification, 915 file hashes and 27 local guide links. The extracted daemon repeated the six access tests, selected first-use checks, the offline provider check and Chromium navigation smoke. The packager also checked the CLI, daemon and plugin runner versions. No package was published.

The largest initial dashboard payload left 14.40 KiB under the 120 KiB limit. Account management and the WebAuthn client load on demand. The Mac release daemon grew by 2,499,472 bytes (2.38 MiB) from the previous local release. These are file sizes. Password hashing has a separate transient cost. The account worker serializes credential operations, bounds admission to four jobs and keeps hashing and file writes off the proxy path. In a separate Mac loopback sample, the idle test daemon used 20.23 MiB RSS. The highest of five samples during one password sign-in was 40.17 MiB. Three seconds later it used 21.16 MiB. This illustrates the temporary memory cost of Argon2id. It is a single observation. No proxy throughput or worst-case memory claim follows from it.

## Repeating the core checks

Use a disposable lab host with the locked UI dependencies, matching Playwright browsers, a configured FastAPI test interpreter, Rust and the Wasm target. Set `PINGHUB_BUILD_ID` to the full tested revision and `PINGHUB_BIN` to the absolute native release daemon path. Enable `PINGHUB_FIRST_USE_BROWSER=1`, `PINGHUB_TEST_PLUGIN_UI=1` and `PINGHUB_TEST_WASM=1`. Use the native Python command on each host.

```sh
npm --prefix ui ci
ui/node_modules/.bin/tsc --project ui --noEmit
npm --prefix ui run build
cargo build --release --locked -p pinghubd -p pinghub-plugin
cargo test --release --locked --workspace --no-fail-fast -- --test-threads=4
python3 scripts/lab-security.py
python3 scripts/lab-first-use.py -v
python3 scripts/lab-plugins.py -v
python3 scripts/lab-reliability.py -v
python3 scripts/lab-browser.py chromium e2e
python3 scripts/package-release.py /path/to/disposable/output
```

The first timed browser assertion matched both the history filter and the result text. The lab rerun checked the newest event for both “Passkey” and “Confirmed”. No product code changed between runs.

The timed, independent QR decoding, backup recovery and HTTPS checks were additional lab runs. Physical security keys, platform biometric prompts, public certificate trust and Windows Server remain unverified. OIDC and SSO are outside this release.
