# Pinghub checks

[The workflow](workflows/checks.yml) tests the repository on GitHub-hosted runners.
Pinghub's optional built-in pipeline runner has its own [enable switch](../docs/cicd-switch.md).
These checks run against disposable fixtures and never contact a deployed Pinghub instance.

| Event | Hosts | Result |
| --- | --- | --- |
| Pull request targeting `main` or push to `main` | Ubuntu 24.04 x64 | Development build, workspace tests, license checks, live server and console tests |
| Actions → Pinghub checks → Run workflow | Ubuntu 24.04 x64, macOS 15 arm64 and Windows Server 2022 and 2025 x64 | Optimized builds, tests and an unsigned package rehearsal for each operating system |

Manual checks use the selected ref. Review it before starting a run. Each host has
a 60-minute limit except the 90-minute Linux release rehearsal. A newer run of the same event on the same ref or pull request
cancels the older one. An error on one platform leaves the others running.
Tag pushes and schedules do not start jobs.

## What a pass means

1. The dashboard installs from its lockfile, type-checks and builds before Rust
   embeds it. The initial external scripts, stylesheets and module preloads in
   `ui/dist/index.html` must fit within 120 KiB of gzip data. Lazy pages and
   the browser's actual network transfer are separate measurements.
2. Cargo fetches the locked dependency graph. The notice collector checks
   dependency archives and corresponding source. Offline Docker fixtures test
   the source inventory rules. Ubuntu also enforces [the license policy](../deny.toml).
   It checks the Rust and dashboard lockfiles with cargo-audit and npm audit.
   Review maintenance warnings separately from vulnerability matches.
   Linux also checks signed native and Docker fixtures using a disposable
   OpenSSL key. The release signer and its private key stay off runners.
3. The native daemon, CLI and plugin tool build with the checked-out commit ID.
   The workspace and disposable-server tests cover routing, recovery, first use,
   account security and plugins, including a WebAssembly fixture.
4. Linux adds Chromium checks for account setup, security, plugins, the live
   dashboard and end-to-end proxy behavior. The lab harness reserves port
   3000 for its demonstration upstream. Other listeners use temporary ports.
5. Manual runs also execute [the native packager](../scripts/package-release.py).
   Linux builds its native archive in the [glibc 2.34 builder](../scripts/package-linux.sh).
   Windows checks the server edition and year before the build. All manual
   runs [select the extracted archive](../scripts/lab-archive.py) for live
   tests, including local HTTPS. A checkout build cannot substitute for it.
   The packager checks the embedded revision, verifies the archive, runs
   the three tools and tests the offline Hostinger example. Packages and
   checksums stay in runner temporary storage and are discarded.
   Manual builds include the public repository link for launch checks.
   Local builds omit it unless the operator sets `VITE_PINGHUB_PUBLIC_SOURCE=1`
   before building the console. There is no network request on page load.

Check the job log for platform-specific skips. The optional FastAPI worker lab
needs its own Python environment. Real container engines, live providers,
hardware keys, performance tests, [Docker distribution](../docs/docker-release.md)
and [release signing](../docs/operations.md#building-a-release) remain separate.

## Reproduce a failure

Use the versions in the workflow with CMake, OpenSSL and the
`wasm32-unknown-unknown` Rust target available. Run the failing step from the
repository root after building the console in `ui/`. Set `PINGHUB_BUILD_ID` to
the full Git revision before compiling. The test harness needs an absolute
`PINGHUB_BIN` pointing at `target/debug/pinghubd` or `target/release/pinghubd`
with the platform's executable suffix. Keep the CLI and plugin tool next to it.
Use an isolated checkout for the live tests. See the
[lab checklist](../docs/dashboard-security-validation.md#repeating-the-core-checks).

## Maintainer checklist

- Use a repository administrator for Actions policy. Keep workflow permissions
  read-only, review approval by bots disabled and third-party actions restricted.
  Require full commit pins. On a visibility change, review fork approvals and
  runner access before accepting external contributions.
- Review action upgrades against the upstream release commit. For cargo-deny and cargo-audit,
  verify the Linux archive digest and directory name together. Update the Rust
  toolchain only after testing the workspace and the license collector.
- Checkout discards its credentials. Jobs need only `contents: read`. Caches
  contain npm downloads and Cargo registry archives. Never cache tokens, build
  outputs, signing materials or the daemon's data directory.
- Before public contributions open, enable private vulnerability reporting and
  verify the contact path from [the security policy](../SECURITY.md).
- The workflow becomes available after it reaches the default branch. Verify
  the first hosted run before choosing any required status checks. A passing
  run grants no permission to sign, upload, deploy or publish.

For signed registry delivery, follow the [container publication procedure](../docs/container-publication.md).
