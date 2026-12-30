# Release licensing review

> Historical test record. For a current installation, follow the [operational checks](operational-checks.md) and the [release instructions](releases.md).

13 December 2026 · Local build `8d10a970950a5d0aef11877e31c65f819147dad9`

Pinghub's [Apache 2.0 license](../LICENSE) matched the [Apache Software Foundation text](https://www.apache.org/licenses/LICENSE-2.0.txt) byte for byte. The workspace, dashboard package and lockfile, plugin starter and Hostinger reference plugin all specify Apache 2.0. The [project notice](../NOTICE) uses the name and year in the project's Git history. The [branding guidelines](../TRADEMARKS.md) cover independent hosting, support and forks. They make no claim of trademark registration.

## What the checks covered

| Area | Evidence |
|---|---|
| Rust | cargo-deny 0.20.2 passed the workspace license check. The collector verified all 515 crates.io archives against the lockfile. The inventory includes build and platform-specific dependencies. |
| Dashboard | The clean npm install, TypeScript check and Vite build passed. The 121 npm entries include 118 development dependencies. React, React DOM and Scheduler have their MIT notices in the distribution. |
| Missing and nested notices | Of 21 crates without a top-level license file, 13 offered Apache 2.0 as an option. Five had MPL terms. Two had upstream BSD or MIT notices, and one embedded the MIT notice in source. The collector also found nested notices, including those for zlib-ng, ring and AWS-LC. |
| Corresponding source | The five MPL archives total 245,157 bytes. The collector compared the archive contents with the Cargo source files. Both tested distributions included those archives, their checksums and the MPL text. See [source instructions](../THIRD_PARTY.md) and [MPL sections 3.2 and 3.3](https://www.mozilla.org/en-US/MPL/2.0/). |
| Native macOS arm64 | Four notice tests passed, including rejection of a missing runtime license. The unpacked release matched the checksum, 983 manifest entries and 40 local documentation references. All three programs reported the tested revision. |
| Plugins | Four Rust tests and all five integration tests passed, including browser installation, lifecycle and WebAssembly checks. Signed starter and Hostinger packages included the complete license and notice. A separate test package retained the author's own license text. |
| Linux arm64 image | The three programs reported the same revision. The image carried the Apache 2.0 label, the Rust library notices and the same dependency inventory and sources as the native build. The build helper added no Python interpreter to the runtime image. |

The native archive SHA-256 was `f2e5c1a668bb38fb2d1a19633ad32a4392124a7bb4f0942cc12a2c8ec7f86b22`. The local image digest was `sha256:f64f37f1cfae7b7894e10597f3246fc8ff00eeabad7c3aea0428587ddaf49457`. These temporary outputs were built for validation only. No release was published.

## Follow-up on the original image

The [Docker release workflow](docker-release.md) now packages matching Debian source alongside the saved image. The observations below describe the earlier test image only.

The tested Debian image contained 107 installed packages. Each had a readable copyright file. They include GPL-licensed software such as Bash and coreutils. The image does not contain the Debian source packages. For the final image digest, capture the installed binary and source package versions, arrange access to matching sources as required by the applicable terms and verify the retrieval instructions before publishing. See [Debian's redistribution guidance](https://www.debian.org/CD/vendors/legal).

The operating system inventory can change when the image is rebuilt. Repeat the [release checks](operations.md#building-a-release) on each published target. This review covers the tested artifacts and declared dependency licenses. It does not determine ownership, clear trademarks or review third-party plugins supplied by users.
