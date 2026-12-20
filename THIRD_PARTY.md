# Third-party software

Pinghub's own code is available under the [Apache License 2.0](LICENSE).
Dependencies retain their own terms. The [project notice](NOTICE) and
[branding guidelines](TRADEMARKS.md) accompany native archives and images.

This branch includes modified versions of Cloudflare's Apache-2.0
[Pingora core, HTTP, proxy, connection pool and timeout crates](crates/upstream/README.md).
Their original copyright and license notices are retained. The dependency
inventory identifies each with `modified: true`.

## Finding the license for a dependency

Open `dependencies.json` in an unpacked release, or look under
`/usr/share/pinghub/` in the container image. Search by package name and
version. The `notices` array points to files relative to that directory.
The inventory covers the locked Rust graph across platforms and npm's
lockfile. Some entries are build tools or target-specific dependencies.
It is broader than the code linked into any one executable.

- Rust packages include their original license, copyright and notice
  files, including nested notices for native libraries. Rust standard
  library notices are under `licenses/rust/`.
- The dashboard ships React, React DOM and Scheduler under MIT. npm
  entries marked `dev` are tooling dependencies. Their packages are
  outside the release archive.
- Debian packages in the image have their own copyright files under
  `/usr/share/doc/<package>/copyright`. The inventory covers Pinghub's
  dependencies separately from the base operating system. For corresponding
  Debian sources, see the [Docker release guide](docs/docker-release.md).

## Mozilla Public License 2.0 source

Pinghub uses unmodified versions of `crypto-glue`, `webauthn-attestation-ca`,
`webauthn-rs`, `webauthn-rs-core` and `webauthn-rs-proto`. These components
are available under the [Mozilla Public License 2.0](licenses/MPL-2.0.txt).

The same distribution includes the corresponding source in
`licenses/sources/`. Each `.crate` is a gzip-compressed tar archive.
Find its exact path and SHA-256 in the dependency's `sourceArchive` and
`sha256` fields. Extract it with `tar -xzf` followed by the file name.
No network connection or account is required. Source checkouts pin
the versions and checksums in `Cargo.lock`. Running `cargo fetch --locked`
downloads the archives to Cargo's registry cache.

If you redistribute these binaries, retain the source archives and notices
or provide another way to obtain the corresponding source under the MPL.
If you change a covered component, supply the source matching your build.
See [Mozilla's distribution guidance](https://www.mozilla.org/en-US/MPL/2.0/FAQ/).

## Sources for notices missing from crate packages

- [alloc-stdlib 0.2.4](licenses/alloc-stdlib-0.2.4.txt) uses the BSD
  license from the [upstream repository at its published revision](https://github.com/dropbox/rust-alloc-no-stdlib/blob/ae42d22078b98549e987d2f03d12df7b984fde47/LICENSE).
- [valuable 0.1.1](licenses/valuable-0.1.1.txt) uses the MIT
  license from the [upstream repository at its published revision](https://github.com/tokio-rs/valuable/blob/9efc29b6e58cef28f6566a47aa7e142a55fead77/LICENSE).
- The MIT notice for `qrcodegen` comes from the header of the locked
  crate's `src/lib.rs` file.
- Where a reviewed dual-licensed crate omits the license files and
  offers Apache 2.0, we choose that option and reference the included
  Apache license. The original expression remains in the inventory.

Independent plugins carry their own terms. Check the `LICENSE` inside
each plugin package before redistributing it.
