# Container review for Pinghub 0.2.3

Use the **Pinghub checks** manual workflow and select the unsigned container
option. It runs on native AMD64 and ARM64, without signing keys or registry
write access. The Podman test on AMD64 sets the image probe explicitly.
Importing a Docker image into Podman can lose its health check. For a direct
Podman run supply the same command as the Compose health check and verify it
with `podman healthcheck run CONTAINER`.

The [0.2.3 package run](https://github.com/phzyxyz/pinghub/actions/runs/52855865583)
originally reported 34 matches per platform. The final January 2, 2027
rescan of the same AMD64 and ARM64 archives found 40 matches per image
across 32 advisories. Eight High matches cover six advisories. No Critical
matches or fixed package versions were reported. Both platforms have the
same Debian package versions as 0.2.2.

[Signed archives and image digests](https://github.com/phzyxyz/pinghub/releases/tag/v0.2.3)
include the final assessment. [Registry verification](https://github.com/phzyxyz/pinghub/actions/runs/53274409100)
covered the signed index and both platforms.

## How to read the scan

Every match remains visible. The review script reports a warning for known
matches and fails on other High, Critical or unclassified results, mismatched
archives, ignored matches or changes to the reviewed versions and build inputs.
The January rescan includes a newer High match for 72896. The tagged
review script flags that match for manual review. See the separate
assessment below. A green run still requires human review before release. Repeat the review
when the distribution offers a fix, the runtime changes, or a new advisory
changes these exposure conditions. Check the final signed archive separately.

The following findings have no vendor fix in the release scan. The
assessment applies to the stock runtime and entrypoint only.

- Debian [95619](https://security-tracker.debian.org/tracker/CVE-2026-95619)
  and [102010](https://security-tracker.debian.org/tracker/CVE-2026-102010)
  concern libstdc++. The gcc-14 source and libgcc-s1 binary records cover the
  same unwinder here. The image checks exclude libstdc++ and C++ ABI imports.
- Debian [146837](https://security-tracker.debian.org/tracker/CVE-2026-146837)
  involves catopen and attacker-controlled locale settings. The runtime checks
  reject that import. The entrypoint enforces the C locale.
  [146838](https://security-tracker.debian.org/tracker/CVE-2026-146838)
  involves specific character sets. The image build verifies the affected
  locale and conversion modules are unavailable in the assembled filesystem.
- Debian [120664](https://security-tracker.debian.org/tracker/CVE-2026-120664)
  requires a certificate verification callback that accepts verification errors.
  The scanner checks that only curl and libssl link the OpenSSL libraries.
  In [curl 8.24.0](https://github.com/curl/curl/blob/curl-8_24_0/lib/vtls/openssl.c#L3958-L3969)
  the continue-on-error callback is conditional on Apple SecTrust.
  This Linux build uses the default verification callback. The readiness
  probe uses loopback HTTP and refuses redirects.

- [72896](https://security-tracker.debian.org/tracker/CVE-2026-72896)
  concerns a particular order of low-level OpenSSL CCM API calls.
  The final review checked 20 ELF objects per platform. Pinghub executables
  do not link OpenSSL. The bundled curl imports no low-level EVP cipher
  initialization functions and its readiness check uses loopback HTTP.
  Recheck any custom software or TLS probes separately.

These exposure checks do not patch Debian. Extra binaries, a different
entrypoint or additional libraries and locales can invalidate the assessment.

## Monitor changes after release

Run `python3 -B scripts/watch-debian.py` to compare the
[Debian tracker](https://security-tracker.debian.org/tracker/data/json)
with the [reviewed snapshot](../release/debian-review.json). The weekly
workflow can also run manually. For an offline replay, pass `--file` and a
saved JSON export of the tracker. A network or data error fails the check.

The 0.2.3 snapshot tracks 32 unresolved source records across coreutils,
dash, gcc-14, glibc and openssl in Debian trixie. The release scan includes
all 32. Two types of changes explain the additional matches.

- Four OpenSSL records already under review now appear in the image scan.
  These include 72896 above, [107495](https://security-tracker.debian.org/tracker/CVE-2026-107495)
  for low-level CCM operations, [133887](https://security-tracker.debian.org/tracker/CVE-2026-133887)
  for a specific verification mode and [136763](https://security-tracker.debian.org/tracker/CVE-2026-136763)
  for a GOST server configuration.
- [159686](https://security-tracker.debian.org/tracker/CVE-2026-159686)
  is a new gcc-14 source record for Cortex-M code generation. The two
  server images ship the unwinder and target x86-64 and AArch64.
  Neither includes the GCC compiler.

A changed, new or disappearing record requires review. Compare both signed
image inventories, verify the installed Debian revisions and rescan both
architectures. A tracker fix does not change a published image. Rebuild and
test a new release if needed. For each release, derive the package list
from both fresh inventories before updating the snapshot. This check
cannot discover newly installed packages or replace a full scanner.
