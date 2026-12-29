# Verify a Pinghub release

Download the three files for your platform from [GitHub Releases](https://github.com/phzyxyz/pinghub/releases). A valid signature identifies the bytes signed by the Pinghub publisher. It does not certify that the build passed production qualification. The signature covers the archive through a SHA-256 receipt. Apple notarization, Windows executable signing and plugin trust are separate.

## Linux compatibility

Native archives built for 0.2.1 target glibc 2.34 or newer. Check the
host with `getconf GNU_LIBC_VERSION` and match `uname -m` to the archive.
This requirement applies to the native binaries. The Docker image includes
its own userspace. A musl-only host needs a different build or a compatible
container. Older downloads retain their original requirements.

The [packager](../scripts/package-release.py) requires GNU readelf on Linux.
It checks the ELF architecture, dynamic loader and versioned glibc imports
for the daemon, CLI and plugin tool before running them. It records the
baseline and per-binary requirements in `manifest.json` under `linux`.
This check alone cannot establish kernel, service manager or trust-store
compatibility. See the [build procedure](operations.md#building-a-release).

## Before extracting

Use the archive for your OS and CPU, its `.sha256` file and its `.sha256.sig` file. Keep all three original names together in a private folder. For Docker, use the **outer tar** containing the image and its sources.

Use a trusted copy of the [release public key](../release/pinghub-release.pub) and [verifier](../scripts/release_signature.py) from the reviewed source tree. Obtain the intended version and full 40-character commit from a trusted release announcement. Do not run a verifier extracted from the unverified download.

The SHA-256 fingerprint of the P-256 public key in DER SubjectPublicKeyInfo format is

```text
c99dd35c11809474362ad9dec701bf629bed7f7ef512589ddc24d89d061ccfc8
```

Confirm the fingerprint over an independent channel before first use. A key supplied alongside an untrusted download cannot establish the publisher's identity on its own.

## Check a download

Use Python 3.12 or newer and OpenSSL 3 on PATH. Run from the root of the trusted source copy. Replace the two example values.

```sh
archive=/path/to/downloaded-archive
revision=FULL_COMMIT_FROM_RELEASE
python3 scripts/release_signature.py verify "$archive" --release 0.2.1 --revision "$revision"
```

In Windows PowerShell, use the following commands.

```powershell
$archive = 'C:\Downloads\downloaded-archive'
$revision = 'FULL_COMMIT_FROM_RELEASE'
py -3 scripts/release_signature.py verify $archive --release 0.2.1 --revision $revision
if ($LASTEXITCODE -ne 0) { throw 'Release verification failed' }
```

Look for `Verified`, the intended filename and the full commit. The verifier checks the pinned key, signature, exact filename, bytes, version and embedded revision before you extract anything. Stop on errors or missing files. A signature on an older build remains valid for that older build, so always specify the release you intended to install.

For a manual cross-check, OpenSSL can display the public key fingerprint and verify the receipt. The receipt is one line with the lowercase digest, two spaces, the filename and a final LF. Keep it byte-for-byte intact.

```sh
openssl pkey -pubin -in release/pinghub-release.pub -outform DER | openssl dgst -sha256
openssl dgst -sha256 -verify release/pinghub-release.pub -signature "$archive.sha256.sig" "$archive.sha256"
openssl dgst -sha256 "$archive"
```

Compare the last digest and the exact filename with the signed receipt. A successful OpenSSL signature check alone only authenticates the receipt. The Python verifier also checks the full revision in the archive. After extraction, confirm the three native tools report that revision with `--version`.

## Maintainer procedure

Build all targets from the same clean source revision. The packagers write unsigned archives and receipts. Keep the signing key off the build hosts and CI. Verify the platform test record, license inventory, source bundle where applicable and the exact SHA-256 from the trusted build record before signing.

The project signer uses the signing Mac’s Secure Enclave. The device-bound handle is kept in a private directory outside the repository and the artifact folder. It is usable by the local account while unlocked. Protect the account and the handle. Never give an untrusted program access to either. Use a reviewed copy of the signer and verifier on this Mac. Set `private_dir` to a private directory (0700) and `handle` to the existing key handle before using these commands.

```sh
swiftc scripts/release-key.swift -o "$private_dir/release-key"
"$private_dir/release-key" public "$handle" | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

Confirm the fingerprint before proceeding. Set `archive`, `revision` and `reviewed_sha256` to the approved values. A digest copied solely from the downloaded receipt does not give independent assurance.

```sh
python3 scripts/release_signature.py sign "$archive" --release 0.2.1 --revision "$revision" \
  --signer "$private_dir/release-key" --handle "$handle" --sha256 "$reviewed_sha256"
python3 scripts/release_signature.py verify "$archive" --release 0.2.1 --revision "$revision"
```

The CLI checks the receipt and archive before asking the hardware to sign. It verifies the detached signature before writing it and refuses to replace one. Recheck the final download on a second machine before announcing a release. These commands never upload artifacts.

## Key replacement

Keep the handle private and retain its backup for the same Mac. A copy cannot restore the key on replacement hardware. If the device or handle is lost or access is suspect, stop signing with that identity. Record the affected releases, notify users through independent channels and identify the last trusted revision. Rebuild and verify affected downloads before reissuing them.

For a new identity only, run `release-key create` with a new path in a private directory (0700) and capture its public PEM in a new file. Check the fingerprint independently. Update the verifier pin, public key, release notes and verification instructions together. Retain prior public keys and their applicable version ranges. Never switch an existing release silently to another key.

## Private candidate review

The manual Pinghub checks workflow can return encrypted unsigned packages.
Generate a temporary hybrid key with age-keygen and supply only the public
recipient in review_recipient. Never enter a private identity in Actions.
Dispatch the native and container runs at the same commit. The native run
tests both Windows Server editions and retains the Windows 2025 archive,
along with macOS and Linux. The container run bundles sources and scans
the saved image inside each archive. The tag used by the packager exists
only in the disposable runner checkout.

Download the encrypted artifacts within one day, verify their SHA-256
against the job logs, decrypt locally and check each receipt and embedded
revision. Keep unsigned results private. A changed final commit requires
a fresh build. Leave the recipient blank to run checks without exporting.
