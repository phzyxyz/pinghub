# Pinghub Docker release

Each release tar contains one Linux image and its corresponding Debian
sources. Keep the outer tar, checksum and signature together when sharing it. To run an existing
release you only need Docker and the image inside it.

## Verify and load

1. [Verify the signed receipt and outer tar](releases.md) before extracting.
   Get the public key and verifier from trusted source. The included copies
   are for reference after verification.
2. Extract the outer archive with `tar -xf <archive>`, enter the extracted
   directory and verify `SHA256SUMS` with the same checksum tool.
3. Run `docker image load --input image.tar`. The image was saved by ID.
   If Docker reports an untagged image, assign a local name with
   `docker image tag <loaded-image-id> pinghub:local`.
4. Use `inventory.json` to look up the platform, source revision, image
   ID, configuration digest and installed binary to source mappings.
   Docker's local image ID can represent a manifest index or a config.
   The configuration digest identifies the saved platform's config.

## Obtain the sources offline

The `sources/` folder beside `image.tar` contains the unmodified Debian
source packages, including their .dsc descriptors, upstream archives and
Debian changes. Match the binary's `source` and `sourceVersion` to the
name and version in `sources` in the inventory. Use the filenames listed
there. From the sources folder, run `dpkg-source -x <descriptor>.dsc`
with Debian's dpkg-dev installed. Keep all companion files together.
The release includes the Dockerfile, entrypoint and image assembly scripts.

Inside the image, Debian copyright notices are in
`/usr/share/doc/<package>/copyright`. Pinghub's license, notices, dependency
index and corresponding MPL sources are in `/usr/share/pinghub/`. The
image contains this guide. The outer archive supplies Debian sources in `sources/` and the exact curl
tarball in `upstream/`. The HTTP client is built from the pinned upstream
source for HTTP and HTTPS, with system OpenSSL and HTTP/2 support. Its
version and checksum are recorded under `upstream` in the inventory.

The image has no package manager, compiler or archive utility. To inspect
installed components, use `cat /usr/share/pinghub/runtime.tsv` and
`curl --version`. Back up a stopped volume with a separate trusted tool.
Shell scripts requiring extra programs need a purpose-built application
image. Keep a writable data volume at /app/data for UID 10001.

The launcher selects the C locale and clears inherited message catalog
and character conversion search paths. Do not mount custom locale data
or replace the launcher if you rely on this runtime profile. The build
checks for C++ and message catalog dependencies and runs a conversion
probe as the service user inside the assembled filesystem. The probe
must find UTF-8 and reject CP1255, CP1258 and the yi_US locales.
Package metadata and scanner findings are retained. These checks limit
exposure while awaiting upstream updates. They do not patch glibc.

## Build for redistribution

From a clean, trusted Git checkout on the target platform, with Docker,
Git and Python 3.12 or later, run the following commands. The local build
uses the same committed Dockerfile and entrypoint included in the archive.

```sh
revision=$(git rev-parse HEAD)
git archive "$revision" | docker build --no-cache -f deploy/Dockerfile \
  --build-arg PINGHUB_BUILD_ID="$revision" -t "pinghub:$revision" -
python3 scripts/package-image.py "pinghub:$revision" /path/to/release
```

Build without cached package layers so Debian can apply available security
updates. The runtime carries selected files from Debian 13, including
the loader, shared library dependencies, notices, CA bundle and dpkg records.
The source helper reads the matching signed indexes. Before changing the
HTTP client pin, [verify the upstream signature](https://curl.se/docs/verify.html),
then update the ADD checksum, label, fixture and package inventory together.
Check the protocol list and certificate verification after each change. Record the actual package versions for
each platform. Inspect the saved image with a current vulnerability database
before sharing it. A clean lockfile audit covers only one part of the image.

The packager inspects one local image by immutable ID, verifies the revision
of all three executables and reads the installed package metadata. A separate
disposable Debian container downloads the exact versions from authenticated
APT source indexes. Missing versions or mismatched source checksums stop
packaging. Rebuild from an updated, reviewed base if a required version has
left the mirrors. Never substitute a newer source version for an older binary.

Sign the verified outer receipt on the signing host. Distribute the complete
tar, checksum and detached signature together. For registry delivery,
make the matching bundle available from your release service at no extra
charge, link it alongside the exact platform digest and keep it available
for as long as the image is distributed. Repeat for each architecture.
Do not advertise a bare image as the complete distribution. Keep a copy of
the matching bundle when retiring a tag. See [Debian's guidance](https://www.debian.org/CD/vendors/legal).

## Single-layer registry candidate

For a public candidate, use the release tools from a reviewed packaging
checkout. Build the application from its immutable tag. The release context
keeps the tagged application build intact and supplies this checkout's
Dockerfile runtime stages, entrypoint and container guide. Only the
selected files enter the final scratch stage. Keep the combined Dockerfile and source inventory with each
architecture. This process prepares files locally and performs no push.

```sh
set -eu
version=0.1.2
revision=$(git rev-parse "v$version^{commit}")
work=$(mktemp -d)
python3 scripts/container_release.py "$revision" "$work/context.tar"
arch=amd64  # use arm64 on the ARM64 builder
image="localhost/pinghub:$version-$arch"
docker buildx build --platform "linux/$arch" --no-cache --load --provenance=false \
  --build-arg PINGHUB_BUILD_ID="$revision" --build-arg PINGHUB_VERSION="$version" \
  -f deploy/Dockerfile -t "$image" - < "$work/context.tar"
python3 scripts/package-image.py --distribution "$image" "$work/bundles"
```

Run the [installation and recovery checks](container-install.md) using
the bundled Compose definition. Record the saved image configuration digest,
not just the local engine ID. After assembling the registry index, check that
every platform descriptor resolves to its approved config digest. Verify the
exact index and per-platform pulls before advertising a registry command.
