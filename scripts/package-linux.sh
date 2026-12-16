#!/usr/bin/env bash
# Produce an unsigned native archive. Never grant a build script access to the
# Docker socket, checkout, signing keys or network.
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:?Usage: scripts/package-linux.sh NEW_OUTPUT_DIRECTORY}
revision=$(git rev-parse HEAD)
if [[ ${PINGHUB_BUILD_ID:-$revision} != "$revision" || -e $out || -L $out ]]; then
    echo 'Check the source revision and choose a new output directory.' >&2
    exit 1
fi
git diff --quiet HEAD -- || { echo 'Commit tracked changes before packaging.' >&2; exit 1; }
test -s ui/dist/index.html || { echo 'Build the locked dashboard first.' >&2; exit 1; }
platform=${DOCKER_DEFAULT_PLATFORM:-linux/amd64}
case "$platform" in
    linux/amd64|linux/arm64) ;;
    *) echo "Unsupported Linux release target: $platform" >&2; exit 1 ;;
esac
# Keep the toolchain in sync with checks.yml. Copy its copyright files too.
rust=rust:1.97.1-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3
base=amazonlinux:2023@sha256:12e746b09180b77a55e59eff415133b76363a3353088c934bba86094cf96d8fb
registry=${CARGO_HOME:-$HOME/.cargo}/registry
builder=
tools=
cleanup() {
    if [[ -n $builder ]]; then docker rm -f "$builder" >/dev/null; fi
    if [[ -n $tools ]]; then docker rm -f "$tools" >/dev/null; fi
}
trap cleanup EXIT
tools=$(docker run --platform "$platform" -d --network none "$rust" sleep infinity)
builder=$(docker run --platform "$platform" -d --network bridge "$base" sleep infinity)
docker exec "$builder" dnf -y install --setopt=install_weak_deps=False \
    gcc gcc-c++ make cmake tar gzip perl-core pkgconf-pkg-config python3.12 binutils
docker network disconnect bridge "$builder"
docker exec "$builder" mkdir -p /work /toolchain /cargo/registry /out
docker exec "$builder" chown 10001:10001 /work /cargo /cargo/registry /out
docker exec "$tools" sh -ec 'tar cf - -C "$(rustc --print sysroot)" bin lib share' |
    docker exec -i "$builder" tar xf - -C /toolchain
# Include only the public crates.io registry. Cargo credentials stay on the host.
export COPYFILE_DISABLE=1
# Avoid host metadata in macOS rehearsals with BSD tar.
tar_flags=(cf -)
if [[ $(uname -s) == Darwin ]]; then tar_flags+=(--no-xattrs); fi
(cd "$registry" && tar "${tar_flags[@]}" cache/index.crates.io-* index/index.crates.io-*) |
    docker exec -i --user 10001:10001 "$builder" tar xf - -C /cargo/registry
git archive "$revision" | docker exec -i --user 10001:10001 "$builder" tar xf - -C /work
tar "${tar_flags[@]}" ui/dist ui/node_modules/{react,react-dom,scheduler}/{LICENSE,package.json} |
    docker exec -i --user 10001:10001 "$builder" tar xf - -C /work
docker exec --user 10001:10001 -w /work -e HOME=/tmp -e CARGO_HOME=/cargo \
    -e CARGO_NET_OFFLINE=true -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}" \
    -e PINGHUB_BUILD_ID="$revision" "$builder" bash -ec '
    export PATH=/toolchain/bin:$PATH
    test "$(getconf GNU_LIBC_VERSION)" = "glibc 2.34"
    rustc -V
    cargo build --offline --locked --release -p pinghubd -p pinghub-plugin
    python3.12 scripts/package-release.py /out
'
mkdir "$out"
docker cp "$builder:/out/." "$out/"
