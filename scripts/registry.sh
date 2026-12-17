#!/usr/bin/env bash
# Called on a fresh runner. Verification is read-only and needs no credentials.
set -euo pipefail
umask 077
scripts=$(cd "$(dirname "$0")" && pwd)
work="${RUNNER_TEMP:?}/pinghub-registry"
image=ghcr.io/phzyxyz/pinghub
architectures=(amd64 arm64)
if [[ ${1:-} == verify ]]; then
  mkdir "$work"
  cd "$work"
  python3 "$scripts/registry_bundle.py" "$VERSION" "$REVISION" "$AMD64_SHA256" "$ARM64_SHA256"
  if ! command -v skopeo >/dev/null; then
    sudo apt-get update -qq
    sudo apt-get install -qy skopeo
  fi
  for arch in "${architectures[@]}"; do
    skopeo inspect --raw "oci-archive:$arch.tar" | jq -er .config.digest | cmp - "$arch.config"
    skopeo inspect --config "oci-archive:$arch.tar" |
      jq -e --arg arch "$arch" --arg rev "$REVISION" --arg v "$VERSION" '
        .os == "linux" and .architecture == $arch and
        .config.User == "10001:10001" and
        .config.Labels["org.opencontainers.image.revision"] == $rev and
        .config.Labels["org.opencontainers.image.version"] == $v and
        .config.Labels["org.opencontainers.image.source"] == "https://github.com/phzyxyz/pinghub"'
  done
  printf '%s\n' "$VERSION" "$REVISION" "$AMD64_SHA256" "$ARM64_SHA256" > verified
  exit 0
fi

[[ ${1:-} == publish && ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
   ${GITHUB_WORKFLOW_REF:-} == phzyxyz/pinghub/.github/workflows/containers.yml@refs/heads/main ]] ||
  { echo "Publication requires a manual run on main" >&2; exit 1; }
cd "$work"
printf '%s\n' "$VERSION" "$REVISION" "$AMD64_SHA256" "$ARM64_SHA256" | cmp - verified
# Reject historical versions even if someone later removes a tag.
python3 - "$VERSION" <<'PY'
import sys
if tuple(map(int, sys.argv[1].split("."))) <= (0, 1, 2):
    sys.exit("Existing releases are immutable")
PY
curl -qfsSL --retry 3 https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64 -o cosign
echo '318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6  cosign' | sha256sum -c -
chmod +x cosign
export DOCKER_CONFIG="$work/auth"
mkdir "$DOCKER_CONFIG"
trap 'docker logout ghcr.io >/dev/null 2>&1 || true' EXIT
printf '%s' "$TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
unset TOKEN
export REGISTRY_AUTH_FILE="$DOCKER_CONFIG/config.json"

# An inaccessible registry must never be interpreted as an empty registry.
check_unused() {
  skopeo list-tags "docker://$image" |
    jq -e --arg tag "$1" '(.Tags | type == "array") and (.Tags | index($tag) == null)' >/dev/null ||
    { echo "Cannot confirm that $1 is unused. Stop and inspect the registry." >&2; exit 1; }
}
sign_digest() {
  ./cosign sign --yes "$image@$1"
}
verify_public() {
  DOCKER_CONFIG="$work/anonymous" REGISTRY_AUTH_FILE="$work/anonymous/config.json" \
    ./cosign verify --certificate-identity "https://github.com/$GITHUB_WORKFLOW_REF" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$image@$1" >/dev/null
}
mkdir anonymous
echo '{"auths":{}}' > anonymous/config.json
for tag in "$VERSION" "$VERSION-amd64" "$VERSION-arm64"; do check_unused "$tag"; done
refs=()
for arch in "${architectures[@]}"; do
  ref="$image:$VERSION-$arch"
  skopeo copy --format oci --digestfile "$arch.digest" "oci-archive:$arch.tar" "docker://$ref"
  digest=$(cat "$arch.digest")
  skopeo inspect --raw "docker://$ref" > "$arch.manifest"
  echo "${digest#sha256:}  $arch.manifest" | sha256sum -c -
  jq -er .config.digest "$arch.manifest" | cmp - "$arch.config"
  sign_digest "$digest"
  verify_public "$digest"
  refs+=("$image@$digest")
done
check_unused "$VERSION"
docker buildx imagetools create -t "$image:$VERSION" "${refs[@]}"
skopeo inspect --raw "docker://$image:$VERSION" > index.json
index=sha256:$(sha256sum index.json | cut -d' ' -f1)
jq -e '.manifests | length == 2' index.json
for arch in "${architectures[@]}"; do
  test "$(jq -er --arg a "$arch" '.manifests[] | select(.platform.architecture == $a and .platform.os == "linux") | .digest' index.json)" = "$(cat "$arch.digest")"
done
sign_digest "$index"
verify_public "$index"
for arch in "${architectures[@]}"; do
  skopeo --override-os linux --override-arch "$arch" copy --authfile "$work/anonymous/config.json" \
    "docker://$image:$VERSION" "dir:$work/public-$arch"
  jq -er .config.digest "public-$arch/manifest.json" | cmp - "$arch.config"
  echo "$arch $(cat "$arch.digest")"
done
echo "Verified $image@$index"
