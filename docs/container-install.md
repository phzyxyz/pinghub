# Run Pinghub with Docker or rootless Podman

The image runs a Linux daemon on AMD64 or ARM64. Choose the server's
architecture. Docker with Compose v2 or newer, or rootless Podman with
a compatible Compose provider, must already work. No install script changes
your engine, firewall or system trust. The examples use a Linux shell.

Upgrading an existing instance? Read the [storage and signed download steps](runtime.md#storage-credentials-and-upgrades) before switching traffic.

## Start from the public registry

For a fresh install, run these commands from the repository root on main.
For a standalone Compose download, use the [installation page](https://pinghub.phzyx.xyz/start/install/#containers).
Use one engine throughout. Set `engine=podman` for rootless Podman. Run it
as a regular user with a Compose provider, subordinate UID/GID ranges and
working rootless networking. Use the same shell for the commands below.

```sh
engine=docker
export PINGHUB_IMAGE=ghcr.io/phzyxyz/pinghub@sha256:4734e355db188de4a60486369114271abc5554088a44303773ce15f38aea7ff2
```

The digest pins the 0.1.4 index. With [Cosign](https://docs.sigstore.dev/cosign/system_config/installation/),
verify its publisher before pulling. Stop on any error. The certificate
identifies the publishing workflow on main. For 0.1.2 use the
[original signing identity and digests](https://github.com/phzyxyz/pinghub/blob/da539fbb7e6402f8726ed7c5ea9e091e8982a0bf/docs/container-install.md).

```sh
cosign verify \
  --certificate-identity 'https://github.com/phzyxyz/pinghub/.github/workflows/containers.yml@refs/heads/main' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  "$PINGHUB_IMAGE" &&
"$engine" pull "$PINGHUB_IMAGE" &&
"$engine" compose -p pinghub -f deploy/compose.release.yaml up -d &&
"$engine" compose -p pinghub -f deploy/compose.release.yaml logs --tail 30
```

Continue with [first sign-in](#first-sign-in). The index selects one of
these signed manifests. To verify either child directly, substitute
`ghcr.io/phzyxyz/pinghub@sha256:…` with the full digest in the Cosign command.

| Linux CPU | Manifest digest | Matching image and sources |
|---|---|---|
| AMD64 | `sha256:355f81befdfd10c34f8cd6857c0ed810bb36e3bc1be882c4100ad47b962fd229` | [AMD64 bundle](https://github.com/phzyxyz/pinghub/releases/download/v0.1.4/pinghub-0.1.4-416543745c3b-linux-amd64-docker.tar) |
| ARM64 | `sha256:66bf5d18b96c599022b25b3c6a1a5f7d56dd2f7f4ab6cc68558f8d7b5f6ee23e` | [ARM64 bundle](https://github.com/phzyxyz/pinghub/releases/download/v0.1.4/pinghub-0.1.4-416543745c3b-linux-arm64-docker.tar) |

## Alternative for offline systems

Get the platform bundle and both companion files from the
[0.1.4 release](https://github.com/phzyxyz/pinghub/releases/tag/v0.1.4).
Download the outer tar, .sha256 and .sha256.sig together. Follow the
[signature verification steps](releases.md) with the trusted verifier,
release public key and full commit. Only after verification, extract the tar
into an empty directory, enter its top-level folder and run:

```sh
sha256sum -c SHA256SUMS
docker image load -i image.tar
```

Stop on any failed check. For Podman substitute `podman load -i image.tar`.
Compare the loaded platform, config digest and revision with inventory.json.
Tag the loaded ID locally with `docker tag ID localhost/pinghub:0.1.4`.
For a previously verified registry pull, use its full digest reference.
Never substitute a floating tag. Keep the matching source bundle.

### Start the offline image

In the extracted folder with deploy/compose.release.yaml, run:

```sh
export PINGHUB_IMAGE=localhost/pinghub:0.1.4
docker compose -p pinghub -f deploy/compose.release.yaml up -d
docker compose -p pinghub -f deploy/compose.release.yaml logs --tail 30
```

## First sign-in

Keep the startup log private. Open http://127.0.0.1:9080 in the host browser. For
a remote host forward that port over SSH. Use the current startup code to
create the owner and enroll an authenticator. No default password exists.
Check that the console retains your account after recreation. On Podman,
use `podman compose` consistently, including for logs and shutdown. Never use
both engines against the same data. Rootless volume mapping must allow the
container user 10001 to write /app/data. Use a fresh named volume. Check
that the rootless account has subordinate UID and GID ranges. Minimal Ubuntu
images may also need nftables and aardvark-dns for Podman's network and DNS.

This starts an empty server. Add a route for a reachable backend in the
dashboard. Inside a container, localhost is the container itself. Ports
8080, 8443 (TCP and UDP) and 9080 are host-loopback only. PINGHUB_HTTP_PORT,
PINGHUB_HTTPS_PORT and PINGHUB_ADMIN_PORT override those host ports. Use
the explicit HTTPS port in a browser when the redirect targets port 443.
The container probes `/api/session?ready=1` on the console loopback address.
It returns 204 when the configured HTTP, HTTPS and TCP listeners are accepting
and the required HTTP/3 sockets are bound. It returns 503 while a listener is
missing or if none are configured. A busy port leaves the console available
for repairs. If you restrict dashboard networks, allow the container's
loopback address for the probe. A denied probe reports unhealthy.

Before moving traffic, also request a known HTTPS route with the intended
hostname, verify the certificate and check the expected application response.
An active listener alone cannot confirm backend health or public DNS.

A loopback mapping does not prevent access from peers in the container
network. Keep this project separate from untrusted workloads. Do not mount
an engine socket. The hardened profile is for reverse proxy and hosting
workloads with persistent data under /app/data. It does not provision a
build runner, install packages or grant host access.

## Build from source instead

Use a clean checkout of the [v0.1.4 source](https://github.com/phzyxyz/pinghub/tree/v0.1.4).
Run these commands at the repository root.

```sh
(
  set -eu
  revision=$(git rev-parse HEAD)
  test "$revision" = 416543745c3b04540d9de6c6545c4e8f10240a68
  docker build --build-arg PINGHUB_BUILD_ID="$revision" --build-arg PINGHUB_VERSION=0.1.4 \
    -f deploy/Dockerfile -t localhost/pinghub:0.1.4 .
)
```

Use the release Compose file from this guide. In the same updated checkout, for a self-contained
sample with a backend, use `docker compose -f deploy/compose.demo.yaml up --build`
instead. The sample uses a separate volume. See [local HTTPS](local-https.md)
for certificate verification. Do not copy any CA private key to a client.
Public certificates require appropriate domain configuration and inbound
reachability. Publish only the application listeners after review.

## Upgrade and recover

Use a stable project name and keep the same volume for ordinary recreation.
Before changing versions, stop the service and capture the entire data
volume into protected offline storage. Allow the 60-second Compose stop
timeout and verify a clean exit before copying. The volume contains accounts and keys.
Record the exact prior image digest, configuration and project name. Test
the target on a clone of the volume. Never run two instances on one volume.

1. Load and verify the new image. Set PINGHUB_IMAGE and run the same Compose
   command with `up -d --force-recreate`.
2. Verify a real route, HTTPS, login and metrics protection.
3. On failure, stop the new instance. Restore the saved state into a clean
   volume with correct ownership and run the previous digest against it.
   Verify the same checks before accepting traffic.
4. `docker compose -p pinghub -f deploy/compose.release.yaml down` stops
   the project. Omit `-v` to retain your data.
