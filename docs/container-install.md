# Run Pinghub from a verified container bundle

The image runs a Linux daemon on AMD64 or ARM64. Choose the server's
architecture. Docker with Compose v2 or newer, or rootless Podman with
a compatible Compose provider, must already work. No install script changes
your engine, firewall or system trust. The examples use a Linux shell.

## Verify the release first

Use this path only when the [release](https://github.com/phzyxyz/pinghub/releases)
includes the Docker tar **and** its signed receipt for your CPU. A native
tar.gz is a different package. For an unpublished image use a local source
build from the tagged checkout as described below.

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
Tag the loaded ID locally with `docker tag ID localhost/pinghub:0.1.2`.
For a previously verified registry pull, use its full digest reference.
Never substitute a floating tag. Keep the matching source bundle.

## Start locally

In the extracted folder with deploy/compose.release.yaml, run:

```sh
export PINGHUB_IMAGE=localhost/pinghub:0.1.2
docker compose -p pinghub -f deploy/compose.release.yaml up -d
docker compose -p pinghub -f deploy/compose.release.yaml logs --tail 30
```

Keep this log private. Open http://127.0.0.1:9080 in the host browser. For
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
The health check tests management connectivity, not a public application.
A loopback mapping does not prevent access from peers in the container
network. Keep this project separate from untrusted workloads. Do not mount
an engine socket. The hardened profile is for reverse proxy and hosting
workloads with persistent data under /app/data. It does not provision a
build runner, install packages or grant host access.

## Build from source instead

Use the reviewed packaging checkout or the verified container bundle for the
three runtime files. The original application tag alone uses the earlier base
image and HTTP client. Set `PACKAGING` to the absolute path of the reviewed
directory. From a fresh, disposable checkout of the v0.1.2 application tag, run

```sh
(
  set -eu
  revision=$(git rev-parse HEAD)
  test "$revision" = 18c4ddc2b5fdb7309f222402e68c9cb339c4cabc
  cp "$PACKAGING/deploy/Dockerfile" "$PACKAGING/deploy/entrypoint.sh" deploy/
  cp "$PACKAGING/docs/docker-release.md" docs/
  docker build --build-arg PINGHUB_BUILD_ID="$revision" --build-arg PINGHUB_VERSION=0.1.2 \
    -f deploy/Dockerfile -t localhost/pinghub:0.1.2 .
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
