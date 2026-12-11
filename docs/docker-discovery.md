# Container discovery

## Private-network implementation plan

### 1. Select one local engine and opt in to the network

Use `PINGHUB_DISCOVERY_ENGINE=docker` or `podman` and set
`PINGHUB_DISCOVERY_HOST` to the engine's local Unix socket. Existing
`PINGHUB_DOCKER_DISCOVERY_HOST` setups also work. Docker on Windows retains its
local named-pipe option and Docker CLI. Configure the engine independently of
the deployment engine. Treat the socket as privileged and give Pinghub access
only when you intend it to manage route discovery. [Docker socket access](https://docs.docker.com/engine/security/protect-access/) · [Podman API socket](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html)

Allow up to eight exact, user-defined bridge network names in
`PINGHUB_DISCOVERY_NETWORKS`. Attach Pinghub and the applications to the
selected bridge when their namespaces require it. A Linux host deployment
can use a reachable host bridge. For a Desktop VM or rootless Podman,
run Pinghub as a sibling container on the same bridge when the host cannot
reach its private IPs. Use a bridge for one trust boundary. Private routes
continue to use the approved addresses during an engine outage, so keep
those addresses assigned to the approved workloads during outages.
[Docker bridge networks](https://docs.docker.com/engine/network/drivers/bridge/) ·
[Docker Desktop networking](https://docs.docker.com/desktop/features/networking/networking-how-tos/) ·
[Podman bridge networks](https://docs.podman.io/en/latest/markdown/podman-network-create.1.html)

```yaml
labels:
  pinghub.discovery: "true"
  pinghub.discovery.service: "docs"
  pinghub.discovery.host: "docs.localhost"
  pinghub.discovery.port: "8080"
  pinghub.discovery.network: "apps-edge"
networks:
  - apps-edge
```

Keep the selected TCP port unpublished in this mode. Run the application's
HTTP server on the container interface. Existing loopback-published
services continue to use the same labels without the network label and
publish the selected port once on `127.0.0.1`.

For a containerized Pinghub, add the bridge and socket to its Compose
service. Set `PINGHUB_ENGINE_SOCKET` to the host's socket path, such as
`/var/run/docker.sock` for Docker or `${XDG_RUNTIME_DIR}/podman/podman.sock`
for rootless Podman. Keep the regular Pinghub data volume and listener
settings in the Compose file.

```yaml
services:
  pinghub:
    environment:
      PINGHUB_DISCOVERY_ENGINE: docker
      PINGHUB_DISCOVERY_HOST: unix:///run/pinghub-engine.sock
      PINGHUB_DISCOVERY_NETWORKS: apps-edge
    volumes:
      - ${PINGHUB_ENGINE_SOCKET}:/run/pinghub-engine.sock
    networks:
      - apps-edge
networks:
  apps-edge:
    external: true
```

Use `podman` for the Podman socket. Start the rootless socket with
`systemctl --user enable --now podman.socket` where systemd manages it.
[Podman socket activation](https://docs.podman.io/en/latest/markdown/podman-system-service.1.html)

### 2. Inventory, preview, and approve

- On Unix, read the Docker-compatible API directly over the local socket.
  Verify the engine type and identity. Docker supplies its engine ID.
  Podman uses a fingerprint of the engine hostname, storage location,
  and driver. The pinned bridge ID also distinguishes recreated networks.
  Inspect only opted-in, running containers and allow-listed networks. Select an RFC 1918 IPv4
  address first, then a unique-local IPv6 address. Confirm the attachment
  belongs to the selected bridge ID and the address is inside its declared
  subnet and distinct from the gateway. Prefer exact matching and refuse
  ambiguous replica endpoints or overlapping approved bridge subnets.
- Reuse **Deployments → Container discovery**. Choose the HTTP or HTTPS
  listener and, where required, its resolver. Preview labels each route
  with its engine, bridge, target, and blockers. Probe eligible private
  targets from Pinghub's own network namespace. A preview creates no
  config revision or listener.
- Bind approval to the config revision, engine, bridge ID, replica IDs,
  and exact targets. Read and probe again before staged Apply. Refuse
  overlaps with active routes and reserved hostnames, changed previews,
  unhealthy replicas, and targets that Pinghub cannot reach. Discovery
  uses HTTP upstreams. HTTPS on the public listener uses Pinghub's
  existing certificate resolver.

### 3. Reconcile with the last applied configuration

- Persist the generated router, target list, engine type and identity,
  bridge name and ID, and access policy in one revision. Legacy
  `dockerDiscovery` metadata and endpoints stay readable. Releasing
  management retains the generated route and its access policy.
- Reconcile approved groups only. Preserve route identity, TLS settings,
  and access policy while scaling or replacing reachable replicas.
  Changing the selected network, replacing a same-name bridge, or
  changing engine identity holds the last config for review.
- Distinguish a complete scan that confirms absence from a failed or
  partial scan. Withdraw an absent service after two complete scans of
  the same engine and bridge. A disabled provider, disconnect, missing
  bridge, timeout, or malformed response preserves the previous routes
  and resets the absence counter. Restart Pinghub with the last applied
  configuration even when the engine is offline. Resume reconciliation
  on reconnect.
- Keep inventory off the request path. Use one operation at a time, a
  scan deadline of eight seconds, per-response bounds, up to 96 containers,
  32 groups and 16 replicas, and a ten-second refresh with backoff up to
  one minute on errors. Write history only when the approved routes
  change. An unconfigured installation opens no engine connection.

### 4. Validate before merge

1. Apply with real Docker and Podman containers using unpublished ports.
   Verify network attachment, listener routing, replicas, replacement,
   and the existing loopback mode.
2. Check a wrong network, wildcard conflicts, stale review, published
   port rejection, unreachable targets, and a bridge recreated with the
   same name. Verify approved access policies survive updates.
3. Interrupt socket access while upstreams stay alive. Check managed and
   manual routes, restart Pinghub offline, then reconnect and observe
   replacement and confirmed absence.
4. Run the locked workspace suite and production UI build. Check route
   preview and managed state in Dark and Light and across desktop and
   narrow windows. Verify the initial compressed asset budget. Clean up
   fixture containers, networks, images, and scratch files.

## Private-network validation

- Locked workspace tests passed 385 checks. TypeScript, the production
  console build, and the Linux release build passed. The console's initial
  compressed JavaScript and CSS measured about 116.5 KiB.
- Docker Engine 29.8.2 and rootless Podman 5.4.2 each served real HTTP
  applications with unpublished ports. Pinghub blocked unreachable,
  published, unlisted, and detached targets, hostname conflicts, and
  stale approvals. Preview left the configuration revision unchanged.
- In both engines, private and manual routes stayed live after losing the
  engine socket and restarting Pinghub. Reconnection applied a replica
  change. Confirmed absence withdrew the route, the returning workload
  restored it, and releasing management kept the last applied route.
- Chromium checked the Docker-backed preview in Dark and Light at
  1440 × 900, 1024 × 600, 900 × 900, 850 × 430, and 390 × 844. The existing
  Docker loopback configuration also passed a live macOS smoke test.
  The Windows named-pipe adapter was outside this validation run.

## Earlier loopback validation

- The locked macOS workspace suite passed 373 tests. TypeScript, the console production build, and the native release build passed.
- A real Docker Engine 29.8.2 fixture on macOS exercised opt-out, route conflicts, stale approvals, multiple replicas, scale-down, replacement, confirmed absence, a returning service, and release of management. The preview made no configuration revision. Exactly six revisions were written for the six approved or observed changes.
- With the discovery socket interrupted, both the approved Docker route and the unrelated manual route continued serving. The approved route also served after a Pinghub restart while the engine endpoint was still unreachable. Reconciliation resumed on reconnect.
- Chromium checked the preview in both themes at 1440 × 900, 1024 × 600, 900 × 900, 850 × 430, and 390 × 844. The initial console assets measured about 116.2 KiB gzipped, and the discovery view added about 2.0 KiB on demand. Native Linux and Windows discovery were outside this validation run.
