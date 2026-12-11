# Docker discovery plan

## Envelope and operator flow

Docker discovery is a standalone, opt-in control-plane feature for a daemon and Docker engine on the same host. Set `PINGHUB_DOCKER_DISCOVERY_HOST` to the explicit local Unix socket or Windows named pipe and restart Pinghub. The Docker CLI must be available to the daemon. Treat access to this engine as privileged. The feature uses a fixed set of inventory commands, independent of the deployment engine setting. [Docker engine socket access](https://docs.docker.com/engine/security/protect-access/)

Opt a container in with these labels and a published IPv4 loopback binding. Replicas carry the same labels and can have different published host ports.

```yaml
labels:
  pinghub.discovery: "true"
  pinghub.discovery.service: "docs"
  pinghub.discovery.host: "docs.localhost"
  pinghub.discovery.port: "8080"
ports:
  - "127.0.0.1::8080"
```

In **Deployments → Docker discovery**, select an existing HTTP or HTTPS entrypoint and, for HTTPS, a configured certificate resolver. **Preview routes** lists the service group, exact hostname, container port, upstreams, listener, certificate setting and blockers. It performs no writes. **Approve route** checks a fresh inventory against the reviewed version, tests upstream connectivity, and commits a single managed route using Pinghub's staged Apply pipeline. **Release management** keeps the route and stops discovery updates to it. [List and filter containers](https://docs.docker.com/reference/cli/docker/container/ls/) · [Publish loopback ports](https://docs.docker.com/engine/network/port-publishing/)

## Ownership and freshness

1. Parse an exact, bounded set of Docker fields. Group by approved service name, reject inconsistent replica labels and require an unambiguous TCP binding on `127.0.0.1`. A configured Docker healthcheck must report healthy. Probe a new binding by TCP before committing it.
2. Bind a review to the engine ID, replicas, published ports, listener and TLS choice. Recheck configuration ownership and hostname overlap at Apply. A wildcard, catch-all, or hand-managed route on the same listener can block discovery. An engine change, stale review or manually edited managed object requires operator review.
3. Persist approvals and their last applied upstreams in the same config revision as the generated router and service. This keeps approved routes available across a Pinghub restart even while Docker is unreachable. Manual changes to managed objects suspend reconciliation for that route.
4. Reconcile approved groups only. A reachable replacement or scale event updates upstreams while keeping the same route identity and hostname. A wholly absent group requires two consecutive complete scans before withdrawing its router and service. Its approval stays available for the same labeled service to return. Failed, partial or identity-mismatched scans leave the last applied routing configuration in service. Approved targets still need to be reachable for requests to succeed.

## Bound control-plane work

Use the installed Docker CLI with a pinned local endpoint and request only selected fields. Keep one inventory operation in flight. Bound command time, output size, groups and replicas. Poll at a modest interval only when at least one route is approved, and back off after inventory errors. An installation with discovery disabled opens no Docker connection and starts no discovery worker. An unchanged snapshot performs no configuration write. The proxy serves the normal compiled config regardless of discovery state.

An inventory has an eight-second deadline and a 256 KiB cap per command. It accepts up to 96 opted-in running containers across 32 service groups, with up to 16 replicas in one route. The worker waits ten seconds between successful scans and backs off to at most 60 seconds on failure. The dashboard preview is valid for one minute.

The initial scope serves applications published to the same host's IPv4 loopback. Swarm, a remote Docker daemon and automatic routes to private bridge addresses require a separate design.

## Validation

- Verify disabled and preview-only operation, authorized Apply, duplicate hosts and route overlap, stale previews, refusal of wildcard or ambiguous bindings, and protected manual routes.
- Exercise real Docker containers through creation, scaling, replacement, verified absence and recovery. Disconnect the approved Docker endpoint with its container still serving, confirm both managed and manual routes continue to work, and restart Pinghub while disconnected.
- Check the console's preview and reconnect state in both themes and constrained windows. Verify no polling when disabled, no history churn in steady state, initial asset budget and locked workspace tests.

## Validation results

- The locked macOS workspace suite passed 373 tests. TypeScript, the console production build, and the native release build passed.
- A real Docker Engine 29.8.2 fixture on macOS exercised opt-out, route conflicts, stale approvals, multiple replicas, scale-down, replacement, confirmed absence, a returning service, and release of management. The preview made no configuration revision. Exactly six revisions were written for the six approved or observed changes.
- With the discovery socket interrupted, both the approved Docker route and the unrelated manual route continued serving. The approved route also served after a Pinghub restart while the engine endpoint was still unreachable. Reconciliation resumed on reconnect.
- Chromium checked the preview in both themes at 1440 × 900, 1024 × 600, 900 × 900, 850 × 430, and 390 × 844. The initial console assets measured about 116.2 KiB gzipped, and the discovery view added about 2.0 KiB on demand. Native Linux and Windows discovery were outside this validation run.
