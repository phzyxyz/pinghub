# Pinghub operator guide

## Check overlapping routes before upgrading

When two routes match, the higher score wins. Automatic scores use the
host and path in the rule. An explicit priority replaces that score with
the configured value multiplied by one billion. The router name breaks
ties alphabetically. Adding an unrelated route no longer changes a score.
For example, a short `/ws` path prefix on the same host can now
win over a catch-all that previously took its requests. Check overlapping
routes in **Routers → Why this request** and set explicit priorities on
both routes if you need a particular order.

With forward authentication, Pinghub removes incoming identity headers
before forwarding, even when the auth service sends no replacement. Use
`authResponseHeaders` for trusted end-to-end values such as `Remote-User`.
Remove Host, Expect, framing and connection-specific headers from that list
before applying the configuration.

## Migration

Use **Proxy → Migration** in the console or run the following commands from the administration host. The terminal and dashboard show the same journal.

```sh
pinghubctl migrate list
pinghubctl migrate preview plan.json
pinghubctl migrate show ID
pinghubctl migrate start ID
pinghubctl migrate watch ID
pinghubctl migrate rollback ID
```

The CLI uses the admin username and password environment variables and connects to `http://127.0.0.1:9080` by default. Set `PINGHUB_ADMIN_URL` for a different loopback listener or an HTTPS administration endpoint. HTTPS and streaming migration probes use curl.

### Source registration

Known local configuration paths can be discovered for preview. Set `PINGHUB_MIGRATION_SOURCES` to the absolute path of an operator-maintained JSON file. Every entry represents one dedicated proxy. The daemon's service account needs permission to inspect the source, query listener ownership, and apply only its reviewed service actions.

```json
{
  "edge-nginx": {
    "kind": "nginx",
    "config": "/etc/nginx/nginx.conf",
    "inspectBinary": "/usr/sbin/nginx",
    "control": { "manager": "systemd", "unit": "nginx.service" }
  },
  "compose-edge": {
    "kind": "caddy",
    "config": "/srv/edge/caddy.json",
    "control": {
      "manager": "compose",
      "engine": "docker",
      "file": "/srv/edge/compose.yaml",
      "project": "edge",
      "service": "caddy"
    },
    "publishedListeners": { "listen-1": "127.0.0.1:18080" }
  }
}
```

For Windows use `{"manager":"windows","service":"ExactServiceName"}` and absolute Windows paths. The exact spelling of the service name is checked. A dedicated Compose proxy should have one container, explicit published TCP ports, and a reversible container restart policy. Revise the Compose definition after permanent retirement so another operator cannot unintentionally recreate the old proxy.

- **Nginx** accepts reverse proxy server and upstream blocks. Register an inspection executable to use the effective `nginx -T` export. The preview lists certificate paths from the export. Unsupported server blocks and unresolved includes block cutover.
- **Caddy** accepts effective JSON, or a registered Caddyfile with an absolute path to the Caddy executable. The importer supports host and prefix matchers, simple fixed upstreams, and default TLS policies. Pinghub checks the 2 MiB export before building the route tree. It accepts up to 65,536 fields and list entries combined across the routing configuration, and up to 16 nested subroutes. Split larger exports for review. Translate custom TLS policies, including client authentication, before cutover.
- **Traefik** accepts YAML file-provider configurations with explicit entrypoints or a single supplied bind address. Dynamic discovery requires resolution before takeover.
- **Apache HTTP Server** requires explicit `Listen` directives and accepts simple proxy virtual hosts and matching `ProxyPassReverse` origins. Resolve conditional modules, includes, and path rewriting before automatic takeover.
- **Tomcat** accepts a `server.xml` with a single unencrypted HTTP connector using the default, `HTTP/1.1`, or a standard NIO or NIO2 protocol handler. The plan adds a Pinghub route and keeps the Java application running.

A pasted export can be inspected or downloaded for editing. Production takeover requires a registered source. Supply read-only GET probes for every imported route and listener, including the expected status and redirect location where relevant. The preview lists stable listener names. CLI previews use this shape.

```json
{
  "kind": "nginx",
  "source": "edge-nginx",
  "probes": [
    { "listener": "web", "host": "app.example.com", "path": "/ready", "status": 200 }
  ]
}
```

Install valid certificates in Pinghub before reviewing an HTTPS migration. Add an absolute `probeCa` path to the source for a private CA. An isolated child daemon verifies the imported routes and installed certificates. The live cutover verifies listener ownership and the reviewed probes again. The reported interruption is an estimate from repeated requests to the first probe during the handover. If recovery requires intervention, review the job timeline and listener owners before retrying. Keep the previous service and its original files available until cutover is confirmed.

### Check routing before moving traffic

**Routers → Why this request** evaluates the current rules using a selected entrypoint, method, host, path and optional query string. Use a representative client IP and dummy headers for conditional matches. An empty entrypoint includes every listener. Opening a log entry displays its historical status and route separately. The simulation does not replay middleware, TLS, authorization or upstream behavior.

The Traefik file importer keeps explicit priority and uses the byte length of the original rule for omitted or zero priority. Resolve potentially overlapping ties with explicit priorities before importing. See [Traefik rule ordering](https://doc.traefik.io/traefik/reference/routing-configuration/http/routing/rules-and-priority/).

## Deployments

Have `curl` on the daemon’s PATH for HTTP readiness checks. Choose **New deployment**. The dashboard distinguishes the saved plan, last release action and runtime ownership. **Deployed** means the runtime was provisioned. Use **Check health** for an on-demand observation. The inventory includes sites, standalone process projects, service groups and approved discovery services. Open a group directly from its inventory row. A draft or failed rollout can coexist with a working release.

- **Connect existing service** attaches HTTP/HTTPS origins or previews opted-in containers. **Existing Compose project** creates a label override for selected services. Apply it through the existing project owner and approve the routes in [container discovery](docker-discovery.md). Disconnect releases the attachment without stopping the external application.
- **Deploy application** accepts a registry digest for an HTTP service or background worker. Set the internal port, readiness path and optional route for HTTP. Build images with your own runtime, dependencies and worker command.
- **Service group** saves native commands or generates a dedicated Docker Compose project. Review the plan, then apply it. Saving alone leaves the processes stopped. Recover an interrupted change before editing. Rollback restores the previous healthy revision. Docker requires engine approval and a persistent Pinghub ownership marker. A missing marker on an existing Compose file blocks changes. Keep clusters under their own controllers.
- **Native process** opens Processes. Prepare dependencies and build output separately. Registration adds stopped commands without running installers, workers or cron. Review the resolved command, edit the port or runtime environment if needed, then start explicitly. Registration refuses to replace existing services.
- **Publish website** opens Sites. A ZIP replaces the whole tree. A file upload creates a release retaining the other files. Both keep the previous tree for rollback. Budget disk for the active, previous and staging directories. The API accepts up to 64 MiB compressed, 200 MiB expanded, 4,000 files and 32 MiB per file.
- **Create database or cache** provisions a private database or cache. Choose the pgvector variant under PostgreSQL. With no engine configured, review and export Compose instead. Supply referenced values through a private environment file and run with a unique project name.

### Publish through existing CI

After the first successful app release or after creating a site, open **External pipeline** and create a token. Store it as `PINGHUB_PUBLISH_TOKEN` in a protected deployment environment. Use a distinct target and token for each environment. The built-in runner can remain disabled. A token authorizes publication of executable code to that target. Limit access to trusted release jobs. Use TLS or an authenticated tunnel to the administration listener. Rotate or revoke the token from the same panel.

```sh
endpoint=https://admin.example.org/api/releases/apps/payments
revision=$(python3 scripts/publish.py "$endpoint")
# Build, test and publish the image in your existing pipeline.
python3 scripts/publish.py "$endpoint" "$IMAGE_DIGEST" --expected "$revision"
```

Set `endpoint` to the target shown in the console. For `/api/releases/sites/docs`, pass the built directory or ZIP in place of the digest. The helper runs on the CI client. Keep the expected revision from before the build through retries. A newer release makes that value stale. A GET returns scoped status. POST with bearer authorization and quoted `If-Match` accepts only the site archive or a JSON image field pinned to the same repository. Repeating the same payload and version reuses the last submission. A rejected update leaves its history for review. After automatic recovery the active digest becomes the pipeline baseline again. Fetch a fresh revision for the next build. Manual draft edits block pipeline changes until reviewed and applied. Use the pipeline's existing environment approval and concurrency controls.

### Private infrastructure

| Template | Use | Default limits |
| --- | --- | --- |
| PostgreSQL | General-purpose relational database | 1 vCPU, 384 MiB RAM |
| MySQL Community | Relational database with a dedicated application login | 1 vCPU, 768 MiB RAM |
| PostgreSQL + pgvector | Relational data and vector search in one database. Run `CREATE EXTENSION IF NOT EXISTS vector;` in each database that needs it. | 1 vCPU, 512 MiB RAM |
| Qdrant | Dedicated vector and metadata filtering service | 1 vCPU, 1 GiB RAM |
| Valkey | Redis-compatible cache and job queues with append-only persistence | 1 vCPU, 256 MiB RAM |

Private services retain data in named volumes and publish no host ports. Open a healthy deployment to see its Compose network and service address. Connect your application container to that network and use the displayed service address. New catalog versions and both Valkey exports use pinned image digests. Older tag-based entries resolve to a digest on managed deployment. Generated credentials are stored in `data/deployments/<name>/credentials.env` on the daemon host. Keep them out of frontend code and logs. Take a backup and test a restore before upgrading a database to a different major version.

For new databases, the catalog includes PostgreSQL 19.0 and 18.7, pgvector 1.0.0 on either major, MySQL Community 9.7.4.1 LTS (default) or 26.10.0.1 Innovation, Qdrant 1.20.4 and Valkey 9.2.2. The list ships with Pinghub. Opening the dashboard makes no registry requests and never upgrades an existing database. Use a separate deployment for version changes. PostgreSQL and pgvector images for 18 and later mount the named volume at `/var/lib/postgresql` because the [image stores data in a versioned subdirectory](https://github.com/docker-library/docs/blob/master/postgres/content.md). Existing 16 and 17 deployments still mount `/var/lib/postgresql/data`.

### Deploy an application

Select an image using `registry.example.org/team/service@sha256:…`. The engine account must already have registry access. Use the host engine's credential helper for private pulls. A blank image saves a draft for later.

Use the Environment box for non-sensitive values only. They appear in the plan and exported Compose. For secret references such as `API_KEY` on `my-api`, set `PINGHUB_SECRET_MY_API_API_KEY` in the daemon environment. Use single-line values without apostrophes or backslashes. The generated credentials file is private. Native processes and build jobs do not inherit the daemon’s publisher token, admin password or deployment secret variables. For manual exports set `PH_SECRET_API_KEY` in the Compose environment file. Limit additional networks using comma-separated `PINGHUB_DEPLOYMENT_NETWORKS`. A storage path creates one named volume mounted inside the container. Host bind mounts are excluded. Workers have no published listener. Startup confirms a running worker with no restarts, without asserting application-level readiness.

Stop detaches traffic. Start and restart reuse the selected revision. Remove retains persistent volumes, and Restore runtime reuses them. Delete retained data requires a second action and the exact deployment name. Back up data first. A deployment rollback changes runtime configuration and image only. Back up pre-release state before trying a new build. Unsupported records are left in place and cannot be edited or replaced. This includes pre-release files with removed fields even when the underlying image is still supported. Unreadable records block listener handoff. Verify ownership and use a supervised restart. A host catalog with an unsupported runtime must be reviewed before startup.

### Enable a host engine

Pinghub does not install a container engine. Install Docker or Podman, its Compose provider and the init helper on the host, then set `PINGHUB_DEPLOYMENT_ENGINE` to `docker` or `podman`. In a containerized installation, explicitly provide the engine client and access to the host's engine. Give that access only to a trusted Pinghub instance because the engine can manage the host's containers. For an app network with no published application ports, join Pinghub to an approved external network and set `PINGHUB_DEPLOYMENT_NETWORK` to its name. Private services keep their own network. List the exact generated network name in `PINGHUB_DEPLOYMENT_NETWORKS` to offer it to managed apps and workers. Use the service-specific network alias shown on the deployment for connections.

Check that Podman can find its signature policy and helper binaries. For a minimal Ubuntu installation with rootless Podman, include `catatonit`, `passt` for Pasta networking, `aardvark-dns` for service-name resolution, `rootlessport` for loopback port publishing, and `nftables` when Netavark uses the nftables firewall backend. [Podman networking](https://docs.podman.io/en/stable/markdown/podman-network.1.html)

Managed catalog deployments resolve version tags to immutable image digests. Applications using engine-assigned loopback ports or the shared engine network start on a separate revision endpoint. Pinghub switches the route after readiness and then stops the previous revision. A fixed loopback port keeps the existing endpoint and updates in place.

## Traffic protection

Use **Proxy → Config → Traffic protection** for process settings or **Entrypoints → Traffic protection** for listener overrides. Every numeric connection or request ceiling below accepts a positive count or `off`. Omitting a setting keeps its default. Existing `observe.maxInFlight` and `observe.maxInFlightPerClient` values remain the defaults for HTTP request admission.

| Setting under `trafficProtection` | Default | Scope |
| --- | ---: | --- |
| `tcpConnections` | 16,384 | HTTP TCP connections across all HTTP listeners |
| `connectionsPerIp` | 64 | Connections from one IP across HTTP TCP and HTTP/3. TLS tunnels apply it as a separate pool when explicitly configured. |
| `quicConnections` | 4,096 | HTTP/3 connections per listener |
| `quicRequests` | 4,096 | Concurrent HTTP/3 requests per listener |
| `tunnelConnections` | 4,096 | All TLS byte tunnels |
| `inFlightRequests` | 4,096 | Concurrent HTTP requests across protocols |
| `inFlightRequestsPerIp` | 256 | Concurrent HTTP requests from one client IP |

```yaml
trafficProtection:
  tcpConnections: 20000
  connectionsPerIp: 128
  inFlightRequestsPerIp: off
  loginLockout:
    enabled: true
    failedAttempts: 5
    lockSeconds: 300

entryPoints:
  events:
    address: 0.0.0.0:8443
    connectionLimits:
      total: 1000
      perIp: 160
    http:
      tls: {}
      maxBodyBytes: 33554432
```

`connectionLimits.total` adds a ceiling for one listener. Its transport ceiling still applies. `connectionLimits.perIp` overrides the process per-IP policy for admissions to that listener, with a count local to the listener. Use `off` there to exempt that listener from the per-IP connection policy. Other listeners still apply their own policies to new connections. Connection accounting uses the socket peer or a client address accepted through a trusted PROXY header. HTTP request policies can use a forwarded client address from a configured trusted proxy. Review shared office networks, upstream load balancers, and streams when selecting thresholds.

If only users behind one gateway lose new connections, check **Insights → Traffic protection** for connection rejections first. For example, 64 open connections from the same NAT address can fill the default allowance even when the server is idle. An HTTP header such as `X-Forwarded-For` arrives too late to affect TCP admission. If a load balancer supports PROXY protocol, accept it only from its verified addresses on a dedicated listener. For an office NAT, size a finite listener limit from normal concurrent connections, leave headroom for reconnects, and keep the total limit in place. Verify access from both the shared network and a second address.

A refusal before the TLS handshake can appear as a TLS error or an unexpected EOF. Compare the change in `pinghub_protection_events_total{reason="connections_per_ip"}` on the protected metrics endpoint with the time of the failures. A client can open multiple sockets for one request, so counts can differ. Check the same hostname and certificate from a second source and after freeing a slot. Investigate certificate and protocol errors separately. Keep certificate verification enabled.

Apply validates and stages configuration before publishing it. Lowering a ceiling leaves current connections and requests in place. Requests can receive `429` for a rate limit or `503` for a concurrency limit. TCP listeners pause acceptance at total capacity and close a newly accepted connection when its per-IP ceiling is exceeded. HTTP/3 can refuse a connection at capacity. The connection and request accounting tables keep bounded client state even when a policy is off. A `client_table_full` event identifies when that capacity is reached.

Attach `rateLimit`, `inFlightReq`, `ipAllowList`, `ipDenyList`, or `maxBody` middleware to the routes that need it. Detach a middleware to turn off that route policy. Set `entryPoints.<name>.http.disableBodyLimit: true` to remove the listener upload limit. An attached route upload limit still applies. Set `trafficProtection.loginLockout.enabled: false` to disable the failed-sign-in throttle. Password verification and HTTP protocol validation remain enforced.

**Insights → Traffic protection** shows process totals since restart and the busiest listener and route scopes. Connection capacity events can also indicate a pause in acceptance while slots are occupied. Prometheus exposes the totals as `pinghub_protection_events_total{reason="…"}`. The controls protect resources at the proxy and upstream. Ask the network provider to filter floods that saturate the server's link.

### Source limit overrides

Use **Entrypoints → Traffic protection** to change the connection or concurrent request limit for named IPv4 and IPv6 addresses and CIDRs. Use **Middlewares → Rate limit** to change request rate and burst on the routes that attach a named middleware. The editor defaults new rules to **Observe**. Use **Check a sample address** to confirm the address Pinghub would use and which rule matches before saving. Then check **Insights → Traffic protection → Source override activity** before changing the rule to **Enforce**.

| Scope | Replaces | Still applies |
| --- | --- | --- |
| TCP connections | Inherited process or listener per-IP count at the selected listener | Listener total, transport total, and the override's finite shared total |
| Concurrent HTTP requests | Process per-IP request limit on the selected entrypoint | Process request total, HTTP/3 request total, route concurrency, and the override's finite shared total |
| HTTP rate limit | Rate and burst for the selected middleware | Finite shared rate and burst, plus any other middleware in the chain |

Set a finite per-IP limit for routine use. Use `off` only when the shared cap alone fits the workload. These overrides leave IP allow and deny rules, auth, mutual TLS, body limits, and upstream timeouts in effect. Keep a route's budgets independent by attaching a distinct rate-limit middleware to it. A shared middleware shares one budget across its routes. Counts and rate buckets are local to each Pinghub process.

| Situation | Scope and address to use |
| --- | --- |
| Health checks or diagnostics | Use a dedicated private entrypoint or a narrowly routed health endpoint. Match the socket peer of the known probe and keep a small shared limit. An exception on a busy public listener cannot reserve a slot. |
| Bulk jobs, CI and deployments | Match a runner's static IPv4 or IPv6 egress on the upload or job route. Use a finite burst and expiration for a release or backfill. Retain request-body limits and service authentication. |
| Shared office, VPN or carrier NAT | Measure the observed capacity first. A larger finite cap on the known egress address treats all callers there as one shared group. Identify tenants at the application layer when they need independent budgets. [Cloudflare's notes on NAT and rate limits](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/#with-the-same-characteristics) |
| Reverse proxy, CDN or gateway | Use the forwarded client address for HTTP policy. Trust only the proxy networks that control the forwarding chain. A peer override for an edge proxy covers all traffic arriving from that proxy, so keep a shared cap. Restrict origin access to the proxy networks. [Envoy's trust model for forwarded headers](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_conn_man/headers#the-trusted-client-address) |
| L4 load balancer | Use the PROXY client only on a listener configured for PROXY and limited to the selected balancer's network. Use the socket peer for probes delivered without client data. [PROXY protocol specification](https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt) · [AWS Network Load Balancer behavior](https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html) |
| Containers and Kubernetes | Preview the address visible at Pinghub. SNAT can collapse separate workloads onto one peer. Kubernetes source preservation depends on service topology and external traffic policy. [Kubernetes source IP behavior](https://kubernetes.io/docs/tutorials/services/source-ip/) |
| Webhooks and vendors | Prefer authenticated signatures and stable, documented egress ranges. Scope any exception to the receiver route and use a finite budget even when a provider rotates its addresses. |
| Database tunnel, WebSocket, SSE or gRPC streaming | Adjust connection or concurrent-request limits for long-lived sessions. A request burst allowance does little for sockets or streams that stay open for minutes. |

With multiple matching rules, Pinghub prefers a verified forwarded client, then a verified PROXY client, then the socket peer. For each address source, the most specific CIDR wins. Duplicate canonical ranges within an address source are rejected. IPv4-mapped IPv6 addresses match their canonical IPv4 form. Disabled and expired rules are ignored. An enabled Observe rule is evaluated separately from enforcement. Its counters show estimated changes at that policy checkpoint. A request that was rejected by a different check may still be rejected when the override is enforced.

A PROXY `UNKNOWN` or `LOCAL` preface provides no client identity. TLS byte tunnels support socket peers. HTTP forwarding requires a trusted sender and one unambiguous `X-Forwarded-For` value. Pinghub walks the trusted suffix right to left and uses the first untrusted address. When a request has no verified source for the rule, its ordinary limits apply. HTTP/3 connection limits keep their ordinary policy. HTTP/3 requests use the verified peer from the original path, with no elevated match on a changed IP. [QUIC path validation](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2)

For TCP connections with a peer-based override behind PROXY, the rule's per-IP counter groups traffic by the load balancer's socket IP. For forwarded HTTP clients, a rule can instead count the verified client. Open sessions keep their holds during Apply and restore. The shared rule budget starts accounting when work first matches the rule. Older work remains counted against the existing listener and process budgets. Rule counters reflect requests and connections at this checkpoint; a later route or upstream may still refuse them. Observe comparisons are estimates because denied work has no lifetime to measure. Under saturation, the global pools still protect the process. Coordinate with the network provider or edge mitigation service for floods that saturate the network link. Fleet-wide quotas need separate coordination. [Envoy global rate-limit architecture](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/other_features/global_rate_limiting)

An excerpt for an HTTP entrypoint and an attached rate middleware:

```yaml
entryPoints:
  websecure:
    address: 0.0.0.0:8443
    connectionLimits:
      total: 1000
      sourceOverrides:
        - name: office-egress
          source: peer
          sourceRange: [192.0.2.12, "2001:db8:12::/64"]
          mode: observe
          reason: Shared office VPN
          limits: { perIp: 120, total: 240 }
    http:
      tls: {}
      concurrencyOverrides:
        - name: job-runner
          sourceRange: [198.51.100.15/32]
          limits: { perIp: 300, total: 450 }
http:
  middlewares:
    job-rate:
      rateLimit:
        average: 20
        burst: 30
        sourceOverrides:
          - name: job-runner
            sourceRange: [198.51.100.15/32]
            mode: observe
            limits: { average: 60, burst: 90, totalAverage: 80, totalBurst: 100 }
```

Set `expiresAtUnix` in seconds or use the local-time picker. Each scope supports up to 64 rules and 256 ranges. The authenticated endpoints `POST /api/protection/preview` and `GET /api/protection/overrides` provide match explanations and paginated live counters. Counters contain no client IP labels. Config History records the operator and changed scopes, retains the corresponding YAML, and restores previous rules through the usual Apply pipeline. Use the YAML export to carry overrides to another Pinghub instance. The Nginx-shaped editor preserves overrides on matching listeners and rate middlewares when applying edits.

## Workload metrics

Add mappings to the active YAML when the process and route use different names or when a route serves gRPC or a stream.

```yaml
observe:
  requestInspector: true
  workloadRoutes:
    my-project/api:
      - api
  workloadProfiles:
    api: grpc
    media-events: stream
  workloadMetrics:
    my-project/api:
      endpoint: http://127.0.0.1:8000/metrics
      requests: app_requests_total
      workerPidLabel: pid
    deployment/vector-db:
      endpoint: http://127.0.0.1:9107/metrics
      connections: database_connections
      operations: database_operations_total
```

The process tree displays supervised instances and their children. A worker's uptime, CPU, memory, and readiness come from its process information. The route request rate uses the last minute. Assigning requests to a specific worker requires evidence such as distinct upstream endpoints or application metrics. Setting `PINGHUB_DEPLOYMENT_DB_METRICS=true` enables PostgreSQL and pgvector engine counters for managed deployments. For other engines, configure an approved Prometheus-compatible exporter. The console reads selected connection gauges and cumulative operation or request counters while the workload is visible. Worker request rates require the exporter to report the same process IDs that Pinghub observes. The optional inspector records timestamps, statuses, protocol, duration, and transfer sizes, with a 256-request buffer and five-minute display window.

## Create and inspect a pipeline

Open **Runtime → Pipelines** and turn on **CI/CD execution** to start runs without restarting Pinghub. Turning it off holds queued work, lets active workflows finish, and keeps history available. [Execution controls and retention](cicd-switch.md)

In **New pipeline**, choose a name, a folder on the Pinghub host or a Git repository, and optionally an existing service to start after approval. The folder picker lists directories with the daemon account's read permissions. You can enter a path directly, including one beyond the listing limit.

The **Workflow** view shows the source, triggers, and dependencies from the saved pipeline. Select a job to see its steps or edit a command. Replace the starter's test and build commands before running it on your code. **YAML** lets you edit the full definition. Keep an existing webhook secret masked as `***` when you save to retain its value.

Open **Latest run** to inspect job states, approvals, logs, and artifacts. Older runs are available from the run history selector.

## Wildcard certificates with DNS-01

Choose DNS-01 on an ACME resolver when an HTTPS route needs a wildcard certificate or the CA cannot reach port 80. Start against Let's Encrypt staging for a zone you control. Keep the DNS provider credentials in the service manager or the hook's own credential store. [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/)

```yaml
certificatesResolvers:
  dns:
    acme:
      ca: letsencrypt-staging
      email: ops@example.com
      storage: ./data/certs
      dnsChallenge:
        hookEnv: PINGHUB_DNS_HOOK_PRIMARY
http:
  routers:
    apps:
      rule: Host(`*.example.com`)
      entryPoints: [websecure]
      service: apps
      tls:
        certResolver: dns
```

Set `PINGHUB_DNS_HOOK_PRIMARY` in the Pinghub daemon environment to the absolute path of a trusted executable. On Windows use an `.exe`. Pinghub invokes it directly with three arguments.

| Action | Arguments | Success condition |
| --- | --- | --- |
| `present` | `present OWNER VALUE` | Add the exact TXT value at the ACME owner and wait until the provider's authoritative DNS serves it. Exit zero within 120 seconds. |
| `cleanup` | `cleanup OWNER VALUE` | Remove only that exact value. Preserve other values on the name. Treat an absent record as success and exit zero within 20 seconds. |

For `*.example.com`, the owner is `_acme-challenge.example.com`. If the zone delegates that owner with CNAME or NS, the hook performs the corresponding update and propagation check in the delegated zone. Use a provider credential scoped to the required zone. The hook's output is discarded. Pinghub keeps a cleanup journal in the certificate store and retries an interrupted cleanup while the hook is configured. Failed issuance keeps existing certificate material. The wildcard covers one label and the apex needs its own certificate or matching route.

Use `PINGHUB_ACME_ROOT_CA` to supply a PEM trust root for a custom HTTPS ACME directory, such as a private CA or a local Pebble test server. Named Let's Encrypt production and staging directories use the default trust roots.

## About & Diagnostics

Open **Operate → About & Diagnostics** to see the running Pinghub version, its locked Pingora version, and the host platform. **Run checks** reads active HTTP listener bindings and checks tunnel reachability, certificate expiry and renewal status, upstream reachability, free space on the data volume, and the configured container discovery endpoint. TCP reachability checks use up to 24 unique configured endpoints per category and report skipped targets. The certificate warning window is up to 14 days and is shorter for short-lived certificates. Application readiness and certificate trust use separate checks.

Export the diagnostic report as JSON for sharing. It contains build information, status, and aggregate counts. The checks run on request and reuse the existing discovery operation lock.

## Per-route access policies

Open **Routers**, select a saved route, and open **Access policy**. Enable JWTs,
create named API keys, or enable both. Each request presents one credential.
Preview shows the affected listener, route, upstream, scopes, callers, and
credential changes. Apply uses the validated configuration revision and stages
the change before publishing it. Revoking a key affects subsequent requests
after Apply. Revoking the final key on a route without JWTs locks the route.
Open streams can finish. Restoring a revision also restores the
credentials configured in that revision.

- **JWTs** use `Authorization: Bearer TOKEN`. Set the exact HTTPS issuer,
  dedicated API audience, and HTTPS JWKS URL. Pinghub requires an RS256
  signature, a matching key ID and token type, issuer, audience, subject, and
  expiry. The token type defaults to `at+jwt`. Configure the type your provider
  issues for this API and use an audience dedicated to access tokens. Required
  scopes must appear in the token's space-delimited `scope` claim.
- **API keys** use the `X-API-Key` header. Copy the generated key while it is
  visible. Only its SHA-256 digest, name, and granted scopes are stored. Keys
  are scoped to their route. Rotating a key replaces the named credential.
  Generate a separate name for an overlap period, then revoke the previous key.
- **Per-caller limits** are optional. JWT buckets use the verified issuer and
  subject. API-key buckets use the configured name. Buckets are local to a
  route and a Pinghub process. A successful Apply preserves the budget when
  the route and limit settings stay the same. `429` replies include
  `Retry-After`. Insights tracks authentication failures, missing scopes,
  unavailable signing keys, and caller rate limits without caller labels.

Protected routes use HTTPS, an HTTP entrypoint that redirects to HTTPS, or
loopback for local use. Pinghub consumes the presented credentials before
forwarding the request. Protected routes cannot attach shared response cache
or mirror middleware. Routes outside the policy continue through their
existing middleware. The existing IP and concurrency ceilings still apply to
protected routes.

New JWT settings are checked before Apply. The control plane refreshes signing
keys approximately every minute, with a five-second fetch deadline. During a
transient fetch failure it can use the last usable keys for up to 15 minutes
from their last successful fetch. Requests requiring JWTs receive `503` while
keys are unavailable. A valid JWKS response without any usable RS256 keys
withdraws the cached keys immediately. Only the configured URL is fetched.
Use `PINGHUB_JWKS_ROOT_CA` to point to a PEM trust root for a private issuer.

YAML configures the same policy under `http.routers.<name>.accessPolicy`.
Use the dashboard to edit the policy for a discovery-managed route. Its approval
retains a copy so the same policy comes back with a temporarily absent service.

```yaml
accessPolicy:
  jwt:
    issuer: https://identity.example.com/realms/apps
    audience: notes-api
    jwksUrl: https://identity.example.com/realms/apps/protocol/openid-connect/certs
    tokenType: at+jwt
  requiredScopes: [notes.read]
  callerLimit:
    requestsPerSecond: 20
    burst: 30
```

## Stabilization and recovery

Read [release notes](../CHANGELOG.md) before upgrading. Obtain `revision` from `GET /api/config` and send its quoted value as `If-Match` on config diff and Apply, Nginx diff and Apply, router/service/middleware/entrypoint edits and deletions, access log, traces, traffic protection, history diff and restore. Preview a restore by posting to `/api/history/{id}/diff`. Re-read and compare on HTTP 412. Never retry an old document automatically. Hostname ownership lives in `managedRoutes`. When a manual route collides, review and rename the conflicting objects or explicitly migrate the binding with a reviewed YAML change. The Nginx editor preserves fields outside its scope or refuses lossy conversions.

CI manual submission accepts `Idempotency-Key`. Reuse a key only for the same pipeline and inputs while its history is retained. A storage refusal returns 503. At most four jobs run concurrently and up to 128 active or queued runs can be tracked. Approval freezes the selected definition and context. Local workspaces remain mutable. Verify your checkout before accepting a promotion. Never grant run access to an untrusted party.

Workloads supports `?offset=0&profile=http` with total and pages of up to 200 rows. Access log drops and disk errors are cumulative since startup. Review them in Diagnostics. A configured service without an active probe has no verified health. A private database labeled TCP reachable still requires an authenticated operation to verify readiness. Archive an inactive deployment plan from its detail page. The archive retains metadata in `deployments/.archive` and never deletes data volumes.

## Building a release

Build production console assets with `npm ci` and `npm run build` from `ui`.
Build from a clean checkout and set `PINGHUB_BUILD_ID` to the full Git commit.
For macOS and Windows, build the daemon, CLI
and [optional monitor companion](plugins.md) with
`cargo build --locked --release -p pinghubd -p pinghub-plugin`.

For a dependency update, run `cargo deny --workspace --locked check licenses`
with cargo-deny and review changes to both lockfiles. The license policy
in `deny.toml` allows MPL 2.0 for the five reviewed versions. Review source
availability before changing those entries. Run `python3 scripts/lab-licenses.py`
after installing the dashboard dependencies to check notice coverage.

On Linux, use the pinned glibc 2.34 builder. From the repository root,
with Docker running and the console built from this commit, run

```sh
export PINGHUB_BUILD_ID="$(git rev-parse HEAD)"
cargo fetch --locked
bash scripts/package-linux.sh /path/to/new-output
```

The default target is Linux x86-64. Set `DOCKER_DEFAULT_PLATFORM=linux/arm64`
for an ARM64 rehearsal. The script uses the locked Rust downloads and
prebuilt console. The build and packaging run offline as an unprivileged
user after the builder installs its prerequisites. Do not replace the host
libc. Test the extracted archive on its target architecture before signing.
See [Linux compatibility](releases.md#linux-compatibility).

On macOS and Windows run `python3 scripts/package-release.py OUTPUT`.
The Linux builder runs that same packager internally.
Use Python 3.12 or newer for packaging. Keep the Cargo registry cache and
the Rust toolchain's standard library copyright file available. The release
script checks registry archives against the lockfile and includes the
[third-party notices and corresponding source](../THIRD_PARTY.md). It
also bundles a manifest, the operator guides, the CI publishing helper and
the unsigned Hostinger reference files. It checks the extracted binaries
and runs the offline monitor fixture. The packager writes an unsigned receipt.
Transfer the reviewed build to the signing machine and follow the
[signature and verification procedure](releases.md). The scripts never publish.

For a standalone notice directory, run
`python3 scripts/release_notices.py OUTPUT` with an empty destination.
The Docker build uses the same collector. For prebuilt images, follow the
[Docker release guide](docker-release.md). The image packager pairs the saved
image with the exact Debian sources in one archive. Use
`python3 scripts/lab-image-licenses.py` to exercise source matching offline.

See the [restart and security review](phase-1-maintenance.md) for supervised upgrades with active monitors and the webhook payload limit.
