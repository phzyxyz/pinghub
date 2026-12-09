# Pinghub operator guide

## Migration

Use Migration in the console or run the following commands from the administration host. The terminal and dashboard show the same journal.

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
- **Caddy** accepts effective JSON, or a registered Caddyfile with an absolute path to the Caddy executable. The importer supports host and prefix matchers, simple fixed upstreams, and default TLS policies. Translate custom TLS policies, including client authentication, before cutover.
- **Traefik** accepts YAML file-provider configurations with explicit entrypoints or a single supplied bind address. Dynamic discovery requires resolution before takeover.
- **Apache HTTP Server** accepts simple proxy virtual hosts and matching `ProxyPassReverse` origins. Resolve conditional modules, includes, and path rewriting before automatic takeover.
- **Tomcat** accepts a `server.xml` with a single unencrypted HTTP connector. The plan adds a Pinghub route and keeps the Java application running.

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

## Deployments

Use **Deploy a container** for a new application or database. Use **Connect an existing service** to register an HTTP origin or a private database endpoint. The setup remains export-only until the operator sets `PINGHUB_DEPLOYMENT_ENGINE` to the available Docker or Podman Compose provider. Native and containerized Pinghub can use this setting. For containerized Pinghub, explicitly configure access to the host's engine. An operator-approved external `PINGHUB_DEPLOYMENT_NETWORK` allows Pinghub and its application containers to share a network without publishing application ports to the host.

For a managed container installation, make the selected engine client and its Compose provider available inside Pinghub's container. Configure its connection to the host engine, such as `DOCKER_HOST=unix:///var/run/docker.sock` with the Docker socket mounted. Give that access only to a trusted Pinghub instance because the engine can manage the host's containers. Join Pinghub to the named external network before enabling `PINGHUB_DEPLOYMENT_NETWORK`. Review the generated bundle and keep database ports private.

Install the selected engine's init helper for bundles that use `init: true`. Minimal Podman installations may require a separate `catatonit` package.

Review Compose before running an exported plan. Provide the listed values through a private environment file. For an application, the generated Dockerfile uses `npm ci` with `package-lock.json` or pip with a hash-locked `requirements.txt`. Set the build base image and, for static sites, a small HTTP server image as digest-pinned build arguments. React and Vue build to `dist/`, Nuxt builds to `.output/`, and FastAPI expects `app:app`. Express and its React and Angular variants use the package's production `start` script. Publish the image to the host's configured registry and enter its digest in the deployment. The React and Angular variants can connect to an existing MongoDB using the host-provided `PINGHUB_DEPLOYMENT_MONGODB_URI`.

Managed catalog deployments resolve tags to immutable digests before starting. Applications using engine-assigned loopback ports or the shared engine network start on a separate revision endpoint. Pinghub switches the route after readiness and then stops the previous revision. A fixed loopback port keeps the existing endpoint and requires an in-place update. PostgreSQL, pgvector, MySQL Community, and Qdrant use private ports and named volumes. Generated passwords for managed deployments live in their local `credentials.env` file under `data/deployments`. Access that file through the host's administrator account. Do not delete the named volume when rolling back. Test a backup and restore before migrating a major database version.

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

Apply validates and stages configuration before publishing it. Lowering a ceiling leaves current connections and requests in place. Requests can receive `429` for a rate limit or `503` for a concurrency limit. TCP listeners pause acceptance at total capacity and close a newly accepted connection when its per-IP ceiling is exceeded. HTTP/3 can refuse a connection at capacity. The connection and request accounting tables keep bounded client state even when a policy is off. A `client_table_full` event identifies when that capacity is reached.

Attach `rateLimit`, `inFlightReq`, `ipAllowList`, `ipDenyList`, or `maxBody` middleware to the routes that need it. Detach a middleware to turn off that route policy. Set `entryPoints.<name>.http.disableBodyLimit: true` to remove the listener upload limit. An attached route upload limit still applies. Set `trafficProtection.loginLockout.enabled: false` to disable the failed-sign-in throttle. Password verification and HTTP protocol validation remain enforced.

**Insights → Traffic protection** shows process totals since restart and the busiest listener and route scopes. Connection capacity events can also indicate a pause in acceptance while slots are occupied. Prometheus exposes the totals as `pinghub_protection_events_total{reason="…"}`. The controls protect resources at the proxy and upstream. Ask the network provider to filter floods that saturate the server's link.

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

Set `PINGHUB_CICD_ENABLED=true` to enable Pipelines on this host. In **New pipeline**, choose a name, a folder on the Pinghub host or a Git repository, and optionally an existing service to start after approval. The folder picker lists directories with the daemon account's read permissions. You can enter a path directly, including one beyond the listing limit.

The **Workflow** view shows the source, triggers, and dependencies from the saved pipeline. Select a job to see its steps or edit a command. Replace the starter's test and build commands before running it on your code. **YAML** lets you edit the full definition. Keep an existing webhook secret masked as `***` when you save to retain its value.

Open **Latest run** to inspect job states, approvals, logs, and artifacts. Older runs are available from the run history selector.
