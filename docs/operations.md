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

### AI services and databases

Open **Deployments**, select a service, and choose **Deploy**. Pinghub uses the configured host engine and starts the job from the same form. Choose **Connect an existing service** to use an HTTP origin or a private IP and port. When a host engine is unavailable, **Review deployment** lets you download the Compose bundle. Supply the listed secrets through a private environment file and run it with an explicit Compose project name.

| Template | Use | Default limits |
| --- | --- | --- |
| Local AI API | Private OpenAI-compatible chat API. llama.cpp downloads and serves the bundled Qwen2.5 0.5B Instruct starter on CPU. | 2 vCPUs, 2 GiB RAM, 2,048-token context, one slot. Allow disk space for the image and 491 MB model. |
| PostgreSQL + pgvector | Relational data and vector search in one database. Run `CREATE EXTENSION IF NOT EXISTS vector;` in each database that needs it. | 1 vCPU, 512 MiB RAM |
| Qdrant | Dedicated vector and metadata filtering service | 1 vCPU, 1 GiB RAM |
| Valkey | Redis-compatible cache and job queues with append-only persistence | 1 vCPU, 256 MiB RAM |

The Local AI API uses a small model for trying clients and building prototypes. The first startup depends on download bandwidth. The bundled model has an Apache-2.0 license. It can run without a GPU or a cloud API account. [llama.cpp Docker images](https://github.com/ggml-org/llama.cpp/blob/master/docs/docker.md) · [Qwen model card](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF) · [Valkey container images](https://github.com/valkey-io/valkey-container)

Private services retain data in named volumes and publish no host ports. Open a healthy deployment to see its Compose network and service address. Connect your application container to that network and use the displayed service address. For inference, use `http://<service-address>/v1` and send the generated `LLAMA_API_KEY` as a bearer token. The Local AI API and Valkey pin tested image digests in their Compose exports. Generated credentials are stored in `data/deployments/<name>/credentials.env` on the daemon host. Keep them out of frontend code and logs. Take a backup and test a restore before upgrading a database to a different major version.

### Deploy an application

Next.js and FastAPI cover typical self-hosted full-stack apps and Python APIs. Streamlit is useful for data apps, demos, and internal AI tools. Download the template Dockerfile from the setup form, build and publish your application's image, then enter its registry digest. Enter your route hostname to attach the application after readiness passes. [Next.js self-hosting](https://nextjs.org/docs/app/guides/self-hosting) · [Render's FastAPI guide](https://render.com/docs/deploy-fastapi) · [Streamlit Docker guide](https://docs.streamlit.io/deploy/tutorials/docker)

Exclude credentials, private configuration, and local build output with `.dockerignore`. Set `BUILD_IMAGE` and, for static sites, `STATIC_IMAGE` to digest-pinned build arguments. Node builds use `package-lock.json` with `npm ci`. Python builds use a hash-locked `requirements.txt`. Next.js expects standard `build` and `start` scripts. Streamlit expects `streamlit_app.py` and checks `/_stcore/health`. FastAPI expects `app:app`. Vite sites build to `dist/` and Nuxt builds to `.output/`. Express and its React variant use the production `start` script. React + Express can use an existing MongoDB with the host-provided `PINGHUB_DEPLOYMENT_MONGODB_URI`. Saved deployments whose template was retired are still available under **Existing deployments**.

### Enable a host engine

Set `PINGHUB_DEPLOYMENT_ENGINE` to `docker` or `podman` and install its Compose provider and init helper. In a containerized installation, explicitly provide the engine client and access to the host's engine. Give that access only to a trusted Pinghub instance because the engine can manage the host's containers. For an app network with no published application ports, join Pinghub to an approved external network and set `PINGHUB_DEPLOYMENT_NETWORK` to its name. Private services keep their own network.

For a minimal Ubuntu installation with rootless Podman, include `catatonit`, `passt` for Pasta networking, `aardvark-dns` for service-name resolution, and `nftables` when Netavark uses the nftables firewall backend. [Podman networking](https://docs.podman.io/en/stable/markdown/podman-network.1.html)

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
