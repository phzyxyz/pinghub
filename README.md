# Pinghub

Pinghub is a reverse proxy. The data plane is [Pingora](https://github.com/cloudflare/pingora). The objects are the ones Traefik uses: entrypoints, routers, services, and ordered middleware. The starter configurations use a private CA. Choose a public issuer explicitly for a public domain. Local names and IP addresses stay local.

The admin console is served by the same process, on `127.0.0.1:9080` by default.

```
pinghubd --demo
```

That writes `data/config.yaml` if it is missing, starts a small whoami on `127.0.0.1:3000`, and prints a one-time setup code on a fresh installation without supplied credentials. Enter the code in the console to create your owner account. Keep startup output private.

| Surface | Address |
| --- | --- |
| Console | http://127.0.0.1:9080 |
| HTTP, redirected to HTTPS | http://127.0.0.1:8080 |
| HTTPS for `Host(localhost)` | https://127.0.0.1:8443 |

Download the local CA from the Certificates page and trust it if you want the browser to accept `https://localhost:8443`. `curl -k` works without that.

## What is in this build

- HTTP/1.1 and HTTP/2 on TLS entrypoints. TLS entrypoints without a client CA also support HTTP/3 over UDP on the same port.
- Live config. Apply validates the candidate and reserves changed listeners before switching the active configuration.
- Routers: `Host`, `Path`, `PathPrefix`, `PathRegexp`, `Method`, `Header`, `HeaderRegexp`, `Query`, `ClientIP`, with `&&`, `||`, `!`, and parentheses. `&&` binds tighter than `||`.
- Load balancing: round robin, least connections, weighted, cookie sticky, random, address hash, first. Active HTTP health checks. If every upstream is down, the proxy still picks one.
- Middleware: strip prefix, add prefix, replace path, scheme redirect, headers, gzip (responses with a known length up to 1 MiB), basic auth, API keys, forward auth on a fresh connection, IP allow list, in-memory rate limit with `RateLimit-*` and `Retry-After`, in-flight limit, response cache, error pages, traffic mirror, retry, chain.
- Response cache is memory only, for GET and HEAD. A request with `Cookie` or `Authorization` is not cached. `private`, `no-store`, `no-cache`, and `Set-Cookie` are not stored. Only status 200 is stored. `X-Cache` is `HIT` or `MISS`.
- Error pages keep the origin status in the logs and send `Cache-Control: no-store`. A generated proxy error does the same.
- A mirror copies a percentage of requests to an `http://` address and discards that response. The client sees the primary. A request that already has a body is not copied.
- A service can split requests across other services by weight. A pin header forces one of them. The access log names the service that was chosen.
- Config can append a JSON access log at `data/access.jsonl`. It is off until the Config page turns it on. The file does not store `Authorization` or `Cookie`.
- A response cache can be purged from its middleware. A log line can open Why this request. `redirectRegex` rewrites a path. `maintenance` answers 503 with `Retry-After`.
- Routers can explain a request: the first match wins, and each clause says whether it matched. Every response carries `X-Request-Id`. Five connection failures open that peer for 15 seconds.
- `Upgrade: websocket` is forwarded, and an idle WebSocket uses `streamTimeout` (default `1h`) instead of the 60 second HTTP read timeout.
- A process stop or reload waits 10 seconds by default, then force-kills the tree. The project form shows that wait.
- Overview lists a certificate that is inside 14 days or whose renewal failed. Apply can preview added, removed, and changed routers, services, and middlewares.
- Automatic HTTPS. Renewal starts in the final third of the certificate's lifetime, up to 30 days before expiry. A failed renewal keeps the last good certificate. The handshake never waits on ACME.
- History of the last 20 configs, with restore.
- Access log tail and a 15 minute status overview.
- Projects: a process manager for grouped frontend, backend, database, worker, and cron services. The catalog is `data/projects.yaml`. Pinghubd resurrects services left online.

TLS uses rustls, including on Windows. The lockfile includes Pingora 0.9.1 with the zero-capacity read fix. Keep CMake on `PATH` for Pingora's zlib-ng build. Run `npm ci` and `npm run build` from `ui/` before `cargo build --locked`. The daemon serves the embedded `ui/dist` assets.

## Monitoring plugins

[Build and install signed monitoring plugins](docs/plugins.md) from **Runtime → Plugins**. Collection starts off. The optional Hostinger monitor shows provider CPU usage, throttling and limits alongside Pinghub routes and managed processes. Install the companion `pinghub-plugin` beside `pinghubd` to use packages.

## Admin

Start at **System → Add reverse proxy** for an existing app, **Deployments** for containers, or **Processes** for a prepared directory. Press **?** on a console page for help. See the [first connection and access guide](docs/first-use.md) for TLS, authenticator setup and the restricted viewer account.

Open **Runtime → Account security** for sign-in methods, sign-in alerts, sessions, users and administrative activity. The owner can [review dashboard protection](docs/first-use.md#dashboard-protection) before requiring MFA or restricting management IPs. For unattended setup supply `PINGHUB_ADMIN_USER` and `PINGHUB_ADMIN_PASSWORD_FILE` at first boot. See the [account guide](docs/first-use.md#management-access). By default five failed sign-ins from one address lock that address for five minutes. `/metrics` is open only when the admin listener is a loopback address.

Basic-auth users are stored as `name:password`. The API returns `name:***`. Applying that redacted value keeps the stored password.

The Config page offers YAML and Nginx views. Preview before Apply. Unsafe Nginx conversions are refused. External clients should follow the [revision contract and upgrade notes](CHANGELOG.md).

## Migration and deployments

The Migration page and `pinghubctl migrate` share the job journal under `data/migrations`. Select a registered proxy or import a configuration export. Review the routes, listeners, target service, required probes, and startup changes before starting. The [operator guide](docs/operations.md) covers the supported translations, approved service controls, and recovery.

Use **Deployments** to connect an existing service, publish a website, deploy an application or create private infrastructure. Existing CI can [publish one approved site or image](docs/operations.md#publish-through-existing-ci) without starting the built-in runner. By default Pinghub exports Compose for new containers. To manage containers on a trusted host, approve its Compose provider and set `PINGHUB_DEPLOYMENT_ENGINE` to `docker` or `podman`. Database ports remain private. See the [operator guide](docs/operations.md#deployments) and [deployment validation](docs/deployment-validation.md).

[Container discovery](docs/docker-discovery.md) previews opt-in routes on Docker and Podman, including services on selected private bridges without published host ports.

## Monitoring and optional CI/CD

System and Workloads refresh while visible. Requests, traffic, and connections are attributed to routes. Link a managed process to its known routes with `observe.workloadRoutes`. Enable `observe.requestInspector` to keep up to 256 summaries from the last five minutes in memory.

CI/CD execution starts off. Enable or pause it from Pipelines without restarting Pinghub. The console saves the choice. `PINGHUB_CICD_ENABLED=true` is the startup default until a choice is saved. `PINGHUB_CICD_RETENTION_DAYS` sets the age limit for completed run data. [CI/CD execution and recovery](docs/cicd-switch.md)

## Hosting

The hosting listener is `http://127.0.0.1:9081`.

- Sites serves a folder. A hostname on the site adds an HTTPS router on the proxy. `/s/{name}/` also works. A zip upload is capped at 200 MB and 4000 files.
- Files is a public share at `/f/{name}/{path}`.
- Images resizes and re-encodes to JPEG, PNG, or WebP on the URL (`?w=&h=&fmt=&q=`) and caches the result.
- Storage is buckets and objects, with public reads at `/o/{bucket}/{key}` and an S3-style API at `/s3` using a bearer token or Signature Version 4.
- Quotas are per project. Ceiling refuses new processes, disk, and bandwidth. Hard does that and stops a process that crosses memory or CPU. Zero means unlimited.
- **Deployments → Deploy application → Service group** manages native services and dedicated Docker Compose projects together. Save a plan, apply it and roll back to a healthy revision. Connect externally managed Compose projects through discovery.

The console opens on System. Its graphite Dark and warm Light themes use local assets. Routes, Workloads and Deployments share the main navigation. Find Migration under Proxy and Pipelines under Runtime.

**About & Diagnostics** shows the running build and runs read-only health checks on demand. A DNS-01 resolver uses an operator-supplied hook to issue and renew wildcard certificates. See the [operator guide](docs/operations.md) for both workflows.

## Processes

The Processes page starts, stops, and schedules programs in the same process as the proxy. A project is a group: frontend, backend, database, workers, and cron jobs that belong together. The catalog is `data/projects.yaml`, next to the proxy YAML and independent of it. On boot, Pinghubd starts a service when its desired state is online and autostart is set. Stop is remembered, so a stopped service stays stopped after a restart.

- Start, stop, restart, reload, and scale.
- Instances are a count, `max` (one per CPU), or `-1` (one less than the CPU count), capped at 32.
- Fork and cluster both start that many operating-system processes. There is no Node cluster IPC. Put those ports behind a Pinghub router. Each process receives `NODE_APP_INSTANCE` and `PINGHUB_INSTANCE`.
- Autorestart, a minimum uptime, a restart cap, a delay, and exponential backoff. With autorestart off, an exit stays stopped until you start it. On the next boot, a service that is still desired online and marked autostart runs again.
- Restart when RSS crosses a limit such as `300M`.
- `cronRestart` reloads a long-running service on a schedule. `kind: cron` runs a command and lets it exit. A later tick is skipped while that run is still going. A schedule that already matches the minute the daemon boots does not fire then.
- Watch a working directory and reload when a file changes. `node_modules`, `.git`, `target`, `dist`, logs, and `.pinghub` are skipped.
- An environment map, one named profile, and a list of variables to drop. Children do not inherit the dashboard password or deployment secret variables.
- Logs stay in a ring and in rotated files under `data/proc-logs`.
- Optional ready line on stdout, then a listen timeout.
- Reload replaces one instance at a time when more than one is running. A single instance stops, then starts.

On Windows, `npm`, `npx`, `yarn`, `pnpm`, and `.cmd` / `.bat` files run through `cmd.exe`. A database service is whatever command starts that database.

A frontend can be supervised as a process or served through Sites as static files.

## Servers

Pinghub is the process that listens on the machine. `--demo` binds `127.0.0.1` for this workstation. A first boot without `--demo` binds `0.0.0.0:80` and `0.0.0.0:443`, and leaves the console on `127.0.0.1:9080`. Add an entrypoint `[::]:443` when the host has IPv6. Port 80 needs to be allowed to bind: root, or `setcap cap_net_bind_service=+ep` on Linux.

Linux reads `/proc` for process and host counters, including Alpine. Clock ticks and the page size come from `sysconf`, so a 32-bit build does not treat `long` as 64 bits. Host memory uses `MemFree` when `MemAvailable` is absent. FreeBSD, NetBSD, OpenBSD, and macOS use `ps` and `sysctl`, and also `/bin/ps` and `/sbin/sysctl` when a service manager leaves those off `PATH`. Windows Server uses the process APIs. Pingora's supported build is Linux first; this tree runs the same source on Windows. Relative paths such as `./data/certs` follow the process working directory. Set that directory in the service manager. The container image already uses `/app`.

## Docker

For prebuilt images, see [Docker release verification and source access](docs/docker-release.md).

Production Compose starts without a demo route. Set `PINGHUB_ADMIN_SECRET` to an absolute path outside the build context containing a unique password, readable by container UID 10001. Run `docker compose -f deploy/compose.yaml up -d --build`. Keep this network dedicated to trusted services. Administration is on the host loopback at 9080. Containers on the bridge can also reach the admin port. Use a private management network or local forwarding. Verify volume permissions before upgrading a root-owned data directory.

For a disposable demo run `docker compose -f deploy/compose.demo.yaml up -d --build`. The demo maps loopback 8080 and 8443, includes a sample backend and prints a setup code on first startup. Keep logs private. Set `PINGHUB_HTTP_PORT`, `PINGHUB_HTTPS_PORT` and `PINGHUB_ADMIN_PORT` to change host ports. The minimal image supports Compose export. Managed deployments require a separately installed and configured provider. Discovery also requires explicit engine access.

## Layout

| Path | Role |
| --- | --- |
| `crates/pinghubd` | Process entry |
| `crates/pinghub-supervisor` | Projects, cron, and child processes |
| `crates/pinghub-proxy` | Pingora proxy, pools, health, SNI |
| `crates/pinghub-acme` | Local CA and HTTP-01 |
| `crates/pinghub-admin` | API and embedded console |
| `crates/pinghub-config` | YAML model, checks, history |
| `crates/pinghub-match` | Router rules |
| `crates/pinghub-middleware` | Middleware steps |
| `ui` | React console |

## Access policies

Routers can require JWTs, named API keys, and per-caller rate limits. See [Per-route access policies](docs/operations.md#per-route-access-policies). Later gateway features include on-demand TLS, Kubernetes discovery, OIDC browser sign-in, WAF, and shared rate limits.

## License

Pinghub is free and open source under the [Apache License 2.0](LICENSE).
You can self-host it, run it commercially, modify it and offer paid support.
The license covers the proxy, dashboard, CLI, plugin tools and official
plugins in this repository. Independent plugins can have their own licenses.

See the [copyright notice](NOTICE), [third-party licenses and source](THIRD_PARTY.md)
and [name and logo guidelines](TRADEMARKS.md).
