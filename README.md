# Pinghub

**One domain for your website and API. One place to see which route answered.**

Pinghub is a self-hosted reverse proxy built in Rust on [Cloudflare’s Pingora](https://github.com/cloudflare/pingora).
It handles automatic HTTPS, routes traffic and gives you a dashboard for deploying services and following live requests.
Keep your current pipeline, or use the built-in runner when you need it.

[Documentation](https://pinghub.phzyx.xyz/docs/) · [Tutorials](https://pinghub.phzyx.xyz/tutorials/) · [Migration guides](https://pinghub.phzyx.xyz/migrate/) · [Release notes](CHANGELOG.md)

## Install Pinghub

[Choose your platform](https://pinghub.phzyx.xyz/start/install/) or [download a native archive](https://github.com/phzyxyz/pinghub/releases/latest).
Use the [signature verification guide](docs/releases.md) before unpacking an archive.

### Docker and Podman

Pull the public Linux image for AMD64 or ARM64 without signing in.

```sh
docker pull ghcr.io/phzyxyz/pinghub:0.2.1
```

Use the [signed, digest-pinned Compose guide](docs/container-install.md) to start
Pinghub with persistent storage and loopback-only ports. It covers Docker,
rootless Podman, offline bundles and recovery.

### Try the two-service demo

With a [verified native build](docs/releases.md) on your PATH, run `pinghubd --demo` in a new, empty directory.
The native demo uses ports 3000, 8080, 8443, 9080 and 9081 and saves its state under that working directory.
For a sample backend with Docker Compose, run this from the repository root.

```sh
docker compose -f deploy/compose.demo.yaml up --build
```

1. Open [the local dashboard](http://127.0.0.1:9080). On a fresh installation, use the one-time code in the startup output to create your owner account. Keep the output private.
2. Open **Routes** and find the rule for `localhost`. The demo redirects HTTP on port 8080. Its HTTPS endpoint is `https://localhost:8443/`. A fresh native demo offers to trust its private CA. Press Enter to skip. Use `pinghubctl trust` or `pinghubctl untrust` later. See [Local HTTPS](docs/local-https.md) for the scope, fingerprint and Docker instructions.
3. In **Workloads**, inspect the service and its traffic. Press **?** on any console page for help.

Stop the demo with Ctrl+C. For Compose, run `docker compose -f deploy/compose.demo.yaml down` to remove the demo containers. The named volume keeps your account and settings.

Prefer to explore first? [Change the priority of two routes](https://pinghub.phzyx.xyz/tutorials/website-and-api/#priority) and see which one handles a request in your browser.

### Run from YAML

Start with `pinghubd --config /path/to/config.yaml`. You can serve configured routes without opening the dashboard or creating a Cloudflare account. The daemon still starts the management API and UI together. Keep `admin.address` on `127.0.0.1:9080` and protect the startup output. See [private administration](docs/first-use.md#management-access).

## Start with the job you have

| Goal | Where to start |
| --- | --- |
| Put an existing API behind HTTPS | [Connect a running application](docs/first-use.md#connect-a-running-application). Choose a public issuer for free Let’s Encrypt certificates. |
| Serve a website and API together | [Route by hostname and path](https://pinghub.phzyx.xyz/tutorials/website-and-api/) and check why a rule won. |
| Move from another proxy | [Preview a migration](docs/operations.md#migration). Check unsupported rules, listeners and rollback before moving traffic. |
| Run a container or connect to one | [Plan a deployment](docs/operations.md#deployments) or [preview Docker and Podman routes](docs/docker-discovery.md). |
| Find a slow or unhealthy service | [Inspect workload metrics](docs/operations.md#workload-metrics) and [follow service logs](https://pinghub.phzyx.xyz/tutorials/logs/). |
| Control who can call an API | Combine [route access policies](docs/operations.md#per-route-access-policies) and [traffic limits](docs/operations.md#traffic-protection). |
| Release from an existing pipeline | [Publish one site or image](docs/operations.md#publish-through-existing-ci). The [built-in runner](docs/cicd-switch.md) starts off. |
| Monitor a service or VPS | [Review a signed monitoring plugin](docs/plugins.md) before enabling collection. [Connect local feeds and alerts](docs/operations-monitors.md) with the optional companion. |

## Before going live

Use a dedicated service account. Keep the dashboard private. An administrator can start processes with the daemon’s privileges.
Review [management access and recovery](docs/first-use.md#management-access) before exposing a route.
The starter configuration uses a private CA. Public HTTPS needs a reachable domain and a public issuer.
Wildcard certificates require [DNS verification](docs/operations.md#wildcard-certificates-with-dns-01).

[Runtime reference](docs/runtime.md) · [Docker packages](docs/docker-release.md) · [Upgrade and recovery](docs/operations.md#stabilization-and-recovery)

## Build and contribute

From a source checkout with Rust, CMake, Node.js and npm, build the dashboard before compiling the daemon.

```sh
cd ui
npm ci
npm run build
cd ..
cargo build --locked --release -p pinghubd -p pinghub-plugin
```

The build produces `pinghubd`, `pinghubctl` and `pinghub-plugin` under `target/release`.
See the [contributor guide](CONTRIBUTING.md) for prerequisites and tests.
Report suspected vulnerabilities through the [security policy](SECURITY.md).

## License

Pinghub is free and open source under the [Apache License 2.0](LICENSE).
You can self-host it, run it commercially, modify it and offer paid support.
Independent plugins can have their own licenses.

[Copyright notice](NOTICE) · [Third-party notices and source](THIRD_PARTY.md) · [Name and logo guidelines](TRADEMARKS.md)
