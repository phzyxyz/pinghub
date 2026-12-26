# Monitoring plugins

Pinghub accepts a signed `.phplug` file from a publisher the operator already trusts. Each package adds a read-only monitor under **Runtime → Plugins**. Installation leaves it off. Enablement requires a separate approval and a successful first collection. No plugin can change proxy routes, serve scripts in the dashboard or perform VPS management actions.

## Production feeds

See [Operations monitors](operations-monitors.md) for Cloudflare, container health, database metrics, disk pressure, Uptime Kuma and optional external notifications.

## First reading

Open **Runtime → Plugins → Add monitor → System readings**. Check the requested access, choose **Check readings once**, then cancel or enable monitoring. Only the latter schedules recurring collection. The review is one use, expires within two minutes or one sampling interval, and is discarded on restart. Approving installation alone leaves collection disabled. No account, key generation or catalog network call is needed for the bundled examples. Collection requires the admin service but no open browser. In installations without the companion the proxy remains available.

    pinghubctl plugins doctor
    pinghubctl plugins browse
    pinghubctl plugins review builtin:org.pinghub.system
    pinghubctl plugins try builtin:org.pinghub.system
    pinghubctl plugins add builtin:org.pinghub.system
    pinghubctl plugins disable org.pinghub.system
    pinghubctl plugins remove org.pinghub.system

Authenticate as described below. Use add, try or update with a local file as well. Enable, disable, disconnect, rollback and remove take an ID. Use the existing JSON workflow in automation. For a staged change post action try with the same approval as install, plus the candidate package or builtin ID. Supply the chosen machine for a VPS. Commit with activate or update, or discard with cancel. Repeat the ID, generation, digest and grants plus ticket. Do not log the ticket. A ticket authorizes no unauthenticated operation.

A pending review expires after the shorter of the sample interval and two minutes. When a rollback revision already exists, Pinghub keeps the candidate package and its history in a private temporary file in the monitor directory. The file is unlinked on Unix or marked for deletion on close on Windows. If staging fails, the installed pair stays unchanged. Cancel, expiration and restart discard the review.

[Create a monitor](monitor-author.md) · [Backup and queue exporters](../plugins/README.md)

## Operator policy

Built-in authority applies only to exact embedded signed bytes. A local key file without a scopes policy trusts its publishers for all permitted v1 sources and IDs. Existing private IDs retain their signer. For narrower permissions set PINGHUB_PLUGIN_POLICY to an absolute JSON file. An empty scopes array disables local publishers. Revocation by lowercase package SHA-256 or base64 Ed25519 public key overrides all trust, including built-ins. Replace files atomically. Trust is checked on the next operation or scheduled collection. Offline installs need the operator to import deny entries manually. An authorization failure pauses polling. Restore trust and enable explicitly to recover.

    {
      "disableBuiltins": false,
      "revokedDigests": [],
      "revokedPublishers": [],
      "scopes": [{
        "publisher": "REPLACE_WITH_PUBLIC_KEY",
        "ids": ["example.queue"],
        "sources": ["feed"],
        "grants": ["feed.read", "dashboard.panel"]
      }]
    }

Use dedicated directories with trusted ancestors and regular files. On Unix protect files and containing directories from group and other writes. Keys and policy belong to root or the service user. A feed may instead belong to its directory owner. Restrict token files to 0600 or 0640. On Windows grant the service account read and only trusted administrators write. Avoid junctions, reparse points and symlink-backed secrets. Bind-mount a real directory read-only into containers, for example --mount type=bind,src=/etc/pinghub/monitors,dst=/monitors,readonly with -e PINGHUB_HOSTINGER_TOKEN_FILE=/monitors/hostinger. Set ACLs and service UID before restart. Copy projected secrets into protected regular files on rotation. Never mount a publishing key. Run doctor after changing the environment.

A damaged record stays in place and counts toward the eight slots. Stop the service, preserve the directory, restore the affected JSON from a known good private backup and restart. Do not hand off listeners with damaged or enabled monitors. For upgrades keep a private pre-upgrade snapshot. A rollback to an older daemon needs its matching companion and pre-upgrade state. Backups remain subject to their own retention.

## Hostinger VPS

For the bundled pilot, skip local signing. Set the token path as below and select Hostinger VPS under Add monitor. Check the VM ID, creation time, hostname and IP before approving. Pinghub requires both the VM ID and creation time to match before collecting readings or retrieving recovery inventory. If the VM was replaced, reconnect it after verifying the new details in hPanel. Tokens inherit account privileges. Use a separate account and minimum access where available. The integration is experimental until compared with live hPanel readings.

### Optional private signing from source

1. For a native release, unpack the archive, add its binary directory to your `PATH` and run the commands in step 2 from that directory. The reference package is included as unsigned source. For a source checkout, build the dashboard and the daemon with its companion at the repository root.

   ```sh
   (cd ui && npm ci && npm run build)
   cargo build --release --locked -p pinghubd -p pinghub-plugin
   export PATH="$PWD/target/release:$PATH"
   ```

2. Review the [source package](../plugins/hostinger/manifest.json) and [readings](../plugins/hostinger/panels.json). To sign your own copy, keep the private key on a trusted build machine. The commands below create a new publisher. Keep the key for subsequent versions. The daemon only needs the public key.

   ```sh
   umask 077
   mkdir -p "$HOME/.config/pinghub-publisher"
   key="$HOME/.config/pinghub-publisher/monitor.key"
   pinghub-plugin keygen "$key"
   pinghub-plugin public-key "$key" > "$HOME/.config/pinghub-publisher/monitor.pub"
   pinghub-plugin test plugins/hostinger
   pinghub-plugin pack plugins/hostinger "$key" hostinger-vps-0.1.0.phplug
   pinghub-plugin inspect hostinger-vps-0.1.0.phplug
   ```

3. Install `pinghub-plugin` beside `pinghubd`. Place the trusted public key in an operator-controlled file. Use one standard base64 Ed25519 public key per line. Blank lines and lines beginning with # are ignored. Verify any third-party key independently before trusting it. Local `inspect` checks integrity. Server inspection also checks the configured trust list.

4. Create an expiring [Hostinger API token](https://hpanel.hostinger.com/profile/api) from a suitable account. [Hostinger tokens inherit the creator’s permissions](https://docs.hostinger.com/api-reference/overview). Store the token alone in a private file readable by the service. On Unix use mode 0600 or a restricted service group with 0640. On Windows restrict the ACL to the service identity and administrators. Keep secrets outside published folders and project working directories. For containers, mount the files read-only. Configure absolute paths in the daemon environment.

   ```sh
   export PINGHUB_PLUGIN_KEYS=/etc/pinghub/monitor-publishers
   export PINGHUB_HOSTINGER_TOKEN_FILE=/run/secrets/hostinger-token
   ```

   The first change to the daemon environment needs a normal service restart. You can rotate file contents in place. Trust is checked at invocation and the token is read for each Hostinger request. The token stays in the admin service. Regular changes to plugin settings apply without restarting Pinghub. Keep the admin interface private. Run untrusted workloads and builds under a different system identity. Child environment filtering alone cannot protect a file readable by the same OS user.

5. Open **Runtime → Plugins → Add monitor → Inspect package**. Check the publisher key, SHA-256 digest, version, permissions and sample interval. Choose **Approve and install**. Select **List my VPS instances**, compare the ID, address and hostname to hPanel, and confirm the machine running Pinghub. The first machine is never selected automatically. Local metrics describe this Pinghub host even if you accidentally select a different VPS.

6. Start with the default five-minute polling interval. Enable **Highlight alerts on System** for visible attention flags on System and Workloads. Alerts are local indicators. Review backups, snapshot dates and recent actions using the separate on-demand inventory button. This reads the first provider result page only. It does not initiate or restore a backup.

### Read the data correctly

The [Hostinger OpenAPI schema](https://developers.hostinger.com/openapi/openapi.json) defines the v1 VM details and v2 daily metrics. The broker uses fixed HTTPS GET operations on `developers.hostinger.com` with no redirects. It reads the VM list during enrollment, the chosen VM and its daily metrics during collection, and inventory only after separate approval. One Hostinger monitor can run at a time.

- CPU usage, throttled usage and the reported limit are separate percentages. A positive throttled average and a reduced limit are different observations. A blank field means unavailable. A stale or failed reading cannot establish current health. The graph leaves gaps in missing intervals.
- [Hostinger’s current CPU policy](https://www.hostinger.com/support/6899741-what-is-the-cpu-use-limit-for-vps-at-hostinger/) describes sustained usage, adaptive limits and a variable release time. Neither the current credit balance nor an exact recovery deadline appears in the documented metrics. Pinghub does not apply a fixed 60% formula. Check hPanel before drawing conclusions about an incident.
- Plan sizes and monthly traffic allowances use provider MB. Recent transfer readings are byte counts. They are neither speeds nor remaining monthly allowances.
- The accompanying Pinghub snapshot is local. Inspect current and prior load, up to eight recently active routes, and the five highest-CPU managed process instances. Per-route request rates use a minute of traffic. p95 uses available latency samples. Process share divides per-core CPU usage by assigned vCPUs. External applications and untracked children can account for additional usage. These observations help investigate a slowdown and cannot prove causation.

### Operations and failure handling

Disable cancels scheduled collection and preserves the last sample. Disconnect forgets the VPS binding and clears readings for both revisions. Remove the token file and revoke it in hPanel to revoke account access. For a live update inspect a newer package and check readings first. Settings carry over for the same source. A failed check leaves the old monitor running. Installing a replacement disabled requires pausing collection first. The ID and publisher must match. The preceding revision stays available for explicit rollback and reapproval. A failed enable leaves collection disabled. Uninstall requires the current digest and deletes both revisions, their saved samples and the local action record.

Pinghub stores per-package state under the admin history root in `plugins/<id>.json` using a temporary file and rename. Protect this directory like the admin configuration. The cap is eight packages, two concurrent workers, 4 MiB of state per package, 32 audit entries, and up to 2,016 samples per revision. Retention is 1–7 days. The history window is trimmed on collection, settings changes, rollback and startup. Disabled files can remain on disk until then. The dashboard chart displays at most the last 480 points. Disabled monitors generate no background requests.

The provider broker limits responses to 1 MiB and uses a five-second request timeout. It spaces calls and honors numeric Retry-After responses. Scheduled failures back off exponentially up to a day. Eight consecutive failures pause collection until an operator enables the monitor again. A missing companion or trust file, an expired token, a rejected package or an offline provider leaves proxy traffic independent. Disable monitors before using plain-HTTP listener handoff.

## Create a plugin

```sh
pinghub-plugin new traffic
pinghub-plugin dev traffic
pinghub-plugin test traffic
pinghub-plugin pack traffic "$key" traffic.phplug
```

The starter and the official Hostinger plugin include the Apache 2.0 license
and Pinghub's notice in their `LICENSE` files. Independent plugins can use
a different license. If you reuse starter code, keep its attribution and
Apache terms, mark modified files and include the terms for your additions.
The package has one `LICENSE` file, so include applicable third-party notices
there before signing. The packer checks for a nonempty file and signs its
contents. The publisher is responsible for the terms.

Edit the generated manifest, defaults, panel definitions and fixture. Use a stable lower-case dotted ID, a semantic version and `apiVersion` 1. Each of the 1–12 panels has a unique label, a unit and one JSON Pointer into the approved source. Missing or nonnumeric values produce a blank. Include all required permissions and no extra ones.

| Source | Required grants besides `dashboard.panel` | Inputs | Minimum |
| --- | --- | --- | --- |
| `system` | `host.summary.read` | `/memoryUsed`, `/memoryTotal`, `/rps`, `/p95Ms` | 30 s |
| `feed` | `feed.read` | Numeric fields in an operator-supplied JSON file | 30 s |
| `hostinger` | `provider.vm.details.read`, `provider.vm.metrics.read` | Selected numeric fields under `/machine` and `/point` | 300 s |

For an external service, an operator can publish a non-secret JSON file to `$PINGHUB_PLUGIN_FEEDS/<id>.json`. Use an absolute directory, one regular file per plugin, no symlinks and at most 64 KiB. Replace the file atomically. The modification time determines freshness. This lets a contributor support a new data source without changing the daemon. Direct provider calls require an audited broker in Pinghub. Packages cannot choose arbitrary remote URLs.

### Optional Rust calculation

```sh
rustup target add wasm32-unknown-unknown
pinghub-plugin new memory --wasm
rustc --target=wasm32-unknown-unknown --crate-type=cdylib -C opt-level=s -C panic=abort memory/metric.rs -o memory/plugin.wasm
pinghub-plugin test memory
pinghub-plugin pack memory "$key" memory.phplug
```

A computed panel sets `transform` to true, declares one to four inputs and adds the `wasm.compute` grant. Export the following function. The index is the zero-based panel position. Unused arguments are zero. A missing declared input skips the call. Non-finite output or traps reject the sample.

```text
metric(index: i32, a: f64, b: f64, c: f64, d: f64) -> f64
```

The one-shot companion runs WebAssembly without imports, WASI, sockets, host functions or inherited credentials. It uses a 16 MiB guest memory ceiling, a 4,096-entry table limit, 500,000 fuel units and a four-second parent timeout. These are guest and invocation limits. The helper process itself is a native program running under the service identity. Publisher review remains necessary.

### Archive and terminal contract

The developer tool creates a canonical stored ZIP of at most 512 KiB with `manifest.json`, `config.schema.json` (v1 interval and retention defaults), `panels.json`, `LICENSE`, optional `plugin.wasm`, SHA-256 checksums and an Ed25519 signature. Source, keys and fixture files stay out. Use the CLI to package it. Recompressing the archive invalidates it.

Use `PINGHUB_ADMIN_PASSWORD` and optionally `PINGHUB_ADMIN_URL` and `PINGHUB_ADMIN_USER` with the admin CLI. Never paste a provider credential into the dashboard or a CLI action file.

```sh
pinghubctl plugins list
pinghubctl plugins inspect hostinger-vps-0.1.0.phplug
pinghubctl plugins install hostinger-vps-0.1.0.phplug approval.json
pinghubctl plugins show org.pinghub.hostinger-vps
pinghubctl plugins apply action.json
```

The approval JSON contains `id`, `generation` (zero on first install), `digest` and `grants` matching the reviewed permission list. Use the generation returned by the last change. An example action to list instances after installation follows.

```json
{"action":"machines","id":"org.pinghub.hostinger-vps","generation":1}
```

For `enable`, include the reviewed digest and grants and copy the chosen machine object into `machine`. For `configure`, include `interval` in seconds, `retention` in days and `alerts` as a boolean. For `inventory`, grant only `provider.inventory.read` for this request. Use `disable` or `disconnect` with the ID and generation. For `rollback`, approve the prior digest and grants. For `uninstall`, confirm the installed digest.

## Validation

With the release binaries built, Playwright Chromium installed in the UI workspace and the Rust WebAssembly target installed, run the following commands.

```sh
cargo test --locked --release --workspace
PINGHUB_BIN="$PWD/target/release/pinghubd" PINGHUB_TEST_PLUGIN_UI=1 PINGHUB_TEST_WASM=1 python3 scripts/lab-plugins.py
```

The lab uses disposable credentials and loopback services. Hostinger responses in the tests are synthetic. Before production use, validate the selected VM, units, nullable readings, throttling and recovery against the actual hPanel account.
