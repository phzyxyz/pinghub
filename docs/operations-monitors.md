# Operations monitors

## Design and review plan

1. Keep the reliability changes and the plugin candidate together on an integration branch. Reuse signed read-only feed packages, existing approval, retention and history. Do not add extension code, credentials or network privileges to the request path.
2. Split collection into independently selected Cloudflare, container, database, storage and Uptime Kuma sources. A trusted operator runs the optional companion on a timer. Limit response size, run time, history and input scope. Show missing measurements as unknown. Preserve the last sample timestamp on failure.
3. Share one alert evaluator. Use sustained thresholds, a recovery threshold, confirmation, independent delivery state per channel and a bounded retry schedule. No destinations by default. Keep states private and previews offline. Apply the same policies to freshness failures. Expose delivery health without exposing secrets or message bodies.
4. Validate the same candidate on Mac, Ubuntu and Windows after implementation. Include collector fixtures, real local integrations where available, disabled defaults, delivery and restart simulations, signed package comparison, dashboard, recovery, native builds and regression suites. Use an isolated Linux fallback if the laptop is unavailable. Keep all production accounts and routes untouched.

## Start with one filesystem

The proxy never runs the collector. Use an isolated operator account with read access to the chosen resources. Copy `example.json` to a private directory, set its absolute paths and enable only the sources you want. For example, on Unix create two directories with `mkdir -m 700 /var/lib/pinghub-ops/{feeds,state}` under an existing private parent using a shell with brace expansion. Keep the config and secret files at mode 0600. On Windows use private ACLs on all paths and a trusted client PATH. The collector rejects reparse points on the final path but cannot verify Windows ACLs. Keep state and credentials outside feeds, web roots and source control.

```json
{
  "feeds": "/var/lib/pinghub-ops/feeds",
  "state": "/var/lib/pinghub-ops/state",
  "sources": {"storage":{"enabled":true,"path":"/"}},
  "rules": [
    {"id":"space","source":"storage","metric":"usedPercent","op":"above",
     "threshold":90,"recover":85,"samples":2,"channels":[]}
  ]
}
```

From the companion directory, use `python3 -I ops.py check /absolute/config.json` for offline configuration checks. This does not check credentials or connectivity. Run `python3 -I ops.py once /absolute/config.json` to sample and deliver enabled alerts. On Windows use the installed Python executable. Schedule once a minute with a service timer or Task Scheduler, a fixed working directory, trusted executable paths and a time limit. Skip overlapping invocations. A lock and a 30 second minimum interval protect each state directory. Exit codes are 0 for success, 1 for unavailable sources or pending deliveries and 2 for setup or state errors. Nothing is scheduled on installation.

Set `PINGHUB_PLUGIN_FEEDS` on Pinghub to this feeds directory. Arrange read access for the daemon, for example by using the same unprivileged account for a local disk check. For privileged collectors use a separate account and stage only the numeric JSON feeds into the daemon's private feed directory, preserving modification times. Never give the proxy engine socket access for monitoring. In Plugins select a signed monitor, review it, run its check and enable it. Choose up to eight installed monitors across the full directory. Each source has one target per feed directory. Stop the timer separately when disabling collection or notifications. Disabling the dashboard monitor alone only stops Pinghub reading its feed.

## Source boundaries

- Storage samples the filesystem containing the path. Inodes, Linux device busy time and host I/O pressure depend on OS support. Growth is a signed estimate from consecutive samples. It does not predict failure.
- Containers inspects one exact Docker or Podman target and requests one stats snapshot when running. Use a rootless engine when possible. Access to the Docker socket can grant host control. Missing health checks, cgroup statistics or limits appear as unavailable.
- PostgreSQL uses psql and a private service file. Use a monitoring role with access to statistics, a matching database and verified TLS for network connections. Limited grants may restrict session visibility. MySQL uses mysql with a private client defaults file. Configure verified TLS there and enable replication only with read access to the relevant performance schema tables. Rates include the clients' own queries. Redis or Valkey uses its CLI with INFO permissions and optional SLOWLOG LEN. Keep TLS on for remote connections. No query text, keys or slow log contents are exported.
- Cloudflare needs a token scoped to one zone with analytics read access. Requests and errors cover one hostname and a delayed five-minute window. Adaptive analytics can be sampled. DNS and firewall counters are optional and depend on plan and grants. Firewall counters cover the zone.
- Uptime Kuma reads an authenticated HTTPS metrics endpoint. Specify monitor IDs for selected checks. Check that the endpoint exports those labels. Absent certificate or uptime metrics remain unknown.

Delivery health is an automatic output whenever a source runs. Do not add a delivery source. Use `catalog.json` for metric IDs and units. A first reading, counter reset, long gap or container replacement can leave a rate unknown. Failures leave the last good feed timestamp intact. Use a rule on `unavailable` above 0 to detect failed collection. An external watchdog is needed to detect a stopped timer.

## Notifications

Copy only needed channels from the example and explicitly enable each. Use the channel names in the rule's channels array. Keep URLs and credentials in separate private files. HTTPS requests verify certificates and reject redirects. Email requires implicit TLS. Webhooks receive numeric readings, identifiers, timestamps and incident state. Treat webhook URLs as secrets. Test with your own private destinations first.

Up to 24 rules and eight channels share one state file. Use above or below with a strict threshold, optional recovery threshold and 1–30 consecutive samples (default two). Missing values break streaks and cannot clear incidents. Changes to a rule or source start a new history. Delivery tracks each destination independently with up to six attempts per cycle and delays of one to thirty minutes after failure. A recovery cancels an unsent firing. Restarts preserve state, although a crash after remote acceptance can repeat a message. Deduplicate webhooks by eventId. Notification health reports open incidents, failed sources, pending deliveries and cumulative delivery counts. It does not retain remote responses.

