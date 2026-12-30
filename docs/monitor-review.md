# Monitor acceptance and incident checklist

Use the [queue walkthrough](monitor-author.md) to build a local pilot. Community publication remains closed. The operator always chooses the publisher, permissions and enabled state.

## Reproduce host compatibility

Use the released companion beside the matching daemon. Start from a clean export of the reviewed sources, with LF line endings. Replace TOOL with its absolute path.

    python3 scripts/monitor-directory.py TOOL --compatibility compatibility.json
    python3 scripts/check-monitor-fixtures.py TOOL

The first command compares the signed bytes and source files, checks the pinned publisher and identifies packages without evidence on either of the last two host releases. The second exercises fixture results, a fresh author project, signing and rejection paths. Only record a host version after testing the exact digest. A different publisher requires an independent key review. Retesting never grants permissions or promotes a monitor.

The eleven built-ins passed package and fixture checks with the 0.2.2 companion on macOS ARM64, Linux AMD64 and Windows AMD64. All remain experimental. Compatibility measures local package execution. External accounts and delivery need separate evidence.

## Review packet

Record one row per immutable digest. Do not include credentials, personal addresses, public IPs, database contents or raw provider responses.

| Field | Required evidence |
|---|---|
| Identity | Package ID, version, digest, independently obtained publisher fingerprint, immutable HTTPS source commit, license and security contact |
| Reproduction | Exact host revision, OS, CPU architecture, companion version, source comparison and fixture results |
| Privileges | Each permission and its purpose, expected files, broker operations, limits and proof that denial stops the operation |
| Failure handling | Missing, zero, stale and malformed values, interrupted updates, unavailable providers, bounded retries and recovery |
| Operations | Installation, activation, cancellation, disable, rollback, key revocation and complete removal |
| Review | Named independent reviewer, date, evidence links, remaining limitations and next retest |

An author can validate a local pair using `--submission RECORD ARTIFACT`. Review untrusted inputs in a disposable, offline account. Never run a submitted build script in a release job. Do not put a submitted record in the built-in directory.

## Collect field evidence

Start with a test source, compare an independent reading over the same time window, interrupt only the test source, then check recovery. Distinguish an unavailable value from zero.

| Source | Independent check |
|---|---|
| System | Compare a second sample with the same OS or cgroup scope. Include a restart and an idle interval. |
| Backup | Compare time, outcome, duration and bytes with the backup writer. Confirm stale data alerts after a missed run. Restore separately. |
| Storage | Compare the selected mount with OS disk usage. Check a temporary filesystem and a mount without block counters. |
| Containers | Compare running and stopped counts with the selected engine. Test a disconnect and reconnect. Keep the engine socket away from the proxy unless explicitly authorized. |
| PostgreSQL, MySQL and Redis | Use a monitoring account. Compare connection and operation counters with the engine during a known read, insert or update and after a reset. |
| Hostinger | Use a temporary read-only token for the selected VPS. Compare identity, CPU limits and throttling with hPanel at matching timestamps. Never infer a credit balance or refill time. |
| Cloudflare | Compare the selected zone and the exact time window with authorized analytics. Test denied permissions separately. DNS editing is unnecessary. |
| Uptime Kuma | Confirm the intended instance, one known healthy check and one test outage. Confirm that authentication failure marks data unavailable. |
| Delivery | With an approved test destination, confirm receipt of a firing event, suppression of duplicates and one recovery. Capture timestamps and a redacted receipt. A successful HTTP response alone cannot prove receipt. |

For a suspected publisher compromise, stop signing and disable the affected package. Distribute a reviewed deny policy for both active and rollback versions. Restore the publisher only from separately trusted media and prove its fingerprint using disposable source. A different key must be approved as a new identity. Never migrate bindings automatically. The [native signing process](releases.md) has a separate trust chain.
