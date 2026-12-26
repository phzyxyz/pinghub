# Production reliability and observability

The changes originally reviewed against `1c153bc` are integrated with the [operations monitors](operations-monitors.md). The combined checks ran on native macOS, native Windows and an isolated Ubuntu container. The Linux checks did not use a native Ubuntu host.

## Findings and changes in one batch

1. A disconnected admin request can leave the blocking file write running while snapshot installation is dropped. Keep publication serialized through persistence and activation. Key dashboard caches to the live revision.
2. A single successful readiness response can promote an unstable replacement. Verify again before retiring the last working application. Preserve recovery evidence if the journal cannot be written. Never remove an unrelated route on a first-install failure. Keep private databases on their existing engine-specific readiness checks.
3. One socket read can miss a fragmented HTTP status, and status text can be mistaken for a code. Use a bounded shared reader. Give connect, PROXY preface, TLS and response one deadline. Preserve TLS identity verification. Bound the number of running jobs and cancel obsolete checks.
4. A successful request can mask a failed active check. Track active failure streaks separately. Distinguish no checks, awaiting first results, failed checks, delayed observations and passive transport faults. Show problems before truncating the ledger.
5. Trace destination and trust roots can change independently. Validate the pair before persistence, isolate queued spans across changes and account for delivery failures separately from queue drops. Export log loss and trace counters. Keep details out of the observer view.

## Scope

Keep existing security, explicit Apply, approvals and rollback controls. Do not roll back arbitrary YAML on a failing health endpoint. Such a rollback could restore revoked access or undo an emergency policy. No remote agent, database, collector or scheduled external notification is required. Use the existing authenticated Prometheus endpoint for operator-defined alert thresholds. No additional dashboard polling.

## Operating the candidate

### Readiness and delivery

System shows up to 100 upstreams, with alerts first. The count includes all endpoints. A passive endpoint has no active check. Checking means a check has been configured but has no result. Readiness alerts begin on the first failed probe. Traffic stops going to that endpoint when the configured failure threshold is reached. A successful probe clears the readiness block. Transport failures and their circuit breaker recover separately. An overdue sample warns the operator without ejecting a potentially healthy server.

The scheduler runs at most eight probes at once. Each endpoint gets a new turn after completion plus its interval, with a 200 ms minimum interval. An HTTP status line must finish within 1,024 bytes. Network operations share one timeout. A sample becomes overdue after the interval plus timeout and a three-second allowance, in whole seconds. Check the configured interval, response time and number of monitored peers if many samples become overdue together. Check results live in memory.

The authenticated `/metrics` endpoint uses existing service and URL labels. Keep scrape access private. Avoid embedding credentials in URLs.

| Decision | Signal |
| --- | --- |
| Check whether monitoring is configured | `pinghub_upstream_probe_enabled` and `pinghub_upstream_probe_pending` |
| Investigate an upstream | `pinghub_upstream_healthy`, `pinghub_upstream_in_flight` and `pinghub_upstream_failures` (current passive streak) |
| Check probe results | `pinghub_upstream_probe_success`, `pinghub_upstream_probe_blocked`, `pinghub_upstream_probe_consecutive_failures`, `pinghub_upstream_probe_duration_seconds`, `pinghub_upstream_probe_timestamp_seconds` and `pinghub_upstream_probe_stale` |
| Investigate log loss | Increases in `pinghub_access_log_dropped_total` or `pinghub_access_log_write_errors_total` |
| Investigate lost spans | Increases in `pinghub_trace_dropped_total` or `pinghub_trace_export_failed_spans_total` |

Probe measurements appear after the first completed check. A current passive streak can reset. All four loss counters accumulate since startup. Alert on recent increases. Queue saturation and collector changes can drop queued spans. Delivery failures count spans in batches with a transport error, timeout or non-2xx response. An HTTP success cannot prove downstream indexing or detect OTLP partial rejection. Exports already in progress can finish at the original destination. Legacy invalid collector trust disables tracing with a startup warning. Fix the CA in Observe and check Diagnostics.

### Recovery boundaries

* After losing an Apply connection, read the active revision before retrying. Once persistence begins, publication can outlive the request. This protects against a client disconnect. Process crashes and storage failure still require checking the current file and history.
* For a routed HTTP replacement, Pinghub checks the application readiness URL again over a fresh connection after switching. It also checks the managed route before retiring the prior project. The second probe goes directly to the application. Keep an external check of public DNS, HTTPS and the real application path. A brief interruption remains possible.
* If recovery cannot confirm route ownership or restart a previous revision, review the deployment journal, active configuration and engine state before retiring either container. A full filesystem may prevent the final recovery event from being written. Restore free space before retrying. Pending operations are flagged on daemon restart.
* Captured engine output is capped at 256 KiB per command. Detached Compose activation discards command output. Private databases and workers keep their dedicated checks. These checks do not reverse schema changes or replace backups.

## Validation after implementation pause

Use one candidate revision on native macOS, Ubuntu and Windows. Run the locked workspace suite, package and dashboard checks, deployment lifecycle, first use, security, migration and reliability cases. Include fragmented replies, malformed responses, a single probe deadline, failover and recovery, cancellation, exporter failures, stale data, observer redaction, failed releases and restore. Enable real engine cases where available and list skipped cases. Check browser layout in both themes and hidden polling. Compare idle memory, CPU and matched traffic against main on the same hardware. Collect evidence on Billa and clean isolated fixtures. Rerun only affected checks after any repair.
