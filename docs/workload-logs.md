# Workload logs plan

## Operator workflow

- Open a workload and select **Logs** beside **Overview**. Supervised services show stdout and stderr with the instance and local time. Routes and workloads with configured route associations can show proxy access events under **Proxy access**. Each query or stream is scoped to the workload selected on the server. An unmanaged service has proxy logs when it has an associated route. Its application logs stay with its hosting runtime.
- **Live** follows the existing event sources. Pause to hold the current view. Close a log view or hide its browser tab to close its subscription. Reopening a supervised service backfills from the existing ring. Show a notice if the subscriber falls behind and cannot recover every line.
- **Time range** offers recent presets and a custom start and end in the browser's local time. The API uses millisecond timestamps with an inclusive start and exclusive end. Read active and rotated files on demand and show the newest matching lines in chronological order. Indicate when the search reaches its byte or row limit. File history works across daemon restarts.
- Configure a file size in MiB and the number of rotated files per service in the existing project service editor or `projects.yaml`. Defaults retain the current 10 MiB and five rotations per output file. A value of zero for rotations retains the active file alone. Apply the policy at the next rollover of each file. Rotation counts and disk use apply independently to stdout, stderr, and any unmerged instances. Proxy access history uses the existing optional proxy log and its shared retention.

## Storage and compatibility

Keep the supervisor's text files, the proxy's JSONL files, the in-memory service rings, and SSE broadcasts. Use a timezone and milliseconds when writing a time prefix. Read the previous timestamp format as server-local time. Output without a file timestamp and output sent to a custom file remain searchable by time while the entries are in the service ring. File history uses supervisor-managed file names and the daemon's existing access files. It skips custom destinations, symlinks, and managed names that can belong to multiple services.

Bound each history request by bytes, displayed records, and concurrent readers. Snapshot individual file lengths, ignore incomplete records during append or rotation, and signal a partial result when a scan reaches a limit. Perform disk reads on blocking workers outside the proxy. Put no new logging work on the proxy request path. Keep the live list bounded and batch rendering. Load the log panel after it is opened and pause workload metric refresh while it is active.

The reader scans at most 24 MiB per request, returns up to 200 matches, and admits two concurrent scans. The live view holds up to 250 rows. Use smaller time ranges in busy workloads. A preset samples the time range when opened or applied.

## Configure service retention

Set **Log file size (MiB)** and **Rotated files to keep** under the service editor's advanced options. Store the equivalent fields alongside the service in `projects.yaml`.

```yaml
projects:
  web:
    services:
      api:
        script: server.js
        logRetention:
          fileMib: 8
          backups: 3
```

The file size accepts 1–64 MiB and the backup count accepts 0–20. A merged service with the example policy can use approximately 64 MiB across stdout and stderr, including each active file. Unmerged services have the same limit per instance.

## Acceptance

| Area | Evidence |
| --- | --- |
| Service logs | A supervised process emits stdout and stderr. Open its Workload, follow, pause, resume, switch services, and verify instance and stream attribution. |
| Time ranges | Read a known UTC interval from active and rotated files, verify boundaries and older files after daemon restart, and exercise timestamped legacy lines and malformed or untimestamped entries. |
| Retention | Check defaults for old projects, validate update limits, force rollover with custom size and count, and exercise zero backups. |
| Proxy logs | Observe live and persisted requests for the selected route, verify an unrelated route is excluded, and verify the status when disk access logging is disabled. |
| Resource bounds and layout | Hit the history limits, verify unauthenticated and cross-service access, stop polling and following while hidden, check keyboard navigation and both themes at narrow and wide desktop sizes, and verify the initial asset budget. |

## Validation results

- The locked macOS workspace suite passed 368 tests. TypeScript, the console production build, and the native release build passed. The standard console suite passed 46 checks, including Firefox and WebKit navigation.
- The live Chromium fixture exercised two real supervised services and two proxy routes. It confirmed pause, backfill, hidden-tab disconnect, source isolation, custom date boundaries, legacy log decoding, and authentication. It forced rollover at 1 MiB, verified one archived file, confirmed the 200-row limit, and read the retained entries again through the dashboard after a daemon restart. The same fixture passed with the release daemon.
- Both themes kept the log view within the viewport and supported keyboard focus at 1440 × 900, 1024 × 600, 900 × 900, 850 × 430, and 390 × 844. Vite measured about 116.3 KiB of initial gzipped JavaScript and CSS. The log panel adds about 3.3 KiB of on-demand assets.
