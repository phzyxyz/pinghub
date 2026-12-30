# Restart and security review for the 0.2.1 worktree

## Restarting without an edge fallback

Use a supervisor for TLS, TCP, managed workloads and instances with monitors. Keep
the current binary, configuration and private state together as a rollback point.
Stage and verify the replacement before stopping the running process. Keep
collector credentials private and make the same policy, trust keys and feed paths
available to the replacement. Never start two collectors against the same state.
Use SIGTERM on Unix or console Ctrl+C on Windows. A Windows launcher can
pass down a setting that ignores Ctrl+C, even in a new console. Verify that
the supervisor actually delivers the signal. SIGINT on Unix and forced
process termination on Windows do not exercise this path.

The outgoing binary controls shutdown. A server still on 0.2.0 can take the
previous full 30 seconds. The new process waits up to 30 seconds for services,
including active connections and detached administrative transactions, followed
by up to 15 seconds for runtime shutdown. Allow the supervisor additional margin.
Connections beyond the deadline may be closed. Idle connections can still delay
a restart. A single process restart has a gap between stop and readiness. For
continuous availability, drain traffic at a separate healthy ingress first.

After starting, check readiness, one real application route and the monitor's
saved history. Confirm a fresh sample after its interval. If checks fail, stop
the replacement, preserve its state for diagnosis and restore the matching
previous binary and state before resuming traffic. Verify the same checks again.
Listener handoff remains limited to plain HTTP without managed workloads.
Resolve pending reviews or use a supervised restart. After a successful handoff
use the new console and retire the original parent.

## Security decisions against the open main alerts

These decisions describe source review. Keep hosted findings visible until the
candidate is rescanned. No scanner exclusions are required.

| GitHub alert | Reviewed boundary and decision |
| --- | --- |
| 16 | Private state reads now share the regular-file opener. Reject redirects and multiple links using the opened handle, including on Windows. Check history directories and reconstruct numeric snapshot names. The operator must keep the state root and parents private and unwritable by other users. |
| 7 | Archive sources come from a validated deployment slug matched against the record. Reject linked plan directories, archive destinations and redirected records. The target suffix uses operating system randomness. |
| 13, 12 | Demo guidance and TLS initialization errors no longer print the configured CA or key file paths. The interactive first-run setup code still belongs in protected operator output. |
| 11, 17 | Scaling reads the JSON scalar directly. Saved settings and actions share the same validation for 1 through 32, max and -1. |
| 10 | Migration limits inspected files and command output to 2 MiB. The JSON request including any pasted input has a 2 MiB plus 128 KiB limit. The Caddy adapter checks object and list shapes, nesting and a shared 65,536-item budget before decoding the original bytes into the supported routing schema. This preserves duplicate field detection. It cannot load Caddy modules or execute imported JSON. Keep unknown directives blocked. |
| 9 | The router and CI engine enforce the same 2 MiB webhook cap. Verify the HMAC before parsing. Accept an empty body or a single object, read only branch and ref strings and skip provider metadata. Reject duplicate routing fields and trailing data. Validate the selected branch before enqueueing. Larger deliveries need a smaller signed payload. |
| 5, 4, 3 | The three unverified clients are inside cfg(test) in the vendored listener fixtures. They exercise disposable test certificates and are excluded from the daemon. Never transfer the bypass to runtime clients. |
| 2 | RouteAccess generates 32 random bytes with Web Crypto for each machine token. The proxy checks the fixed token encoding, computes SHA-256 and compares every stored digest in constant time. A slow human password hash here would charge unauthenticated requests for its cost. Generate random tokens only. Keep password storage separate. |

See [the stock container review](container-review.md) for the base-image
assessment. A release requires a fresh scan of both final images. Do not extend
the 0.2.0 scanner policy to a new image solely on the basis of this review.
