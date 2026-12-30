# Local Pingora changes

These six Apache-2.0 components come from Cloudflare's Pingora 0.9.1
at upstream commit `f86ffda5d3ae5c3baf5125682138b33b26c01b08`.
The initial import contains the published src trees, Cargo manifests and
licenses from the following verified crates.io archives.

| Crate | Original archive SHA-256 |
| --- | --- |
| pingora-core | a535f47f65fdcb003f9e1df04cd18e614c128dfe9388acce3f211ae38ac14d68 |
| pingora-http | 3f38e9e519d53fab09eb320f7be2cd27ef9e66f755eba3bd84cc68852108d841 |
| pingora-pool | ecda093a10bad5e887d73286f052dd0fc78ad0d6c7654235e507ed0f85b64af1 |
| pingora-proxy | 8e3d5670490740405ecc8c6f75c3fcbce4d24f7adaffb355ca44550e7918e358 |
| pingora-rustls | f9a1bd91fd1adb760a3d44338b4dadc4bb6e8e20357d02ebec0a69811413a2bc |
| pingora-timeout | d58d029af71f7694815494c681f1bb93aa06d83b6fa6a6b42e7154ee0e8e43e4 |

Keep package names and versions visible to dependency review. Review all six
components for upstream security changes whenever updating Pingora, refresh
the checksums and preserve the license files. Use the workspace tests and
the release inventory checks before shipping any update.

## Reproducing the maintained snapshot

The [pin](snapshot.json) records the fork commit, original tag commit,
reviewed upstream head, backport IDs and SHA-256 digests. These digests
detect drift. Review and protect the pin alongside the code.
Normal builds and CI need only this checkout. Run
`python3 scripts/pingora_snapshot.py check` before packaging.

The fork keeps a separate review queue. A scheduled fetch can never
advance this snapshot. After reviewing and testing a descendant of the
current pin, run `python3 scripts/pingora_snapshot.py import ../pingora FULL_SHA`
and review the resulting diff. This imports regular Rust files from the
specified Git commit, ignoring uncommitted files. The script checks the
old snapshot first. File set, license and Cargo manifest changes require
manual review and a separate packaging update. Preserve normalized local
manifests, refresh the lockfile and verify the six local entries in the
release inventory. Run the protocol and load gates before promotion.
Restore the complete last known good snapshot and lockfile together
if a candidate fails. Reassess any security backports before shipping.

The maintained snapshot adds cancellation of abandoned TLS handshakes,
strict ALPN pool separation, explicit empty chunk handling, safe logging
of non-UTF-8 headers, multipart bounds checks and a timer wakeup fix.
A ready HTTP/2 response gets a chance to run before its consumer in the
same poll. The pipe stays bounded. Both relays reuse inline batches,
and an isolated WebSocket frame avoids a second queue lock. Pending
timeouts retain their original clock and deadline with one allocation.

## Earlier Pinghub changes

Local changes add a prevalidated header insertion API, clone HTTP parts
directly and store single idle connections inline. The transport borrows each idle stream only during a nonblocking
read poll. Checkout takes exclusive ownership and checks the idle deadline,
peer identity and pending bytes. Only the owner may remove a closed socket.
Cold connection setup is boxed separately from the pooled request path.
The manifests disable publishing and omit upstream benchmarks.
The proxy manifest targets the rustls build used by Pinghub. The core library is a path patch outside
the workspace to avoid its standalone network tests and dev dependencies.
The pool, HTTP, timeout and proxy unit tests run in the workspace. The notice generator
checks that Pingora resolves all six patches at the expected paths.
The proxy uses a bounded, single-sender pipe within each joined exchange.
The independent injection and custom channels keep their original behavior.

Pinghub also opts in to a single response relay for fully received,
unframed GET and HEAD requests to HTTP/1 origins. The relay uses the same
validated request, body hooks, response filters and downstream writer as
the duplex path. Uploads, upgrades, retries with buffered data, custom
sessions and native Pingora cache exchanges retain duplex processing.
Hub handles compression in its policy filters and omits the disabled
module. Session and application context are constructed in the same
future that uses them. HTTP 101 requires an upgrade request downstream
and also upstream when a forwarded request is present.

HTTP/2 applications can select a runtime before spawning a stream. The
connection driver stays on its original reactor. Pinghub keeps the idle
guard and worker count with the single task. HTTP/1 response batches keep
a lone task inline, including upgraded payloads. The same filters, upgrade
checks, flow control and single-task writer apply.

Pinghub uses httparse's uninitialized header storage API and keeps up to
eight parsed field offsets inline. The parser still accepts 256 fields.
Validated fixed-length HTTP/1 replies wholly present after the headers
can use the original input. The response relay holds two tasks inline
and can write a filtered header and final payload without concatenating
them. Both sides of a successful HTTP/1 upgrade reuse a Tokio timer on
pending reads. Each read retains its own timeout. Upgraded downstream
sessions discard request retry data and remain ineligible for replay.

Pinghub drives both directions of an HTTP/1 duplex exchange on the same
task. A message can cause one extra poll before yielding. The queue limit,
Tokio cooperative budget, external I/O wakes and the ordinary HTTP/2 pipe
are unchanged. The full duplex future is allocated only when needed.
The HTTP/1 connection loop holds the request future in the connection
allocation. Every request still creates fresh state and validates headers.
HTTP sessions can finish in their original box and share the same drain,
overread and shutdown decisions. Response fields with known names can
reuse the parsed name, preserving duplicate replacement and wire case.

For HTTP/1, a short list preserves wire spelling alongside the standard
value map. Repeated names and larger collections use the indexed map.
Serialization checks that keys agree. Small forwarding copies reserve
room for the fixed fields. Fully framed serial replies may transfer their
header after recording the original upstream connection policy. Incomplete
bodies, excess bytes or a close directive still prevent connection reuse.

The first downstream read reserves 1 KiB and grows for long headers.

The local ProxyHttp trait returns native Send futures. Its implementations
use plain async methods without the async-trait attribute. Hub keeps the
large routing, peer selection and failure futures boxed. New short filters
should avoid large suspension state. The trait is internal to this fork.

The HTTP/1 parser shares short, unfragmented origin targets with a bounded
read buffer. Other forms retain the existing request-target parser. Exact
common field spellings reuse static bytes. Unrecognized spellings still
use HeaderName validation. Duplicate names promote to indexed storage.

After a confirmed upgrade the per-direction read window starts at 4 KiB
and grows on full reads up to the original limit. The joined HTTP/1 pipe
rechecks only notified readers on its optional second turn. Real executor
wakes always poll both unfinished halves.

HTTP/1 fixed-length prefixes may share the validated response buffer.
Remaining reads are capped at the normal window and allow one extra
upstream byte to detect overreads. Final buffers can transfer ownership
when their capacity closely matches their contents. Extra bytes, retry
state, short-body errors and filter decisions remain independent. An
empty end marker finishes framing without writing a second empty chunk.

The compact case table stores only wire spellings for up to 32 distinct
names. The value table owns the normalized keys. Promotion reconstructs
the index from the validated keys on the first duplicate or overflow.
Matching uses ASCII case folding and checks the order before sending.
Common forwarding and tracing fields use compile-time validated static
keys. Other extensions retain the full name parser. The serial request
gate checks small key sets in a single pass before and after filters.

For a filtered HTTP/1 header and an already available fixed-length body
prefix, the writer rechecks final framing and offers both buffers to
vectored transports, including rustls. No timer or extra read is used
to accumulate data. Short writes advance through the two buffers under
the body deadline. An interrupted write leaves the response committed.
Informational and upgrade responses retain their own paths. The serial
relay may hand off the original header after selecting a fixed body
reader on the first response. Connection reuse still requires a complete
body with no excess. Full upstream body windows can transfer ownership
without retaining a second copy.

The HTTP/1 parsers borrow standard field names before taking a shared
slice. Extension names still pass through the HTTP validator. Distinct
forwarded names copy in insertion order. Repeated fields stay indexed.
An ordinary upstream request reuses its cleared serialization allocation
for the first response read only after a successful flush. Oversized
buffers are discarded. No scratch is shared across users or sessions.

For ordinary serial downloads and duplex uploads, a nonfinal 64 KiB of
progress gives other ready tasks a turn. This leaves the upgraded pipe
and its timeout and cancellation handling unchanged. On Linux the
HTTP/2 placement estimate charges both the stream handler and its socket
owner for concurrent work. It never moves an established socket.

The HTTP/1 relay uses two vectored slices with a cursor for short writes.
For an already parsed fixed body up to 16 KiB that filled the initial 4 KiB
read, it can poll the upstream once to join the next ready bytes. The
initial body fragment must fit in half the payload. A pending read leaves
that fragment immediately available. The ordinary body parser checks the
combined data, including one byte beyond the declared length. Larger,
chunked and upgraded streams retain their usual read paths. HTTP/2 consumes
inline response batches through the same flow-control and finish logic
as vector batches. Neither transport bypasses response filters.

When the upstream switches protocols before the relay consumes the HTTP
request's end marker, the relay still finishes and validates HTTP framing.
That marker leaves the upgraded stream open. An upgraded end marker or a
closed sender still terminates it.

Without an eviction callback, each idle lease uses its LRU notification for
both checkout and eviction. The socket probe, timeout, peer check and idle
read still protect reuse. Callback users keep distinct notifications.
HTTP/1 keeps offsets for up to 16 headers inline and checks decimal singleton
lengths directly. Lists and repeated fields still undergo reconciliation.

On Linux, receiving upgraded traffic shortens the local worker's bulk turn
from 64 to 32 KiB for 8 ms. Fixed-length reads respect this window while
retaining the extra upstream byte used to detect an overrun. No new timer
task, cross-worker state or per-connection buffer is required.

An opt-in HTTP/1 filter may append the seven validated forwarding fields
directly during serialization. This borrows only unchanged origin-form
requests with one Host and distinct fields. Nominations, upgrades, existing
identity fields, rewrites, tracing, client certificates, active cache or
compression, and any framing change use the mutable filter. The client
commits response state only after a successful write and flush. Both
paths check authority and delimiters, preserve spelling, enforce framing
and run the existing body and response filters. Ingress reuses the validated
Host and resolves Transfer-Encoding before probing Content-Length.

## Maintenance review after Pinghub 0.2.1

Inspected upstream through [cdf55a0](https://github.com/cloudflare/pingora/commit/cdf55a0).
The review watermark is independent of the source baseline.

| Upstream | Decision for the shipped crates |
| --- | --- |
| 496e1ce | Clamp cached HTTP dates to the HTTP year range and handle pre-epoch clocks. |
| 168a394, b0578fa | Selector test and iteration changes are outside our six crates. Pinghub selects its own peers. |
| 0241c2f, f5a53de | Defer optional stream ID and Rustls group APIs until a caller needs them. |
| 80dbd41 | Keep the existing nonblocking lease checkout. Skip zero-duration idle leases and fix timer rounding. |
| 2f0c499 | The coalescer is for OpenSSL and BoringSSL. Pinghub uses Rustls. |
| 8880898 | Defer the extra HTTP/1 allocation. It reduced idle memory but missed the one-core mixed latency gate. Keep the existing inline request loop. |
| fc9b10e, cdf55a0 | Return 504 for upstream connect, handshake, read and write timeouts in both default and application hooks. Preserve explicit statuses and return 502 for other upstream failures. Retry policy is unchanged. |

Listener tests use an explicit fixture root and loopback resolution. They
reject invalid certificates and cannot follow redirects or ambient proxies.
