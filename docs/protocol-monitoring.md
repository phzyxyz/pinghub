# Protocol monitoring plan

## Operator outcomes

| Area | Decision and acceptance evidence |
| --- | --- |
| HTTP versions | Record the downstream version once per completed request handled by the HTTP proxy, including early replies from the handler. HTTP/3 retains its wire version through the internal bridge. Verify real HTTP/1.0, HTTP/1.1, HTTP/2, and HTTP/3 traffic and compare route and process counts. |
| RPC outcomes | Read native gRPC result codes from final trailers or trailers-only headers. Track code 0–16 plus missing, malformed, and interrupted outcomes. Keep HTTP status available independently. Verify a failed RPC carried in HTTP 200 and a successful streamed RPC. |
| Active sessions | Show direction-specific byte rates for WebSocket, SSE, gRPC, TLS tunnels, and CONNECT. Calculate them from two snapshots of the same session. New rows start without a rate. Idle sessions reach zero and a long gap starts a new sample. Keep cumulative bytes and elapsed session age visible. Test bounded lists, idle and resumed views, and concurrent transfers. |
| Configured CONNECT | Observe the existing cleartext HTTP/1.x relay with successful handshakes, dial failures, rejections, and closed sessions. Expose live age and bytes and retain existing target authorization and admission. Verify a permitted relay, failure, and a request denied by existing policy. |
| UI and exporters | Add a protocol panel to Insights and protocol counters to route-backed workload details. Include the negotiated HTTP version and RPC outcome in the optional request inspector. Reuse the existing visible-view refresh and expose fixed-label Prometheus counters. Verify both themes, keyboard access, and resize behavior. |

## Accounting and resource use

- HTTP versions use five fixed slots per existing shard and route, with an additional fixed set for RPC outcomes. A completed ordinary request adds two relaxed atomic increments at most. Route names reuse the bounded route registry. Client addresses, RPC paths, destination authorities, and gRPC messages are excluded from the new metric labels.
- Session rates use the timestamp and byte totals in the existing capped response. The browser compares successive snapshots, reuses the last rate for a cached snapshot, and starts a new sample after a gap over ten seconds or a clock or counter reset. Insights shows up to 200 sessions and workload details show up to 60.
- Existing body and relay callbacks increment a shared atomic byte counter per direction after stream tracking begins. Relays count successful payload writes. HTTP streams count body bytes at the proxy's read and output callbacks. Connection framing, encryption overhead, and TCP retransmissions are outside these counters. WebSocket frames and event-stream payloads stay opaque. The System graph still uses completed-request telemetry.
- HTTP and gRPC counters represent requests handled since process startup. Per-route counters cover the lifetime of the route's entry in the bounded telemetry registry. Admission decisions made before the HTTP handler appear in traffic protection telemetry. Successful raw CONNECT handshakes and dial failures appear in CONNECT counters.
- CONNECT applies to the first HTTP/1 request on a cleartext connection. The requested host and port must match a configured upstream. Connection limits still apply. The relay passes opaque bytes in both directions and supports half-close. CONNECT attempts that reach Pingora's HTTP handler remain unsupported.
- The initial CONNECT request must fit in 1,024 bytes through the blank line, with at most 64 headers. Complete it within two seconds of starting the method. A transfer encoding, duplicate content lengths or a nonzero body length invalidates the request. The relay counts any tunnel bytes already received after the blank line as client data. An invalid header block and an unconfigured destination have separate counters.

## Coverage by traffic type

| Traffic | Pinghub telemetry | Endpoint or application telemetry |
| --- | --- | --- |
| HTTP APIs, webhooks, static files, and segmented video | Downstream version, request rates, HTTP status, latency, and bytes when requests complete | In-process worker attribution, application outcomes, and player quality |
| WebSocket and SSE | Live sessions, age, transfer rates, and byte totals | Message and event counts, fan-out, reconnect reasons, and application errors |
| Native gRPC | HTTP version and status, RPC outcome, live rates, and total bytes | Per-method breakdown, retry attempts inside clients, and individual message timing |
| TLS tunnels and configured CONNECT | Live sessions, age, byte rates, totals, and CONNECT handshake outcomes | Database operations and query timing, cache hits, or broker queue depth and consumer lag |
| WebRTC | HTTP or WebSocket signaling data uses the corresponding proxy view | ICE, STUN, TURN, media bitrate, loss, jitter, and RTT |
| gRPC-Web | HTTP version, HTTP status, and stream bytes | RPC outcomes encoded in body trailers |
| WebTransport, RTP, DNS, and arbitrary UDP | Require dedicated transport support | Use endpoint or relay metrics where available |

HTTPS serving still reports HTTP versions after TLS termination. The negotiated TLS version and cipher are separate dimensions from the HTTP version and are outside these counters. Use the existing workload exporter integration for process or application metrics where a supported mapping is available.

## Operator surfaces

- Open **Insights → Protocol activity** for completed protocol counts and CONNECT events since restart. **Open connections → Show session rows** adds the bounded live table. A dash means two comparable samples have yet to arrive. Zero means both samples measured the same total.
- Open a route-backed **Workload** for its protocol counts and session rates. With `observe.requestInspector` enabled, **Recent requests → Inspect requests** shows the downstream version, HTTP status, and native RPC outcome separately. Request inspection remains opt-in and bounded.
- Scrape `pinghub_http_version_requests_total{version}`, `pinghub_grpc_outcomes_total{status}`, `pinghub_connect_events_total{outcome}`, and `pinghub_connections{lane="connect"}` at `/metrics`. gRPC labels appear once an outcome is observed. There are no new destination, method, or client labels.

## Verification

Build with locked Rust and frontend dependencies. Run the workspace tests and native HTTP, gRPC, CONNECT, and browser fixtures. Compare release builds before and after at the same offered load, with the same origin and warmed connection pool. Record request errors, p95/p99, CPU, RSS, and initial compressed console assets. Investigate a repeatable p99 increase above 5%.

The locked Rust workspace suite passed 364 tests on native Apple M5 macOS. The daemon fixture covered real HTTP/1.0, HTTP/1.1, and HTTP/2, long-lived SSE and WebSocket bytes, a TLS tunnel, and four native gRPC outcomes over HTTP 200. The QUIC integration test checked that a real HTTP/3 request increments HTTP/3 in process and route views without incrementing HTTP/1.1. The CONNECT integration test checked that a four-byte echo updates both live counters, then removes the session and records closure. TypeScript and the release build passed. Initial compressed JavaScript and CSS totaled 116.1 KiB from Vite's gzip estimates, within the 120 KiB budget.

The standard console suite passed 46 checks, with the full Chromium pass and startup and navigation in Firefox and WebKit. A live CONNECT fixture exercised both transfer directions with 128 bytes, verified idle rates and session removal, and checked keyboard focus and both themes at 1440 × 900, 900 × 900, 850 × 430, and 390 × 844 in all three browser engines. Real CONNECT requests verified establishment, closure, a refused dial, and a disallowed target against the exported counters. Chromium also verified a sub-byte rate, no polling during an eleven-second simulated hidden interval, a fresh sample after resuming, and the protocol version in a real workload's request inspector.

### Release comparison

Four 12-second windows per build at 1,600 requests per second on the same Mac, alternated across builds after a three-second warm-up per window. Traffic mixed small and large HTTP/1.1 responses with one-second SSE streams. The console was closed. Values below are medians across the four windows on the final build.

| Metric | Baseline `e622e47` | Protocol monitoring |
| --- | ---: | ---: |
| Completed throughput | 1,600 req/s | 1,600 req/s |
| p95 | 1.33 ms | 1.33 ms |
| p99 | 1.75 ms | 1.83 ms |
| Daemon CPU | 30.7% | 30.5% |
| Daemon RSS | 31.98 MiB | 32.23 MiB |
| Errors and load-generator sheds | 0 of 76,800 | 0 of 76,800 |

Final p99 rose 4.3% using the unrounded medians, within the 5% threshold. The earlier comparison measured p99 at 1.85 ms and 1.83 ms, with daemon CPU at 36.8% and 39.1% for the baseline and candidate respectively. These runs measure macOS loopback with mixed HTTP/1.1 traffic and SSE. Windows and Linux performance, QUIC load, and many concurrent long-lived tunnels require separate measurements.

[gRPC HTTP/2 wire format](https://grpc.github.io/grpc/core/md_doc__p_r_o_t_o_c_o_l-_h_t_t_p2.html) · [HTTP CONNECT semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6) · [WebRTC endpoint statistics](https://www.w3.org/TR/webrtc-stats/)

## Interpret a streaming incident

First identify the negotiated client HTTP version, route and upstream. Compare active sessions and both byte rates with completed requests. A stream may remain healthy and idle for long periods. A missing native gRPC status is unknown, even when the HTTP status is 200. Check interruption and malformed-status counters separately.

For gRPC-Web, the browser client can report the final application status carried inside a response body. Pinghub does not decode that body for outcome counters. For WebRTC, collect connection state, round-trip time and packet loss from the endpoints. The proxy observes only signaling that traverses it. Correlate those observations using timestamps and an application request ID. Avoid logging payloads, cookies or session descriptions.
