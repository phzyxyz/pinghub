//! Pingora data plane. One snapshot is loaded per request. Certificate
//! handshakes read a published map and never talk to the ACME client.

mod admit;
#[cfg(target_os = "linux")]
mod fairness;
#[cfg(target_os = "linux")]
mod ready;
mod forward;
mod front;
#[cfg(target_os = "linux")]
mod workers;
#[cfg(target_os = "linux")]
use workers::blocking;
#[cfg(not(target_os = "linux"))]
use tokio::task::spawn_blocking as blocking;
#[cfg(any(target_os = "linux", windows))]
mod plain;
mod health;
mod http3;
mod inherit;
mod issuer;
mod mirror;
mod ocsp;
mod peers;
mod refresh;
mod tls;
mod tunnel;
mod upstream_tls;

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::Uri;
use ipnet::IpNet;
use pinghub_config::{CompiledEntry, CompiledRedirect, CompiledService, CompiledSnapshot, SourceAddresses};
use pinghub_match::{self, Request as MatchRequest};
use pinghub_middleware::{
    apply_from_with_sources, apply_response_headers, cache_ttl, cached_reply, decorate_reply, hidden_response_headers, render_error, route_body_limit, status_matches, stripped_request_headers, CachePlan,
    CacheSlot, ChainEnv, ChainOutcome, Effects, MirrorPlan, RateStamp, Reply, RequestMut,
};
use pinghub_observe::{
    now_millis, AccessEvent, GrpcOutcome, HttpVersion, Lane, LogHub, Metrics,
    RequestProtocol, SessionBytes, TraceHub,
};
use pingora_core::protocols::{TcpKeepalive, ALPN};
use pingora_proxy::{FailToProxy, ProxyHttp, Session};
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::{Error, ErrorSource, ErrorType, Result};
use pingora_rustls::ResolvesServerCert;

pub use health::HealthLoop;

// The request and middleware own mutable strings. Reuse the small
// allocations only after logging has finished. Never retain a request,
// query, value slice or connection. One pair per thread at most.
thread_local! {
    static ROUTE_TEXT: std::cell::Cell<(String, String)> =
        const { std::cell::Cell::new((String::new(), String::new())) };
}

fn route_text(host: &str, path: &str) -> (String, String) {
    let (mut h, mut p) = ROUTE_TEXT.try_with(std::cell::Cell::take).unwrap_or_default();
    h.push_str(host);
    p.push_str(path);
    (h, p)
}

fn return_route_text(mut host: String, mut path: String) {
    if host.capacity() <= 256 && path.capacity() <= 256 && !path.is_empty() {
        host.clear();
        path.clear();
        let _ = ROUTE_TEXT.try_with(|slot| slot.set((host, path)));
    }
}

fn shared_name() -> Arc<str> {
    static EMPTY: std::sync::OnceLock<Arc<str>> = std::sync::OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from("")))
}

fn dash_router() -> Arc<str> {
    static DASH: std::sync::OnceLock<Arc<str>> = std::sync::OnceLock::new();
    Arc::clone(DASH.get_or_init(|| Arc::from("-")))
}
pub use issuer::IssuerLoop;
pub use peers::PeerTable;
pub use tls::CertResolver;
pub use front::{serve_http, serve_http_shared, serve_http_when_applied, serve_http_with_metrics, serve_http_on_workers};
pub use inherit::ListenerShare;
pub use tunnel::{serve_tunnel, serve_tunnels, serve_tunnels_when_applied, serve_tunnels_shared, Tunnel};
pub use upstream_tls::prepare as prepare_upstream_tls;

use admit::{Admission, Permit};
use peers::Slot;

const COMPRESS_MIN: usize = 32;
const HEADER_BUDGET: usize = 64 * 1024;
const HEADER_COUNT: usize = 128;
const REQUEST_TARGET_BUDGET: usize = 8 * 1024;
pub const KEEPALIVE_REQUESTS: u32 = 1000;
pub const H2_STREAM_WINDOW: u32 = 8 * 1024 * 1024;
pub const H2_CONNECTION_WINDOW: u32 = 16 * 1024 * 1024;

pub fn limit_keepalive(proxy: &mut pingora_proxy::HttpProxy<Hub>, requests: u32) {
    let mut options = pingora_core::apps::HttpServerOptions::default();
    // Pingora stores remaining reuses, so a budget of N starts one below that.
    options.keepalive_request_limit = Some(requests.saturating_sub(1));
    options.h2_idle_timeout = Some(Duration::from_secs(60));
    proxy.server_options = Some(options);
    proxy.h2_options = Some(tuned_h2());
}

fn tuned_h2() -> pingora_core::protocols::http::v2::server::H2Options {
    let mut options = pingora_core::protocols::http::v2::server::default_h2_options();
    options.initial_window_size(H2_STREAM_WINDOW);
    options.initial_connection_window_size(H2_CONNECTION_WINDOW);
    options.max_header_list_size(HEADER_BUDGET as u32);
    options
}

struct LiveConn {
    meter: Option<Arc<SessionBytes>>,
    metrics: Arc<pinghub_observe::Metrics>,
    id: u64,
    bytes_in: u64,
    bytes_out: u64,
}

impl Drop for LiveConn {
    fn drop(&mut self) {
        let (bytes_in, bytes_out) = self.meter.as_ref()
            .map_or((self.bytes_in, self.bytes_out), |meter| meter.counts());
        self.metrics.close_connection(self.id, bytes_in, bytes_out);
    }
}

struct CacheLead {
    chain: Arc<ChainEnv>,
    key: String,
}

impl Drop for CacheLead {
    fn drop(&mut self) {
        self.chain.cache.publish(&self.key);
    }
}

struct FinishRefresh {
    chain: Arc<ChainEnv>,
    key: String,
}

impl Drop for FinishRefresh {
    fn drop(&mut self) {
        self.chain.cache.publish(&self.key);
    }
}

pub struct Hub {
    pub snapshot: Arc<arc_swap::ArcSwap<CompiledSnapshot>>,
    pub peers: Arc<PeerTable>,
    pub challenges: Arc<pinghub_acme::ChallengeStore>,
    pub chain: Arc<ChainEnv>,
    pub metrics: Arc<Metrics>,
    pub logs: Arc<LogHub>,
    pub traces: Arc<TraceHub>,
    admission: Arc<Admission>,
    #[cfg(target_os = "linux")]
    fairness: Option<fairness::Fairness>,
    upstream_tls: Arc<arc_swap::ArcSwap<upstream_tls::Book>>,
}

pub struct Ctx {
    started: Instant,
    client_ip: IpAddr,
    host: String,
    path: String,
    query: String,
    method: Cow<'static, str>,
    scheme: Cow<'static, str>,
    entry: Arc<str>,
    router: Arc<str>,
    service: Arc<str>,
    request: RequestMut,
    response_headers: Vec<(String, String)>,
    hide_response: Vec<String>,
    strip_request: Vec<String>,
    effects: Effects,
    pass_host: bool,
    sticky_name: Option<String>,
    sticky_token: Option<String>,
    retries_left: u32,
    retry_statuses: Arc<[u16]>,
    allow_any_method_retry: bool,
    tried: Vec<Arc<str>>,
    slot: Option<Arc<Slot>>,
    held_peer: Option<peers::HeldPeer>,
    wants_gzip: bool,
    gzip: bool,
    encoding: Option<ContentEncoding>,
    gzip_stream: Option<StreamingGzip>,
    cache_key: Option<String>,
    cache_ttl: u64,
    cache_max: usize,
    cache_entries: u32,
    cache_status: u16,
    cache_headers: Vec<(String, String)>,
    cache_buf: Vec<u8>,
    cache_drop: bool,
    cache_lead: Option<CacheLead>,
    error_body: Bytes,
    error_replace: bool,
    upstream_url: Arc<str>,
    bytes_in: u64,
    bytes_out: u64,
    protocol: RequestProtocol,
    body_limit: Option<u64>,
    response_limit: u64,
    response_seen: u64,
    request_id: ReqId,
    trace_id: String,
    span_id: String,
    parent_span_id: String,
    trace_sampled: bool,
    websocket: bool,
    lane: Lane,
    conn_id: u64,
    live: Option<LiveConn>,
    #[cfg(target_os = "linux")]
    turn: Option<tokio::sync::OwnedSemaphorePermit>,
    #[cfg(target_os = "linux")]
    interactive: bool,
    #[cfg(target_os = "linux")]
    stream_started: bool,
    sized_in: bool,
    sized_out: bool,
    #[cfg(any(target_os = "linux", windows))]
    coalescing: bool,
    headers_rewritten: bool,
    accept_encoding: String,
    listen_port: u16,
    /// Advertised HTTP/3 port. Zero means this response does not offer it.
    h3_port: u16,
    permit: Option<Permit>,
    applied: Option<Arc<CompiledSnapshot>>,
}

impl Hub {
    fn end_cache_lead(&self, ctx: &mut Ctx) {
        ctx.cache_lead.take();
    }

    fn refresh_stale(&self, snapshot: Arc<CompiledSnapshot>, service: Arc<str>, host: String, path: String, query: String, plan: CachePlan) {
        let peers = Arc::clone(&self.peers);
        let chain = Arc::clone(&self.chain);
        let key = plan.key.clone();
        tokio::spawn(async move {
            let finish = FinishRefresh { chain: Arc::clone(&chain), key: key.clone() };
            let (etag, modified) = chain.cache.validators(&key);
            if let Some(stored) = refresh::fetch(
                &snapshot,
                &peers,
                &service,
                &host,
                &path,
                &query,
                plan.max_object_bytes as usize,
                etag.as_deref(),
                modified.as_deref(),
            )
            .await
            {
                if stored.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("vary") || name.eq_ignore_ascii_case("content-encoding")) {
                    chain.cache.invalidate(&key);
                    return;
                }
                if stored.status == 304 {
                    match cache_ttl(&stored.headers, plan.ttl_seconds) {
                        Some(ttl) => {
                            chain.cache.renew(&key, Duration::from_secs(ttl), &stored.headers);
                        }
                        None => chain.cache.invalidate(&key),
                    }
                } else if stored.status == 200 {
                    if let Some(ttl) = cache_ttl(&stored.headers, plan.ttl_seconds) {
                        let headers = stored
                            .headers
                            .into_iter()
                            .filter(|(name, _)| !name.eq_ignore_ascii_case("x-cache") && !name.eq_ignore_ascii_case("set-cookie"))
                            .collect();
                        chain.cache.insert(key, stored.status, headers, stored.body, Duration::from_secs(ttl), plan.max_entries);
                    }
                }
            }
            drop(finish);
        });
    }

    pub fn new(
        snapshot: Arc<arc_swap::ArcSwap<CompiledSnapshot>>,
        peers: Arc<PeerTable>,
        challenges: Arc<pinghub_acme::ChallengeStore>,
        chain: Arc<ChainEnv>,
        metrics: Arc<Metrics>,
        logs: Arc<LogHub>,
        traces: Arc<TraceHub>,
    ) -> Self {
        Self {
            snapshot,
            peers,
            challenges,
            chain,
            metrics,
            logs,
            traces,
            admission: Admission::new(),
            #[cfg(target_os = "linux")]
            fairness: std::thread::available_parallelism().is_ok_and(|n| n.get() == 1)
                .then(fairness::Fairness::new),
            upstream_tls: Arc::new(upstream_tls::book()),
        }
    }

    pub fn upstream_book(&self) -> Arc<arc_swap::ArcSwap<upstream_tls::Book>> {
        Arc::clone(&self.upstream_tls)
    }

    fn with_cached_encoding(&self, session: &Session, mut reply: Reply) -> Reply {
        let Some(key) = reply.cache_key.as_deref() else { return reply };
        if reply.status != 200 || reply.body.is_empty() {
            return reply;
        }
        if reply.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-encoding")) {
            return reply;
        }
        let accept = session
            .as_downstream()
            .req_header()
            .headers
            .get("accept-encoding")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let Some(encoding) = chosen_encoding(accept) else { return reply };
        let kind = reply
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.as_ref())
            .unwrap_or("");
        if !should_compress(kind, Lane::Http, Some(reply.body.len())) {
            return reply;
        }
        let name = encoding_name(encoding);
        let compressed = if let Some(saved) = self.chain.cache.encoded(key, name) {
            saved
        } else {
            let fresh = compress_full(&reply.body, encoding);
            if fresh.len() >= reply.body.len() {
                return reply;
            }
            let shared = Arc::new(fresh);
            self.chain.cache.remember_encoded(key, name, Arc::clone(&shared));
            shared
        };
        reply.body = compressed;
        reply.headers.retain(|(header, _)| !header.eq_ignore_ascii_case("content-length"));
        if let Some((_, value)) = reply.headers.iter_mut().find(|(header, _)| header.eq_ignore_ascii_case("content-encoding")) {
            *value = Arc::from(name);
        } else {
            reply.headers.push((Arc::from("content-encoding"), Arc::from(name)));
        }
        if !reply.headers.iter().any(|(header, _)| header.eq_ignore_ascii_case("vary")) {
            reply.headers.push(("vary".into(), "accept-encoding".into()));
        }
        weaken_etag_list(&mut reply.headers);
        reply
    }

    fn release_peer(&self, ctx: &mut Ctx) {
        #[cfg(target_os = "linux")]
        ctx.turn.take();
        ctx.held_peer.take();
    }
}

impl Hub {
    // A true result means the chain produced the final response.
    async fn run_chain(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        snapshot: &Arc<CompiledSnapshot>,
        router: &pinghub_config::CompiledRouter,
        mut request: RequestMut,
        sources: Option<SourceAddresses>,
    ) -> Result<bool> {
        let mut headers_rewritten = router.rewrites_request_headers;
        let mut effects = Effects::default();
        let mut index = 0;
        while index < router.middlewares.len() {
            match apply_from_with_sources(&router.middlewares, index, &mut request, &self.chain, sources) {
                ChainOutcome::Respond(reply) => {
                    use pinghub_middleware::PolicyDenial;
                    use pinghub_observe::ProtectionEvent;
                    if let Some(denial) = reply.denial {
                        self.metrics.record_scoped_protection(match denial {
                            PolicyDenial::Rate => ProtectionEvent::RateLimit,
                            PolicyDenial::InFlight => ProtectionEvent::RouteInFlightRequests,
                            PolicyDenial::Ip => ProtectionEvent::IpPolicy,
                        }, ctx.router.clone());
                    }
                    ctx.request = request;
                    let reply = self.with_cached_encoding(session, reply);
                    return answer_reply(session, &reply, &ctx.request_id).await.map(|_| true);
                }
                ChainOutcome::ForwardAuth { effects: part, next, address, headers } => {
                    effects.absorb(part);
                    forward::strip_identity(
                        session.as_downstream_mut().req_header_mut(),
                        &mut request.headers,
                        &headers,
                    );
                    match forward::check(&address, &request, &headers).await {
                        Ok(copied) => {
                            if !copied.is_empty() {
                                headers_rewritten = true;
                            }
                            for (name, value) in copied {
                                set_request_header(&mut request.headers, &name, &value);
                            }
                            index = next;
                        }
                        Err(status) => {
                            let mut reply = Reply {
                                status,
                                headers: Vec::new(),
                                body: pinghub_middleware::static_body(b"authentication required"),
                                cache_key: None,
                                span: None,
                                denial: None,
                            };
                            decorate_reply(&mut reply, &effects);
                            self.chain.release(&mut effects);
                            ctx.request = request;
                            return answer_reply(session, &reply, &ctx.request_id).await.map(|_| true);
                        }
                    }
                }
                ChainOutcome::Continue(part) => {
                    effects.absorb(part);
                    break;
                }
            }
        }
        if effects.cache.is_some() {
            let key = effects.cache.as_ref().expect("cache plan").key.clone();
            if let Some(hit) = self.chain.cache.stale(&key) {
                if matches!(self.chain.cache.join(&key), CacheSlot::Lead) {
                    self.refresh_stale(Arc::clone(snapshot), Arc::clone(&router.service), request.host.clone(), request.path.clone(), request.query.clone(), effects.cache.clone().expect("cache plan"));
                }
                self.chain.release(&mut effects);
                let mut reply = cached_reply(hit, &request.method, &request.headers);
                reply.cache_key = Some(key);
                let reply = self.with_cached_encoding(session, reply);
                ctx.request = request;
                return answer_reply(session, &reply, &ctx.request_id).await.map(|_| true);
            }
            match self.chain.cache.join(&key) {
                CacheSlot::Lead => ctx.cache_lead = Some(CacheLead { chain: Arc::clone(&self.chain), key }),
                CacheSlot::Alone => {}
                CacheSlot::Wait(wait) => {
                    if let Some(hit) = self.chain.cache.wait_for(&key, wait).await {
                        self.chain.release(&mut effects);
                        let mut reply = cached_reply(hit, &request.method, &request.headers);
                        reply.cache_key = Some(key.clone());
                        let reply = self.with_cached_encoding(session, reply);
                        ctx.request = request;
                        return answer_reply(session, &reply, &ctx.request_id).await.map(|_| true);
                    }
                }
            }
        }
        fire_mirrors(&request, &effects.mirrors);
        ctx.wants_gzip = effects.compress;
        if effects.compress {
            ctx.accept_encoding = if let Some(value) = header_value(&request.headers, "accept-encoding") {
                value.to_string()
            } else if request.headers.is_empty() || !router.copy_all_headers {
                session
                    .as_downstream()
                    .req_header()
                    .headers
                    .get("accept-encoding")
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
                    .to_string()
            } else {
                String::new()
            };
        }
        let mut response_headers = Vec::new();
        if router.writes_response_headers {
            apply_response_headers(router.middlewares.iter().map(|(_, item)| item), &request, &mut response_headers);
        }
        ctx.hide_response = hidden_response_headers(router.middlewares.iter().map(|(_, item)| item));
        ctx.strip_request = stripped_request_headers(router.middlewares.iter().map(|(_, item)| item));
        response_headers.append(&mut effects.response_headers);
        ctx.response_headers = response_headers;
        ctx.effects = effects;
        ctx.headers_rewritten = headers_rewritten;
        ctx.request = request;
        Ok(false)
    }
}

// Keep infrequent awaits and the large routing futures out of the
// connection state. The smaller filter futures are dispatched inline.
impl Hub {
    async fn filter_request(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        #[cfg(target_os = "linux")]
        if self.fairness.is_some() {
            ready::mark(ready::Kind::Other);
        }
        ctx.protocol.http = Some(match session.as_downstream().req_header().version {
            http::Version::HTTP_10 => HttpVersion::Http10,
            http::Version::HTTP_11 if http3::is_bridge() => HttpVersion::Http3,
            http::Version::HTTP_11 => HttpVersion::Http11,
            http::Version::HTTP_2 => HttpVersion::Http2,
            http::Version::HTTP_3 => HttpVersion::Http3,
            _ => HttpVersion::Other,
        });
        if ctx.permit.is_none() {
            self.metrics.record_protection(pinghub_observe::ProtectionEvent::InFlightRequests);
            return answer_static(session, 503, &[("retry-after", "1"), ("cache-control", "no-store")], b"server is busy", &ctx.request_id)
                .await
                .map(|_| true);
        }
        let target_len = request_target_len(session.as_downstream().req_header());
        if target_len > REQUEST_TARGET_BUDGET {
            return answer_static(session, 414, &[("connection", "close")], b"request target is too long", &ctx.request_id)
                .await
                .map(|_| true);
        }
        if session.as_downstream().req_header().method.as_str().eq_ignore_ascii_case("CONNECT") {
            return answer_static(
                session,
                405,
                &[("allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"), ("connection", "close")],
                b"connect is not supported",
                &ctx.request_id,
            )
            .await
            .map(|_| true);
        }
        let snapshot = self.snapshot.load_full();
        ctx.applied = Some(Arc::clone(&snapshot));
        let peer = session
            .as_downstream()
            .client_addr()
            .and_then(|addr| addr.as_inet())
            .copied();
        let local = session
            .as_downstream()
            .server_addr()
            .and_then(|addr| addr.as_inet())
            .copied();
        ctx.listen_port = local.map(|addr| addr.port()).unwrap_or(0);
        let tcp_ip = peer.map(|addr| addr.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let trust_forwarded = is_trusted(&snapshot.trusted_proxies, tcp_ip);
        let header_limit = HEADER_BUDGET.saturating_sub(target_len);
        let prepared = {
            let downstream = session.as_downstream().req_header();
            let scan = scan_request(downstream, header_limit);
            if scan.content_type.is_some_and(is_native_grpc) {
                ctx.protocol.grpc = Some(GrpcOutcome::MISSING);
            }
            if scan.bytes.saturating_add(target_len) > HEADER_BUDGET || scan.count > HEADER_COUNT {
                None
            } else {
                let host = if downstream.version == http::Version::HTTP_2 {
                    downstream.uri.authority().map(|authority| authority.as_str()).or(scan.host)
                } else {
                    scan.host
                };
                let (host, path) = route_text(host.unwrap_or_default(), downstream.uri.path());
                Some((
                    path,
                    downstream.uri.query().map(str::to_string).unwrap_or_default(),
                    static_method(downstream.method.as_str()),
                    scan.smuggled(),
                    scan.content_length(),
                    host,
                    scan.websocket,
                    scan.request_id
                        .filter(|value| !value.is_empty() && value.len() <= 80 && value.bytes().all(|byte| byte.is_ascii_graphic()))
                        .map(ReqId::copy),
                    scan.traceparent.map(str::to_string),
                    if trust_forwarded { scan.forwarded_for.map(str::to_string) } else { None },
                    scan.via,
                    lane_from_parts(scan.websocket, scan.content_type.unwrap_or(""), scan.accept.unwrap_or(""), scan.last_event),
                ))
            }
        };
        let Some((path, query, method, smuggle, length, host_raw, websocket, request_id_header, traceparent, forwarded_for, via, lane)) = prepared else {
            return answer_static(session, 431, &[("connection", "close")], b"headers are too large", &ctx.request_id)
                .await
                .map(|_| true);
        };
        let client_ip = resolve_client_ip(&snapshot.trusted_proxies, tcp_ip, trust_forwarded, forwarded_for.as_deref());
        let mut host_raw = host_raw;
        pinghub_match::normalize_host_buf(&mut host_raw);
        let entry = local.and_then(|addr| find_entry(&snapshot, addr));
        let scheme = if entry.is_some_and(|item| item.tls) {
            "https"
        } else {
            "http"
        };
        ctx.body_limit = entry.map_or(Some(32 * 1024 * 1024), |item| item.max_body_bytes);
        ctx.sized_in = length.is_some();
        ctx.bytes_in = length.unwrap_or(0);
        ctx.websocket = websocket;
        ctx.lane = lane;
        bound_downstream(session, ctx.lane.streams());
        ctx.request_id = request_id_header.unwrap_or_else(|| new_request_id(ctx.started));
        ctx.host = host_raw;
        ctx.query = query;
        ctx.method = method;
        ctx.scheme = borrowed_scheme(scheme == "https");
        ctx.entry = entry.map(|item| Arc::clone(&item.name)).unwrap_or_else(shared_name);
        // find_entry already resolved the exact listener (including
        // wildcard binds). Never advertise QUIC on a client-CA listener.
        ctx.h3_port = h3_port(entry, ctx.listen_port).unwrap_or(0);
        let mut path = path;
        if pinghub_match::normalize_path_buf(&mut path).is_err() {
            ctx.path = path;
            return answer_static(session, 400, &[("connection", "close")], b"path could not be decoded", &ctx.request_id)
                .await
                .map(|_| true);
        }
        ctx.path = path;
        if via >= 8 {
            return answer_static(session, 508, &[("connection", "close"), ("cache-control", "no-store")], b"forwarding loop", &ctx.request_id)
                .await
                .map(|_| true);
        }
        let trace = self.traces.child(traceparent.as_deref());
        ctx.trace_id = trace.trace_id;
        ctx.span_id = trace.span_id;
        ctx.parent_span_id = trace.parent_span_id;
        ctx.trace_sampled = trace.sampled;
        ctx.client_ip = client_ip;
        let per_client = pinghub_config::TrafficLimit::resolve(
            snapshot.config.traffic_protection.in_flight_requests_per_ip, snapshot.config.observe.max_in_flight_per_client,
        );
        let request_overrides = entry.and_then(|entry| entry.concurrency_overrides.compiled());
        let sources = request_overrides.is_some().then(|| {
            request_sources(session, entry, &snapshot.trusted_proxies, peer.map(|addr| addr.ip()))
        });
        let rejected = ctx.permit.as_mut().and_then(|permit| match (request_overrides, sources) {
            (Some(rules), Some(sources)) => permit.claim_client_with_overrides(client_ip, per_client, rules, sources).err(),
            _ => permit.claim_client(client_ip, per_client).err().map(|error| match error {
                admit::ClientRejection::Limit => pinghub_observe::ProtectionEvent::InFlightRequestsPerIp,
                admit::ClientRejection::Table => pinghub_observe::ProtectionEvent::ClientTableFull,
            }),
        });
        if let Some(event) = rejected {
            self.metrics.record_protection(event);
            ctx.permit = None;
            return answer_static(
                session,
                503,
                &[("retry-after", "1"), ("cache-control", "no-store")],
                b"too many requests from this client",
                &ctx.request_id,
            )
            .await
            .map(|_| true);
        }
        if let Some(token) = ctx.path.strip_prefix("/.well-known/acme-challenge/") {
            if token.is_empty() || token.contains('/') {
                return answer_static(session, 404, &[], b"not found", &ctx.request_id).await.map(|_| true);
            }
            return match self.challenges.get(token) {
                Some(body) => answer(session, 200, &[("content-type", "text/plain")], body.as_bytes(), &ctx.request_id)
                    .await
                    .map(|_| true),
                None => answer_static(session, 404, &[], b"challenge not found", &ctx.request_id).await.map(|_| true),
            };
        }

        if let Some(entry) = entry {
            if smuggle {
                return answer_static(session, 400, &[], b"rejected ambiguous framing", &ctx.request_id).await.map(|_| true);
            }
            if length.zip(entry.max_body_bytes).is_some_and(|(len, limit)| len > limit) {
                self.metrics.record_scoped_protection(pinghub_observe::ProtectionEvent::RequestBody, ctx.entry.clone());
                answer_static(session, 413, &[], b"request body is too large", &ctx.request_id).await?;
                linger_request_body(session).await;
                return Ok(true);
            }
            if let Some(redirect) = &entry.redirect_to {
                let location = redirect_location(redirect, &ctx.host, &ctx.path, &ctx.query);
                let status = if redirect.permanent { 301 } else { 302 };
                return answer_static(session, status, &[("location", &location)], b"", &ctx.request_id).await.map(|_| true);
            }
        }

        let mut chosen = None;
        let host_ref = ctx.host.as_str();
        let path_ref = ctx.path.as_str();
        let method_ref = ctx.method.as_ref();
        let query_ref = ctx.query.as_str();
        let entry_ref = ctx.entry.as_ref();
        snapshot.route_index.for_each(host_ref, |index| {
            let router = &snapshot.routers[index];
            if pinghub_match::misses_host(&router.expr, host_ref) {
                return false;
            }
            let downstream = session.as_downstream().req_header();
            let raw = RawHeaders(&downstream.headers);
            let hit = (entry_ref.is_empty() || router.all_entry_points || router.entry_points.iter().any(|name| name == entry_ref))
                && pinghub_match::matches(
                    &router.expr,
                    &MatchRequest {
                        host: host_ref,
                        path: path_ref,
                        method: method_ref,
                        query: query_ref,
                        client_ip,
                        headers: &raw,
                    },
                );
            if hit {
                chosen = Some(index);
            }
            hit
        });
        let Some(router) = chosen.map(|index| &snapshot.routers[index]) else {
            return answer_static(session, 404, &[], b"no route", &ctx.request_id).await.map(|_| true);
        };
        ctx.router = Arc::clone(&router.name);
        if let Some(policy) = &router.access_policy {
            use pinghub_config::access::Rejection;
            use pinghub_observe::ProtectionEvent;
            if let Err(reason) = policy.authorize(&session.as_downstream().req_header().headers) {
                let (status, event, header, body): (_, _, _, &'static [u8]) = match reason {
                    Rejection::Unauthorized => (401, ProtectionEvent::AccessUnauthorized,
                        Some(("www-authenticate", "Bearer")), b"authentication required"),
                    Rejection::Forbidden => (403, ProtectionEvent::AccessForbidden, None, b"insufficient scope"),
                    Rejection::KeysUnavailable => (503, ProtectionEvent::AccessKeysUnavailable,
                        Some(("retry-after", "60")), b"signing keys are unavailable"),
                    Rejection::RateLimited(seconds) => {
                        self.metrics.record_scoped_protection(ProtectionEvent::AccessCallerLimit, ctx.router.clone());
                        return answer_static(session, 429,
                            &[("cache-control", "no-store"), ("retry-after", &seconds.to_string())],
                            b"caller rate limit exceeded", &ctx.request_id).await.map(|_| true);
                    }
                };
                self.metrics.record_scoped_protection(event, ctx.router.clone());
                let mut headers = vec![("cache-control", "no-store")];
                headers.extend(header.filter(|_| status != 401 || policy.jwt.is_some()));
                return answer_static(session, status, &headers, body, &ctx.request_id).await.map(|_| true);
            }
            let downstream = session.as_downstream_mut().req_header_mut();
            downstream.remove_header("authorization");
            downstream.remove_header("x-api-key");
        }
        match capped_body_limit(ctx.body_limit, route_body_limit(router.middlewares.iter().map(|(_, item)| item)), ctx.sized_in, ctx.bytes_in) {
            Ok(limit) => ctx.body_limit = limit,
            Err(()) => {
                self.metrics.record_scoped_protection(pinghub_observe::ProtectionEvent::RequestBody, ctx.router.clone());
                answer_static(session, 413, &[], b"request body is too large", &ctx.request_id).await?;
                linger_request_body(session).await;
                return Ok(true);
            }
        }
        ctx.service = Arc::clone(&router.service);
        ctx.retries_left = router.retries;
        ctx.retry_statuses = Arc::clone(&router.retry_statuses);
        ctx.allow_any_method_retry = router.allow_any_method_retry;
        let sources = if sources.is_none() && router.has_rate_overrides {
            Some(request_sources(session, entry, &snapshot.trusted_proxies, peer.map(|addr| addr.ip())))
        } else {
            sources
        };
        let request = RequestMut {
            generation: snapshot.version,
            route: router.name.clone(),
            method: std::mem::take(&mut ctx.method),
            host: std::mem::take(&mut ctx.host),
            path: std::mem::take(&mut ctx.path),
            query: std::mem::take(&mut ctx.query),
            scheme: std::mem::take(&mut ctx.scheme),
            client_ip,
            headers: if router.copy_all_headers {
                header_pairs(session.as_downstream().req_header())
            } else if router.header_names.is_empty() {
                Vec::new()
            } else {
                named_header_pairs(session.as_downstream().req_header(), &router.header_names)
            },
        };
        // Route authorization, traffic limits and framing checks above
        // always run. Only build the suspended middleware state for routes
        // with a chain. Context and effects start fresh on every request.
        if router.middlewares.is_empty() {
            ctx.headers_rewritten = router.rewrites_request_headers;
            ctx.request = request;
        } else if Box::pin(self.run_chain(session, ctx, &snapshot, router, request, sources)).await? {
            return Ok(true);
        }
        let Some(service) = resolve_service(&snapshot, &router.service, &ctx.request.headers, &self.peers) else {
            self.chain.release(&mut ctx.effects);
            return answer_static(session, 503, &[("cache-control", "no-store")], b"service has no servers", &ctx.request_id).await.map(|_| true);
        };
        if ctx.retries_left == 0 {
            ctx.retries_left = service.retries;
        }
        ctx.service = Arc::clone(&service.name);
        ctx.pass_host = service.pass_host_header;
        ctx.response_limit = service.max_response_bytes;
        ctx.sticky_name = service.sticky_cookie.clone();
        if let Some(name) = &ctx.sticky_name {
            ctx.sticky_token = cookie_value(&ctx.request.headers, name);
        }
        ctx.conn_id = if ctx.lane == Lane::Http {
            self.metrics.open_connection(ctx.lane, "", ctx.client_ip, ctx.bytes_in, ctx.bytes_out)
        } else {
            self.metrics.open_connection(ctx.lane, Arc::clone(&ctx.router), ctx.client_ip, 0, 0)
        };
        ctx.live = Some(LiveConn {
            meter: (ctx.conn_id != 0).then(|| self.metrics.session_bytes(ctx.conn_id)).flatten(),
            metrics: Arc::clone(&self.metrics),
            id: ctx.conn_id,
            bytes_in: ctx.bytes_in,
            bytes_out: ctx.bytes_out,
        });
        // Only pace admitted, bounded HTTP/1 exchanges before choosing a
        // peer. Never hold up upgrades, streaming uploads or 100 Continue.
        #[cfg(target_os = "linux")]
        if let Some(fairness) = &self.fairness {
            if fairness.busy(ctx.started) && ctx.lane == Lane::Http
                && matches!(ctx.protocol.http, Some(HttpVersion::Http10 | HttpVersion::Http11))
                && ctx.bytes_in <= 8192
            {
                let req = session.as_downstream().req_header();
                if req.method != http::Method::CONNECT
                    && !req.headers.contains_key(http::header::EXPECT)
                    && !req.headers.contains_key(http::header::UPGRADE)
                    && !req.headers.contains_key(http::header::TRANSFER_ENCODING)
                {
                    ready::mark(ready::Kind::Ordinary);
                    ctx.turn = Box::pin(fairness.turn(ctx.started)).await;
                }
            }
        }
        if expects_continue(session.as_downstream().req_header()) {
            session.as_downstream_mut().write_continue_response().await?;
        }
        Ok(false)
    }

    async fn select_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let snapshot = ctx.applied.get_or_insert_with(|| self.snapshot.load_full());
        let Some(service) = snapshot.services.get(ctx.service.as_ref()) else {
            return Err(Error::explain(ErrorType::HTTPStatus(503), "unknown service"));
        };
        let upstream_material = if service.upstream_tls.is_some() {
            match upstream_tls::material_for(&self.upstream_tls, snapshot, &service.name) {
                Ok(material) => material,
                Err(()) => return Err(Error::explain(ErrorType::HTTPStatus(503), "upstream certificate could not be read")),
            }
        } else {
            None
        };
        let limit = service.health_check.as_ref().map(|health| health.fails).unwrap_or(2);
        let cap = service.max_connections.max(1);
        macro_rules! reserve_listed {
            ($($index:expr),+) => {{
                let servers = [$(self.peers.slot(&service.servers[$index], limit)),+];
                self.peers.reserve(
            &service.name,
            service.strategy,
            &servers,
                    cap,
            ctx.client_ip,
            ctx.sticky_token.as_deref(),
            &ctx.tried,
                    peers::UPSTREAM_QUEUE,
                ).await
            }};
        }
        let slot = match match service.servers.len() {
            0 => Err(false),
            1 => reserve_listed!(0),
            2 => reserve_listed!(0, 1),
            3 => reserve_listed!(0, 1, 2),
            4 => reserve_listed!(0, 1, 2, 3),
            5 => reserve_listed!(0, 1, 2, 3, 4),
            6 => reserve_listed!(0, 1, 2, 3, 4, 5),
            7 => reserve_listed!(0, 1, 2, 3, 4, 5, 6),
            8 => reserve_listed!(0, 1, 2, 3, 4, 5, 6, 7),
            _ => {
                let servers: Vec<_> = service.servers.iter().map(|server| self.peers.slot(server, limit)).collect();
                self.peers.reserve(
                    &service.name,
                    service.strategy,
                    &servers,
                    cap,
                    ctx.client_ip,
                    ctx.sticky_token.as_deref(),
                    &ctx.tried,
                    peers::UPSTREAM_QUEUE,
                ).await
            }
        } {
            Ok(slot) => slot,
            Err(true) => return Err(Error::explain(ErrorType::HTTPStatus(503), "upstream is at capacity")),
            Err(false) => return Err(Error::explain(ErrorType::HTTPStatus(503), "service has no servers")),
        };
        ctx.held_peer = Some(peers::HeldPeer::new(Arc::clone(&self.peers), Arc::clone(&slot)));
        ctx.upstream_url = Arc::clone(&slot.url);
        // The applied service is pinned across retries. A single peer has
        // no alternative to prefer, so never allocate its exclusion list.
        if ctx.retries_left > 0 && service.servers.len() > 1 {
            ctx.tried.push(Arc::clone(&slot.url));
        }
        let Some(address) = self.peers.resolve_slot(&slot).await else {
            ctx.held_peer.take();
            return Err(Error::explain(ErrorType::HTTPStatus(503), "upstream address did not resolve"));
        };
        ctx.slot = Some(slot.clone());
        let mut peer = HttpPeer::new(address, slot.target.tls, slot.target.sni.clone());
        if service.proxy_protocol {
            let tcp_peer = session.as_downstream().client_addr().and_then(|addr| addr.as_inet()).copied();
            let local = session.as_downstream().server_addr().and_then(|addr| addr.as_inet()).copied();
            let src_port = tcp_peer.filter(|addr| addr.ip() == ctx.client_ip).map(|addr| addr.port()).unwrap_or(0);
            let (dst_ip, dst_port) = local
                .filter(|addr| addr.ip().is_ipv4() == ctx.client_ip.is_ipv4())
                .map(|addr| (addr.ip(), addr.port()))
                .unwrap_or((address.ip(), address.port()));
            peer.group_key = client_group(ctx.client_ip);
            peer.options.custom_l4 = Some(Arc::new(ProxyPreface {
                header: proxy_preface(ctx.client_ip, src_port, dst_ip, dst_port),
                timeout: service.dial_timeout,
            }));
        }
        if slot.target.tls {
            if let Some(material) = &upstream_material {
                upstream_tls::apply_upstream_tls(&mut peer, material);
            }
        }
        bound_dial(&mut peer, service.dial_timeout);
        let read = if ctx.lane.streams() { service.stream_timeout } else { service.response_timeout };
        tune_upstream(&mut peer, read, ctx.lane, slot.target.tls);
        // Keep plain H1 sockets on their owning reactor. All groups still
        // share one bounded Pingora pool. Never mix worker IDs into client
        // identity keys, mTLS material or multiplexed upstream connections.
        #[cfg(target_os = "linux")]
        if !service.proxy_protocol && service.upstream_tls.is_none() {
            localize_pool(&mut peer, workers::group());
        }
        Ok(Box::new(peer))
    }

    async fn send_proxy_error(&self, session: &mut Session, error: &Error, ctx: &mut Ctx) -> FailToProxy {
        let code = proxy_error_status(error);
        if code > 0 && session.as_downstream().response_written().is_some() {
            return FailToProxy { error_code: code, can_reuse_downstream: false };
        }
        if code > 0 {
            let page = ctx.effects.error_page.as_ref().and_then(|plan| {
                status_matches(&plan.ranges, code).then(|| render_error(&plan.body, code))
            });
            let written = if let Some(page) = page {
                answer(
                    session,
                    code,
                    &[("content-type", "text/html; charset=utf-8"), ("cache-control", "no-store")],
                    page.as_bytes(),
                    &ctx.request_id,
                )
                .await
            } else if let Some(hit) = ctx.effects.cache.as_ref().and_then(|plan| self.chain.cache.stale(&plan.key)) {
                let mut reply = cached_reply(hit, shown_method(ctx), &ctx.request.headers);
                reply.cache_key = ctx.effects.cache.as_ref().map(|plan| plan.key.clone());
                let reply = self.with_cached_encoding(session, reply);
                answer_reply(session, &reply, &ctx.request_id).await
            } else {
                match code {
                    413 => answer_static(session, code, &[("cache-control", "no-store")], b"request body is too large", &ctx.request_id).await,
                    502 => answer_static(session, code, &[("cache-control", "no-store"), ("retry-after", "1")], b"upstream error 502", &ctx.request_id).await,
                    503 => answer_static(session, code, &[("cache-control", "no-store"), ("retry-after", "1")], b"upstream error 503", &ctx.request_id).await,
                    504 => answer_static(session, code, &[("cache-control", "no-store"), ("retry-after", "1")], b"upstream error 504", &ctx.request_id).await,
                    _ => {
                        let text = format!("upstream error {code}");
                        answer(session, code, &[("cache-control", "no-store")], text.as_bytes(), &ctx.request_id).await
                    }
                }
            };
            if let Err(err) = written {
                tracing::debug!("error response was not written: {err}");
            }
        }
        FailToProxy { error_code: code, can_reuse_downstream: false }
    }
}

impl ProxyHttp for Hub {
    type CTX = Ctx;

    // Compression and caching are handled by Hub's own policy-aware filters.
    // Do not construct a disabled Pingora compressor on every downstream request.
    fn init_downstream_modules(&self, _modules: &mut pingora_core::modules::http::HttpModules) {}

    fn allow_serial_h1(&self) -> bool {
        true
    }

    // No downstream modules. The body filter meters and enforces the
    // configured limit without rewriting bytes or changing framing.
    fn allow_buffered_h1(&self) -> bool {
        true
    }

    fn new_ctx(&self) -> Self::CTX {
        let snapshot = self.snapshot.load();
        let limit = pinghub_config::TrafficLimit::resolve(
            snapshot.config.traffic_protection.in_flight_requests, snapshot.config.observe.max_in_flight,
        );
        Ctx {
            permit: self.admission.try_acquire(limit),
            started: Instant::now(),
            client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            host: String::new(),
            path: String::new(),
            query: String::new(),
            method: Cow::Borrowed(""),
            scheme: Cow::Borrowed(""),
            entry: shared_name(),
            router: shared_name(),
            service: shared_name(),
            request: RequestMut {
                generation: 0,
                route: shared_name(),
                method: Cow::Borrowed(""),
                host: String::new(),
                path: String::new(),
                query: String::new(),
                scheme: Cow::Borrowed(""),
                client_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                headers: Vec::new(),
            },
            response_headers: Vec::new(),
            hide_response: Vec::new(),
            strip_request: Vec::new(),
            effects: Effects::default(),
            pass_host: true,
            sticky_name: None,
            sticky_token: None,
            retries_left: 0,
            retry_statuses: gateway_statuses(),
            allow_any_method_retry: false,
            tried: Vec::new(),
            slot: None,
            held_peer: None,
            wants_gzip: false,
            gzip: false,
            encoding: None,
            gzip_stream: None,
            cache_key: None,
            cache_ttl: 0,
            cache_max: 0,
            cache_entries: 0,
            cache_status: 0,
            cache_headers: Vec::new(),
            cache_buf: Vec::new(),
            cache_drop: false,
            cache_lead: None,
            error_body: Bytes::new(),
            error_replace: false,
            upstream_url: shared_name(),
            bytes_in: 0,
            bytes_out: 0,
            protocol: RequestProtocol::default(),
            body_limit: Some(32 * 1024 * 1024),
            response_limit: 0,
            response_seen: 0,
            request_id: ReqId::default(),
            trace_id: String::new(),
            span_id: String::new(),
            parent_span_id: String::new(),
            trace_sampled: false,
            websocket: false,
            lane: Lane::Http,
            conn_id: 0,
            live: None,
            #[cfg(target_os = "linux")]
            turn: None,
            #[cfg(target_os = "linux")]
            interactive: false,
            #[cfg(target_os = "linux")]
            stream_started: false,
            sized_in: false,
            sized_out: false,
            #[cfg(any(target_os = "linux", windows))]
            coalescing: false,
            headers_rewritten: false,
            accept_encoding: String::new(),
            listen_port: 0,
            h3_port: 0,
            applied: None,
        }
    }

    fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> impl std::future::Future<Output = Result<bool>> + Send {
        Box::pin(self.filter_request(session, ctx))
    }

    fn upstream_peer(&self, session: &mut Session, ctx: &mut Self::CTX) -> impl std::future::Future<Output = Result<Box<HttpPeer>>> + Send {
        Box::pin(self.select_peer(session, ctx))
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<Error>,
    ) -> Box<Error> {
        if let Some(slot) = &ctx.slot {
            self.peers.note_fail(slot);
        }
        self.release_peer(ctx);
        if ctx.retries_left > 0 && method_can_retry(shown_method(ctx), ctx.allow_any_method_retry) {
            ctx.retries_left -= 1;
            error.set_retry(true);
        }
        error
    }

    fn error_while_proxy(
        &self,
        _peer: &HttpPeer,
        session: &mut Session,
        mut error: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        // A client can leave after headers or cancel an in-flight request.
        // Neither event says anything about the selected upstream's health.
        if matches!(error.esource(), ErrorSource::Downstream) {
            self.release_peer(ctx);
            error.set_retry(false);
            return error;
        }
        let started = session.as_downstream().response_written().is_some();
        let replayable = !session.as_ref().retry_buffer_truncated();
        if upstream_io_error(error.etype()) {
            if let Some(slot) = &ctx.slot {
                self.peers.note_fail(slot);
            }
            self.release_peer(ctx);
            if upstream_error_can_retry(error.etype(), started, replayable, ctx.retries_left, shown_method(ctx), ctx.allow_any_method_retry) {
                ctx.retries_left -= 1;
                error.set_retry(true);
            } else {
                error.set_retry(false);
            }
            return error;
        }
        if !method_can_retry(shown_method(ctx), ctx.allow_any_method_retry) || !replayable {
            error.set_retry(false);
        } else {
            error.retry.decide_reuse(client_reused);
        }
        error
    }

    // Opt in only when the full filter below would add exactly the seven
    // identity fields. Any edits, client identity or tracing use that filter.
    fn append_only_h1(
        &self,
        session: &Session,
        ctx: &Self::CTX,
    ) -> Result<Option<pingora_http::H1Forwarding>> {
        let req = session.as_downstream().req_header();
        if ctx.headers_rewritten
            || !ctx.strip_request.is_empty()
            || ctx.websocket
            || !ctx.pass_host
            || !ctx.span_id.is_empty()
            || req.uri.path() != ctx.request.path
            || req.uri.query().unwrap_or_default() != ctx.request.query
            || session.as_downstream().digest().and_then(|d| d.ssl_digest.as_ref())
                .is_some_and(|ssl| !ssl.cert_digest.is_empty())
        {
            return Ok(None);
        }
        forwarding_fields(ctx, &req.headers).map(Some)
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream: &mut pingora_http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let current = session.as_downstream().req_header();
        if let Some(raw) = forwarded_target(current.uri.path(), current.uri.query(), &ctx.request.path, &ctx.request.query) {
        if let Ok(uri) = raw.parse::<Uri>() {
            upstream.set_uri(uri);
        }
        }
        if ctx.headers_rewritten {
        for (name, value) in &ctx.request.headers {
                if !keep_for_upstream(name, ctx.websocket) || client_cert_header(name) {
                    continue;
                }
                if value.is_empty() {
                    upstream.remove_header(name.as_str());
                continue;
            }
            let _ = upstream.insert_header(name.clone(), value.as_str());
        }
        }
        for name in &ctx.strip_request {
            upstream.remove_header(name.as_str());
        }
        if ctx.headers_rewritten {
            scrub_forwarded_request(upstream, ctx.websocket);
        } else {
            drop_spoofed_request_headers(upstream);
        }
        if ctx.websocket {
            let upgrade = header_value(&ctx.request.headers, "upgrade").unwrap_or("websocket");
            let _ = upstream.insert_header("upgrade", upgrade);
            let _ = upstream.insert_header("connection", "upgrade");
        }
        if ctx.pass_host {
            if current.version == http::Version::HTTP_2 {
                if let Some(authority) = current.uri.authority() {
                    let _ = upstream.insert_header("host", authority.as_str());
                }
            }
        } else {
            if let Some(slot) = &ctx.slot {
                let mut host_buf = [0u8; 288];
                if let Some(host) = write_display_host(&slot.target.host, slot.target.port, slot.target.tls, &mut host_buf) {
                    let _ = upstream.insert_header("host", host);
                } else {
                let host = display_host(&slot.target.host, slot.target.port, slot.target.tls);
                let _ = upstream.insert_header("host", host);
            }
        }
        }
        forwarding_fields(ctx, &upstream.headers)?.apply(upstream)?;
        if let Some(ssl) = session.as_downstream().digest().and_then(|item| item.ssl_digest.as_ref()) {
            if !ssl.cert_digest.is_empty() {
                let mut hex = [0u8; 64];
                if let Some(text) = hex_encode(&ssl.cert_digest, &mut hex) {
                    let _ = upstream.insert_header("x-client-cert-sha256", text);
                } else {
                    let fingerprint: String = ssl.cert_digest.iter().map(|byte| format!("{byte:02x}")).collect();
                    let _ = upstream.insert_header("x-client-cert-sha256", fingerprint.as_str());
                }
                if let Some(subject) = ssl.organization.as_deref().filter(|value| !value.is_empty()) {
                    let _ = upstream.insert_header("x-client-cert-subject", subject);
                }
            }
        }
        if !ctx.span_id.is_empty() {
            let mut trace_buf = [0u8; 64];
            if let Some(text) = write_traceparent(&ctx.trace_id, &ctx.span_id, &mut trace_buf) {
                let _ = upstream.insert_header("traceparent", text);
            } else {
                let _ = upstream.insert_header("traceparent", format!("00-{}-{}-01", ctx.trace_id, ctx.span_id));
            }
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream: &mut pingora_http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let status = upstream.status.as_u16();
        #[cfg(target_os = "linux")]
        if status == 101 || status >= 200 {
            ctx.turn.take();
        }
        match upstream_status_action(status, can_retry_status(ctx), &ctx.retry_statuses) {
            StatusAction::Recover => {
                if let Some(slot) = &ctx.slot {
                    self.peers.note_ok(slot);
                }
                Ok(())
            }
            StatusAction::Fail => {
                if let Some(slot) = &ctx.slot {
                    self.peers.note_fail(slot);
                }
                Ok(())
            }
            StatusAction::FailAndRetry => {
                if let Some(slot) = &ctx.slot {
                    self.peers.note_fail(slot);
                }
                self.release_peer(ctx);
                ctx.retries_left = ctx.retries_left.saturating_sub(1);
                let mut error = Error::explain(ErrorType::HTTPStatus(status), "upstream status can be retried");
                error.set_retry(true);
                Err(error)
            }
        }
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        upstream: &mut pingora_http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let response_scan = scan_response(upstream, HEADER_BUDGET);
        if response_scan.bytes > HEADER_BUDGET || response_scan.count > HEADER_COUNT {
            clear_response_headers(upstream);
            let _ = upstream.set_status(502);
            upstream.remove_header("content-length");
            upstream.remove_header("content-encoding");
            let _ = upstream.insert_header("content-type", "text/plain; charset=utf-8");
            let _ = upstream.insert_header("cache-control", "no-store");
            ctx.error_body = Bytes::from_static(b"upstream headers are too large");
            ctx.error_replace = true;
            ctx.cache_drop = true;
            ctx.gzip = false;
            ctx.encoding = None;
            ctx.bytes_out = ctx.error_body.len() as u64;
            ctx.sized_out = true;
            return Ok(());
        }
        if response_scan.ambiguous() {
            clear_response_headers(upstream);
            let _ = upstream.set_status(502);
            upstream.remove_header("content-length");
            upstream.remove_header("content-encoding");
            upstream.remove_header("transfer-encoding");
            let _ = upstream.insert_header("content-type", "text/plain; charset=utf-8");
            let _ = upstream.insert_header("cache-control", "no-store");
            ctx.error_body = Bytes::from_static(b"upstream framing is ambiguous");
            ctx.error_replace = true;
            ctx.cache_drop = true;
            ctx.gzip = false;
            ctx.encoding = None;
            ctx.bytes_out = ctx.error_body.len() as u64;
            ctx.sized_out = true;
            return Ok(());
        }
        let status = upstream.status.as_u16();
        if (100..200).contains(&status) && status != 101 {
            return Ok(());
        }
        hide_named_headers(upstream, &ctx.hide_response);
        for (name, value) in &ctx.response_headers {
            let _ = upstream.insert_header(name.clone(), value.as_str());
        }
        if let Some(rate) = ctx.effects.rate {
            write_rate_headers(upstream, &rate);
        }
        if let Some(plan) = &ctx.effects.error_page {
            if status_matches(&plan.ranges, status) {
                ctx.error_replace = true;
                ctx.error_body = Bytes::from(render_error(&plan.body, status).into_bytes());
                ctx.cache_drop = true;
                ctx.gzip = false;
                ctx.encoding = None;
                upstream.remove_header("content-length");
                upstream.remove_header("content-encoding");
                let _ = upstream.insert_header("content-type", "text/html; charset=utf-8");
                let _ = upstream.insert_header("cache-control", "no-store");
            }
        }
        if !ctx.error_replace && matches!(status, 500 | 502 | 503 | 504) {
            if let Some(plan) = &ctx.effects.cache {
                if let Some(hit) = self.chain.cache.stale(&plan.key) {
                    let _ = upstream.set_status(hit.status);
                    upstream.remove_header("content-length");
                    upstream.remove_header("content-encoding");
                    for (name, value) in hit.headers.iter() {
                        if hop_by_hop(name) || name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("content-encoding") || name.eq_ignore_ascii_case("x-cache") {
                            continue;
                        }
                        let _ = upstream.insert_header(name.as_ref().to_owned(), value.as_ref());
                    }
                    let kind = hit
                        .headers
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                        .map(|(_, value)| value.as_ref())
                        .unwrap_or("");
                    let accepts = accepted_encoding(ctx);
                    let encoding = chosen_encoding(accepts).filter(|_| should_compress(kind, Lane::Http, Some(hit.body.len())));
                    let (page, encoded) = match encoding {
                        Some(encoding) => {
                            let name = encoding_name(encoding);
                            if let Some(saved) = self.chain.cache.encoded(&plan.key, name) {
                                (shared_bytes(saved), Some(name))
                            } else {
                                let compressed = compress_full(hit.body.as_ref(), encoding);
                                if compressed.len() < hit.body.len() {
                                    let shared = Arc::new(compressed);
                                    self.chain.cache.remember_encoded(&plan.key, name, Arc::clone(&shared));
                                    (shared_bytes(shared), Some(name))
                                } else {
                                    (shared_bytes(Arc::clone(&hit.body)), None)
                                }
                            }
                        }
                        None => (shared_bytes(Arc::clone(&hit.body)), None),
                    };
                    if let Some(name) = encoded {
                        let _ = upstream.insert_header("content-encoding", name);
                        weaken_response_etag(upstream);
                        if upstream.headers.get("vary").is_none() {
                            let _ = upstream.insert_header("vary", "accept-encoding");
                        }
                    }
                    let _ = upstream.insert_header("content-length", page.len().to_string());
                    let _ = upstream.insert_header("x-cache", "STALE");
                    let _ = upstream.insert_header("age", hit.age_secs.to_string());
                    ctx.bytes_out = page.len() as u64;
                    ctx.sized_out = true;
                    ctx.error_body = page;
                    ctx.error_replace = true;
                    ctx.cache_drop = true;
                    ctx.gzip = false;
                    ctx.encoding = None;
                }
            }
        }
        if let Some(plan) = ctx.effects.cache.as_ref() {
            if !ctx.error_replace {
            let _ = upstream.insert_header("x-cache", "MISS");
            }
            let has_cookie = if response_scan.reusable(&ctx.response_headers) {
                response_scan.set_cookie
            } else {
                upstream.headers.get("set-cookie").is_some()
            };
            if !ctx.error_replace && ctx.request.method != "HEAD" && cacheable_status(status) && !has_cookie {
                if let Some(ttl) = cache_ttl(&cache_decision_headers(upstream), plan.ttl_seconds) {
                    ctx.cache_key = Some(plan.key.clone());
                    ctx.cache_status = status;
                    ctx.cache_ttl = ttl;
                    ctx.cache_max = plan.max_object_bytes as usize;
                    ctx.cache_entries = plan.max_entries;
                    ctx.cache_headers = stored_response_headers(upstream);
                }
            }
        }
        if let Some(name) = &ctx.sticky_name {
            if let Some(slot) = &ctx.slot {
                let mut cookie_buf = [0u8; 160];
                let cookie = sticky_cookie(&mut cookie_buf, name, &slot.sticky);
                let _ = upstream.append_header("set-cookie", cookie.as_ref());
            }
        }
        let looked_up_type;
        let (already, kind, length) = if response_scan.reusable(&ctx.response_headers) && !ctx.error_replace {
            (
                response_scan.encoding,
                response_scan.content_type().unwrap_or(""),
                response_scan.length.map(|value| value as usize),
            )
        } else {
            looked_up_type = upstream.headers.get("content-type").and_then(|value| value.to_str().ok()).unwrap_or("");
            (
                upstream.headers.get("content-encoding").is_some(),
                looked_up_type,
                upstream.headers.get("content-length").and_then(|value| value.to_str().ok()).and_then(|value| value.parse::<usize>().ok()),
            )
        };
        if let Some(length) = length {
            ctx.bytes_out = length as u64;
            ctx.sized_out = true;
        }
        if length == Some(0) {
            if let Some(key) = ctx.cache_key.take() {
                self.chain.cache.insert(
                    key,
                    ctx.cache_status,
                    std::mem::take(&mut ctx.cache_headers),
                    Vec::new(),
                    Duration::from_secs(ctx.cache_ttl),
                    ctx.cache_entries,
                );
                self.end_cache_lead(ctx);
            }
        }
        let mime = media_type(kind);
        #[cfg(target_os = "linux")]
        {
            let switched = ctx.websocket && status == 101;
            let grpc = status == 200 && is_native_grpc(mime);
            ctx.interactive = switched || grpc
                || (status == 200 && mime.eq_ignore_ascii_case("text/event-stream"));
            // An accepted upgrade and a native H2 response own their task
            // until close. A reusable H1 response must not acquire this hint.
            if self.fairness.is_some() && ctx.interactive {
                let dedicated = switched || (grpc && ctx.protocol.http == Some(HttpVersion::Http2));
                ready::mark(if dedicated { ready::Kind::Accepted } else { ready::Kind::Other });
            }
        }
        if is_native_grpc(mime) {
            ctx.protocol.grpc = Some(grpc_outcome(&upstream.headers));
        }
        let upgraded = if ctx.lane == Lane::Http && starts_with_ignore_ascii(mime, "text/event-stream") {
            Some(Lane::Sse)
        } else if ctx.lane == Lane::Http && starts_with_ignore_ascii(mime, "application/grpc") {
            Some(Lane::Grpc)
        } else {
            None
        };
        if let Some(lane) = upgraded {
            ctx.lane = lane;
            if ctx.conn_id == 0 {
                let id = self.metrics.promote_http(lane, Arc::clone(&ctx.router), ctx.client_ip, 0, 0);
                ctx.conn_id = id;
                if let Some(live) = ctx.live.as_mut() {
                    live.id = id;
                    live.meter = self.metrics.session_bytes(id);
                }
            } else {
                self.metrics.set_lane(ctx.conn_id, lane);
            }
        }
        if ctx.response_limit > 0 && !ctx.lane.streams() && !ctx.error_replace {
            if let Some(len) = length {
                if len as u64 > ctx.response_limit {
                    clear_response_headers(upstream);
                    let _ = upstream.set_status(502);
                    upstream.remove_header("content-length");
                    upstream.remove_header("content-encoding");
                    let _ = upstream.insert_header("content-type", "text/plain; charset=utf-8");
                    let _ = upstream.insert_header("cache-control", "no-store");
                    ctx.error_body = Bytes::from_static(b"upstream response is too large");
                    ctx.error_replace = true;
                    ctx.cache_drop = true;
                    ctx.gzip = false;
                    ctx.encoding = None;
                    ctx.bytes_out = ctx.error_body.len() as u64;
                    ctx.sized_out = true;
                    return Ok(());
                }
            }
        }
        if ctx.wants_gzip && !ctx.error_replace && !already && compressible(mime, ctx.lane, length) {
            if let Some(encoding) = chosen_encoding(accepted_encoding(ctx)) {
                ctx.encoding = Some(encoding);
                ctx.gzip = true;
                ctx.bytes_out = 0;
                ctx.sized_out = false;
                upstream.remove_header("content-length");
                let _ = upstream.insert_header("content-encoding", encoding_name(encoding));
                weaken_response_etag(upstream);
                let _ = upstream.insert_header("vary", "accept-encoding");
            }
        }
        if let Ok(value) = http::HeaderValue::from_str(ctx.request_id.as_str()) {
            upstream.insert_static(const { pingora_http::StaticName::new("x-request-id") }, value)?;
        }
        if ctx.h3_port != 0 {
            if let Some(value) = alt_svc_value(ctx.h3_port) {
                let _ = upstream.insert_static(const { pingora_http::StaticName::new("alt-svc") }, value);
            }
        }
        // Examine the final field names, including middleware and cached
        // replacements. Never infer that the incoming scan is still current.
        let ordinary = ordinary_response_fields(&upstream.headers);
        if let Some(slot) = ctx.slot.as_ref().filter(|_| !ordinary) {
            if let Some(location) = upstream.headers.get(http::header::LOCATION).and_then(|value| value.to_str().ok()) {
                if let Some(rewritten) = rewrite_location(location, &slot.target.host, slot.target.port, shown_scheme(ctx), shown_host(ctx)) {
                    let _ = upstream.insert_header("location", rewritten);
                }
            }
            rewrite_cookie_domains(upstream, &slot.target.host, shown_host(ctx), shown_scheme(ctx).eq_ignore_ascii_case("https"));
        }
        if ordinary {
            stamp_server(upstream);
        } else {
            strip_response_hops(upstream);
            hide_origin_identity(upstream);
        }
        add_hsts(upstream, shown_scheme(ctx), shown_host(ctx));
        let via = if ordinary { http::HeaderValue::from_static("1.1 pinghub") } else { stamp_via(&upstream.headers) };
        upstream.insert_static(const { pingora_http::StaticName::new("via") }, via)?;
        Ok(())
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(chunk) = body.as_ref() {
            if let Some(meter) = ctx.live.as_ref().and_then(|live| live.meter.as_ref()) {
                meter.add_inbound(chunk.len() as u64);
            }
            if !ctx.sized_in {
                ctx.bytes_in = ctx.bytes_in.saturating_add(chunk.len() as u64);
                if ctx.body_limit.is_some_and(|limit| ctx.bytes_in > limit) {
                    self.metrics.record_scoped_protection(pinghub_observe::ProtectionEvent::RequestBody, ctx.router.clone());
                    return Err(Error::explain(ErrorType::HTTPStatus(413), "request body is too large"));
                }
            }
        }
        Ok(())
    }

    fn upstream_response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<std::time::Duration>> {
        if let Some(chunk) = body.as_ref() {
            if !ctx.sized_out && !ctx.gzip && !ctx.error_replace {
                ctx.bytes_out = ctx.bytes_out.saturating_add(chunk.len() as u64);
            }
            if ctx.response_limit > 0 && !ctx.lane.streams() && !ctx.error_replace {
                ctx.response_seen = ctx.response_seen.saturating_add(chunk.len() as u64);
                if ctx.response_seen > ctx.response_limit {
                    return Err(Error::explain(ErrorType::HTTPStatus(502), "upstream response is too large"));
                }
            }
        }
        if ctx.error_replace {
            body.take();
            if !end_of_stream {
                *body = None;
                return Ok(None);
            }
            let page = std::mem::take(&mut ctx.error_body);
            ctx.bytes_out = page.len() as u64;
            *body = Some(page);
            return Ok(None);
        }
        if ctx.cache_key.is_some() && !ctx.cache_drop {
            if let Some(chunk) = body.as_ref() {
                let hint = if ctx.sized_out { ctx.bytes_out.min(ctx.cache_max as u64) as usize } else { 0 };
                if !remember_cache_chunk(&mut ctx.cache_buf, chunk, ctx.cache_max, hint) {
                    ctx.cache_drop = true;
                }
            }
            if end_of_stream && !ctx.cache_drop && shown_method(ctx) == "GET" {
                if let Some(key) = ctx.cache_key.take() {
                    self.chain.cache.insert(
                        key,
                        ctx.cache_status,
                        std::mem::take(&mut ctx.cache_headers),
                        std::mem::take(&mut ctx.cache_buf),
                        Duration::from_secs(ctx.cache_ttl),
                        ctx.cache_entries,
                    );
                    self.end_cache_lead(ctx);
                }
            }
        }
        if !ctx.gzip {
            return Ok(None);
        }
        if ctx.gzip_stream.is_none() {
            ctx.gzip_stream = Some(match ctx.encoding {
                Some(ContentEncoding::Zstd) => StreamingGzip::zstd(),
                Some(ContentEncoding::Brotli) => StreamingGzip::brotli(),
                _ => StreamingGzip::gzip(),
            });
        }
        let mut compressed = if let Some(chunk) = body.take() {
            ctx.gzip_stream.as_mut().expect("gzip stream").push(&chunk)
        } else {
            Vec::new()
        };
        if end_of_stream {
            if let Some(stream) = ctx.gzip_stream.take() {
                compressed.extend(stream.finish());
            }
        }
        if compressed.is_empty() {
            *body = None;
            return Ok(None);
        }
        ctx.bytes_out = ctx.bytes_out.saturating_add(compressed.len() as u64);
        *body = Some(Bytes::from(compressed));
        Ok(None)
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        // Pingora filters a batch before writing it. Only coalesce a complete
        // small reply when its header is still in that same batch. Never wait
        // for another upstream read or hold back a streaming response.
        #[cfg(any(target_os = "linux", windows))]
        if _end_of_stream && ctx.lane == Lane::Http && !ctx.websocket
            && ctx.sized_out && (1..=65536).contains(&ctx.bytes_out)
            && body.as_ref().is_some_and(|b| b.len() as u64 == ctx.bytes_out)
            && _session.as_downstream().response_written().is_none()
            && _session.as_downstream_mut().is_body_done()
        {
            if let Some(plain) = front::plain_stream(_session) {
                plain.arm(true);
                ctx.coalescing = true;
            }
        }
        #[cfg(target_os = "linux")]
        if ctx.interactive && !ctx.stream_started && !_end_of_stream
            && body.as_ref().is_some_and(|b| !b.is_empty())
        {
            ready::stream_data();
        }
        if let Some((meter, chunk)) = ctx.live.as_ref()
            .and_then(|live| live.meter.as_ref()).zip(body.as_ref())
        {
            meter.add_outbound(chunk.len() as u64);
            #[cfg(target_os = "linux")]
            if ctx.interactive && !chunk.is_empty() {
                if ctx.stream_started {
                    if let Some(fairness) = &self.fairness {
                        fairness.progress(Instant::now());
                    }
                }
                ctx.stream_started = true;
            }
        }
        Ok(None)
    }

    async fn response_trailer_filter(
        &self,
        _session: &mut Session,
        trailers: &mut http::HeaderMap,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Bytes>> {
        if ctx.protocol.grpc.is_some() {
            ctx.protocol.grpc = Some(grpc_outcome(trailers));
        }
        Ok(None)
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        #[cfg(any(target_os = "linux", windows))]
        if ctx.coalescing {
            if let Some(plain) = front::plain_stream(session) {
                plain.arm(false);
            }
        }
        self.end_cache_lead(ctx);
        if let Some(mut live) = ctx.live.take() {
            live.bytes_in = ctx.bytes_in;
            live.bytes_out = ctx.bytes_out;
            ctx.conn_id = 0;
            drop(live);
        }
        self.release_peer(ctx);
        self.chain.release(&mut ctx.effects);
        let status = session
            .as_downstream()
            .response_written()
            .map(|header| header.status.as_u16())
            .unwrap_or(502);
        let duration_ms = ctx.started.elapsed().as_millis() as u64;
        let shared_router = if ctx.router.is_empty() { dash_router() } else { Arc::clone(&ctx.router) };
        let router = shared_router.as_ref();
        if error.is_some() && ctx.protocol.grpc.is_some() {
            ctx.protocol.grpc = Some(GrpcOutcome::INTERRUPTED);
        }
        self.metrics.record_request(&shared_router, status, duration_ms, ctx.bytes_in, ctx.bytes_out, ctx.protocol);
        if self.metrics.inspector_enabled() {
            self.metrics.record_inspected(pinghub_observe::RequestSummary {
                at_ms: now_millis(),
                route: shared_router.to_string(),
                status,
                duration_ms,
                protocol: ctx.lane.as_str(),
                http_version: ctx.protocol.http.map(HttpVersion::as_str),
                grpc_status: ctx.protocol.grpc.map(GrpcOutcome::as_str),
                bytes_in: ctx.bytes_in,
                bytes_out: ctx.bytes_out,
            });
        }

        if ctx.trace_sampled {
            let start = ctx.started.elapsed();
            let end = unix_nanos();
            let start_ns = end.saturating_sub(start.as_nanos());
            let method = shown_method(ctx);
            let host = shown_host(ctx);
            let path = shown_path(ctx);
            self.traces.record(pinghub_observe::TraceSpan {
                trace_id: ctx.trace_id.clone(),
                span_id: ctx.span_id.clone(),
                parent_span_id: ctx.parent_span_id.clone(),
                name: format!("{method} {}", clip(path, 120)),
                start_unix_ns: start_ns,
                end_unix_ns: end,
                status,
                method: clip(method, 16),
                host: clip(host, 120),
                path: clip(path, 160),
                router: clip(router, 80),
                upstream: clip(&ctx.upstream_url, 160),
            });
        }
        if self.logs.active() {
        self.logs.publish(AccessEvent {
            at_unix_ms: now_millis(),
                router: router.to_string(),
                service: ctx.service.to_string(),
                host: take_owned(&mut ctx.host, &mut ctx.request.host),
                method: take_shown_method(ctx),
                path: take_owned(&mut ctx.path, &mut ctx.request.path),
            status,
            duration_ms,
            client_ip: ctx.client_ip.to_string(),
                upstream: ctx.upstream_url.to_string(),
                request_id: ctx.request_id.as_str().to_string(),
            bytes_in: ctx.bytes_in,
            bytes_out: ctx.bytes_out,
        });
        } else {
            return_route_text(
                std::mem::take(&mut ctx.request.host),
                std::mem::take(&mut ctx.request.path),
            );
        }
    }

    fn fail_to_proxy(&self, session: &mut Session, error: &Error, ctx: &mut Self::CTX) -> impl std::future::Future<Output = FailToProxy> + Send {
        Box::pin(self.send_proxy_error(session, error, ctx))
    }
}

pub(crate) fn resolve_service<'a>(
    snapshot: &'a CompiledSnapshot,
    start: &str,
    headers: &[(String, String)],
    peers: &PeerTable,
) -> Option<&'a CompiledService> {
    let first = snapshot.services.get(start)?;
    if first.children.is_empty() {
        return Some(first);
    }
    let mut name = start.to_string();
    for _ in 0..4 {
        let service = snapshot.services.get(&name)?;
        if service.children.is_empty() {
            return Some(service);
        }
        let pinned = service.pin.as_ref().and_then(|pin| {
            let matches = header_value(headers, &pin.header).is_some_and(|value| value == pin.value);
            (matches && snapshot.services.contains_key(&pin.service)).then(|| pin.service.clone())
        });
        name = if let Some(next) = pinned {
            next
        } else {
            let ticket = peers.next_ticket(&service.name);
            let pairs: Vec<(&str, u32)> = service.children.iter().map(|child| (child.name.as_str(), child.weight)).collect();
            peers::pick_child(&pairs, ticket)?.to_string()
        };
    }
    None
}

fn fire_mirrors(request: &RequestMut, mirrors: &[MirrorPlan]) {
    for plan in mirrors {
        if !sample(plan.percent) {
            continue;
        }
        let Some(permit) = mirror::admit() else { continue };
        let address = plan.address.clone();
        let include = plan.include_body;
        let method = request.method.clone();
        let path = if request.query.is_empty() {
            request.path.clone()
        } else {
            format!("{}?{}", request.path, request.query)
        };
        let headers = request.headers.clone();
        tokio::spawn(async move {
            mirror::send(&address, &method, &path, &headers, include).await;
            drop(permit);
        });
    }
}

fn forwarded_target(original_path: &str, original_query: Option<&str>, path: &str, query: &str) -> Option<String> {
    let path = if path.is_empty() { "/" } else { path };
    let original_query = original_query.unwrap_or("");
    if original_path == path && original_query == query {
        return None;
    }
    if query.is_empty() {
        Some(path.to_string())
    } else {
        Some(format!("{path}?{query}"))
    }
}

fn take_owned(primary: &mut String, fallback: &mut String) -> String {
    if !primary.is_empty() {
        std::mem::take(primary)
    } else {
        std::mem::take(fallback)
    }
}

fn take_shown_method(ctx: &mut Ctx) -> String {
    let method = if ctx.method.as_ref().is_empty() {
        std::mem::take(&mut ctx.request.method)
    } else {
        std::mem::take(&mut ctx.method)
    };
    method.into_owned()
}

fn shown_method(ctx: &Ctx) -> &str {
    if !ctx.method.is_empty() { ctx.method.as_ref() } else { ctx.request.method.as_ref() }
}

fn borrowed_scheme(https: bool) -> Cow<'static, str> {
    Cow::Borrowed(if https { "https" } else { "http" })
}

fn static_method(method: &str) -> Cow<'static, str> {
    match method {
        "GET" => Cow::Borrowed("GET"),
        "POST" => Cow::Borrowed("POST"),
        "PUT" => Cow::Borrowed("PUT"),
        "PATCH" => Cow::Borrowed("PATCH"),
        "DELETE" => Cow::Borrowed("DELETE"),
        "HEAD" => Cow::Borrowed("HEAD"),
        "OPTIONS" => Cow::Borrowed("OPTIONS"),
        "TRACE" => Cow::Borrowed("TRACE"),
        "CONNECT" => Cow::Borrowed("CONNECT"),
        other => Cow::Owned(other.to_string()),
    }
}

fn shown_host(ctx: &Ctx) -> &str {
    if !ctx.host.is_empty() { ctx.host.as_str() } else { ctx.request.host.as_str() }
}

fn shown_path(ctx: &Ctx) -> &str {
    if !ctx.path.is_empty() { ctx.path.as_str() } else { ctx.request.path.as_str() }
}

fn shown_scheme(ctx: &Ctx) -> &str {
    if !ctx.scheme.is_empty() { ctx.scheme.as_ref() } else { ctx.request.scheme.as_ref() }
}

#[cfg(test)]
fn adopt_rewritten(current: &mut String, next: &str) {
    if current != next {
        current.clear();
        current.push_str(next);
    }
}

fn sample(percent: u8) -> bool {
    if percent == 0 {
        return false;
    }
    if percent >= 100 {
        return true;
    }
    static TICK: AtomicU32 = AtomicU32::new(0);
    TICK.fetch_add(1, Ordering::Relaxed) % 100 < u32::from(percent)
}

/// Cache-Control and Vary decide whether the response is stored. The other headers stay unread.
fn cache_decision_headers(upstream: &pingora_http::ResponseHeader) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for name in ["cache-control", "vary"] {
        for value in upstream.headers.get_all(name) {
            if let Ok(text) = value.to_str() {
                out.push((name.to_string(), text.to_string()));
            }
        }
    }
    out
}

fn stored_response_headers(upstream: &pingora_http::ResponseHeader) -> Vec<(String, String)> {
    upstream
        .headers
        .iter()
        .filter_map(|(name, value)| {
            let name = name.as_str();
            if hop_by_hop(name) || name.eq_ignore_ascii_case("x-cache") || name.eq_ignore_ascii_case("set-cookie") {
                return None;
            }
            value.to_str().ok().map(|value| (name.to_string(), value.to_string()))
        })
        .collect()
}

fn proxy_error_status(error: &Error) -> u16 {
    match error.etype() {
        ErrorType::HTTPStatus(code) => *code,
        _ => match error.esource() {
            ErrorSource::Upstream => match error.etype() {
                ErrorType::ConnectTimedout | ErrorType::TLSHandshakeTimedout
                | ErrorType::ReadTimedout | ErrorType::WriteTimedout => 504,
                _ => 502,
            },
            ErrorSource::Downstream => match error.etype() {
                ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed => 0,
                _ => 400,
            },
            ErrorSource::Internal | ErrorSource::Unset => 500,
        },
    }
}

struct GzipSink(Vec<u8>);

impl std::io::Write for GzipSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum Encoder {
    Gzip(GzEncoder<GzipSink>),
    // The Brotli writer alone is over 5 KiB on x86-64. Keep that storage
    // out of every request until Brotli is actually selected.
    Brotli(Box<brotli::CompressorWriter<GzipSink>>),
    Zstd(zstd::stream::write::Encoder<'static, GzipSink>),
}

const COMPRESS_CHUNK: usize = 8 * 1024;

struct StreamingGzip {
    encoder: Option<Encoder>,
}

fn prepared_sink() -> GzipSink {
    let mut buf = Vec::new();
    buf.reserve(COMPRESS_CHUNK);
    GzipSink(buf)
}

fn take_output(buf: &mut Vec<u8>) -> Vec<u8> {
    let out = std::mem::take(buf);
    buf.reserve(COMPRESS_CHUNK);
    out
}

impl StreamingGzip {
    fn gzip() -> Self {
        Self { encoder: Some(Encoder::Gzip(GzEncoder::new(prepared_sink(), Compression::fast()))) }
    }

    fn brotli() -> Self {
        let writer = brotli::CompressorWriter::new(prepared_sink(), 4096, 4, 18);
        Self { encoder: Some(Encoder::Brotli(Box::new(writer))) }
    }

    fn zstd() -> Self {
        Self { encoder: Some(Encoder::Zstd(zstd::stream::write::Encoder::new(prepared_sink(), 3).expect("zstd level"))) }
    }

    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
    use std::io::Write;
        match self.encoder.as_mut() {
            Some(Encoder::Gzip(encoder)) => {
                let _ = encoder.write_all(chunk);
                let _ = encoder.flush();
                take_output(&mut encoder.get_mut().0)
            }
            Some(Encoder::Brotli(encoder)) => {
                let _ = encoder.write_all(chunk);
                let _ = encoder.flush();
                take_output(&mut encoder.get_mut().0)
            }
            Some(Encoder::Zstd(encoder)) => {
                let _ = encoder.write_all(chunk);
                let _ = encoder.flush();
                take_output(&mut encoder.get_mut().0)
            }
            None => Vec::new(),
        }
    }

    fn finish(mut self) -> Vec<u8> {
        match self.encoder.take() {
            Some(Encoder::Gzip(encoder)) => encoder.finish().map(|sink| sink.0).unwrap_or_default(),
            Some(Encoder::Brotli(encoder)) => encoder.into_inner().0,
            Some(Encoder::Zstd(encoder)) => encoder.finish().map(|sink| sink.0).unwrap_or_default(),
            None => Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContentEncoding {
    Zstd,
    Brotli,
    Gzip,
}

fn weaken_etag_list(headers: &mut [(Arc<str>, Arc<str>)]) {
    if let Some((_, value)) = headers.iter_mut().find(|(name, _)| name.eq_ignore_ascii_case("etag")) {
        let weak = {
            let trimmed = value.trim();
            if trimmed.get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case("W/")) {
                None
            } else {
                Some(format!("W/{trimmed}"))
            }
        };
        if let Some(weak) = weak {
            *value = Arc::from(weak);
        }
    }
}

fn weaken_response_etag(header: &mut pingora_http::ResponseHeader) {
    let Some(value) = header.headers.get("etag").and_then(|value| value.to_str().ok()) else { return };
    let trimmed = value.trim();
    if !trimmed.get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case("W/")) {
        let _ = header.insert_header("etag", format!("W/{trimmed}"));
    }
}

fn encoding_name(encoding: ContentEncoding) -> &'static str {
    match encoding {
        ContentEncoding::Zstd => "zstd",
        ContentEncoding::Brotli => "br",
        ContentEncoding::Gzip => "gzip",
    }
}

fn remember_cache_chunk(buf: &mut Vec<u8>, chunk: &[u8], max: usize, hint: usize) -> bool {
    if buf.len().saturating_add(chunk.len()) > max {
        *buf = Vec::new();
        return false;
    }
    if buf.is_empty() && hint > buf.capacity() && hint <= max {
        buf.reserve_exact(hint);
    }
    buf.extend_from_slice(chunk);
    true
}

fn should_compress(kind: &str, lane: Lane, length: Option<usize>) -> bool {
    compressible(media_type(kind), lane, length)
}

fn compressible(mime: &str, lane: Lane, length: Option<usize>) -> bool {
    if lane.streams() || length.is_some_and(|value| value < COMPRESS_MIN) {
        return false;
    }
    if mime.is_empty() || mime.eq_ignore_ascii_case("text/event-stream") {
        return false;
    }
    starts_with_ignore_ascii(mime, "text/")
        || ends_with_ignore_ascii(mime, "+json")
        || ends_with_ignore_ascii(mime, "+xml")
        || mime.eq_ignore_ascii_case("application/json")
        || mime.eq_ignore_ascii_case("application/javascript")
        || mime.eq_ignore_ascii_case("application/xml")
        || mime.eq_ignore_ascii_case("application/xhtml+xml")
        || mime.eq_ignore_ascii_case("application/wasm")
        || mime.eq_ignore_ascii_case("image/svg+xml")
}

fn chosen_encoding(header: &str) -> Option<ContentEncoding> {
    let mut zstd_q: Option<f32> = None;
    let mut brotli_q: Option<f32> = None;
    let mut gzip_q: Option<f32> = None;
    for part in header.split(',') {
        let mut bits = part.split(';');
        let Some(name) = bits.next() else { continue };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let mut quality = 1.0;
        for param in bits {
            let param = param.trim();
            if let Some(value) = param.strip_prefix("q=") {
                quality = value.parse().unwrap_or(0.0);
            }
        }
        if quality <= 0.0 {
            continue;
        }
        if name.eq_ignore_ascii_case("zstd") {
            zstd_q = Some(quality);
        } else if name.eq_ignore_ascii_case("br") {
            brotli_q = Some(quality);
        } else if name.eq_ignore_ascii_case("gzip") {
            gzip_q = Some(quality);
        } else if name == "*" {
            if zstd_q.is_none() {
                zstd_q = Some(quality);
            }
            if brotli_q.is_none() {
                brotli_q = Some(quality);
            }
            if gzip_q.is_none() {
                gzip_q = Some(quality);
            }
        }
    }
    let mut best: Option<(f32, ContentEncoding)> = None;
    for (quality, encoding) in [
        (zstd_q, ContentEncoding::Zstd),
        (brotli_q, ContentEncoding::Brotli),
        (gzip_q, ContentEncoding::Gzip),
    ] {
        let Some(quality) = quality else { continue };
        if best.is_none_or(|(score, _)| quality > score) {
            best = Some((quality, encoding));
        }
    }
    best.map(|(_, encoding)| encoding)
}

#[cfg(test)]
struct SharedBody(Arc<Vec<u8>>);

#[cfg(test)]
impl AsRef<[u8]> for SharedBody {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

struct SharedSpan {
    body: Arc<Vec<u8>>,
    start: usize,
    end: usize,
}

impl AsRef<[u8]> for SharedSpan {
    fn as_ref(&self) -> &[u8] {
        let end = self.end.min(self.body.len());
        let start = self.start.min(end);
        &self.body[start..end]
    }
}

fn shared_bytes(body: Arc<Vec<u8>>) -> Bytes {
    let end = body.len();
    Bytes::from_owner(SharedSpan { body, start: 0, end })
}

fn compress_full(body: &[u8], encoding: ContentEncoding) -> Vec<u8> {
    let mut stream = match encoding {
        ContentEncoding::Zstd => StreamingGzip::zstd(),
        ContentEncoding::Brotli => StreamingGzip::brotli(),
        ContentEncoding::Gzip => StreamingGzip::gzip(),
    };
    let mut out = stream.push(body);
    out.extend(stream.finish());
    out
}

async fn answer_reply(session: &mut Session, reply: &Reply, request_id: &str) -> Result<()> {
    let accept = session
        .as_downstream()
        .req_header()
        .headers
        .get("accept-encoding")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let content_type = reply
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                        .map(|(_, value)| value.as_ref())
        .unwrap_or("");
    let already_encoded = reply.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-encoding"));
    let encoding = if matches!(reply.status, 206 | 304 | 416) || reply.body.is_empty() || already_encoded {
        None
    } else {
        chosen_encoding(accept).filter(|_| should_compress(content_type, Lane::Http, Some(reply.body.len())))
    };
    if let Some(encoding) = encoding {
        let compressed = compress_full(&reply.body, encoding);
        if compressed.len() < reply.body.len() {
            let mut owned: Vec<(Arc<str>, Arc<str>)> = reply
                .headers
                .iter()
                .filter(|(name, _)| !name.eq_ignore_ascii_case("content-length"))
                .map(|(name, value)| (Arc::clone(name), Arc::clone(value)))
                .collect();
            owned.push((Arc::from("content-encoding"), Arc::from(encoding_name(encoding))));
            weaken_etag_list(&mut owned);
            if !owned.iter().any(|(name, _)| name.eq_ignore_ascii_case("vary")) {
                owned.push(("vary".into(), "accept-encoding".into()));
            }
            let headers: Vec<(&str, &str)> = owned.iter().map(|(name, value)| (name.as_ref(), value.as_ref())).collect();
            return answer_bytes(session, reply.status, &headers, Bytes::from(compressed), request_id).await;
        }
    }
    let headers: Vec<(&str, &str)> = reply.headers.iter().map(|(name, value)| (name.as_ref(), value.as_ref())).collect();
    let (start, end) = reply.span.unwrap_or((0, reply.body.len()));
    answer_bytes(
        session,
        reply.status,
        &headers,
        Bytes::from_owner(SharedSpan { body: Arc::clone(&reply.body), start, end }),
        request_id,
    )
    .await
}

const LINGER_BYTES: usize = 64 * 1024;
const LINGER_BUDGET: Duration = Duration::from_millis(200);

/// After a refusal, read the body that is already arriving, then stop.
/// A rejected upload is not pulled in for its whole length.
async fn linger_request_body(session: &mut Session) {
    let deadline = tokio::time::Instant::now() + LINGER_BUDGET;
    let mut discarded = 0usize;
    loop {
        if discarded >= LINGER_BYTES {
            break;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let wait = remaining.min(Duration::from_millis(20));
        match tokio::time::timeout(wait, session.as_downstream_mut().read_request_body()).await {
            Ok(Ok(Some(chunk))) if !chunk.is_empty() => discarded = discarded.saturating_add(chunk.len()),
            _ => break,
        }
    }
}

async fn answer(session: &mut Session, status: u16, headers: &[(&str, &str)], body: &[u8], request_id: &str) -> Result<()> {
    answer_with(session, status, headers, Bytes::copy_from_slice(body), request_id).await
}

async fn answer_static(session: &mut Session, status: u16, headers: &[(&str, &str)], body: &'static [u8], request_id: &str) -> Result<()> {
    answer_with(session, status, headers, Bytes::from_static(body), request_id).await
}

async fn answer_with(session: &mut Session, status: u16, headers: &[(&str, &str)], body: Bytes, request_id: &str) -> Result<()> {
    if (400..600).contains(&status) && !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("cache-control")) {
        let mut owned = headers.to_vec();
        owned.push(("cache-control", "no-store"));
        return answer_bytes(session, status, &owned, body, request_id).await;
    }
    answer_bytes(session, status, headers, body, request_id).await
}

async fn answer_bytes(session: &mut Session, status: u16, headers: &[(&str, &str)], body: Bytes, request_id: &str) -> Result<()> {
    // The normal forwarding path never synthesizes a response. Keep the
    // header and body write state out of every pending request filter.
    Box::pin(send_answer(session, status, headers, body, request_id)).await
}

async fn send_answer(session: &mut Session, status: u16, headers: &[(&str, &str)], body: Bytes, request_id: &str) -> Result<()> {
    let mut response = pingora_http::ResponseHeader::build(status, Some(headers.len() + 3))?;
    let _ = response.insert_header("content-length", body.len().to_string());
    let _ = response.insert_header("server", "pinghub");
    if !request_id.is_empty() {
        let _ = response.insert_header("x-request-id", request_id);
    }
    let mut typed = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-type") {
            typed = true;
        }
        let _ = response.insert_header((*name).to_string(), *value);
    }
    if !typed {
        let _ = response.insert_header("content-type", "text/plain; charset=utf-8");
    }
    if status >= 400 && !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("cache-control")) {
        let _ = response.insert_header("cache-control", "no-store");
    }
    let empty = body.is_empty();
    session.write_response_header(Box::new(response), empty).await?;
    if !empty {
        session.write_response_body(Some(body), true).await?;
    }
    Ok(())
}

fn set_request_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some((_, existing)) = headers.iter_mut().find(|(key, _)| key.eq_ignore_ascii_case(name)) {
        *existing = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn unix_nanos() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
}

fn clip(value: &str, max: usize) -> String {
    let mut end = max.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

#[derive(Debug)]
struct ReqId {
    buf: [u8; 80],
    len: u8,
}

impl ReqId {
    fn copy(value: &str) -> Self {
        let mut id = Self::default();
        let len = value.len().min(id.buf.len());
        id.buf[..len].copy_from_slice(&value.as_bytes()[..len]);
        id.len = len as u8;
        id
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len as usize]).unwrap_or("")
    }
}

impl Default for ReqId {
    fn default() -> Self {
        Self { buf: [0; 80], len: 0 }
    }
}

impl std::ops::Deref for ReqId {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl PartialEq for ReqId {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

fn new_request_id(started: Instant) -> ReqId {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::OnceLock;
    static CLOCK: OnceLock<(Instant, u64)> = OnceLock::new();
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let (origin, epoch_ms) = CLOCK.get_or_init(|| {
        let epoch_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        (Instant::now(), epoch_ms)
    });
    let tick = epoch_ms.saturating_add(started.saturating_duration_since(*origin).as_millis() as u64);
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let mut id = ReqId::default();
    let mut used = write_hex(tick, &mut id.buf);
    used += write_hex(seq, &mut id.buf[used..]);
    id.len = used as u8;
    id
}

fn write_hex(value: u64, buf: &mut [u8]) -> usize {
    if buf.is_empty() {
        return 0;
    }
    if value == 0 {
        buf[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 16];
    let mut count = 0usize;
    let mut rest = value;
    while rest > 0 && count < tmp.len() {
        tmp[count] = b"0123456789abcdef"[(rest & 0xf) as usize];
        count += 1;
        rest >>= 4;
    }
    let count = count.min(buf.len());
    for index in 0..count {
        buf[index] = tmp[count - 1 - index];
    }
    count
}

fn find_entry<'a>(snapshot: &'a CompiledSnapshot, local: SocketAddr) -> Option<&'a CompiledEntry> {
    let names = snapshot.listeners.get(&local.port())?;
    let mut wildcard = None;
    for name in names.iter() {
        let entry = snapshot.entry_points.get(name.as_ref())?;
        if entry.listen.ip() == local.ip() {
            return Some(entry);
        }
        if wildcard.is_none() && entry.listen.ip().is_unspecified() {
            wildcard = Some(entry);
        }
    }
    wildcard
}

fn redirect_location(redirect: &CompiledRedirect, host_raw: &str, path: &str, query: &str) -> String {
    let host = host_for_location(host_raw);
    let port = match (redirect.scheme.as_str(), redirect.port) {
        ("https", 443) | ("http", 80) => String::new(),
        (_, port) => format!(":{port}"),
    };
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    format!("{}://{host}{port}{path}{query}", redirect.scheme)
}

fn host_for_location(raw: &str) -> String {
    let host = pinghub_match::normalize_host(raw);
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host
    }
}

fn display_host(host: &str, port: u16, tls: bool) -> String {
    let bare = (tls && port == 443) || (!tls && port == 80);
    let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if bare { host } else { format!("{host}:{port}") }
}

fn write_display_host<'a>(host: &str, port: u16, tls: bool, buf: &'a mut [u8]) -> Option<&'a str> {
    let bare = (tls && port == 443) || (!tls && port == 80);
    let v6 = host.parse::<std::net::Ipv6Addr>().is_ok();
    let mut len = 0usize;
    if v6 && !put_bytes(buf, &mut len, b"[") {
        return None;
    }
    if !put_bytes(buf, &mut len, host.as_bytes()) {
        return None;
    }
    if v6 && !put_bytes(buf, &mut len, b"]") {
        return None;
    }
    if !bare {
        let mut digits = [0u8; 5];
        let width = write_port(port, &mut digits)?;
        if !put_bytes(buf, &mut len, b":") || !put_bytes(buf, &mut len, &digits[..width]) {
            return None;
        }
    }
    std::str::from_utf8(&buf[..len]).ok()
}

fn write_traceparent<'a>(trace: &str, span: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    if trace.len() != 32 || span.len() != 16 {
        return None;
    }
    if !trace.bytes().all(|byte| byte.is_ascii_hexdigit()) || !span.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut len = 0usize;
    if !put_bytes(buf, &mut len, b"00-")
        || !put_bytes(buf, &mut len, trace.as_bytes())
        || !put_bytes(buf, &mut len, b"-")
        || !put_bytes(buf, &mut len, span.as_bytes())
        || !put_bytes(buf, &mut len, b"-01")
    {
        return None;
    }
    std::str::from_utf8(&buf[..len]).ok()
}

fn write_port(port: u16, buf: &mut [u8]) -> Option<usize> {
    let mut raw = [0u8; 5];
    let mut value = port;
    let mut index = raw.len();
    loop {
        index -= 1;
        raw[index] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let digits = &raw[index..];
    if buf.len() < digits.len() {
        return None;
    }
    buf[..digits.len()].copy_from_slice(digits);
    Some(digits.len())
}

// The four fields have the same lifetime. Share one immutable payload
// across them, but validate each value before replacing any inbound field.
// Shared by the mutable filter and the append-only HTTP/1 writer.
fn forwarding_fields(ctx: &Ctx, headers: &http::HeaderMap) -> Result<pingora_http::H1Forwarding> {
    let mut ip_buf = [0u8; 64];
    let client = format_ip(ctx.client_ip, &mut ip_buf);
    let scheme = shown_scheme(ctx);
    let host = shown_host(ctx);
    let mut forwarded_buf = [0u8; 512];
    let long;
    let forwarded = match write_forwarded(client, scheme, host, &mut forwarded_buf) {
        Some(value) => value,
        None => {
            long = forwarded_header(ctx.client_ip, scheme, host);
            &long
        }
    };
    let [id, address, public_host, forwarded] =
        identity_headers(ctx.request_id.as_str(), client, host, forwarded)?;
    let proto = match scheme {
        "http" => http::HeaderValue::from_static("http"),
        "https" => http::HeaderValue::from_static("https"),
        other => http::HeaderValue::from_str(other)
            .map_err(|_| Error::explain(ErrorType::HTTPStatus(400), "invalid forwarding scheme"))?,
    };
    let via = stamp_via(headers);
    Ok(pingora_http::H1Forwarding {
        id,
        client: address.clone(),
        real_ip: address,
        proto,
        host: public_host,
        via,
        forwarded,
    })
}

fn identity_headers(id: &str, ip: &str, host: &str, forwarded: &str) -> Result<[http::HeaderValue; 4]> {
    let mut buf = Vec::with_capacity(id.len() + ip.len() + host.len() + forwarded.len());
    for part in [id, ip, host, forwarded] {
        buf.extend_from_slice(part.as_bytes());
    }
    let mut data = Bytes::from(buf);
    let field = |bytes| http::HeaderValue::from_maybe_shared(bytes)
        .map_err(|_| Error::explain(ErrorType::HTTPStatus(400), "invalid forwarding header"));
    Ok([
        field(data.split_to(id.len()))?,
        field(data.split_to(ip.len()))?,
        field(data.split_to(host.len()))?,
        field(data)?,
    ])
}

#[test]
fn identity_fields_keep_exact_boundaries_and_reject_invalid_input() {
    for host in ["", "site.test", "[::1]:8443", &"a".repeat(750)] {
        let ip = "2001:db8::1";
        let forwarded = forwarded_header(ip.parse().unwrap(), "https", host);
        let values = identity_headers("r1", ip, host, &forwarded).unwrap();
        assert_eq!(values.map(|v| v.to_str().unwrap().to_owned()), ["r1", ip, host, &forwarded]);
    }
    assert!(identity_headers("r1", "::1", "a\r\nb", "for=test").is_err());
    assert!(identity_headers("r1", "::1", "example.org", "bad\0value").is_err());
}

fn write_forwarded<'a>(rendered: &str, proto: &str, host: &str, buf: &'a mut [u8]) -> Option<&'a str> {
    if rendered.is_empty() {
        return None;
    }
    let proto = if proto.eq_ignore_ascii_case("https") { "https" } else { "http" };
    let mut len = 0usize;
    if !put_bytes(buf, &mut len, b"for=") {
        return None;
    }
    if rendered.contains(':') {
        if !put_bytes(buf, &mut len, b"\"[") || !put_bytes(buf, &mut len, rendered.as_bytes()) || !put_bytes(buf, &mut len, b"]\"") {
            return None;
        }
    } else if !put_bytes(buf, &mut len, rendered.as_bytes()) {
        return None;
    }
    if !put_bytes(buf, &mut len, b";proto=") || !put_bytes(buf, &mut len, proto.as_bytes()) || !put_bytes(buf, &mut len, b";host=") {
        return None;
    }
    if !put_quoted(buf, &mut len, host) {
        return None;
    }
    std::str::from_utf8(&buf[..len]).ok()
}

fn put_bytes(buf: &mut [u8], len: &mut usize, bytes: &[u8]) -> bool {
    if len.saturating_add(bytes.len()) > buf.len() {
        return false;
    }
    buf[*len..*len + bytes.len()].copy_from_slice(bytes);
    *len += bytes.len();
    true
}

fn put_quoted(buf: &mut [u8], len: &mut usize, value: &str) -> bool {
    if !put_bytes(buf, len, b"\"") {
        return false;
    }
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            if !put_bytes(buf, len, b"\\") {
                return false;
            }
        }
        if ch.is_ascii() && !ch.is_ascii_control() {
            let mut tmp = [0u8; 4];
            if !put_bytes(buf, len, ch.encode_utf8(&mut tmp).as_bytes()) {
                return false;
            }
        }
    }
    put_bytes(buf, len, b"\"")
}

fn forwarded_header(ip: IpAddr, proto: &str, host: &str) -> String {
    let mut ip_buf = [0u8; 64];
    let rendered = format_ip(ip, &mut ip_buf);
    let proto = if proto.eq_ignore_ascii_case("https") { "https" } else { "http" };
    let host = quoted_forwarded(host);
    match ip {
        IpAddr::V4(_) => format!("for={rendered};proto={proto};host={host}"),
        IpAddr::V6(_) => format!("for=\"[{rendered}]\";proto={proto};host={host}"),
    }
}

struct StackWrite<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl std::fmt::Write for StackWrite<'_> {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        let bytes = text.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            return Err(std::fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

fn format_ip(ip: IpAddr, buf: &mut [u8]) -> &str {
    use std::fmt::Write;
    let mut cursor = StackWrite { buf, len: 0 };
    if std::write!(cursor, "{ip}").is_err() {
        return "";
    }
    let len = cursor.len;
    std::str::from_utf8(&buf[..len]).unwrap_or("")
}

fn quoted_forwarded(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        if ch.is_ascii() && !ch.is_ascii_control() {
            out.push(ch);
        }
    }
    out.push('"');
    out
}

fn request_sources(
    session: &Session,
    entry: Option<&CompiledEntry>,
    trusted: &[IpNet],
    socket: Option<IpAddr>,
) -> SourceAddresses {
    let downstream = session.as_downstream();
    let recorded = downstream.digest()
        .and_then(|digest| digest.proxy_digest.as_ref())
        .and_then(|digest| digest.user_data.as_deref())
        .and_then(|data| data.downcast_ref::<SourceAddresses>());
    let mut sources = recorded.copied().unwrap_or(SourceAddresses {
        peer: socket, proxy_client: None, forwarded_client: None,
    });
    if sources.proxy_client.is_some() && !sources.peer.is_some_and(|ip| {
        entry.is_some_and(|entry| SourceAddresses::trusts(&entry.proxy_protocol, ip))
    }) {
        sources.proxy_client = None;
    }
    if let Some(sender) = sources.proxy_client.or(sources.peer) {
        // A revoked PROXY connection delivered its HTTP request through a different sender.
        if recorded.is_none() || sources.proxy_client.is_some() || socket == Some(sender) {
            let mut values = downstream.req_header().headers.get_all("x-forwarded-for").iter();
            if let Some(value) = values.next().filter(|_| values.next().is_none()) {
                sources.forwarded_client = value.to_str().ok().and_then(|value| SourceAddresses::forwarded(trusted, sender, value));
            }
        }
    }
    sources
}

fn resolve_client_ip(trusted: &[IpNet], peer: IpAddr, peer_is_trusted: bool, forwarded_for: Option<&str>) -> IpAddr {
    if !peer_is_trusted {
        return peer;
    }
    let Some(xff) = forwarded_for else {
        return peer;
    };
    let mut leftmost = None;
    let mut client = None;
    for item in xff.split(',') {
        let Ok(ip) = item.trim().parse::<IpAddr>() else { continue };
        if leftmost.is_none() {
            leftmost = Some(ip);
        }
        if !is_trusted(trusted, ip) {
            client = Some(ip);
        }
    }
    client.or(leftmost).unwrap_or(peer)
}

fn hex_encode<'a>(bytes: &[u8], buf: &'a mut [u8]) -> Option<&'a str> {
    if buf.len() < bytes.len().saturating_mul(2) {
        return None;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in bytes.iter().enumerate() {
        buf[index * 2] = HEX[(byte >> 4) as usize];
        buf[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    std::str::from_utf8(&buf[..bytes.len() * 2]).ok()
}

fn is_trusted(trusted: &[IpNet], ip: IpAddr) -> bool {
    trusted.iter().any(|net| net.contains(&ip))
}

fn request_target_len(header: &pingora_http::RequestHeader) -> usize {
    header.uri.path().len().saturating_add(header.uri.query().map(|query| query.len().saturating_add(1)).unwrap_or(0))
}

fn header_block(header: &pingora_http::RequestHeader, limit: usize) -> (usize, usize) {
    let scan = scan_request(header, limit);
    (scan.bytes, scan.count)
}

struct RequestScan<'a> {
    bytes: usize,
    count: usize,
    host: Option<&'a str>,
    websocket: bool,
    request_id: Option<&'a str>,
    traceparent: Option<&'a str>,
    forwarded_for: Option<&'a str>,
    content_type: Option<&'a str>,
    accept: Option<&'a str>,
    last_event: bool,
    via: usize,
    lengths: u8,
    length: Option<u64>,
    transfer: bool,
}

impl RequestScan<'_> {
    fn content_length(&self) -> Option<u64> {
        if self.lengths == 1 { self.length } else { None }
    }

    fn smuggled(&self) -> bool {
        (self.transfer && self.lengths > 0) || self.lengths > 1
    }
}

fn scan_request<'a>(header: &'a pingora_http::RequestHeader, byte_limit: usize) -> RequestScan<'a> {
    let mut scan = RequestScan {
        bytes: 0,
        count: 0,
        host: None,
        websocket: false,
        request_id: None,
        traceparent: None,
        forwarded_for: None,
        content_type: None,
        accept: None,
        last_event: false,
        via: 0,
        lengths: 0,
        length: None,
        transfer: false,
    };
    let mut saw_upgrade = false;
    for (name, value) in header.headers.iter() {
        scan.count += 1;
        scan.bytes = scan.bytes.saturating_add(name.as_str().len() + value.len());
        // HeaderMap already normalized field names. Only inspect text for
        // fields we consume. Every field counts toward both limits above.
        match name.as_str() {
            "content-length" => {
                scan.lengths = scan.lengths.saturating_add(1);
                if scan.lengths == 1 {
                    scan.length = value.to_str().ok().and_then(|text| text.parse().ok());
                }
            }
            "transfer-encoding" => scan.transfer = true,
            "host" if scan.host.is_none() => scan.host = value.to_str().ok(),
            "upgrade" if !saw_upgrade => {
                if let Ok(text) = value.to_str() {
                    saw_upgrade = true;
                    scan.websocket = text.eq_ignore_ascii_case("websocket");
                }
            }
            "x-request-id" if scan.request_id.is_none() => scan.request_id = value.to_str().ok(),
            "traceparent" if scan.traceparent.is_none() => scan.traceparent = value.to_str().ok(),
            "x-forwarded-for" if scan.forwarded_for.is_none() => scan.forwarded_for = value.to_str().ok(),
            "content-type" if scan.content_type.is_none() => scan.content_type = value.to_str().ok(),
            "accept" if scan.accept.is_none() => scan.accept = value.to_str().ok(),
            "last-event-id" => scan.last_event |= value.to_str().is_ok(),
            "via" => {
                if let Ok(text) = value.to_str() {
                    scan.via += text.split(',').filter(|part| !part.trim().is_empty()).count();
                }
            }
            _ => {}
        }
        if scan.bytes > byte_limit || scan.count > HEADER_COUNT {
            break;
        }
    }
    scan
}

fn is_native_grpc(content_type: &str) -> bool {
    let mime = media_type(content_type);
    mime.eq_ignore_ascii_case("application/grpc") || starts_with_ignore_ascii(mime, "application/grpc+")
}

fn grpc_outcome(headers: &http::HeaderMap) -> GrpcOutcome {
    let mut values = headers.get_all("grpc-status").iter();
    let Some(value) = values.next() else { return GrpcOutcome::MISSING };
    if values.next().is_some() {
        return GrpcOutcome::MALFORMED;
    }
    let raw = value.as_bytes();
    if raw.is_empty() || raw.len() > 2 || !raw.iter().all(u8::is_ascii_digit) {
        return GrpcOutcome::MALFORMED;
    }
    let code = raw.iter().fold(0u8, |code, digit| code * 10 + (digit - b'0'));
    GrpcOutcome::from_code(code)
}

fn lane_from_parts(websocket: bool, content_type: &str, accept: &str, last_event: bool) -> Lane {
    if websocket {
        return Lane::Websocket;
    }
    if starts_with_ignore_ascii(media_type(content_type), "application/grpc") {
        return Lane::Grpc;
    }
    if last_event || accept.split(',').any(|part| starts_with_ignore_ascii(part.trim(), "text/event-stream")) {
        return Lane::Sse;
    }
    Lane::Http
}

fn header_block_len(header: &pingora_http::RequestHeader, limit: usize) -> usize {
    header_block(header, limit).0
}

fn h3_port(entry: Option<&CompiledEntry>, port: u16) -> Option<u16> {
    let entry = entry?;
    (entry.tls && entry.client_ca_pem.is_empty() && port != 0 && entry.listen.port() == port)
        .then_some(port)
}

fn alt_svc_value(port: u16) -> Option<http::HeaderValue> {
    // Only the validated listener port varies. Cache at most one uncommon
    // port per worker. Eligibility is checked anew on every request.
    if port == 0 {
        return None;
    }
    if port == 443 {
        return Some(http::HeaderValue::from_static(r#"h3=":443"; ma=2592000"#));
    }
    thread_local! {
        static LAST: std::cell::RefCell<Option<(u16, http::HeaderValue)>> = const { std::cell::RefCell::new(None) };
    }
    LAST.with(|last| {
        if let Some((_, field)) = last.borrow().as_ref().filter(|(p, _)| *p == port) {
            return Some(field.clone());
        }
        let mut buf = [0u8; 32];
        let value = http::HeaderValue::from_str(write_alt_svc(port, &mut buf)?).ok()?;
        *last.borrow_mut() = Some((port, value.clone()));
        Some(value)
    })
}

fn write_alt_svc(port: u16, buf: &mut [u8]) -> Option<&str> {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut *buf);
    write!(cursor, "h3=\":{port}\"; ma=2592000").ok()?;
    let end = cursor.position() as usize;
    std::str::from_utf8(&buf[..end]).ok()
}

enum StatusAction {
    Recover,
    Fail,
    FailAndRetry,
}

fn gateway_statuses() -> Arc<[u16]> {
    static CODES: std::sync::OnceLock<Arc<[u16]>> = std::sync::OnceLock::new();
    Arc::clone(CODES.get_or_init(|| Arc::from([502u16, 503, 504].as_slice())))
}

fn upstream_status_action(status: u16, retry: bool, statuses: &[u16]) -> StatusAction {
    let listed = if statuses.is_empty() { &[502u16, 503, 504][..] } else { statuses };
    if listed.contains(&status) {
        if retry { StatusAction::FailAndRetry } else { StatusAction::Fail }
    } else {
        StatusAction::Recover
    }
}

fn capped_body_limit(entry: Option<u64>, route: Option<u64>, sized: bool, declared: u64) -> Result<Option<u64>, ()> {
    let limit = entry.into_iter().chain(route).min();
    if sized && limit.is_some_and(|limit| declared > limit) { Err(()) } else { Ok(limit) }
}

fn can_retry_status(ctx: &Ctx) -> bool {
    ctx.retries_left > 0 && method_can_retry(shown_method(ctx), ctx.allow_any_method_retry)
}

fn method_can_retry(method: &str, allow_any: bool) -> bool {
    allow_any || matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE" | "PUT" | "DELETE")
}

fn upstream_io_error(kind: &ErrorType) -> bool {
    matches!(
        kind,
        ErrorType::ReadTimedout
            | ErrorType::WriteTimedout
            | ErrorType::ReadError
            | ErrorType::WriteError
            | ErrorType::ConnectionClosed
            | ErrorType::H1Error
            | ErrorType::H2Error
    )
}

/// An upstream timeout or dropped connection can move to the next server while
/// the client is still waiting and the request can be sent again.
pub(crate) fn upstream_error_can_retry(
    kind: &ErrorType,
    response_started: bool,
    body_replayable: bool,
    retries_left: u32,
    method: &str,
    allow_any: bool,
) -> bool {
    !response_started
        && body_replayable
        && retries_left > 0
        && method_can_retry(method, allow_any)
        && upstream_io_error(kind)
}

fn cacheable_status(status: u16) -> bool {
    matches!(status, 200 | 301 | 302 | 307 | 308 | 404)
}

fn expects_continue(header: &pingora_http::RequestHeader) -> bool {
    header.headers.get_all("expect").iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(',').any(|part| part.trim().eq_ignore_ascii_case("100-continue"))
        })
    })
}

fn accepted_encoding(ctx: &Ctx) -> &str {
    if ctx.headers_rewritten {
        if let Some(value) = header_value(&ctx.request.headers, "accept-encoding") {
            return value;
        }
    }
    ctx.accept_encoding.as_str()
}

fn header_pairs(header: &pingora_http::RequestHeader) -> Vec<(String, String)> {
    header
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|text| (name.as_str().to_string(), text.to_string()))
        })
        .collect()
}

fn named_header_pairs(header: &pingora_http::RequestHeader, names: &[Arc<str>]) -> Vec<(String, String)> {
    header
        .headers
        .iter()
        .filter_map(|(name, value)| {
            if names.iter().any(|want| want.as_ref().eq_ignore_ascii_case(name.as_str())) {
                value.to_str().ok().map(|text| (name.as_str().to_string(), text.to_string()))
            } else {
                None
            }
        })
        .collect()
}

struct RawHeaders<'a>(&'a http::HeaderMap);

impl pinghub_match::HeaderLookup for RawHeaders<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(|value| value.to_str().ok())
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
}

struct ResponseScan {
    bytes: usize,
    count: usize,
    lengths: u8,
    length: Option<u64>,
    transfer: bool,
    encoding: bool,
    set_cookie: bool,
    content_type: [u8; 128],
    content_type_len: u8,
    content_type_state: u8,
}

impl ResponseScan {
    fn ambiguous(&self) -> bool {
        (self.transfer && self.lengths > 0) || self.lengths > 1
    }

    fn content_type(&self) -> Option<&str> {
        match self.content_type_state {
            1 => std::str::from_utf8(&self.content_type[..self.content_type_len as usize]).ok(),
            2 => None,
            _ => Some(""),
        }
    }

    fn reusable(&self, added: &[(String, String)]) -> bool {
        self.content_type_state != 2
            && !added.iter().any(|(name, _)| {
                let name = name.as_str();
                name.eq_ignore_ascii_case("content-type")
                    || name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("content-encoding")
                    || name.eq_ignore_ascii_case("set-cookie")
            })
    }
}

fn scan_response(header: &pingora_http::ResponseHeader, byte_limit: usize) -> ResponseScan {
    let mut scan = ResponseScan {
        bytes: 0,
        count: 0,
        lengths: 0,
        length: None,
        transfer: false,
        encoding: false,
        set_cookie: false,
        content_type: [0; 128],
        content_type_len: 0,
        content_type_state: 0,
    };
    for (name, value) in header.headers.iter() {
        scan.count += 1;
        scan.bytes = scan.bytes.saturating_add(name.as_str().len() + value.len());
        let name = name.as_str();
        if name == "content-length" {
            scan.lengths = scan.lengths.saturating_add(1);
            if scan.lengths == 1 {
                scan.length = value.to_str().ok().and_then(|text| text.parse().ok());
            } else {
                scan.length = None;
            }
        } else if name == "transfer-encoding" {
            scan.transfer = true;
        } else if name == "content-encoding" {
            scan.encoding = true;
        } else if name == "set-cookie" {
            scan.set_cookie = true;
        } else if scan.content_type_state == 0 && name == "content-type" {
            if let Ok(text) = value.to_str() {
                if text.len() <= scan.content_type.len() {
                    scan.content_type[..text.len()].copy_from_slice(text.as_bytes());
                    scan.content_type_len = text.len() as u8;
                    scan.content_type_state = 1;
                } else {
                    scan.content_type_state = 2;
                }
            }
        }
        if scan.bytes > byte_limit || scan.count > HEADER_COUNT {
            break;
        }
    }
    scan
}

const CLIENT_IDLE: Duration = Duration::from_secs(60);
const STREAM_IDLE: Duration = Duration::from_secs(3600);

/// HTTP/1.1 keepalive is infinite unless we set it. A quiet client then holds
/// a file descriptor forever. Streams keep the longer idle budget.
fn bound_downstream(session: &mut Session, streaming: bool) {
    let downstream = session.as_downstream_mut();
    downstream.set_keepalive(Some(CLIENT_IDLE.as_secs()));
    let idle = if streaming { STREAM_IDLE } else { CLIENT_IDLE };
    downstream.set_read_timeout(Some(idle));
    downstream.set_write_timeout(Some(idle));
}

fn bound_dial(peer: &mut HttpPeer, dial: Duration) {
    peer.options.connection_timeout = Some(dial);
    peer.options.total_connection_timeout = Some(dial);
}

#[cfg(target_os = "linux")]
fn localize_pool(peer: &mut HttpPeer, group: u64) {
    // Groups 1..=32 cannot overlap the PROXY client groups below.
    if peer.group_key == 0 && !peer.is_tls() && peer.options.alpn == ALPN::H1 {
        peer.group_key = group;
    }
}

fn tune_upstream(peer: &mut HttpPeer, read: Duration, lane: Lane, tls: bool) {
    peer.options.read_timeout = Some(read);
    peer.options.write_timeout = Some(read);
    peer.options.idle_timeout = Some(Duration::from_secs(60));
    peer.options.alpn = if lane == Lane::Grpc {
        ALPN::H2
    } else if tls {
        ALPN::H2H1
    } else {
        ALPN::H1
    };
    let h2 = peer.options.alpn != ALPN::H1;
    peer.options.max_h2_streams = if h2 { 100 } else { 1 };
    peer.options.h2_ping_interval = h2.then_some(Duration::from_secs(30));
    peer.options.h2_stream_window_size = h2.then_some(H2_STREAM_WINDOW);
    peer.options.h2_connection_window_size = h2.then_some(H2_CONNECTION_WINDOW);
    peer.options.tcp_keepalive = Some(TcpKeepalive {
        idle: Duration::from_secs(30),
        interval: Duration::from_secs(10),
        count: 3,
        #[cfg(target_os = "linux")]
        user_timeout: Duration::from_secs(60),
    });
    peer.options.upstream_tcp_sock_tweak_hook = Some(nodelay_hook());
}

/// PROXY protocol v1. The line stays in a fixed buffer. Same address family uses TCP4 or TCP6.
pub(crate) struct ProxyLine {
    buf: [u8; 108],
    len: u8,
}

impl ProxyLine {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

impl std::fmt::Debug for ProxyLine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl PartialEq<str> for ProxyLine {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for ProxyLine {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

pub(crate) fn proxy_preface(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16) -> ProxyLine {
    use std::fmt::Write;
    let mut line = ProxyLine { buf: [0; 108], len: 0 };
    let mut cursor = StackWrite { buf: &mut line.buf, len: 0 };
    let written = match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => write!(cursor, "PROXY TCP4 {src} {dst} {src_port} {dst_port}\r\n").is_ok(),
        (IpAddr::V6(src), IpAddr::V6(dst)) => write!(cursor, "PROXY TCP6 {src} {dst} {src_port} {dst_port}\r\n").is_ok(),
        _ => write!(cursor, "PROXY UNKNOWN\r\n").is_ok(),
    };
    if written {
        line.len = u8::try_from(cursor.len).unwrap_or(0);
    }
    line
}

/// A non-zero pool key so two clients do not share a connection that already announced one of them.
pub(crate) fn client_group(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(ip) => u64::from(u32::from(ip)) | (1 << 32),
        IpAddr::V6(ip) => {
            let mut hash = 0xcbf29ce484222325u64;
            for byte in ip.octets() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x100000001b3);
            }
            hash | (1 << 63)
        }
    }
}

#[derive(Debug)]
struct ProxyPreface {
    header: ProxyLine,
    timeout: Duration,
}

#[async_trait]
impl pingora_core::connectors::l4::Connect for ProxyPreface {
    async fn connect(&self, addr: &pingora_core::protocols::l4::socket::SocketAddr) -> Result<pingora_core::protocols::l4::stream::Stream> {
        let Some(addr) = addr.as_inet().copied() else {
            return Err(Error::explain(ErrorType::InternalError, "proxy protocol needs a tcp address"));
        };
        let stream = connect_with_preface(addr, self.header.as_str(), self.timeout).await?;
        Ok(stream.into())
    }
}

pub(crate) async fn connect_with_preface(addr: std::net::SocketAddr, header: &str, timeout: Duration) -> Result<tokio::net::TcpStream> {
    let connect = tokio::net::TcpStream::connect(addr);
    let mut stream = match tokio::time::timeout(timeout, connect).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(Error::because(ErrorType::SocketError, "proxy protocol dial", error)),
        Err(_) => return Err(Error::explain(ErrorType::ConnectTimedout, "proxy protocol dial timed out")),
    };
    stream.set_nodelay(true).map_err(|error| Error::because(ErrorType::SocketError, "tcp nodelay", error))?;
    let write = tokio::io::AsyncWriteExt::write_all(&mut stream, header.as_bytes());
    match tokio::time::timeout(timeout, write).await {
        Ok(Ok(())) => Ok(stream),
        Ok(Err(error)) => Err(Error::because(ErrorType::SocketError, "proxy protocol header", error)),
        Err(_) => Err(Error::explain(ErrorType::ConnectTimedout, "proxy protocol header timed out")),
    }
}

fn nodelay_hook() -> Arc<dyn Fn(&tokio::net::TcpSocket) -> Result<()> + Send + Sync> {
    static HOOK: std::sync::OnceLock<Arc<dyn Fn(&tokio::net::TcpSocket) -> Result<()> + Send + Sync>> = std::sync::OnceLock::new();
    Arc::clone(HOOK.get_or_init(|| {
        Arc::new(|socket: &tokio::net::TcpSocket| {
            socket
                .set_nodelay(true)
                .map_err(|error| Error::because(ErrorType::SocketError, "tcp nodelay", error))
        })
    }))
}

fn classify_lane(websocket: bool, headers: &(impl pinghub_match::HeaderLookup + ?Sized)) -> Lane {
    lane_from_parts(
        websocket,
        headers.header("content-type").unwrap_or(""),
        headers.header("accept").unwrap_or(""),
        headers.header("last-event-id").is_some(),
    )
}

fn media_type(value: &str) -> &str {
    value.split(';').next().unwrap_or("").trim()
}

fn starts_with_ignore_ascii(value: &str, prefix: &str) -> bool {
    let bytes = value.as_bytes();
    let prefix = prefix.as_bytes();
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn ends_with_ignore_ascii(value: &str, suffix: &str) -> bool {
    let bytes = value.as_bytes();
    let suffix = suffix.as_bytes();
    bytes.len() >= suffix.len() && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn client_cert_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-client-cert-sha256") || name.eq_ignore_ascii_case("x-client-cert-subject")
}

fn drop_spoofed_request_headers(upstream: &mut pingora_http::RequestHeader) {
    const UNTRUSTED: [&str; 3] = ["expect", "x-client-cert-sha256", "x-client-cert-subject"];
    // HeaderMap keys are canonical lower case. Skip negative lookups in
    // both maps when none of the fields are present.
    if upstream.headers.keys().any(|name| UNTRUSTED.contains(&name.as_str())) {
        for name in UNTRUSTED {
            upstream.remove_header(name);
        }
    }
}

fn scrub_forwarded_request(upstream: &mut pingora_http::RequestHeader, websocket: bool) {
    let mut stack = [[0u8; 64]; 4];
    let mut lens = [0u8; 4];
    let mut used = 0usize;
    let mut extra: Vec<String> = Vec::new();
    for value in upstream.headers.get_all("connection") {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(',') {
            let name = part.trim();
            if name.is_empty() || name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("close") {
                continue;
            }
            if hop_by_hop(name) || name.eq_ignore_ascii_case("expect") || client_cert_header(name) {
                continue;
            }
            if websocket && (name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("connection")) {
                continue;
            }
            if used < stack.len() && name.len() <= stack[0].len() {
                stack[used][..name.len()].copy_from_slice(name.as_bytes());
                lens[used] = name.len() as u8;
                used += 1;
            } else {
                extra.push(name.to_string());
            }
        }
    }
    for name in [
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "te",
        "trailer",
        "proxy-authenticate",
        "proxy-authorization",
        "expect",
        "x-client-cert-sha256",
        "x-client-cert-subject",
    ] {
        upstream.remove_header(name);
    }
    if !websocket {
        upstream.remove_header("connection");
        upstream.remove_header("upgrade");
    }
    for index in 0..used {
        let Ok(name) = std::str::from_utf8(&stack[index][..lens[index] as usize]) else { continue };
        upstream.remove_header(name);
    }
    for name in &extra {
        upstream.remove_header(name);
    }
}

fn keep_for_upstream(name: &str, websocket: bool) -> bool {
    if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("expect") {
        return false;
    }
    if websocket && (name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("connection")) {
        return true;
    }
    !hop_by_hop(name)
}

fn response_header_block(header: &pingora_http::ResponseHeader, limit: usize) -> (usize, usize) {
    let scan = scan_response(header, limit);
    (scan.bytes, scan.count)
}

fn write_rate_headers(upstream: &mut pingora_http::ResponseHeader, rate: &RateStamp) {
    use std::fmt::Write;
    let mut put = |name: &'static str, value: u64| {
        let mut buf = [0u8; 20];
        let len = {
            let mut cursor = StackWrite { buf: &mut buf, len: 0 };
            let _ = write!(cursor, "{value}");
            cursor.len
        };
        let text = std::str::from_utf8(&buf[..len]).unwrap_or("0");
        let _ = upstream.insert_header(name, text);
    };
    put("ratelimit-limit", u64::from(rate.limit));
    put("ratelimit-remaining", u64::from(rate.remaining));
    put("ratelimit-reset", rate.reset_secs);
    put("x-ratelimit-limit", u64::from(rate.limit));
    put("x-ratelimit-remaining", u64::from(rate.remaining));
    put("x-ratelimit-reset", rate.reset_unix);
}

fn hide_named_headers(header: &mut pingora_http::ResponseHeader, names: &[String]) {
    for name in names {
        header.remove_header(name.as_str());
    }
}

fn clear_response_headers(header: &mut pingora_http::ResponseHeader) {
    while let Some(name) = header.headers.keys().next().cloned() {
        header.remove_header(&name);
    }
}

fn sticky_cookie<'a>(buf: &'a mut [u8], name: &str, token: &str) -> Cow<'a, str> {
    use std::fmt::Write;
    let len = {
        let mut cursor = StackWrite { buf, len: 0 };
        if write!(cursor, "{name}={token}; Path=/; HttpOnly; SameSite=Lax").is_err() {
            return Cow::Owned(format!("{name}={token}; Path=/; HttpOnly; SameSite=Lax"));
        }
        cursor.len
    };
    Cow::Borrowed(std::str::from_utf8(&buf[..len]).unwrap_or(""))
}

fn stamp_via(headers: &http::HeaderMap) -> http::HeaderValue {
    let mut combined = String::new();
    for value in headers.get_all("via") {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if !combined.is_empty() {
                combined.push_str(", ");
            }
            combined.push_str(part);
        }
    }
    if combined.is_empty() {
        http::HeaderValue::from_static("1.1 pinghub")
    } else {
        combined.push_str(", 1.1 pinghub");
        http::HeaderValue::try_from(combined).unwrap_or_else(|_| http::HeaderValue::from_static("1.1 pinghub"))
    }
}

fn rewrite_cookie_domains(header: &mut pingora_http::ResponseHeader, upstream_host: &str, public_host: &str, https: bool) {
    let needs = header.headers.get_all("set-cookie").iter().any(|value| {
        value.to_str().is_ok_and(|cookie| cookie_needs_work(cookie, upstream_host, public_host, https))
    });
    if !needs {
        return;
    }
    let cookies: Vec<String> = header
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_string))
        .collect();
    if cookies.is_empty() {
        return;
    }
    let next: Vec<String> = cookies.iter().map(|cookie| public_cookie(cookie, upstream_host, public_host, https)).collect();
    if next == cookies {
        return;
    }
    header.remove_header("set-cookie");
    for cookie in next {
        let _ = header.append_header("set-cookie", cookie);
    }
}

fn public_cookie(cookie: &str, upstream_host: &str, public_host: &str, https: bool) -> String {
    let mut next = rewrite_cookie(cookie, upstream_host, public_host).unwrap_or_else(|| cookie.to_string());
    if https && !cookie_has_secure(&next) {
        next.push_str("; Secure");
    }
    next
}

fn cookie_has_secure(cookie: &str) -> bool {
    cookie.split(';').skip(1).any(|part| part.trim().eq_ignore_ascii_case("secure"))
}

fn cookie_needs_work(cookie: &str, upstream_host: &str, public_host: &str, https: bool) -> bool {
    if https && !cookie_has_secure(cookie) {
        return true;
    }
    let public_host = public_host.trim();
    if public_host.is_empty() {
        return false;
    }
    cookie.split(';').skip(1).any(|part| {
        let Some((name, value)) = part.split_once('=') else { return false };
        name.trim().eq_ignore_ascii_case("domain") && cookie_domain_matches(value.trim(), upstream_host)
    })
}

fn rewrite_cookie(cookie: &str, upstream_host: &str, public_host: &str) -> Option<String> {
    let public_host = public_host.trim();
    if public_host.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = cookie.split(';').map(|part| part.trim().to_string()).collect();
    let mut changed = false;
    for part in parts.iter_mut().skip(1) {
        let Some((name, value)) = part.split_once('=') else { continue };
        if name.trim().eq_ignore_ascii_case("domain") && cookie_domain_matches(value.trim(), upstream_host) {
            *part = format!("Domain={public_host}");
            changed = true;
        }
    }
    changed.then(|| parts.join("; "))
}

fn cookie_domain_matches(cookie_domain: &str, upstream_host: &str) -> bool {
    cookie_domain.trim_start_matches('.').eq_ignore_ascii_case(upstream_host)
}

fn rewrite_location(location: &str, upstream_host: &str, upstream_port: u16, scheme: &str, public_host: &str) -> Option<String> {
    let public_host = public_host.trim();
    if public_host.is_empty() || scheme.is_empty() {
        return None;
    }
    let (https, rest) = if let Some(rest) = location.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = location.strip_prefix("http://") {
        (false, rest)
    } else {
        return None;
    };
    let rest = rest.rsplit('@').next().unwrap_or(rest);
    let (authority, tail) = if let Some((authority, path)) = rest.split_once('/') {
        (authority, format!("/{path}"))
    } else if let Some((authority, query)) = rest.split_once('?') {
        (authority, format!("?{query}"))
    } else {
        (rest, "/".into())
    };
    let (host, port) = if let Some(host) = authority.strip_prefix('[') {
        let (host, after) = host.split_once(']')?;
        let port = after.strip_prefix(':').map(|value| value.parse().ok()).unwrap_or(None);
        (host, port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        match port.parse::<u16>() {
            Ok(port) => (host, Some(port)),
            Err(_) => (authority, None),
        }
    } else {
        (authority, None)
    };
    if !host.eq_ignore_ascii_case(upstream_host) {
        return None;
    }
    let implied = if https { 443 } else { 80 };
    if port.unwrap_or(implied) != upstream_port {
        return None;
    }
    Some(format!("{scheme}://{public_host}{tail}"))
}

fn add_hsts(header: &mut pingora_http::ResponseHeader, scheme: &str, host: &str) {
    if !scheme.eq_ignore_ascii_case("https") || !public_https_host(host) {
        return;
    }
    if header.headers.contains_key(http::header::STRICT_TRANSPORT_SECURITY) {
        return;
    }
    let _ = header.insert_static(const { pingora_http::StaticName::new("strict-transport-security") }, http::HeaderValue::from_static("max-age=15552000"));
}

fn public_https_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    !host.eq_ignore_ascii_case("localhost")
        && !host.ends_with(".localhost")
        && !host.ends_with(".local")
        && !host.ends_with(".internal")
}

const ORIGIN_IDENTITY: [&str; 3] = ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"];
const RESPONSE_HOPS: [&str; 5] = ["keep-alive", "proxy-connection", "te", "proxy-authenticate", "proxy-authorization"];

fn ordinary_response_fields(headers: &http::HeaderMap) -> bool {
    // Connection can nominate arbitrary fields, even fields added locally.
    headers.keys().all(|key| {
        let name = key.as_str();
        !matches!(name, "connection" | "location" | "set-cookie" | "via")
            && !RESPONSE_HOPS.contains(&name)
            && !ORIGIN_IDENTITY.contains(&name)
    })
}

fn hide_origin_identity(header: &mut pingora_http::ResponseHeader) {
    for name in ORIGIN_IDENTITY {
        header.remove_header(name);
    }
    stamp_server(header);
}

fn stamp_server(header: &mut pingora_http::ResponseHeader) {
    let _ = header.insert_static(const { pingora_http::StaticName::new("server") }, http::HeaderValue::from_static("pinghub"));
}

fn strip_response_hops(header: &mut pingora_http::ResponseHeader) {
    if header.status.as_u16() == 101 {
        return;
    }
    if header.headers.keys().any(|name| RESPONSE_HOPS.contains(&name.as_str())) {
        for name in RESPONSE_HOPS {
            header.remove_header(name);
        }
    }
    if !header.headers.contains_key(http::header::CONNECTION) {
        return;
    }
    let mut stack = [[0u8; 64]; 4];
    let mut lens = [0u8; 4];
    let mut used = 0usize;
    let mut extra: Vec<String> = Vec::new();
    for value in header.headers.get_all("connection") {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(',') {
            let name = part.trim();
            if name.is_empty() || !response_hop_name(name) {
                continue;
            }
            if used < stack.len() && name.len() <= stack[0].len() {
                stack[used][..name.len()].copy_from_slice(name.as_bytes());
                lens[used] = name.len() as u8;
                used += 1;
            } else {
                extra.push(name.to_string());
            }
        }
    }
    for index in 0..used {
        let Ok(name) = std::str::from_utf8(&stack[index][..lens[index] as usize]) else { continue };
        header.remove_header(name);
    }
    for name in &extra {
        header.remove_header(name);
    }
}

fn response_hop_name(name: &str) -> bool {
    const KEEP: &[&str] = &[
        "close",
        "keep-alive",
        "upgrade",
        "transfer-encoding",
        "content-length",
        "content-type",
        "host",
    ];
    !KEEP.iter().any(|item| name.eq_ignore_ascii_case(item))
}

pub(crate) fn hop_by_hop(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
        "trailer",
        "proxy-authenticate",
        "proxy-authorization",
    ];
    NAMES.iter().any(|hop| name.eq_ignore_ascii_case(hop))
}

fn cookie_value(headers: &[(String, String)], name: &str) -> Option<String> {
    let raw = header_value(headers, "cookie")?;
    for part in raw.split(';') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        if key == name {
            return Some(value.to_string());
        }
    }
    None
}

#[cfg(test)]
mod header_tests {
    #[test]
    fn only_upstream_timeouts_generate_gateway_timeouts() {
        use super::{Error, ErrorType::*, proxy_error_status};
        for kind in [ConnectTimedout, TLSHandshakeTimedout, ReadTimedout, WriteTimedout] {
            assert_eq!(proxy_error_status(&Error::new_up(kind)), 504);
        }
        assert_eq!(proxy_error_status(&Error::new_up(ReadError)), 502);
        assert_eq!(proxy_error_status(&Error::new_down(ReadTimedout)), 400);
        assert_eq!(proxy_error_status(&Error::new_down(WriteError)), 0);
        assert_eq!(proxy_error_status(&Error::new_up(HTTPStatus(503))), 503);
    }

    use super::{adopt_rewritten, bound_dial, bound_downstream, classify_lane, clear_response_headers, find_entry, forwarded_target, h3_port, alt_svc_value, hex_encode, keep_for_upstream, named_header_pairs, new_request_id, remember_cache_chunk, resolve_client_ip, shared_bytes, sticky_cookie, tune_upstream, write_alt_svc, write_rate_headers, SharedBody};

    #[test]
    fn https_without_a_client_certificate_offers_http3() {
        let mut web = entry("web", 443, "");
        let locked = entry("locked", 8443, "ca");
        assert_eq!(h3_port(Some(&web), 443), Some(443));
        assert_eq!(h3_port(Some(&locked), 8443), None);
        assert_eq!(h3_port(Some(&web), 8443), None);
        assert_eq!(h3_port(None, 443), None);
        assert_eq!(h3_port(Some(&web), 0), None);
        web.tls = false;
        assert_eq!(h3_port(Some(&web), 443), None);
        assert!(alt_svc_value(0).is_none());
        for port in [443, 8443, 8443, 65535, 443, 8443] {
            assert_eq!(alt_svc_value(port).unwrap(), format!(r#"h3=":{port}"; ma=2592000"#));
        }
        let mut buf = [0u8; 32];
        assert_eq!(write_alt_svc(443, &mut buf), Some("h3=\":443\"; ma=2592000"));
        assert_eq!(write_alt_svc(65535, &mut buf), Some("h3=\":65535\"; ma=2592000"));
        assert!(write_alt_svc(443, &mut [0u8; 8]).is_none());
    }

    fn entry(name: &str, port: u16, ca: &str) -> pinghub_config::CompiledEntry {
        pinghub_config::CompiledEntry {
            name: name.into(),
            address: format!("127.0.0.1:{port}"),
            listen: format!("127.0.0.1:{port}").parse().unwrap(),
            tls: true,
            redirect_to: None,
            max_body_bytes: Some(0),
            connection_limits: Default::default(),
            concurrency_overrides: Default::default(),
            tcp_target: None,
            proxy_protocol: Vec::new(),
            client_ca_pem: ca.into(),
        }
    }

    #[test]
    fn a_dropped_request_closes_its_live_connection() {
        let metrics = std::sync::Arc::new(pinghub_observe::Metrics::new());
        let id = metrics.open_connection(pinghub_observe::Lane::Http, "app", "127.0.0.1".parse().unwrap(), 3, 4);
        assert_eq!(metrics.connections().0.http, 1);
        drop(super::LiveConn { meter: None, metrics: std::sync::Arc::clone(&metrics), id, bytes_in: 3, bytes_out: 4 });
        assert_eq!(metrics.connections().0.http, 0);
    }

    #[test]
    fn a_dropped_cache_lead_lets_the_next_request_fetch() {
        let chain = std::sync::Arc::new(pinghub_middleware::ChainEnv::new());
        let key = "app\n/\n";
        assert!(matches!(chain.cache.join(key), pinghub_middleware::CacheSlot::Lead));
        drop(super::CacheLead { chain: std::sync::Arc::clone(&chain), key: key.into() });
        assert!(matches!(chain.cache.join(key), pinghub_middleware::CacheSlot::Lead));
    }

    #[test]
    fn an_unchanged_target_is_not_rebuilt() {
        assert!(forwarded_target("/api/items", None, "/api/items", "").is_none());
        assert!(forwarded_target("/api/items", Some("q=1"), "/api/items", "q=1").is_none());
        assert!(forwarded_target("/", None, "", "").is_none());
        assert_eq!(forwarded_target("/api/%2e%2e/admin", None, "/admin", "").as_deref(), Some("/admin"));
        assert_eq!(forwarded_target("/api/items", None, "/api/items", "q=1").as_deref(), Some("/api/items?q=1"));
    }

    #[test]
    fn an_unchanged_path_keeps_its_allocation() {
        let mut path = "/api/items".to_string();
        let ptr = path.as_ptr();
        adopt_rewritten(&mut path, "/api/items");
        assert_eq!(path.as_ptr(), ptr);
        adopt_rewritten(&mut path, "/items");
        assert_eq!(path, "/items");
    }

    #[test]
    fn moving_a_request_keeps_the_path_allocation() {
        let mut path = "/api/items".to_string();
        let ptr = path.as_ptr();
        let moved = std::mem::take(&mut path);
        assert_eq!(moved.as_ptr(), ptr);
        assert!(path.is_empty());
        assert_eq!(moved, "/api/items");
        let mut parked = String::new();
        let mut path = "/api/items".to_string();
        let kept = path.as_ptr();
        let taken = super::take_owned(&mut parked, &mut path);
        assert_eq!(taken.as_ptr(), kept);
        assert_eq!(taken, "/api/items");
        assert!(path.is_empty());
    }

    #[test]
    fn a_cached_response_copies_only_the_headers_it_keeps() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        header.insert_header("content-type", "text/plain").unwrap();
        header.insert_header("cache-control", "max-age=10").unwrap();
        header.insert_header("connection", "close").unwrap();
        header.insert_header("x-cache", "MISS").unwrap();
        assert_eq!(super::cache_ttl(&super::cache_decision_headers(&header), 30), Some(10));
        let stored = super::stored_response_headers(&header);
        assert!(stored.iter().any(|(name, value)| name.eq_ignore_ascii_case("content-type") && value == "text/plain"));
        assert!(stored.iter().all(|(name, _)| !name.eq_ignore_ascii_case("connection") && !name.eq_ignore_ascii_case("x-cache")));
        let mut hidden = pingora_http::ResponseHeader::build(200, None).unwrap();
        hidden.insert_header("cache-control", "no-store").unwrap();
        hidden.insert_header("content-type", "text/plain").unwrap();
        assert_eq!(super::cache_ttl(&super::cache_decision_headers(&hidden), 30), None);
    }

    #[test]
    fn an_upstream_timeout_is_retried_until_the_client_is_answered() {
        use pingora_core::ErrorType;
        assert!(matches!(super::upstream_status_action(200, false, &[]), super::StatusAction::Recover));
        assert!(matches!(super::upstream_status_action(404, true, &[]), super::StatusAction::Recover));
        assert!(matches!(super::upstream_status_action(500, true, &[]), super::StatusAction::Recover));
        assert!(matches!(super::upstream_status_action(500, true, &[500]), super::StatusAction::FailAndRetry));
        assert!(matches!(super::upstream_status_action(502, true, &[500]), super::StatusAction::Recover));
        assert!(matches!(super::upstream_status_action(502, true, &[]), super::StatusAction::FailAndRetry));
        assert!(matches!(super::upstream_status_action(503, false, &[]), super::StatusAction::Fail));
        assert!(matches!(super::upstream_status_action(504, false, &[]), super::StatusAction::Fail));
        assert!(super::upstream_error_can_retry(&ErrorType::ReadTimedout, false, true, 1, "GET", false));
        assert!(super::upstream_error_can_retry(&ErrorType::ConnectionClosed, false, true, 1, "PUT", false));
        assert!(!super::upstream_error_can_retry(&ErrorType::ReadTimedout, false, true, 1, "POST", false));
        assert!(super::upstream_error_can_retry(&ErrorType::ReadTimedout, false, true, 1, "POST", true));
        assert!(!super::upstream_error_can_retry(&ErrorType::ReadTimedout, true, true, 1, "GET", false));
        assert!(!super::upstream_error_can_retry(&ErrorType::ReadTimedout, false, false, 1, "GET", false));
        assert!(!super::upstream_error_can_retry(&ErrorType::ReadTimedout, false, true, 0, "GET", false));
        assert!(!super::upstream_error_can_retry(&ErrorType::InvalidHTTPHeader, false, true, 1, "GET", false));
    }

    #[test]
    fn a_route_body_cap_cannot_raise_the_entry_cap() {
        assert_eq!(super::capped_body_limit(Some(100), Some(40), true, 10), Ok(Some(40)));
        assert_eq!(super::capped_body_limit(Some(100), Some(40), true, 50), Err(()));
        assert_eq!(super::capped_body_limit(Some(100), Some(400), true, 150), Err(()));
        assert_eq!(super::capped_body_limit(Some(100), Some(400), true, 80), Ok(Some(100)));
        assert_eq!(super::capped_body_limit(Some(100), None, true, 80), Ok(Some(100)));
        assert_eq!(super::capped_body_limit(Some(100), Some(40), false, 0), Ok(Some(40)));
    }

    #[test]
    fn a_hidden_upstream_header_is_removed_before_added_headers() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        header.insert_header("x-backend", "secret").unwrap();
        header.insert_header("x-trace", "keep").unwrap();
        super::hide_named_headers(&mut header, &["x-backend".into()]);
        assert!(header.headers.get("x-backend").is_none());
        assert_eq!(header.headers.get("x-trace").unwrap().to_str().unwrap(), "keep");
        header.insert_header("x-backend", "public").unwrap();
        assert_eq!(header.headers.get("x-backend").unwrap().to_str().unwrap(), "public");
    }

    #[test]
    fn a_proxy_preface_names_the_client_and_keeps_clients_apart() {
        let client: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let other: std::net::IpAddr = "203.0.113.10".parse().unwrap();
        let local: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(super::proxy_preface(client, 44321, local, 443), "PROXY TCP4 203.0.113.9 192.0.2.1 44321 443\r\n");
        let src: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let dst: std::net::IpAddr = "2001:db8::2".parse().unwrap();
        assert_eq!(super::proxy_preface(src, 1, dst, 443), "PROXY TCP6 2001:db8::1 2001:db8::2 1 443\r\n");
        assert_eq!(super::proxy_preface(client, 1, dst, 443), "PROXY UNKNOWN\r\n");
        assert_ne!(super::client_group(client), 0);
        assert_ne!(super::client_group(client), super::client_group(other));
        assert_ne!(super::client_group(client), super::client_group(src));
    }

    #[tokio::test]
    async fn a_new_upstream_connection_writes_the_proxy_preface() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let header = "PROXY TCP4 203.0.113.9 127.0.0.1 40000 9\r\n";
        super::connect_with_preface(addr, header, std::time::Duration::from_secs(2)).await.expect("preface");
        let text = seen.await.unwrap();
        assert_eq!(text, header);
    }

    #[test]
    fn native_grpc_status_requires_one_valid_numeric_value() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(super::grpc_outcome(&headers).as_str(), "missing");
        headers.insert("grpc-status", http::HeaderValue::from_static("14"));
        assert_eq!(super::grpc_outcome(&headers).as_str(), "UNAVAILABLE");
        headers.append("grpc-status", http::HeaderValue::from_static("0"));
        assert_eq!(super::grpc_outcome(&headers).as_str(), "malformed");
        headers.insert("grpc-status", http::HeaderValue::from_static("17"));
        assert_eq!(super::grpc_outcome(&headers).as_str(), "malformed");
        assert!(super::is_native_grpc("application/grpc+proto"));
        assert!(!super::is_native_grpc("application/grpc-web+proto"));
    }

    #[test]
    fn a_sticky_cookie_fits_in_a_stack_buffer() {
        let mut buf = [0u8; 160];
        let cookie = sticky_cookie(&mut buf, "pinghub_sticky", "0123456789abcdef");
        assert!(matches!(cookie, std::borrow::Cow::Borrowed(_)));
        assert_eq!(cookie.as_ref(), "pinghub_sticky=0123456789abcdef; Path=/; HttpOnly; SameSite=Lax");
        let mut tiny = [0u8; 8];
        let long = sticky_cookie(&mut tiny, "pinghub_sticky", "0123456789abcdef");
        assert!(matches!(long, std::borrow::Cow::Owned(_)));
        assert_eq!(long.as_ref(), cookie.as_ref());
    }

    #[test]
    fn a_rejected_response_drops_headers_without_a_name_list() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        header.insert_header("x-one", "a").unwrap();
        header.insert_header("x-two", "b").unwrap();
        header.insert_header("content-type", "text/plain").unwrap();
        clear_response_headers(&mut header);
        assert!(header.headers.is_empty());
    }

    #[test]
    fn a_rate_stamp_is_written_from_numbers() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        write_rate_headers(
            &mut header,
            &pinghub_middleware::RateStamp { limit: 10, remaining: 7, reset_secs: 3, reset_unix: 99 },
        );
        assert_eq!(header.headers.get("ratelimit-limit").unwrap().to_str().unwrap(), "10");
        assert_eq!(header.headers.get("ratelimit-remaining").unwrap().to_str().unwrap(), "7");
        assert_eq!(header.headers.get("ratelimit-reset").unwrap().to_str().unwrap(), "3");
        assert_eq!(header.headers.get("x-ratelimit-reset").unwrap().to_str().unwrap(), "99");
    }

    #[test]
    fn a_cached_body_stays_shared_when_it_is_written() {
        let body = std::sync::Arc::new(b"saved-body".to_vec());
        let bytes = bytes::Bytes::from_owner(SharedBody(std::sync::Arc::clone(&body)));
        assert!(std::sync::Arc::strong_count(&body) >= 2);
        assert_eq!(&bytes[..], b"saved-body");
    }

    #[test]
    fn a_stale_page_keeps_the_cached_body() {
        let body = std::sync::Arc::new(b"stale-body".to_vec());
        let page = shared_bytes(std::sync::Arc::clone(&body));
        assert!(std::sync::Arc::strong_count(&body) >= 2);
        assert_eq!(&page[..], b"stale-body");
        drop(page);
        assert_eq!(std::sync::Arc::strong_count(&body), 1);
    }

    use pingora_core::protocols::l4::stream::Stream;
    use pingora_proxy::Session;
    use pingora_core::upstreams::peer::HttpPeer;
    use std::time::Duration;
    use pinghub_observe::Lane;

    #[tokio::test]
    async fn an_idle_http_client_is_closed_and_a_stream_may_stay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = tokio::spawn(async move {
            let mut socket = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            use tokio::io::AsyncWriteExt;
            socket
                .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            socket
        });
        let (server, _) = listener.accept().await.unwrap();
        let mut session = Session::new_h1(Box::new(Stream::from(server)));
        session.read_request().await.unwrap();
        assert_eq!(session.get_keepalive(), Some(0), "http/1.1 keepalive starts unbounded");
        bound_downstream(&mut session, false);
        assert_eq!(session.get_keepalive(), Some(60));
        assert_eq!(session.get_read_timeout(), Some(Duration::from_secs(60)));
        assert_eq!(session.get_write_timeout(), Some(Duration::from_secs(60)));
        bound_downstream(&mut session, true);
        assert_eq!(session.get_read_timeout(), Some(Duration::from_secs(3600)));
        assert_eq!(session.get_write_timeout(), Some(Duration::from_secs(3600)));
        drop(client);
    }

    #[test]
    fn route_text_keeps_only_two_small_empty_allocations() {
        let (a, b) = super::route_text("previous.example", "/private");
        super::return_route_text(a, b);
        let (a, b) = super::route_text("", "/a");
        assert!(a.is_empty());
        assert_eq!(b, "/a");
        super::return_route_text(a, "x".repeat(257));
        assert_eq!(super::ROUTE_TEXT.take().1.capacity(), 0);
        let (a, b) = super::route_text("other.test", "/b");
        assert_eq!((a.as_str(), b.as_str()), ("other.test", "/b"));
    }

    #[test]
    fn an_upstream_connection_is_reused_and_does_not_wait_forever() {
        let mut peer = HttpPeer::new("127.0.0.1:9", false, String::new());
        tune_upstream(&mut peer, Duration::from_secs(1), Lane::Http, false);
        assert_eq!(peer.options.alpn, pingora_core::protocols::ALPN::H1);
        assert_eq!(peer.options.max_h2_streams, 1);
        assert!(peer.options.h2_ping_interval.is_none());
        tune_upstream(&mut peer, Duration::from_secs(1), Lane::Grpc, false);
        assert_eq!(peer.options.alpn, pingora_core::protocols::ALPN::H2);
        assert_eq!(peer.options.max_h2_streams, 100);
        assert_eq!(peer.options.h2_ping_interval, Some(Duration::from_secs(30)));
        tune_upstream(&mut peer, Duration::from_secs(1), Lane::Http, true);
        assert_eq!(peer.options.alpn, pingora_core::protocols::ALPN::H2H1);
        assert_eq!(peer.options.max_h2_streams, 100);
        assert_eq!(peer.options.h2_ping_interval, Some(Duration::from_secs(30)));
        assert_eq!(peer.options.h2_stream_window_size, Some(super::H2_STREAM_WINDOW));
        assert_eq!(peer.options.h2_connection_window_size, Some(super::H2_CONNECTION_WINDOW));
        assert!(peer.options.h2_stream_window_size.unwrap() >= 8 * 1024 * 1024);
        bound_dial(&mut peer, Duration::from_millis(250));
        assert_eq!(peer.options.connection_timeout, Some(Duration::from_millis(250)));
        assert_eq!(peer.options.total_connection_timeout, Some(Duration::from_millis(250)));
        tune_upstream(&mut peer, Duration::from_secs(1), Lane::Http, false);
        assert!(peer.options.h2_stream_window_size.is_none());
        assert_eq!(peer.options.read_timeout, Some(Duration::from_secs(1)));
        assert_eq!(peer.options.write_timeout, Some(Duration::from_secs(1)));
        assert_eq!(peer.options.idle_timeout, Some(Duration::from_secs(60)));
        let keepalive = peer.options.tcp_keepalive.expect("keepalive");
        assert_eq!(keepalive.count, 3);
        assert_eq!(keepalive.idle, Duration::from_secs(30));
        let hook = peer.options.upstream_tcp_sock_tweak_hook.clone().expect("nodelay");
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        hook(&socket).expect("nodelay");
        let mut again = HttpPeer::new("127.0.0.1:9", false, String::new());
        tune_upstream(&mut again, Duration::from_secs(1), Lane::Http, false);
        assert!(std::sync::Arc::ptr_eq(
            peer.options.upstream_tcp_sock_tweak_hook.as_ref().unwrap(),
            again.options.upstream_tcp_sock_tweak_hook.as_ref().unwrap()
        ));
    }

    #[test]
    fn gzip_sends_each_chunk_before_the_body_ends() {
        let raw = vec![b'a'; 80_000];
        let mut gzip = super::StreamingGzip::gzip();
        let mut streamed = 0usize;
        let mut encoded = Vec::new();
        let mut first = true;
        for chunk in raw.chunks(4_096) {
            let piece = gzip.push(chunk);
            if first {
                assert!(piece.capacity() >= super::COMPRESS_CHUNK);
                first = false;
            }
            streamed += piece.len();
            encoded.extend(piece);
        }
        let tail = gzip.finish();
        assert!(streamed > tail.len(), "compressed bytes leave before the trailer");
        assert!(tail.len() < 64, "the trailer stays small");
        encoded.extend(tail);
        let mut decoder = flate2::read::GzDecoder::new(encoded.as_slice());
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut decoded).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn brotli_is_preferred_and_each_chunk_decodes() {
        assert_eq!(super::chosen_encoding("gzip"), Some(super::ContentEncoding::Gzip));
        assert_eq!(super::chosen_encoding("br, gzip"), Some(super::ContentEncoding::Brotli));
        assert_eq!(super::chosen_encoding("br;q=0, gzip"), Some(super::ContentEncoding::Gzip));
        assert_eq!(super::chosen_encoding("zstd, br, gzip"), Some(super::ContentEncoding::Zstd));
        assert_eq!(super::chosen_encoding("gzip;q=1, zstd;q=0.1"), Some(super::ContentEncoding::Gzip));
        assert_eq!(super::chosen_encoding("BR, GZIP"), Some(super::ContentEncoding::Brotli));
        assert!(super::chosen_encoding("identity").is_none());
        let mut buf = Vec::new();
        assert!(remember_cache_chunk(&mut buf, b"hello", 10, 0));
        assert_eq!(buf, b"hello");
        assert!(!remember_cache_chunk(&mut buf, b"too-long!!", 10, 0));
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 0);
        let mut sized = Vec::new();
        assert!(remember_cache_chunk(&mut sized, b"hello", 20, 10));
        let reserved = sized.capacity();
        assert!(reserved >= 10);
        assert!(remember_cache_chunk(&mut sized, b"!", 20, 10));
        assert_eq!(sized.capacity(), reserved);
        assert_eq!(sized, b"hello!");
        assert!(super::should_compress("Text/Plain", Lane::Http, None));
        assert!(super::should_compress("application/json; charset=utf-8", Lane::Http, Some(2_000_000)));
        assert!(!super::should_compress("text/plain", Lane::Http, Some(8)));
        assert!(!super::should_compress("image/png", Lane::Http, None));
        assert!(!super::should_compress("text/event-stream", Lane::Sse, None));
        let raw = vec![b'c'; 80_000];
        let mut zstd = super::StreamingGzip::zstd();
        let mut streamed = 0usize;
        let mut encoded = Vec::new();
        for chunk in raw.chunks(4_096) {
            let piece = zstd.push(chunk);
            streamed += piece.len();
            encoded.extend(piece);
        }
        let tail = zstd.finish();
        assert!(streamed > 0, "zstd emits bytes before the stream ends");
        encoded.extend(tail);
        let mut decoder = zstd::stream::read::Decoder::new(encoded.as_slice()).unwrap();
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut decoded).unwrap();
        assert_eq!(decoded, raw);
        let raw = vec![b'b'; 80_000];
        let mut encoder = super::StreamingGzip::brotli();
        let mut streamed = 0usize;
        let mut encoded = Vec::new();
        for chunk in raw.chunks(4_096) {
            let piece = encoder.push(chunk);
            streamed += piece.len();
            encoded.extend(piece);
        }
        let tail = encoder.finish();
        assert!(streamed > 0, "brotli emits bytes before the stream ends");
        encoded.extend(tail);
        let mut decoder = brotli::Decompressor::new(encoded.as_slice(), 4096);
        let mut decoded = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut decoded).unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn a_trusted_proxy_network_is_parsed_with_the_config() {
        let mut config = pinghub_config::Config::default();
        config.trusted_proxies = vec!["10.0.0.0/8".into(), "127.0.0.1".into()];
        let snapshot = pinghub_config::compile(&config, 1);
        let peer: std::net::IpAddr = "10.1.1.1".parse().unwrap();
        let client: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(resolve_client_ip(&snapshot.trusted_proxies, peer, true, Some("203.0.113.9, 10.1.1.1")), client);
        let outsider: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        assert_eq!(resolve_client_ip(&snapshot.trusted_proxies, outsider, false, Some("203.0.113.9, 10.1.1.1")), outsider);
        let left: std::net::IpAddr = "10.2.2.2".parse().unwrap();
        assert_eq!(resolve_client_ip(&snapshot.trusted_proxies, peer, true, Some("10.2.2.2, 10.3.3.3")), left);
        let hop: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(resolve_client_ip(&snapshot.trusted_proxies, peer, true, Some("nope, 198.51.100.7, 10.9.9.9")), hop);
        let mut hex = [0u8; 4];
        assert_eq!(hex_encode(&[0x0a, 0x1b], &mut hex), Some("0a1b"));
        assert!(hex_encode(&[0x0a, 0x1b, 0x0c], &mut hex).is_none());
        let loopback: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let neighbor: std::net::IpAddr = "127.0.0.2".parse().unwrap();
        assert!(snapshot.trusted_proxies.iter().any(|net| net.contains(&loopback) && !net.contains(&neighbor)));
    }

    #[test]
    fn a_client_address_fits_in_a_stack_buffer() {
        let mut buf = [0u8; 64];
        let v4: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(super::format_ip(v4, &mut buf), v4.to_string());
        let v6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(super::format_ip(v6, &mut buf), v6.to_string());
    }

    #[test]
    fn idle_request_context_stays_compact() {
        let bytes = std::mem::size_of::<super::Ctx>();
        assert!(bytes <= 2048, "request context grew to {bytes} bytes");
    }

    #[test]
    fn ordinary_response_checks_final_names_before_skipping_rewrites() {
        let mut h = pingora_http::ResponseHeader::build(200, None).unwrap();
        h.insert_header("Server", "untrusted").unwrap();
        h.insert_header("Content-Type", "text/plain").unwrap();
        assert!(super::ordinary_response_fields(&h.headers));
        super::stamp_server(&mut h);
        assert_eq!(h.headers["server"], "pinghub");
        for name in super::RESPONSE_HOPS.into_iter().chain(super::ORIGIN_IDENTITY)
            .chain(["Connection", "Via", "Location", "Set-Cookie"]) {
            h.append_header(name, "one").unwrap();
            h.append_header(name, "two").unwrap();
            assert!(!super::ordinary_response_fields(&h.headers), "{name}");
            h.remove_header(name);
        }
        h.insert_header("connection", "x-added").unwrap();
        h.insert_header("x-added", "secret").unwrap();
        assert!(!super::ordinary_response_fields(&h.headers));
        super::strip_response_hops(&mut h);
        assert!(!h.headers.contains_key("x-added"));
    }

    #[test]
    fn replacing_identity_and_via_collapses_all_prior_values() {
        let mut h = pingora_http::ResponseHeader::build(200, None).unwrap();
        for value in ["first", "second"] {
            h.append_header("Server", value).unwrap();
            h.append_header("Via", value).unwrap();
        }
        super::hide_origin_identity(&mut h);
        let via = super::stamp_via(&h.headers);
        h.insert_header("via", via).unwrap();
        for (name, expected) in [("server", "pinghub"), ("via", "first, second, 1.1 pinghub")] {
            assert_eq!(h.headers.get_all(name).iter().count(), 1);
            assert_eq!(h.headers[name], expected);
        }
    }

    #[test]
    fn a_forwarded_header_names_the_client_without_taking_the_clients_word() {
        let v4 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(
            super::forwarded_header(v4, "HTTPS", "app.test"),
            "for=203.0.113.9;proto=https;host=\"app.test\""
        );
        let mut buf = [0u8; 512];
        assert_eq!(super::write_forwarded("203.0.113.9", "HTTPS", "app.test", &mut buf), Some("for=203.0.113.9;proto=https;host=\"app.test\""));
        assert!(super::write_forwarded("203.0.113.9", "HTTPS", "app.test", &mut [0u8; 8]).is_none());
        let v6 = std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let quoted = super::forwarded_header(v6, "http", "a\"b");
        assert_eq!(super::write_forwarded("::1", "http", "a\"b", &mut buf), Some(quoted.as_str()));
        assert!(quoted.contains("for=\"[::1]\""));
        assert!(quoted.contains("host=\"a\\\"b\""));
        assert!(!quoted.contains('\n'));
    }

    #[test]
    fn two_lengths_or_length_and_chunking_are_ambiguous() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        header.append_header("content-length", "2").unwrap();
        header.append_header("content-length", "9").unwrap();
        assert!(super::scan_response(&header, usize::MAX).ambiguous());
        let mut chunked = pingora_http::ResponseHeader::build(200, None).unwrap();
        chunked.insert_header("content-length", "2").unwrap();
        chunked.insert_header("transfer-encoding", "chunked").unwrap();
        assert!(super::scan_response(&chunked, usize::MAX).ambiguous());
        let mut plain = pingora_http::ResponseHeader::build(200, None).unwrap();
        plain.insert_header("content-length", "2").unwrap();
        plain.insert_header("content-type", "text/plain").unwrap();
        let plain_scan = super::scan_response(&plain, usize::MAX);
        assert!(!plain_scan.ambiguous());
        assert_eq!(plain_scan.length, Some(2));
        assert_eq!(plain_scan.content_type(), Some("text/plain"));
        assert!(!plain_scan.encoding);
        assert!(!plain_scan.set_cookie);
        assert!(plain_scan.reusable(&[]));
        assert!(!plain_scan.reusable(&[("content-type".into(), "text/html".into())]));
    }

    #[test]
    fn an_internal_redirect_is_rewritten_to_the_public_host() {
        let rewritten = super::rewrite_location("http://127.0.0.1:3000/next?x=1", "127.0.0.1", 3000, "https", "app.example").unwrap();
        assert_eq!(rewritten, "https://app.example/next?x=1");
        assert!(super::rewrite_location("/next", "127.0.0.1", 3000, "https", "app.example").is_none());
        assert!(super::rewrite_location("https://cdn.example/a", "127.0.0.1", 3000, "https", "app.example").is_none());
        assert!(super::rewrite_location("http://127.0.0.1/a", "127.0.0.1", 3000, "http", "localhost").is_none());
    }

    #[test]
    fn a_keepalive_token_does_not_become_its_own_header_list() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        header.insert_header("connection", "keep-alive, close").unwrap();
        header.insert_header("keep-alive", "timeout=5").unwrap();
        header.insert_header("x-stay", "1").unwrap();
        super::strip_response_hops(&mut header);
        assert!(header.headers.get("keep-alive").is_none());
        assert_eq!(header.headers.get("x-stay").unwrap().to_str().unwrap(), "1");
        let mut dropped = pingora_http::ResponseHeader::build(200, None).unwrap();
        dropped.insert_header("connection", "x-drop").unwrap();
        dropped.insert_header("x-drop", "secret").unwrap();
        super::strip_response_hops(&mut dropped);
        assert!(dropped.headers.get("x-drop").is_none());
    }

    #[test]
    fn a_cookie_for_the_upstream_is_pinned_to_the_public_host() {
        let rewritten = super::rewrite_cookie("id=1; Domain=127.0.0.1; Path=/", "127.0.0.1", "app.example").unwrap();
        assert_eq!(rewritten, "id=1; Domain=app.example; Path=/");
        assert!(super::rewrite_cookie("id=1; Domain=cdn.example; Path=/", "127.0.0.1", "app.example").is_none());
        assert!(super::rewrite_cookie("id=1; Path=/", "127.0.0.1", "app.example").is_none());
        let dotted = super::rewrite_cookie("id=1; Domain=.app.internal", "app.internal", "app.example").unwrap();
        assert_eq!(dotted, "id=1; Domain=app.example");
        assert_eq!(
            super::public_cookie("id=1; Path=/", "127.0.0.1", "app.example", true),
            "id=1; Path=/; Secure"
        );
        assert_eq!(
            super::public_cookie("id=1; Secure; Path=/", "127.0.0.1", "app.example", true),
            "id=1; Secure; Path=/"
        );
        assert_eq!(super::public_cookie("id=1; Path=/", "127.0.0.1", "app.example", false), "id=1; Path=/");
        assert!(!super::cookie_needs_work("id=1; Path=/; Secure", "127.0.0.1", "app.example", true));
        assert!(super::cookie_needs_work("id=1; Domain=127.0.0.1; Path=/", "127.0.0.1", "app.example", false));
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        header.append_header("set-cookie", "id=1; Path=/; Secure").unwrap();
        super::rewrite_cookie_domains(&mut header, "127.0.0.1", "app.example", true);
        assert_eq!(header.headers.get("set-cookie").unwrap().to_str().unwrap(), "id=1; Path=/; Secure");
        let mut moved = pingora_http::ResponseHeader::build(200, None).unwrap();
        moved.append_header("set-cookie", "id=1; Domain=127.0.0.1; Path=/").unwrap();
        super::rewrite_cookie_domains(&mut moved, "127.0.0.1", "app.example", true);
        let value = moved.headers.get("set-cookie").unwrap().to_str().unwrap();
        assert!(value.contains("Domain=app.example"), "{value}");
        assert!(value.to_ascii_lowercase().contains("secure"), "{value}");
    }

    #[test]
    fn a_route_copies_only_the_headers_it_reads() {
        let mut header = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("cookie", "a=b").unwrap();
        header.insert_header("authorization", "Basic eA==").unwrap();
        header.insert_header("x-unused", "nope").unwrap();
        let names = [std::sync::Arc::<str>::from("authorization")];
        let copied = named_header_pairs(&header, &names);
        assert_eq!(copied, vec![("authorization".into(), "Basic eA==".into())]);
    }

    #[test]
    fn a_request_id_reuses_the_request_clock() {
        let first = new_request_id(std::time::Instant::now());
        let second = new_request_id(std::time::Instant::now());
        assert_ne!(first, second);
        assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(second.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(first.len() <= 32);
        let copied = super::ReqId::copy("req-9");
        assert_eq!(copied.as_str(), "req-9");
        assert_eq!(super::ReqId::copy("req-9"), copied);
    }

    #[test]
    fn a_header_scan_reads_the_fields_the_request_needs() {
        let mut mixed = pingora_http::RequestHeader::build("POST", b"/v", None).unwrap();
        mixed.insert_header("host", "App.Example:443").unwrap();
        mixed.insert_header("content-length", "4").unwrap();
        mixed.append_header("content-length", "9").unwrap();
        mixed.insert_header("transfer-encoding", "chunked").unwrap();
        mixed.insert_header("via", "1.1 a, 1.1 b").unwrap();
        mixed.insert_header("content-type", "application/grpc").unwrap();
        mixed.insert_header("upgrade", "websocket").unwrap();
        mixed.insert_header("x-forwarded-for", "203.0.113.8").unwrap();
        let scan = super::scan_request(&mixed, 64 * 1024);
        assert_eq!(scan.host, Some("App.Example:443"));
        assert!(scan.websocket);
        assert!(scan.smuggled());
        assert!(scan.content_length().is_none());
        assert_eq!(scan.via, 2);
        assert_eq!(scan.forwarded_for, Some("203.0.113.8"));
        assert_eq!(
            super::lane_from_parts(scan.websocket, scan.content_type.unwrap_or(""), "", scan.last_event),
            super::Lane::Websocket
        );
        let mut sized = pingora_http::RequestHeader::build("POST", b"/v", None).unwrap();
        sized.insert_header("content-length", "4").unwrap();
        sized.insert_header("accept", "text/event-stream").unwrap();
        sized.insert_header("via", "1.1 a").unwrap();
        sized.append_header("via", "1.1 b, ").unwrap();
        let scan = super::scan_request(&sized, 64 * 1024);
        assert_eq!(scan.content_length(), Some(4));
        assert!(!scan.smuggled());
        assert_eq!(scan.via, 2);
        assert_eq!(super::lane_from_parts(false, "", scan.accept.unwrap_or(""), false), super::Lane::Sse);
    }

    #[test]
    fn shop_browser_fields_keep_framing_limits_and_the_first_valid_value() {
        let mut req = pingora_http::RequestHeader::build("GET", b"/api/v2/orders", None).unwrap();
        let opaque = http::HeaderValue::from_bytes(&[0x80]).unwrap();
        req.append_header("X-Request-ID", opaque.clone()).unwrap();
        req.append_header("X-Request-ID", "first").unwrap();
        req.append_header("X-Request-ID", "second").unwrap();
        req.append_header("Cookie", opaque).unwrap();
        req.append_header("Content-Length", "12").unwrap();
        req.append_header("Transfer-Encoding", "chunked").unwrap();
        let scan = super::scan_request(&req, 4096);
        assert_eq!(scan.count, 6);
        assert_eq!(scan.request_id, Some("first"));
        assert!(scan.smuggled());
        let wire_size: usize = req.headers.iter().map(|(k, v)| k.as_str().len() + v.len()).sum();
        assert_eq!(scan.bytes, wire_size);
        assert!(super::scan_request(&req, wire_size - 1).bytes > wire_size - 1);
    }

    #[test]
    fn the_listener_for_a_port_is_found_without_scanning_every_entry() {
        use pinghub_config::{Config, EntryPoint};
        let mut config = Config::default();
        config.entry_points.clear();
        config.entry_points.insert(
            "any".into(),
            EntryPoint { connection_limits: Default::default(), address: "0.0.0.0:8080".into(), http: Default::default(), tcp: None, proxy_protocol: None },
        );
        config.entry_points.insert(
            "local".into(),
            EntryPoint { connection_limits: Default::default(), address: "127.0.0.1:8080".into(), http: Default::default(), tcp: None, proxy_protocol: None },
        );
        let snapshot = pinghub_config::compile(&config, 1);
        let exact = find_entry(&snapshot, "127.0.0.1:8080".parse().unwrap()).expect("exact");
        assert_eq!(exact.name.as_ref(), "local");
        let other = find_entry(&snapshot, "10.0.0.8:8080".parse().unwrap()).expect("wildcard");
        assert_eq!(other.name.as_ref(), "any");
        assert!(find_entry(&snapshot, "127.0.0.1:9".parse().unwrap()).is_none());
    }

    #[test]
    fn a_traceparent_fits_in_a_stack_buffer() {
        let trace = "0123456789abcdef0123456789abcdef";
        let span = "0123456789abcdef";
        let mut buf = [0u8; 64];
        assert_eq!(
            super::write_traceparent(trace, span, &mut buf),
            Some("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
        );
        assert!(super::write_traceparent(trace, "short", &mut buf).is_none());
        assert!(super::write_traceparent(trace, span, &mut [0u8; 8]).is_none());
    }

    #[test]
    fn http2_can_send_eight_megabytes_before_waiting_for_the_client() {
        assert_eq!(super::H2_STREAM_WINDOW, 8 * 1024 * 1024);
        assert_eq!(super::H2_CONNECTION_WINDOW, 16 * 1024 * 1024);
        assert!(super::H2_CONNECTION_WINDOW < (1 << 31));
    }

    #[test]
    fn https_for_a_public_name_asks_the_browser_to_stay_encrypted() {
        let mut header = pingora_http::ResponseHeader::build(200, None).unwrap();
        super::add_hsts(&mut header, "https", "app.example");
        let value = header.headers.get("strict-transport-security").unwrap().to_str().unwrap();
        assert_eq!(value, "max-age=15552000");
        header.insert_header("strict-transport-security", "max-age=10").unwrap();
        super::add_hsts(&mut header, "https", "app.example");
        assert_eq!(header.headers.get("strict-transport-security").unwrap().to_str().unwrap(), "max-age=10");
        let mut local = pingora_http::ResponseHeader::build(200, None).unwrap();
        super::add_hsts(&mut local, "https", "localhost");
        super::add_hsts(&mut local, "https", "api.internal");
        super::add_hsts(&mut local, "https", "127.0.0.1");
        super::add_hsts(&mut local, "http", "app.example");
        assert!(local.headers.get("strict-transport-security").is_none());
    }

    #[test]
    fn a_header_block_past_the_budget_is_refused() {
        let mut header = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("host", "localhost").unwrap();
        header.insert_header("cookie", "a".repeat(super::HEADER_BUDGET)).unwrap();
        assert!(super::header_block_len(&header, super::HEADER_BUDGET) > super::HEADER_BUDGET);
        let stopped = super::header_block_len(&header, 0);
        assert!(stopped > 0);
        assert!(stopped < super::header_block_len(&header, usize::MAX));
        header = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("host", "localhost").unwrap();
        assert!(super::header_block_len(&header, super::HEADER_BUDGET) < super::HEADER_BUDGET);
        let mut host_buf = [0u8; 64];
        assert_eq!(super::write_display_host("app.test", 80, false, &mut host_buf), Some("app.test"));
        assert_eq!(super::write_display_host("app.test", 8080, false, &mut host_buf), Some("app.test:8080"));
        assert_eq!(super::write_display_host("2001:db8::1", 443, true, &mut host_buf), Some("[2001:db8::1]"));
        assert!(super::write_display_host("app.test", 8080, false, &mut [0u8; 4]).is_none());
        let mut many = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        for index in 0..super::HEADER_COUNT {
            many.append_header(format!("x-{index}"), "1").unwrap();
        }
        let (bytes, count) = super::header_block(&many, super::HEADER_BUDGET);
        assert_eq!(count, super::HEADER_COUNT);
        assert!(bytes < super::HEADER_BUDGET);
        many.append_header("x-extra", "1").unwrap();
        assert!(super::header_block(&many, super::HEADER_BUDGET).1 > super::HEADER_COUNT);
        let mut response = pingora_http::ResponseHeader::build(200, None).unwrap();
        for index in 0..=super::HEADER_COUNT {
            response.append_header(format!("y-{index}"), "1").unwrap();
        }
        let (response_bytes, response_count) = super::response_header_block(&response, super::HEADER_BUDGET);
        assert!(response_count > super::HEADER_COUNT);
        assert!(response_bytes < super::HEADER_BUDGET);
    }

    #[test]
    fn streams_are_classified_before_the_upstream_timeout() {
        let headers = |name: &str, value: &str| vec![(name.to_string(), value.to_string())];
        assert_eq!(classify_lane(true, &[] as &[(String, String)]), Lane::Websocket);
        assert!(Lane::Websocket.streams());
        assert_eq!(classify_lane(false, &headers("content-type", "application/grpc+proto")), Lane::Grpc);
        assert_eq!(classify_lane(false, &headers("content-type", "Application/gRPC")), Lane::Grpc);
        assert_eq!(classify_lane(false, &headers("accept", "text/event-stream")), Lane::Sse);
        assert_eq!(classify_lane(false, &headers("accept", "Text/Event-Stream")), Lane::Sse);
        assert_eq!(classify_lane(false, &headers("accept", "text/html, text/event-stream;q=0.9")), Lane::Sse);
        assert_eq!(classify_lane(false, &headers("last-event-id", "9")), Lane::Sse);
        assert_eq!(classify_lane(false, &headers("accept", "application/json")), Lane::Http);
        assert!(matches!(super::borrowed_scheme(true), std::borrow::Cow::Borrowed("https")));
        assert!(matches!(super::borrowed_scheme(false), std::borrow::Cow::Borrowed("http")));
        assert!(matches!(super::static_method("GET"), std::borrow::Cow::Borrowed("GET")));
        assert!(matches!(super::static_method("POST"), std::borrow::Cow::Borrowed("POST")));
        assert!(matches!(super::static_method("FOO"), std::borrow::Cow::Owned(_)));
        assert!(!Lane::Http.streams());
    }

    #[test]
    fn an_upstream_request_drops_hop_headers_without_listing_every_name() {
        let mut header = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("host", "app.test").unwrap();
        header.insert_header("cookie", "a=b").unwrap();
        header.insert_header("connection", "keep-alive, x-drop").unwrap();
        header.insert_header("keep-alive", "timeout=5").unwrap();
        header.insert_header("x-drop", "secret").unwrap();
        header.insert_header("x-client-cert-sha256", "aa").unwrap();
        super::scrub_forwarded_request(&mut header, false);
        assert_eq!(header.headers.get("host").unwrap().to_str().unwrap(), "app.test");
        assert_eq!(header.headers.get("cookie").unwrap().to_str().unwrap(), "a=b");
        assert!(header.headers.get("keep-alive").is_none());
        assert!(header.headers.get("connection").is_none());
        assert!(header.headers.get("x-drop").is_none());
        assert!(header.headers.get("x-client-cert-sha256").is_none());
        let mut socket = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        socket.insert_header("connection", "upgrade").unwrap();
        socket.insert_header("upgrade", "websocket").unwrap();
        super::scrub_forwarded_request(&mut socket, true);
        assert_eq!(socket.headers.get("upgrade").unwrap().to_str().unwrap(), "websocket");
        assert_eq!(socket.headers.get("connection").unwrap().to_str().unwrap(), "upgrade");
        let mut plain = pingora_http::RequestHeader::build("GET", b"/", None).unwrap();
        plain.insert_header("cookie", "a=b").unwrap();
        plain.insert_header("expect", "100-continue").unwrap();
        plain.insert_header("x-client-cert-sha256", "aa").unwrap();
        super::drop_spoofed_request_headers(&mut plain);
        assert_eq!(plain.headers.get("cookie").unwrap().to_str().unwrap(), "a=b");
        assert!(plain.headers.get("expect").is_none());
        assert!(plain.headers.get("x-client-cert-sha256").is_none());
    }

    #[test]
    fn websocket_upgrade_is_forwarded() {
        assert!(keep_for_upstream("upgrade", true));
        assert!(keep_for_upstream("connection", true));
        assert!(!keep_for_upstream("upgrade", false));
        assert!(!keep_for_upstream("connection", false));
        assert!(keep_for_upstream("cookie", false));
        assert!(!keep_for_upstream("host", true));
        assert!(super::hop_by_hop("Connection"));
        assert!(super::hop_by_hop("Keep-Alive"));
        assert!(!super::hop_by_hop("X-Request-Id"));
        let fresh = super::stamp_via(&http::HeaderMap::new());
        assert_eq!(fresh, "1.1 pinghub");
        let mut prior = http::HeaderMap::new();
        prior.append("via", "1.1 edge".parse().unwrap());
        assert_eq!(super::stamp_via(&prior), "1.1 edge, 1.1 pinghub");
    }
}

/// The resolver object Pingora stores on the TLS listener.
pub fn resolver_handle(resolver: Arc<CertResolver>) -> Arc<dyn ResolvesServerCert> {
    resolver
}
