//! Ordered middleware chains. A chain is data: each step can rewrite the
//! request or answer it. Nothing here touches a socket.

use std::borrow::Cow;
use std::fmt::Write;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use pinghub_config::{
    ApiKeyMw, BasicAuth, ErrorsMw, HeadersMw, IpAllowList, IpDenyList, MaintenanceMw, Middleware, MirrorMw, RateLimit,
    CompiledOverride, OverrideBucket, RateOverride, RedirectRegex, ResponseCache, SourceAddresses, TrafficLimit,
};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone)]
pub struct RequestMut {
    pub generation: u64,
    pub route: Arc<str>,
    pub method: Cow<'static, str>,
    pub host: String,
    pub path: String,
    pub query: String,
    pub scheme: Cow<'static, str>,
    pub client_ip: IpAddr,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    /// Shared with the cache entry when the reply is a hit. Added fields are new.
    pub headers: Vec<(Arc<str>, Arc<str>)>,
    pub body: Arc<Vec<u8>>,
    pub cache_key: Option<String>,
    /// `Some(start, end)` sends `body[start..end]` without copying it. `None` sends the whole body.
    pub span: Option<(usize, usize)>,
    pub denial: Option<PolicyDenial>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDenial {
    Rate,
    InFlight,
    Ip,
}

impl Reply {
    pub fn bytes(&self) -> &[u8] {
        match self.span {
            Some((start, end)) => {
                let end = end.min(self.body.len());
                let start = start.min(end);
                &self.body[start..end]
            }
            None => self.body.as_slice(),
        }
    }
}

#[derive(Debug)]
pub enum ChainOutcome {
    Continue(Effects),
    Respond(Reply),
    ForwardAuth {
        effects: Effects,
        next: usize,
        address: String,
        headers: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct CachePlan {
    pub key: String,
    pub ttl_seconds: u64,
    pub max_object_bytes: u64,
    pub max_entries: u32,
}

#[derive(Debug, Clone)]
pub struct ErrorPlan {
    pub ranges: Vec<(u16, u16)>,
    pub body: String,
}

#[derive(Debug, Clone)]
pub struct MirrorPlan {
    pub address: String,
    pub percent: u8,
    pub include_body: bool,
}

#[derive(Default)]
pub struct Effects {
    pub compress: bool,
    pub held_inflight: Vec<InflightHold>,
    pub response_headers: Vec<(String, String)>,
    pub cache: Option<CachePlan>,
    pub error_page: Option<ErrorPlan>,
    pub mirrors: Vec<MirrorPlan>,
    pub rate: Option<RateStamp>,
}

impl Effects {
    pub fn absorb(&mut self, other: Effects) {
        self.compress = self.compress || other.compress;
        self.held_inflight.extend(other.held_inflight);
        self.response_headers.extend(other.response_headers);
        if other.cache.is_some() {
            self.cache = other.cache;
        }
        if other.error_page.is_some() {
            self.error_page = other.error_page;
        }
        self.mirrors.extend(other.mirrors);
        if other.rate.is_some() {
            self.rate = other.rate;
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RateStamp {
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
    pub reset_unix: u64,
}

pub struct InflightHold {
    store: Arc<InflightStore>,
    key: String,
}

impl Drop for InflightHold {
    fn drop(&mut self) {
        self.store.release(&self.key);
    }
}

impl std::fmt::Debug for Effects {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("Effects").field("held", &self.held_inflight.len()).finish()
    }
}

pub struct ChainEnv {
    pub rates: RateStore,
    pub inflight: Arc<InflightStore>,
    pub cache: ResponseCacheStore,
}

impl ChainEnv {
    pub fn new() -> Self {
        Self {
            rates: RateStore::default(),
            inflight: Arc::new(InflightStore::default()),
            cache: ResponseCacheStore::default(),
        }
    }

    pub fn release(&self, effects: &mut Effects) {
        effects.held_inflight.clear();
    }
}

impl Default for ChainEnv {
    fn default() -> Self {
        Self::new()
    }
}

/// The smallest per-route body cap. `None` means the route does not add one.
pub fn route_body_limit<'a>(middlewares: impl IntoIterator<Item = &'a pinghub_config::Middleware>) -> Option<u64> {
    let mut limit = None;
    for item in middlewares {
        let pinghub_config::Middleware::MaxBody { max_body } = item else { continue };
        limit = Some(limit.map(|current: u64| current.min(max_body.bytes)).unwrap_or(max_body.bytes));
    }
    limit
}

pub fn apply_named(
    middlewares: &[(String, Middleware)],
    request: &mut RequestMut,
    env: &ChainEnv,
) -> ChainOutcome {
    apply_from(middlewares, 0, request, env)
}

/// Run from `start`. Stops before a forward-auth step so the proxy can do that
/// check on a fresh connection and then resume.
pub fn apply_from(
    middlewares: &[(String, Middleware)],
    start: usize,
    request: &mut RequestMut,
    env: &ChainEnv,
) -> ChainOutcome {
    apply_from_with_sources(middlewares, start, request, env, None)
}

pub fn apply_from_with_sources(
    middlewares: &[(String, Middleware)],
    start: usize,
    request: &mut RequestMut,
    env: &ChainEnv,
    sources: Option<SourceAddresses>,
) -> ChainOutcome {
    let mut effects = Effects::default();
    for (index, (name, middleware)) in middlewares.iter().enumerate().skip(start) {
        if let Middleware::ForwardAuth { forward_auth } = middleware {
            return ChainOutcome::ForwardAuth {
                effects,
                next: index + 1,
                address: forward_auth.address.clone(),
                headers: forward_auth.auth_response_headers.clone(),
            };
        }
        if let Some(reply) = step(middleware, name, request, env, sources, &mut effects) {
            return ChainOutcome::Respond(reply);
        }
    }
    ChainOutcome::Continue(effects)
}

pub fn apply_expanded(
    middlewares: &[Middleware],
    request: &mut RequestMut,
    env: &ChainEnv,
) -> ChainOutcome {
    let mut effects = Effects::default();
    for (index, middleware) in middlewares.iter().enumerate() {
        let key = format!("{index}:{}", middleware.kind_name());
        if let Some(reply) = step(middleware, &key, request, env, None, &mut effects) {
            return ChainOutcome::Respond(reply);
        }
    }
    ChainOutcome::Continue(effects)
}

fn step(
    middleware: &Middleware,
    key: &str,
    request: &mut RequestMut,
    env: &ChainEnv,
    sources: Option<SourceAddresses>,
    effects: &mut Effects,
) -> Option<Reply> {
    match apply_one(middleware, key, request, env, sources) {
        Step::Continue { compress, held, headers, cache, error_page, mirrors, rate } => {
            effects.compress = effects.compress || compress;
            if held {
                effects.held_inflight.push(InflightHold { store: Arc::clone(&env.inflight), key: key.to_string() });
            }
            effects.response_headers.extend(headers);
            if rate.is_some() {
                effects.rate = rate;
            }
            if cache.is_some() {
                effects.cache = cache;
            }
            if error_page.is_some() {
                effects.error_page = error_page;
            }
            effects.mirrors.extend(mirrors);
            None
        }
        Step::Respond(mut reply) => {
            reply.denial = match middleware {
                Middleware::RateLimit { .. } => Some(PolicyDenial::Rate),
                Middleware::InFlightReq { .. } => Some(PolicyDenial::InFlight),
                Middleware::IpAllowList { .. } | Middleware::IpDenyList { .. } => Some(PolicyDenial::Ip),
                _ => None,
            };
            decorate_reply(&mut reply, effects);
            env.release(effects);
            Some(reply)
        }
    }
}

enum Step {
    Continue {
        compress: bool,
        held: bool,
        headers: Vec<(String, String)>,
        cache: Option<CachePlan>,
        error_page: Option<ErrorPlan>,
        mirrors: Vec<MirrorPlan>,
        rate: Option<RateStamp>,
    },
    Respond(Reply),
}

fn go() -> Step {
    Step::Continue {
        compress: false,
        held: false,
        headers: Vec::new(),
        cache: None,
        error_page: None,
        mirrors: Vec::new(),
        rate: None,
    }
}

fn apply_one(
    middleware: &Middleware, key: &str, request: &mut RequestMut, env: &ChainEnv,
    sources: Option<SourceAddresses>,
) -> Step {
    match middleware {
        Middleware::StripPrefix { strip_prefix } => {
            for prefix in &strip_prefix.prefixes {
                if request.path.starts_with(prefix) {
                    let mut next = request.path[prefix.len()..].to_string();
                    if next.is_empty() || !next.starts_with('/') {
                        next.insert(0, '/');
                    }
                    request.path = next;
                    break;
                }
            }
            go()
        }
        Middleware::AddPrefix { add_prefix } => {
            let prefix = add_prefix.prefix.trim_end_matches('/');
            request.path = format!("{prefix}{}", request.path);
            go()
        }
        Middleware::ReplacePath { replace_path } => {
            request.path = replace_path.path.clone();
            go()
        }
        Middleware::ReplacePathRegex { replace_path_regex } => {
            if let Some(pattern) = compiled_redirect(&replace_path_regex.regex) {
                rewrite_path(&mut request.path, &pattern, &replace_path_regex.replacement);
            }
            go()
        }
        Middleware::StripPrefixRegex { strip_prefix_regex } => {
            for pattern in &strip_prefix_regex.regex {
                let Some(pattern) = compiled_redirect(pattern) else { continue };
                if strip_matched_prefix(&mut request.path, &pattern) {
                    break;
                }
            }
            go()
        }
        Middleware::RedirectScheme { redirect_scheme } => {
            if request.scheme == redirect_scheme.scheme {
                return go();
            }
            let port = redirect_scheme
                .port
                .map(|port| format!(":{port}"))
                .unwrap_or_default();
            let query = if request.query.is_empty() {
                String::new()
            } else {
                format!("?{}", request.query)
            };
            let location = format!(
                "{}://{}{port}{}{query}",
                redirect_scheme.scheme, request.host, request.path
            );
            Step::Respond(reply(
                if redirect_scheme.permanent { 301 } else { 302 },
                vec![("location".into(), location)],
                Vec::new(),
            ))
        }
        Middleware::Headers { headers } => {
            for (name, value) in &headers.custom_request_headers {
                if value.is_empty() {
                    remove_header(&mut request.headers, name);
                } else {
                    set_header(&mut request.headers, name, value);
                }
            }
            go()
        }
        Middleware::Compress { .. } => Step::Continue {
            compress: true,
            held: false,
            headers: Vec::new(),
            cache: None,
            error_page: None,
            mirrors: Vec::new(),
            rate: None,
        },
        Middleware::BasicAuth { basic_auth } => {
            if basic_ok(basic_auth, header(request, "authorization")) {
                go()
            } else {
                Step::Respond(reply_static(
                    401,
                    vec![
                        ("www-authenticate".into(), "Basic realm=\"pinghub\"".into()),
                        ("content-type".into(), "text/plain".into()),
                    ],
                    b"authentication required",
                ))
            }
        }
        Middleware::IpAllowList { ip_allow_list } => {
            if ip_allowed(ip_allow_list, request.client_ip) {
                go()
            } else {
                Step::Respond(text(403, "forbidden"))
            }
        }
        Middleware::IpDenyList { ip_deny_list } => {
            if ip_denied(ip_deny_list, request.client_ip) {
                Step::Respond(text(403, "forbidden"))
            } else {
                go()
            }
        }
        Middleware::RateLimit { rate_limit } => {
            let decision = env.rates.decide_with_sources(key, request.client_ip, rate_limit, sources);
            let stamp = rate_stamp(&decision);
            if decision.allowed {
                Step::Continue {
                    compress: false,
                    held: false,
                    headers: Vec::new(),
                    cache: None,
                    error_page: None,
                    mirrors: Vec::new(),
                    rate: Some(stamp),
                }
            } else {
                let mut headers = rate_headers(&decision);
                headers.push(("retry-after".into(), decision.reset_secs.to_string()));
                headers.push(("content-type".into(), "text/plain; charset=utf-8".into()));
                let status = if (400..600).contains(&rate_limit.status) { rate_limit.status } else { 429 };
                Step::Respond(reply_static(status, headers, b"too many requests"))
            }
        }
        Middleware::InFlightReq { in_flight_req } => {
            if env.inflight.try_enter(key, in_flight_req.amount) {
                Step::Continue {
                    compress: false,
                    held: true,
                    headers: Vec::new(),
                    cache: None,
                    error_page: None,
                    mirrors: Vec::new(),
                    rate: None,
                }
            } else {
                Step::Respond(reply_static(
                    503,
                    vec![
                        ("retry-after".into(), "1".into()),
                        ("content-type".into(), "text/plain; charset=utf-8".into()),
                    ],
                    b"too many in-flight requests",
                ))
            }
        }
        Middleware::MaxBody { .. } => go(),
        Middleware::ResponseCache { response_cache } => cache_step(request, env, response_cache),
        Middleware::Errors { errors } => error_step(errors),
        Middleware::Mirror { mirror } => mirror_step(mirror),
        Middleware::ApiKey { api_key } => {
            if api_key_ok(api_key, request) {
                go()
            } else {
                Step::Respond(text(401, "authentication required"))
            }
        }
        Middleware::RedirectRegex { redirect_regex } => redirect_step(request, redirect_regex),
        Middleware::Maintenance { maintenance } => Step::Respond(maintenance_reply(maintenance)),
        Middleware::Retry { .. } | Middleware::Chain { .. } | Middleware::ForwardAuth { .. } => go(),
    }
}

fn cache_step(request: &RequestMut, env: &ChainEnv, spec: &ResponseCache) -> Step {
    if request.method != "GET" && request.method != "HEAD" {
        return go();
    }
    if header(request, "authorization").is_some() || header(request, "cookie").is_some() {
        return go();
    }
    if client_bypasses_cache(header(request, "cache-control"), header(request, "pragma")) {
        return go();
    }
    // Include every encoding field, including duplicates, absent vs empty and q-values.
    // The same key also scopes miss coalescing and late fills after Apply.
    let mut key = format!("{}\n{}\n{}\n{}\n{}\n{}", request.host, request.path, request.query,
        request.scheme, request.generation, request.route);
    for (_, value) in request.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding")) {
        key.push('\n');
        key.push_str(value);
    }
    if let Some(hit) = env.cache.get(&key) {
        let mut reply = cached_reply(hit, &request.method, &request.headers);
        reply.cache_key = Some(key);
        return Step::Respond(reply);
    }
    Step::Continue {
        compress: false,
        held: false,
        headers: Vec::new(),
        cache: Some(CachePlan {
            key,
            ttl_seconds: spec.ttl_seconds,
            max_object_bytes: spec.max_object_bytes,
            max_entries: spec.max_entries,
        }),
        error_page: None,
        mirrors: Vec::new(),
        rate: None,
    }
}

fn error_step(spec: &ErrorsMw) -> Step {
    let Ok(ranges) = cached_status_ranges(&spec.status) else {
        return go();
    };
    Step::Continue {
        compress: false,
        held: false,
        headers: Vec::new(),
        cache: None,
        error_page: Some(ErrorPlan { ranges, body: spec.body.clone() }),
        mirrors: Vec::new(),
        rate: None,
    }
}

struct StatusCache {
    items: Vec<String>,
    ranges: Vec<(u16, u16)>,
}

fn status_ranges() -> &'static RwLock<HashMap<u64, StatusCache>> {
    static RANGES: std::sync::OnceLock<RwLock<HashMap<u64, StatusCache>>> = std::sync::OnceLock::new();
    RANGES.get_or_init(|| RwLock::new(HashMap::new()))
}

fn status_key(items: &[String]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for item in items {
        for byte in item.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn cached_status_ranges(items: &[String]) -> Result<Vec<(u16, u16)>, ()> {
    take_status_ranges(items).map(|(ranges, _)| ranges)
}

fn take_status_ranges(items: &[String]) -> Result<(Vec<(u16, u16)>, bool), ()> {
    let key = status_key(items);
    {
        let map = status_ranges().read().unwrap_or_else(|error| error.into_inner());
        if let Some(found) = map.get(&key) {
            if found.items == items {
                return Ok((found.ranges.clone(), true));
            }
        }
    }
    let ranges = pinghub_config::parse_status_ranges(items)?;
    let mut map = status_ranges().write().unwrap_or_else(|error| error.into_inner());
    if let Some(found) = map.get(&key) {
        if found.items == items {
            return Ok((found.ranges.clone(), true));
        }
    }
    if map.len() >= 256 {
        map.clear();
    }
    map.insert(key, StatusCache { items: items.to_vec(), ranges: ranges.clone() });
    Ok((ranges, false))
}

fn redirect_patterns() -> &'static RwLock<HashMap<String, regex::Regex>> {
    static PATTERNS: std::sync::OnceLock<RwLock<HashMap<String, regex::Regex>>> = std::sync::OnceLock::new();
    PATTERNS.get_or_init(|| RwLock::new(HashMap::new()))
}

/// A redirect pattern is compiled once. Later requests clone the shared expression.
fn compiled_redirect(pattern: &str) -> Option<regex::Regex> {
    take_redirect(pattern).map(|(regex, _)| regex)
}

fn take_redirect(pattern: &str) -> Option<(regex::Regex, bool)> {
    {
        let map = redirect_patterns().read().unwrap_or_else(|error| error.into_inner());
        if let Some(found) = map.get(pattern) {
            return Some((found.clone(), true));
        }
    }
    let Ok(regex) = regex::Regex::new(pattern) else { return None };
    let mut map = redirect_patterns().write().unwrap_or_else(|error| error.into_inner());
    if let Some(found) = map.get(pattern) {
        return Some((found.clone(), true));
    }
    if map.len() >= 256 {
        map.clear();
    }
    map.insert(pattern.to_string(), regex.clone());
    Some((regex, false))
}

fn strip_matched_prefix(path: &mut String, pattern: &regex::Regex) -> bool {
    let Some(found) = pattern.find(path) else { return false };
    if found.start() != 0 || found.end() == 0 {
        return false;
    }
    let end = found.end();
    path.replace_range(..end, "");
    if path.is_empty() || !path.starts_with('/') {
        path.insert(0, '/');
    }
    true
}

fn rewrite_path(path: &mut String, pattern: &regex::Regex, replacement: &str) {
    let std::borrow::Cow::Owned(replaced) = pattern.replace(path, replacement) else { return };
    if replaced.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n')) {
        return;
    }
    path.clear();
    if !replaced.starts_with('/') {
        path.push('/');
    }
    path.push_str(&replaced);
}

fn redirect_step(request: &RequestMut, spec: &RedirectRegex) -> Step {
    let Some(pattern) = compiled_redirect(&spec.pattern) else {
        return go();
    };
    if !pattern.is_match(&request.path) {
        return go();
    }
    let replaced = pattern.replace(&request.path, spec.replacement.as_str()).into_owned();
    let location = if replaced.starts_with("http://") || replaced.starts_with("https://") {
        replaced
    } else {
        let path = if replaced.starts_with('/') { replaced } else { format!("/{replaced}") };
        format!("{}://{}{path}", request.scheme, request.host)
    };
    Step::Respond(reply(
        if spec.permanent { 301 } else { 302 },
        vec![("location".into(), location)],
        Vec::new(),
    ))
}

fn maintenance_reply(spec: &MaintenanceMw) -> Reply {
    let seconds = spec.retry_after.max(1);
    let body = if spec.body.trim().is_empty() {
        format!("<!doctype html><html><body><p>503</p><p>Try again in {seconds} seconds.</p></body></html>")
    } else {
        spec.body.replace("{retry}", &seconds.to_string())
    };
    reply(
        503,
        vec![
            ("content-type".into(), "text/html; charset=utf-8".into()),
            ("cache-control".into(), "no-store".into()),
            ("retry-after".into(), seconds.to_string()),
        ],
        body.into_bytes(),
    )
}

fn mirror_step(spec: &MirrorMw) -> Step {
    Step::Continue {
        compress: false,
        held: false,
        headers: Vec::new(),
        cache: None,
        error_page: None,
        mirrors: vec![MirrorPlan {
            address: spec.address.clone(),
            percent: spec.percent,
            include_body: spec.include_body,
        }],
        rate: None,
    }
}

pub fn decorate_reply(reply: &mut Reply, effects: &Effects) {
    if let Some(plan) = &effects.error_page {
        if status_matches(&plan.ranges, reply.status) {
            reply.body = Arc::new(render_error(&plan.body, reply.status).into_bytes());
            set_header(&mut reply.headers, "content-type", "text/html; charset=utf-8");
            set_header(&mut reply.headers, "cache-control", "no-store");
        }
    }
    for (name, value) in &effects.response_headers {
        set_header(&mut reply.headers, name, value);
    }
}

pub fn status_matches(ranges: &[(u16, u16)], status: u16) -> bool {
    ranges.iter().any(|(start, end)| status >= *start && status <= *end)
}

pub fn render_error(template: &str, status: u16) -> String {
    if template.trim().is_empty() {
        return format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>{status}</title></head><body><main><p>{status}</p><p>The origin could not complete this request.</p></main></body></html>"
        );
    }
    template.replace("{status}", &status.to_string())
}

pub fn stripped_request_headers<'a>(middlewares: impl IntoIterator<Item = &'a Middleware>) -> Vec<String> {
    let mut names = Vec::new();
    for item in middlewares {
        let Middleware::Headers { headers } = item else { continue };
        for (name, value) in &headers.custom_request_headers {
            if !value.is_empty() || !can_strip_request_header(name) {
                continue;
            }
            let name = name.trim();
            if names.iter().any(|have: &String| have.eq_ignore_ascii_case(name)) {
                continue;
            }
            names.push(name.to_string());
        }
    }
    names
}

fn can_strip_request_header(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && !name.eq_ignore_ascii_case("host")
        && !name.eq_ignore_ascii_case("content-length")
        && !name.eq_ignore_ascii_case("transfer-encoding")
        && !name.eq_ignore_ascii_case("connection")
}

pub fn hidden_response_headers<'a>(middlewares: impl IntoIterator<Item = &'a Middleware>) -> Vec<String> {
    let mut names = Vec::new();
    for item in middlewares {
        let Middleware::Headers { headers } = item else { continue };
        for name in &headers.hidden_response_headers {
            let name = name.trim();
            if name.is_empty() || names.iter().any(|have: &String| have.eq_ignore_ascii_case(name)) {
                continue;
            }
            names.push(name.to_string());
        }
    }
    names
}

pub fn apply_response_headers<'a>(middlewares: impl IntoIterator<Item = &'a Middleware>, request: &RequestMut, headers: &mut Vec<(String, String)>) {
    for middleware in middlewares {
        if let Middleware::Headers { headers: spec } = middleware {
            write_response_headers(spec, request, headers);
        }
    }
}

struct PreparedHeaders {
    sts: Option<String>,
    methods: String,
    allow_headers: String,
    star: bool,
    sts_seconds: Option<u64>,
    method_list: Vec<String>,
    header_list: Vec<String>,
}

fn prepared_headers() -> &'static RwLock<HashMap<u64, Arc<PreparedHeaders>>> {
    static PREPARED: std::sync::OnceLock<RwLock<HashMap<u64, Arc<PreparedHeaders>>>> = std::sync::OnceLock::new();
    PREPARED.get_or_init(|| RwLock::new(HashMap::new()))
}

fn prepared_key(spec: &HeadersMw) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    let mut mix = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    };
    mix(&spec.sts_seconds.unwrap_or(0).to_le_bytes());
    for item in &spec.access_control_allow_methods {
        mix(item.as_bytes());
    }
    mix(b"|");
    for item in &spec.access_control_allow_headers {
        mix(item.as_bytes());
    }
    hash
}

fn take_prepared_headers(spec: &HeadersMw) -> (Arc<PreparedHeaders>, bool) {
    let key = prepared_key(spec);
    let star = spec.access_control_allow_origin_list.iter().any(|item| item == "*");
    {
        let map = prepared_headers().read().unwrap_or_else(|error| error.into_inner());
        if let Some(found) = map.get(&key) {
            if found.sts_seconds == spec.sts_seconds && found.star == star && found.method_list == spec.access_control_allow_methods && found.header_list == spec.access_control_allow_headers {
                return (Arc::clone(found), true);
            }
        }
    }
    let prepared = Arc::new(PreparedHeaders {
        sts: spec.sts_seconds.map(|seconds| format!("max-age={seconds}")),
        methods: spec.access_control_allow_methods.join(", "),
        allow_headers: spec.access_control_allow_headers.join(", "),
        star,
        sts_seconds: spec.sts_seconds,
        method_list: spec.access_control_allow_methods.clone(),
        header_list: spec.access_control_allow_headers.clone(),
    });
    let mut map = prepared_headers().write().unwrap_or_else(|error| error.into_inner());
    if let Some(found) = map.get(&key) {
        if found.sts_seconds == spec.sts_seconds && found.star == star && found.method_list == spec.access_control_allow_methods && found.header_list == spec.access_control_allow_headers {
            return (Arc::clone(found), true);
        }
    }
    if map.len() >= 256 {
        map.clear();
    }
    map.insert(key, Arc::clone(&prepared));
    (prepared, false)
}

fn write_response_headers(spec: &HeadersMw, request: &RequestMut, headers: &mut Vec<(String, String)>) {
    let plan = take_prepared_headers(spec).0;
    for (name, value) in &spec.custom_response_headers {
        set_header(headers, name, value);
    }
    if let Some(sts) = &plan.sts {
        set_header(headers, "strict-transport-security", sts);
    }
    if spec.content_type_nosniff {
        set_header(headers, "x-content-type-options", "nosniff");
    }
    if spec.frame_deny {
        set_header(headers, "x-frame-options", "DENY");
    }
    if let Some(policy) = &spec.referrer_policy {
        set_header(headers, "referrer-policy", policy);
    }
    if !spec.access_control_allow_origin_list.is_empty() {
        let origin = header_owned(request, "origin");
        let allow = plan.star || origin.as_ref().is_some_and(|origin| spec.access_control_allow_origin_list.iter().any(|item| item == origin));
        if allow {
            let value = if plan.star { "*".to_string() } else { origin.unwrap_or_default() };
            set_header(headers, "access-control-allow-origin", &value);
            if !plan.methods.is_empty() {
                set_header(headers, "access-control-allow-methods", &plan.methods);
            }
            if !plan.allow_headers.is_empty() {
                set_header(headers, "access-control-allow-headers", &plan.allow_headers);
            }
        }
    }
}

fn basic_ok(auth: &BasicAuth, presented: Option<&str>) -> bool {
    let Some(presented) = presented else {
        return false;
    };
    let Some(encoded) = presented
        .strip_prefix("Basic ")
        .or_else(|| presented.strip_prefix("basic "))
    else {
        return false;
    };
    let encoded = encoded.trim();
    let secrets = cached_basic_secrets(&auth.users);
    let mut ok = 0u8;
    for secret in secrets.iter() {
        if secret.len() == encoded.len() {
            ok |= u8::from(bool::from(encoded.as_bytes().ct_eq(secret.as_bytes())));
        }
    }
    ok == 1
}

struct BasicSecrets {
    users: Vec<String>,
    secrets: Arc<[String]>,
}

fn basic_secrets() -> &'static RwLock<HashMap<u64, BasicSecrets>> {
    static SECRETS: std::sync::OnceLock<RwLock<HashMap<u64, BasicSecrets>>> = std::sync::OnceLock::new();
    SECRETS.get_or_init(|| RwLock::new(HashMap::new()))
}

fn cached_basic_secrets(users: &[String]) -> Arc<[String]> {
    take_basic_secrets(users).0
}

fn take_basic_secrets(users: &[String]) -> (Arc<[String]>, bool) {
    let key = status_key(users);
    {
        let map = basic_secrets().read().unwrap_or_else(|error| error.into_inner());
        if let Some(found) = map.get(&key) {
            if found.users == users {
                return (Arc::clone(&found.secrets), true);
            }
        }
    }
    let secrets: Arc<[String]> = users
        .iter()
        .map(|user| base64::engine::general_purpose::STANDARD.encode(user.as_bytes()))
        .collect();
    let mut map = basic_secrets().write().unwrap_or_else(|error| error.into_inner());
    if let Some(found) = map.get(&key) {
        if found.users == users {
            return (Arc::clone(&found.secrets), true);
        }
    }
    if map.len() >= 256 {
        map.clear();
    }
    map.insert(key, BasicSecrets { users: users.to_vec(), secrets: Arc::clone(&secrets) });
    (secrets, false)
}

fn ip_denied(list: &IpDenyList, ip: IpAddr) -> bool {
    if list.nets.is_empty() && !list.source_range.is_empty() {
        let mut sealed = list.clone();
        sealed.seal();
        return sealed.nets.iter().any(|net| net.contains(&ip));
    }
    list.nets.iter().any(|net| net.contains(&ip))
}

fn ip_allowed(list: &IpAllowList, ip: IpAddr) -> bool {
    if list.nets.is_empty() && !list.source_range.is_empty() {
        let mut sealed = list.clone();
        sealed.seal();
        return sealed.nets.iter().any(|net| net.contains(&ip));
    }
    list.nets.iter().any(|net| net.contains(&ip))
}

fn header<'a>(request: &'a RequestMut, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_owned(request: &RequestMut, name: &str) -> Option<String> {
    header(request, name).map(str::to_string)
}

pub fn set_header<N, V>(headers: &mut Vec<(N, V)>, name: &str, value: &str)
where
    N: AsRef<str> + for<'a> From<&'a str>,
    V: for<'a> From<&'a str>,
{
    if let Some(slot) = headers
        .iter_mut()
        .find(|(key, _)| key.as_ref().eq_ignore_ascii_case(name))
    {
        slot.1 = V::from(value);
    } else {
        headers.push((N::from(name), V::from(value)));
    }
}

pub fn remove_header<N: AsRef<str>, V>(headers: &mut Vec<(N, V)>, name: &str) {
    headers.retain(|(key, _)| !key.as_ref().eq_ignore_ascii_case(name));
}

fn share_headers(headers: Vec<(String, String)>) -> Vec<(Arc<str>, Arc<str>)> {
    headers.into_iter().map(|(name, value)| (Arc::from(name), Arc::from(value))).collect()
}

fn reply(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> Reply {
    Reply { status, headers: share_headers(headers), body: Arc::new(body), cache_key: None, span: None, denial: None }
}

pub fn cached_reply(hit: CachedResponse, method: &str, request_headers: &[(String, String)]) -> Reply {
    if (method == "GET" || method == "HEAD") && not_modified(&hit.headers, request_headers) {
        let mut headers = Vec::new();
        for (name, value) in hit.headers.iter() {
            if name.eq_ignore_ascii_case("etag") || name.eq_ignore_ascii_case("last-modified") || name.eq_ignore_ascii_case("cache-control") {
                headers.push((Arc::clone(name), Arc::clone(value)));
            }
        }
        set_header(&mut headers, "x-cache", if hit.fresh { "HIT" } else { "STALE" });
        set_header(&mut headers, "age", &hit.age_secs.to_string());
        return Reply { status: 304, headers, body: static_body(b""), cache_key: None, span: None, denial: None };
    }
    let mut headers = Vec::clone(&hit.headers);
    let length = hit.body.len().to_string();
    set_header(&mut headers, "x-cache", if hit.fresh { "HIT" } else { "STALE" });
    set_header(&mut headers, "age", &hit.age_secs.to_string());
    set_header(&mut headers, "content-length", &length);
    set_header(&mut headers, "accept-ranges", "bytes");
    let body = if method == "HEAD" { static_body(b"") } else { hit.body };
    apply_byte_range(Reply { status: hit.status, headers, body, cache_key: None, span: None, denial: None }, method, request_headers)
}

fn apply_byte_range(reply: Reply, method: &str, request: &[(String, String)]) -> Reply {
    if method != "GET" && method != "HEAD" {
        return reply;
    }
    if reply.status != 200 {
        return reply;
    }
    let Some(header) = request_header(request, "range") else { return reply };
    if !if_range_matches(&reply.headers, request) {
        return reply;
    }
    let Some(spec) = parse_byte_range(header) else { return reply };
    let total = stored_header(&reply.headers, "content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(reply.body.len() as u64);
    let Some((start, end)) = resolve_byte_range(spec, total) else {
        let mut headers = Vec::new();
        set_header(&mut headers, "content-range", &format!("bytes */{total}"));
        if let Some(mark) = stored_header(&reply.headers, "x-cache") {
            set_header(&mut headers, "x-cache", mark);
        }
        if let Some(age) = stored_header(&reply.headers, "age") {
            set_header(&mut headers, "age", age);
        }
        return Reply { status: 416, headers, body: static_body(b""), cache_key: None, span: None, denial: None };
    };
    if start == 0 && end + 1 == total {
        return reply;
    }
    let mut headers = reply.headers;
    let slice_len = (end - start + 1) as usize;
    set_header(&mut headers, "content-length", &slice_len.to_string());
    set_header(&mut headers, "content-range", &format!("bytes {start}-{end}/{total}"));
    let body = if method == "HEAD" { static_body(b"") } else { reply.body };
    let span = if method == "HEAD" { None } else { Some((start as usize, end as usize + 1)) };
    Reply { status: 206, headers, body, cache_key: None, span, denial: None }
}

enum ByteSpec {
    Span { start: u64, end: Option<u64> },
    Suffix(u64),
}

fn parse_byte_range(header: &str) -> Option<ByteSpec> {
    let rest = header.trim().strip_prefix("bytes=")?;
    if rest.contains(',') {
        return None;
    }
    if let Some(suffix) = rest.strip_prefix('-') {
        let n = suffix.trim().parse().ok()?;
        return (n > 0).then_some(ByteSpec::Suffix(n));
    }
    let (start, end) = rest.split_once('-')?;
    let start = start.trim().parse().ok()?;
    let end = if end.trim().is_empty() { None } else { Some(end.trim().parse().ok()?) };
    if end.is_some_and(|end| end < start) {
        return None;
    }
    Some(ByteSpec::Span { start, end })
}

fn resolve_byte_range(spec: ByteSpec, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    match spec {
        ByteSpec::Span { start, end: None } if start < total => Some((start, total - 1)),
        ByteSpec::Span { start, end: Some(end) } if start < total => Some((start, end.min(total - 1))),
        ByteSpec::Suffix(n) => {
            let n = n.min(total);
            Some((total - n, total - 1))
        }
        _ => None,
    }
}

fn if_range_matches<N: AsRef<str>, V: AsRef<str>>(stored: &[(N, V)], request: &[(String, String)]) -> bool {
    let Some(if_range) = request_header(request, "if-range") else { return true };
    let if_range = if_range.trim();
    if if_range.starts_with('"') || if_range.starts_with("W/") {
        let Some(etag) = stored_header(stored, "etag") else { return false };
        return !etag.trim().starts_with("W/") && !if_range.starts_with("W/") && etag.trim() == if_range;
    }
    match (stored_header(stored, "last-modified").and_then(http_date), http_date(if_range)) {
        (Some(stored), Some(presented)) => stored == presented,
        _ => false,
    }
}

fn not_modified<N: AsRef<str>, V: AsRef<str>>(stored: &[(N, V)], request: &[(String, String)]) -> bool {
    let etag = stored_header(stored, "etag");
    let modified = stored_header(stored, "last-modified");
    if let Some(presented) = request_header(request, "if-none-match") {
        return etag_list(presented).into_iter().any(|candidate| etag_matches(etag, candidate));
    }
    let (Some(since), Some(current)) = (request_header(request, "if-modified-since"), modified) else {
        return false;
    };
    match (http_date(since), http_date(current)) {
        (Some(since), Some(current)) => current <= since,
        _ => false,
    }
}

fn stored_header<'a, N: AsRef<str>, V: AsRef<str>>(headers: &'a [(N, V)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(key, _)| key.as_ref().eq_ignore_ascii_case(name)).map(|(_, value)| value.as_ref())
}

fn request_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    stored_header(headers, name)
}

fn etag_list(value: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (index, byte) in value.bytes().enumerate() {
        if byte == b'"' {
            quoted = !quoted;
        }
        if byte == b',' && !quoted {
            let item = value[start..index].trim();
            if !item.is_empty() {
                out.push(item);
            }
            start = index + 1;
        }
    }
    let tail = value[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn etag_matches(stored: Option<&str>, presented: &str) -> bool {
    let presented = presented.trim();
    if presented == "*" {
        return true;
    }
    let Some(stored) = stored else { return false };
    weak_etag(stored) == weak_etag(presented)
}

fn weak_etag(value: &str) -> &str {
    value.trim().strip_prefix("W/").unwrap_or(value.trim()).trim()
}

fn http_date(value: &str) -> Option<i64> {
    let rest = value.trim().split_once(',')?.1.trim();
    let mut parts = rest.split_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month = month_index(parts.next()?)?;
    let year: i32 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mut clock = time.split(':');
    let hour: u32 = clock.next()?.parse().ok()?;
    let minute: u32 = clock.next()?.parse().ok()?;
    let second: u32 = clock.next()?.parse().ok()?;
    if day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    Some(days * 86400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))
}

fn month_index(name: &str) -> Option<u32> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn days_from_civil(mut year: i32, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) {
        return None;
    }
    year -= i32::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = (year - era * 400) as u64;
    let month_prime = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + u64::from(day_of_year);
    Some(i64::from(era) * 146097 + day_of_era as i64 - 719468)
}

fn text(status: u16, body: &'static str) -> Reply {
    reply_static(
        status,
        vec![("content-type".into(), "text/plain; charset=utf-8".into())],
        body.as_bytes(),
    )
}

pub fn static_body(text: &'static [u8]) -> Arc<Vec<u8>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<usize, Arc<Vec<u8>>>>> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = text.as_ptr() as usize;
    let mut map = cache.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(found) = map.get(&key) {
        return Arc::clone(found);
    }
    let body = Arc::new(text.to_vec());
    map.insert(key, Arc::clone(&body));
    body
}

fn reply_static(status: u16, headers: Vec<(String, String)>, body: &'static [u8]) -> Reply {
    Reply { status, headers: share_headers(headers), body: static_body(body), cache_key: None, span: None, denial: None }
}

const INFLIGHT_CAP: usize = 4096;
const SHARDS: usize = 16;

fn shard_index(key: &str) -> usize {
    let mut hasher = KeyBuild.build_hasher();
    hasher.write(key.as_bytes());
    (hasher.finish() as usize) % SHARDS
}

#[derive(Clone, Default)]
struct KeyBuild;

impl BuildHasher for KeyBuild {
    type Hasher = KeyHasher;

    fn build_hasher(&self) -> KeyHasher {
        KeyHasher(0xcbf29ce484222325)
    }
}

struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

pub struct InflightStore {
    shards: [Mutex<HashMap<String, u32, KeyBuild>>; SHARDS],
    used: AtomicUsize,
    cap: usize,
}

impl Default for InflightStore {
    fn default() -> Self {
        Self::with_cap(INFLIGHT_CAP)
    }
}

impl InflightStore {
    fn with_cap(cap: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::with_hasher(KeyBuild))),
            used: AtomicUsize::new(0),
            cap,
        }
    }

    pub fn try_enter(&self, key: &str, limit: u32) -> bool {
        let mut counts = self.shards[shard_index(key)].lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(count) = counts.get_mut(key) {
            if *count >= limit {
                return false;
            }
            *count += 1;
            return true;
        }
        let used = self.used.fetch_add(1, Ordering::AcqRel);
        if used >= self.cap {
            self.used.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        counts.insert(key.to_string(), 1);
        true
    }

    pub fn release(&self, key: &str) {
        let mut counts = self.shards[shard_index(key)].lock().unwrap_or_else(|poison| poison.into_inner());
        let Some(count) = counts.get_mut(key) else { return };
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(key);
            self.used.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

const RATE_CAP: usize = 4096;

pub struct RateStore {
    ordinary: RateBuckets,
    enforced: OnceLock<RateBuckets>,
    observed: OnceLock<RateBuckets>,
}

struct RateBuckets {
    shards: [Mutex<HashMap<String, Bucket, KeyBuild>>; SHARDS],
    used: AtomicUsize,
    cap: usize,
}

impl Default for RateStore {
    fn default() -> Self {
        Self::with_cap(RATE_CAP)
    }
}

type Bucket = OverrideBucket;

pub struct RateDecision {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
}

impl RateStore {
    fn with_cap(cap: usize) -> Self {
        Self { ordinary: RateBuckets::new(cap), enforced: OnceLock::new(), observed: OnceLock::new() }
    }

    pub fn allow(&self, key: &str, ip: IpAddr, limit: &RateLimit) -> bool {
        self.decide(key, ip, limit).allowed
    }

    pub fn decide(&self, key: &str, ip: IpAddr, limit: &RateLimit) -> RateDecision {
        let average = limit.average.max(1);
        let burst = if limit.burst == 0 { average } else { limit.burst };
        self.ordinary.decide(format_args!("{key}|{ip}"), average, burst, Instant::now())
    }

    fn decide_with_sources(
        &self, key: &str, ip: IpAddr, limit: &RateLimit, sources: Option<SourceAddresses>,
    ) -> RateDecision {
        let Some((sources, policy)) = sources.zip(limit.source_overrides.compiled()) else {
            return self.decide(key, ip, limit);
        };
        let selected = policy.select(sources);
        let actual = if let Some((rule, address)) = selected.enforce {
            let buckets = self.enforced.get_or_init(|| RateBuckets::new(RATE_CAP));
            let decision = buckets.decide_override(key, rule, address);
            rule.runtime.record(decision.allowed);
            decision
        } else {
            self.decide(key, ip, limit)
        };
        if let Some((rule, address)) = selected.observe {
            let buckets = self.observed.get_or_init(|| RateBuckets::new(RATE_CAP));
            let proposed = buckets.decide_override(key, rule, address);
            rule.runtime.observe(actual.allowed, proposed.allowed);
        }
        actual
    }
}

impl RateBuckets {
    fn new(cap: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::with_hasher(KeyBuild))),
            used: AtomicUsize::new(0),
            cap,
        }
    }

    fn decide_override(&self, key: &str, rule: &CompiledOverride<RateOverride>, address: IpAddr) -> RateDecision {
        let average = rule.limits.total_average.get();
        let burst = rule.limits.total_burst.map_or(average, std::num::NonZeroU32::get);
        let mut group = rule.runtime.rate.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        let bucket = group.get_or_insert(Bucket { tokens: burst as f64, updated: now });
        let total = take_token(bucket, now, average as f64, burst as f64, average);
        if !total.allowed {
            return total;
        }
        let TrafficLimit::Count(average) = rule.limits.average else {
            return total;
        };
        let average = average.get();
        let ip = self.decide(
            format_args!("{key}|{}|{address}", rule.name),
            average,
            rule.limits.burst.map_or(average, std::num::NonZeroU32::get),
            now,
        );
        if !ip.allowed {
            // This request used no shared capacity because its per-IP budget denied it.
            bucket.tokens = (bucket.tokens + 1.0).min(burst as f64);
            return ip;
        }
        if ip.remaining <= total.remaining { ip } else { total }
    }

    fn decide(&self, key: std::fmt::Arguments<'_>, average: u32, burst: u32, now: Instant) -> RateDecision {
        let mut stack = StackKey::new();
        if stack.write_fmt(key).is_ok() {
            self.decide_key(stack.as_str(), average, burst, now)
        } else {
            self.decide_key(&key.to_string(), average, burst, now)
        }
    }

    fn decide_key(&self, map_key: &str, average: u32, burst: u32, now: Instant) -> RateDecision {
        loop {
            let mut buckets = self.shards[shard_index(map_key)].lock().unwrap_or_else(|poison| poison.into_inner());
            if !buckets.contains_key(map_key) {
                let used = self.used.fetch_add(1, Ordering::AcqRel);
                if used >= self.cap {
                    self.used.fetch_sub(1, Ordering::AcqRel);
                    drop(buckets);
                    if !self.evict_oldest() {
                        return RateDecision { allowed: false, limit: average, remaining: 0, reset_secs: 1 };
                    }
                    continue;
                }
                buckets.insert(map_key.to_string(), Bucket { tokens: burst as f64, updated: now });
            }
            let bucket = buckets.get_mut(map_key).expect("rate bucket");
            return take_token(bucket, now, average as f64, burst as f64, average);
        }
    }

    fn evict_oldest(&self) -> bool {
        if self.used.load(Ordering::Relaxed) <= 1 {
            return false;
        }
        let mut guards = Vec::with_capacity(SHARDS);
        for shard in &self.shards {
            guards.push(shard.lock().unwrap_or_else(|poison| poison.into_inner()));
        }
        let mut oldest: Option<(usize, String, Instant)> = None;
        for (index, guard) in guards.iter().enumerate() {
            for (key, bucket) in guard.iter() {
                if oldest.as_ref().is_none_or(|(_, _, at)| bucket.updated < *at) {
                    oldest = Some((index, key.clone(), bucket.updated));
                }
            }
        }
        let Some((index, key, _)) = oldest else { return false };
        guards[index].remove(&key);
        self.used.fetch_sub(1, Ordering::AcqRel);
        true
    }
}

struct StackKey {
    len: usize,
    buf: [u8; 128],
}

impl StackKey {
    fn new() -> Self {
        Self { len: 0, buf: [0; 128] }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for StackKey {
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

fn take_token(bucket: &mut Bucket, now: Instant, rate: f64, burst: f64, average: u32) -> RateDecision {
    let elapsed = now.saturating_duration_since(bucket.updated).as_secs_f64();
    bucket.tokens = (bucket.tokens + elapsed * rate).min(burst);
    bucket.updated = now;
    let allowed = bucket.tokens >= 1.0;
    if allowed {
        bucket.tokens -= 1.0;
    }
    let reset_secs = if bucket.tokens >= 1.0 {
        0
    } else {
        ((1.0 - bucket.tokens) / rate).ceil().max(1.0) as u64
    };
    RateDecision {
        allowed,
        limit: average,
        remaining: bucket.tokens.floor().max(0.0) as u32,
        reset_secs,
    }
}

fn rate_stamp(decision: &RateDecision) -> RateStamp {
    let reset_unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) + decision.reset_secs;
    RateStamp { limit: decision.limit, remaining: decision.remaining, reset_secs: decision.reset_secs, reset_unix }
}

fn rate_headers(decision: &RateDecision) -> Vec<(String, String)> {
    let reset_unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) + decision.reset_secs;
    vec![
        ("ratelimit-limit".into(), decision.limit.to_string()),
        ("ratelimit-remaining".into(), decision.remaining.to_string()),
        ("ratelimit-reset".into(), decision.reset_secs.to_string()),
        ("x-ratelimit-limit".into(), decision.limit.to_string()),
        ("x-ratelimit-remaining".into(), decision.remaining.to_string()),
        ("x-ratelimit-reset".into(), reset_unix.to_string()),
    ]
}

const CACHE_BYTE_BUDGET: usize = 32 * 1024 * 1024;
const CACHE_GRACE: Duration = Duration::from_secs(5 * 60);
const CACHE_LOCK: Duration = Duration::from_secs(5);
const FLIGHT_CAP: usize = 4096;

#[derive(Clone)]
pub struct CachedResponse {
    pub status: u16,
    pub headers: Arc<Vec<(Arc<str>, Arc<str>)>>,
    pub body: Arc<Vec<u8>>,
    pub fresh: bool,
    pub age_secs: u64,
}

pub struct CacheWait {
    notify: tokio::sync::Notify,
    done: AtomicBool,
}

pub enum CacheSlot {
    Lead,
    Wait(Arc<CacheWait>),
    Alone,
}

struct StoredResponse {
    ticket: u64,
    status: u16,
    headers: Arc<Vec<(Arc<str>, Arc<str>)>>,
    body: std::sync::Arc<Vec<u8>>,
    expires: Instant,
    stale_until: Instant,
    stored: Instant,
}

pub struct ResponseCacheStore {
    shards: [RwLock<CacheInner>; SHARDS],
    flights: [Mutex<HashMap<String, Arc<CacheWait>, KeyBuild>>; SHARDS],
    flight_used: AtomicUsize,
    byte_budget: usize,
    bytes: AtomicUsize,
    live: AtomicUsize,
    next_ticket: AtomicU64,
}

struct CacheInner {
    map: HashMap<String, StoredResponse, KeyBuild>,
    /// Oldest ticket first. A replaced response leaves its old ticket here; eviction skips it.
    order: VecDeque<(u64, String)>,
    encoded: HashMap<String, Vec<(String, Arc<Vec<u8>>)>, KeyBuild>,
}

impl Default for ResponseCacheStore {
    fn default() -> Self {
        Self::with_budget(CACHE_BYTE_BUDGET)
    }
}

impl ResponseCacheStore {
    fn with_budget(byte_budget: usize) -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(CacheInner { map: HashMap::with_hasher(KeyBuild), order: VecDeque::new(), encoded: HashMap::with_hasher(KeyBuild) })),
            flights: std::array::from_fn(|_| Mutex::new(HashMap::with_hasher(KeyBuild))),
            flight_used: AtomicUsize::new(0),
            byte_budget,
            bytes: AtomicUsize::new(0),
            live: AtomicUsize::new(0),
            next_ticket: AtomicU64::new(1),
        }
    }

    fn read_shard(&self, key: &str) -> std::sync::RwLockReadGuard<'_, CacheInner> {
        self.shards[shard_index(key)].read().unwrap_or_else(|poison| poison.into_inner())
    }

    fn write_shard(&self, key: &str) -> std::sync::RwLockWriteGuard<'_, CacheInner> {
        self.shards[shard_index(key)].write().unwrap_or_else(|poison| poison.into_inner())
    }

    pub fn get(&self, key: &str) -> Option<CachedResponse> {
        let now = Instant::now();
        {
            let inner = self.read_shard(key);
            match inner.map.get(key) {
                Some(entry) if entry.expires > now => return Some(fresh_view(entry)),
                Some(entry) if entry.stale_until > now => return None,
                None => return None,
                Some(_) => {}
            }
        }
        let mut inner = self.write_shard(key);
        let now = Instant::now();
        match inner.map.get(key) {
            Some(entry) if entry.stale_until <= now => {
                drop_cached(&mut inner, key, &self.bytes, &self.live);
                None
            }
            Some(entry) if entry.expires > now => Some(fresh_view(entry)),
            _ => None,
        }
    }

    /// The last good response after its lifetime, kept so an origin failure can still be answered.
    pub fn stale(&self, key: &str) -> Option<CachedResponse> {
        let now = Instant::now();
        {
            let inner = self.read_shard(key);
            match inner.map.get(key) {
                Some(entry) if entry.expires <= now && entry.stale_until > now => return Some(stale_view(entry)),
                Some(entry) if entry.stale_until > now => return None,
                None => return None,
                Some(_) => {}
            }
        }
        let mut inner = self.write_shard(key);
        let now = Instant::now();
        match inner.map.get(key) {
            Some(entry) if entry.stale_until <= now => {
                drop_cached(&mut inner, key, &self.bytes, &self.live);
                None
            }
            Some(entry) if entry.expires <= now => Some(stale_view(entry)),
            _ => None,
        }
    }

    pub fn validators(&self, key: &str) -> (Option<Arc<str>>, Option<Arc<str>>) {
        let inner = self.read_shard(key);
        let Some(entry) = inner.map.get(key) else { return (None, None) };
        let mut etag = None;
        let mut modified = None;
        for (name, value) in entry.headers.iter() {
            if !header_value_is_safe(value) {
                continue;
            }
            if name.eq_ignore_ascii_case("etag") {
                etag = Some(Arc::clone(value));
            } else if name.eq_ignore_ascii_case("last-modified") {
                modified = Some(Arc::clone(value));
            }
        }
        (etag, modified)
    }

    /// Keep the stored body and start its lifetime again after the origin says it has not changed.
    pub fn renew(&self, key: &str, ttl: Duration, updates: &[(String, String)]) -> bool {
        if ttl.is_zero() {
            return false;
        }
        let mut inner = self.write_shard(key);
        let Some(entry) = inner.map.get_mut(key) else { return false };
        let before = stored_weight(key, &entry.headers, &entry.body);
        let expires = Instant::now() + ttl;
        entry.expires = expires;
        entry.stale_until = expires + CACHE_GRACE;
        let headers = Arc::make_mut(&mut entry.headers);
        for (name, value) in updates {
            if name.eq_ignore_ascii_case("etag") || name.eq_ignore_ascii_case("last-modified") || name.eq_ignore_ascii_case("cache-control") {
                set_header(headers, name, value);
            }
        }
        let after = stored_weight(key, &entry.headers, &entry.body);
        if after >= before {
            self.bytes.fetch_add(after - before, Ordering::Relaxed);
        } else {
            self.bytes.fetch_sub(before - after, Ordering::Relaxed);
        }
        drop(inner);
        self.evict_across(u32::MAX);
        true
    }

    pub fn encoded(&self, key: &str, encoding: &str) -> Option<Arc<Vec<u8>>> {
        let inner = self.read_shard(key);
        inner.encoded.get(key)?.iter().find(|(name, _)| name == encoding).map(|(_, body)| Arc::clone(body))
    }

    pub fn remember_encoded(&self, key: &str, encoding: &str, body: Arc<Vec<u8>>) {
        let mut inner = self.write_shard(key);
        if !inner.map.contains_key(key) {
            return;
        }
        if inner.encoded.get(key).is_some_and(|items| items.iter().any(|(name, _)| name == encoding)) {
            return;
        }
        let extra = body.len();
        if self.bytes.load(Ordering::Relaxed).saturating_add(extra) > self.byte_budget {
            return;
        }
        self.bytes.fetch_add(extra, Ordering::Relaxed);
        inner.encoded.entry(key.to_string()).or_default().push((encoding.to_string(), body));
    }

    pub fn invalidate(&self, key: &str) {
        let mut inner = self.write_shard(key);
        drop_cached(&mut inner, key, &self.bytes, &self.live);
    }

    /// The first caller for a key fetches the origin. Later callers wait for that response.
    pub fn join(&self, key: &str) -> CacheSlot {
        let mut flights = self.flights[shard_index(key)].lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(wait) = flights.get(key) {
            return CacheSlot::Wait(Arc::clone(wait));
        }
        let used = self.flight_used.fetch_add(1, Ordering::Relaxed);
        if used >= FLIGHT_CAP {
            self.flight_used.fetch_sub(1, Ordering::Relaxed);
            return CacheSlot::Alone;
        }
        let wait = Arc::new(CacheWait { notify: tokio::sync::Notify::new(), done: AtomicBool::new(false) });
        flights.insert(key.to_string(), Arc::clone(&wait));
        CacheSlot::Lead
    }

    pub fn publish(&self, key: &str) {
        let wait = self.flights[shard_index(key)].lock().unwrap_or_else(|poison| poison.into_inner()).remove(key);
        if let Some(wait) = wait {
            self.flight_used.fetch_sub(1, Ordering::Relaxed);
            wait.done.store(true, Ordering::Release);
            wait.notify.notify_waiters();
        }
    }

    pub async fn wait_for(&self, key: &str, wait: Arc<CacheWait>) -> Option<CachedResponse> {
        let notified = wait.notify.notified();
        if wait.done.load(Ordering::Acquire) {
            return self.get(key).or_else(|| self.stale(key));
        }
        let _ = tokio::time::timeout(CACHE_LOCK, notified).await;
        self.get(key).or_else(|| self.stale(key))
    }

    pub fn insert(&self, key: String, status: u16, headers: Vec<(String, String)>, body: Vec<u8>, ttl: Duration, max_entries: u32) {
        let weight = stored_weight(&key, &headers, &body);
        if ttl.is_zero() || max_entries == 0 || weight > self.byte_budget {
            return;
        }
        let shared = Arc::new(share_headers(headers));
        let ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        {
            let mut inner = self.write_shard(&key);
            if let Some(old) = inner.map.remove(&key) {
                release_entry(&mut inner, &key, &old, &self.bytes, &self.live);
            }
            let expires = Instant::now() + ttl;
            self.bytes.fetch_add(weight, Ordering::Relaxed);
            self.live.fetch_add(1, Ordering::Relaxed);
            inner.order.push_back((ticket, key.clone()));
            inner.map.insert(key, StoredResponse {
                ticket,
                status,
                headers: shared,
                body: std::sync::Arc::new(body),
                expires,
                stale_until: expires + CACHE_GRACE,
                stored: Instant::now(),
            });
        }
        self.evict_across(max_entries);
    }

    #[cfg(test)]
    fn age_by(&self, key: &str, age: Duration) {
        let mut inner = self.write_shard(key);
        if let Some(entry) = inner.map.get_mut(key) {
            entry.stored = Instant::now() - age;
        }
    }

    #[cfg(test)]
    fn force_stale(&self, key: &str) {
        let mut inner = self.write_shard(key);
        if let Some(entry) = inner.map.get_mut(key) {
            entry.expires = Instant::now() - Duration::from_secs(1);
            entry.stale_until = Instant::now() + Duration::from_secs(60);
        }
    }

    #[cfg(test)]
    fn bury(&self, key: &str) {
        let mut inner = self.write_shard(key);
        if let Some(entry) = inner.map.get_mut(key) {
            entry.expires = Instant::now() - Duration::from_secs(2);
            entry.stale_until = Instant::now() - Duration::from_secs(1);
        }
    }

    /// Drop cached responses. Empty host and path drops every entry.
    pub fn purge(&self, host: &str, path: &str) -> u32 {
        let mut count = 0u32;
        for shard in &self.shards {
            let mut inner = shard.write().unwrap_or_else(|poison| poison.into_inner());
            let keys: Vec<String> = inner
                .map
                .keys()
                .filter(|key| cache_key_matches(key, host, path))
                .cloned()
                .collect();
            count += keys.len() as u32;
            for key in keys {
                if let Some(entry) = inner.map.remove(&key) {
                    release_entry(&mut inner, &key, &entry, &self.bytes, &self.live);
                }
            }
        }
        count
    }

    fn evict_across(&self, max_entries: u32) {
        let cap = max_entries as usize;
        let over = |live: usize, bytes: usize| live > cap || bytes > self.byte_budget;
        if !over(self.live.load(Ordering::Relaxed), self.bytes.load(Ordering::Relaxed)) {
            return;
        }
        let mut guards: Vec<_> = self.shards.iter().map(|shard| shard.write().unwrap_or_else(|poison| poison.into_inner())).collect();
        loop {
            if !over(self.live.load(Ordering::Relaxed), self.bytes.load(Ordering::Relaxed)) {
                break;
            }
            let mut choice: Option<(usize, u64, String)> = None;
            for (index, inner) in guards.iter_mut().enumerate() {
                while let Some((ticket, key)) = inner.order.front().cloned() {
                    match inner.map.get(&key) {
                        Some(entry) if entry.ticket == ticket => {
                            let older = choice.as_ref().is_none_or(|(_, current, _)| ticket < *current);
                            if older {
                                choice = Some((index, ticket, key));
                            }
                            break;
                        }
                        _ => {
                            inner.order.pop_front();
                        }
                    }
                }
            }
            let Some((index, ticket, key)) = choice else { break };
            let inner = &mut guards[index];
            inner.order.pop_front();
            if let Some(entry) = inner.map.remove(&key) {
                if entry.ticket == ticket {
                    release_entry(inner, &key, &entry, &self.bytes, &self.live);
                } else {
                    inner.map.insert(key, entry);
                }
            }
        }
    }
}

fn header_value_is_safe(value: &str) -> bool {
    !value.bytes().any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
}

fn entry_age(entry: &StoredResponse) -> u64 {
    entry.stored.elapsed().as_secs()
}

fn fresh_view(entry: &StoredResponse) -> CachedResponse {
    CachedResponse {
        status: entry.status,
        headers: Arc::clone(&entry.headers),
        body: Arc::clone(&entry.body),
        fresh: true,
        age_secs: entry_age(entry),
    }
}

fn stale_view(entry: &StoredResponse) -> CachedResponse {
    CachedResponse {
        status: entry.status,
        headers: Arc::clone(&entry.headers),
        body: Arc::clone(&entry.body),
        fresh: false,
        age_secs: entry_age(entry),
    }
}

fn stored_weight<N: AsRef<str>, V: AsRef<str>>(key: &str, headers: &[(N, V)], body: &[u8]) -> usize {
    let headers = headers.iter().fold(0usize, |sum, (name, value)| sum.saturating_add(name.as_ref().len()).saturating_add(value.as_ref().len()));
    key.len().saturating_add(headers).saturating_add(body.len())
}

fn encoded_len(inner: &CacheInner, key: &str) -> usize {
    inner
        .encoded
        .get(key)
        .map(|items| items.iter().fold(0usize, |sum, (_, body)| sum.saturating_add(body.len())))
        .unwrap_or(0)
}

fn entry_weight(inner: &CacheInner, key: &str, entry: &StoredResponse) -> usize {
    stored_weight(key, &entry.headers, &entry.body).saturating_add(encoded_len(inner, key))
}

fn release_entry(inner: &mut CacheInner, key: &str, entry: &StoredResponse, bytes: &AtomicUsize, live: &AtomicUsize) {
    let weight = entry_weight(inner, key, entry);
    let _ = bytes.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| Some(current.saturating_sub(weight)));
    let _ = live.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| Some(current.saturating_sub(1)));
    inner.encoded.remove(key);
}

fn drop_cached(inner: &mut CacheInner, key: &str, bytes: &AtomicUsize, live: &AtomicUsize) {
    if let Some(old) = inner.map.remove(key) {
        release_entry(inner, key, &old, bytes, live);
    }
}

fn cache_key_matches(key: &str, host: &str, path: &str) -> bool {
    if host.is_empty() && path.is_empty() {
        return true;
    }
    let mut parts = key.splitn(3, '\n');
    let key_host = parts.next().unwrap_or("");
    let key_path = parts.next().unwrap_or("");
    (host.is_empty() || key_host == host) && (path.is_empty() || key_path == path)
}

/// How long a shared cache may keep this response. `None` means do not store it.
pub fn cache_ttl(headers: &[(String, String)], configured: u64) -> Option<u64> {
    let mut control = String::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("set-cookie") {
            return None;
        }
        if name.eq_ignore_ascii_case("cache-control") {
            control = value.to_ascii_lowercase();
        }
        if name.eq_ignore_ascii_case("vary") && !vary_allows(value) {
            return None;
        }
    }
    if control.split(',').any(|part| {
        let token = part.trim();
        token == "private" || token.starts_with("private=") || token == "no-store" || token == "no-cache"
    }) {
        return None;
    }
    let mut max_age = None;
    let mut shared = None;
    for part in control.split(',') {
        let token = part.trim();
        if let Some(value) = token.strip_prefix("s-maxage=") {
            shared = value.trim().parse::<u64>().ok();
        } else if let Some(value) = token.strip_prefix("max-age=") {
            max_age = value.trim().parse::<u64>().ok();
        }
    }
    match shared.or(max_age) {
        Some(origin) if configured == 0 => Some(origin),
        Some(origin) => Some(origin.min(configured)),
        None if configured == 0 => None,
        None => Some(configured),
    }
}

fn vary_allows(value: &str) -> bool {
    value.split(',').all(|part| {
        let token = part.trim();
        token.is_empty() || token.eq_ignore_ascii_case("accept-encoding")
    })
}

fn client_bypasses_cache(cache_control: Option<&str>, pragma: Option<&str>) -> bool {
    cache_control.is_some_and(|value| {
        value.to_ascii_lowercase().split(',').any(|part| {
            let token = part.trim();
            token == "no-cache" || token == "no-store"
        })
    }) || pragma.is_some_and(|value| value.eq_ignore_ascii_case("no-cache"))
}

fn api_key_ok(spec: &ApiKeyMw, request: &RequestMut) -> bool {
    let Some(presented) = presented_key(spec, request) else {
        return false;
    };
    let mut ok = 0u8;
    for key in &spec.keys {
        if key.len() == presented.len() {
            ok |= u8::from(bool::from(presented.as_bytes().ct_eq(key.as_bytes())));
        }
    }
    ok == 1
}

fn presented_key<'a>(spec: &ApiKeyMw, request: &'a RequestMut) -> Option<&'a str> {
    let raw = header(request, if spec.header.is_empty() { "x-api-key" } else { spec.header.as_str() })?;
    if spec.header.eq_ignore_ascii_case("authorization") {
        if let Some(token) = raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")) {
            return Some(token.trim());
        }
    }
    Some(raw.trim())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pinghub_config::{AddPrefix, IpAllowList, IpDenyList, StripPrefix};
    use std::net::Ipv4Addr;

    fn request() -> RequestMut {
        RequestMut {
            generation: 0,
            route: Arc::from(""),
            method: "GET".into(),
            host: "app.example.com".into(),
            path: "/api/v1".into(),
            query: String::new(),
            scheme: "http".into(),
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            headers: Vec::new(),
        }
    }

    #[test]
    fn strip_then_auth_short_circuits() {
        let chain = vec![
            Middleware::StripPrefix {
                strip_prefix: StripPrefix { prefixes: vec!["/api".into()] },
            },
            Middleware::BasicAuth {
                basic_auth: BasicAuth { users: vec!["ada:secret".into()] },
            },
            Middleware::AddPrefix {
                add_prefix: AddPrefix { prefix: "/internal".into() },
            },
        ];
        let mut req = request();
        let env = ChainEnv::new();
        let outcome = apply_expanded(&chain, &mut req, &env);
        assert!(matches!(outcome, ChainOutcome::Respond(reply) if reply.status == 401));
        assert_eq!(req.path, "/v1");
    }

    #[test]
    fn auth_then_headers_continue() {
        let chain = vec![
            Middleware::BasicAuth {
                basic_auth: BasicAuth { users: vec!["ada:secret".into()] },
            },
            Middleware::Headers {
                headers: pinghub_config::HeadersMw {
                    custom_request_headers: btree_map_from(),
                    content_type_nosniff: true,
                    frame_deny: true,
                    ..Default::default()
                },
            },
        ];
        let mut req = request();
        req.headers.push(("authorization".into(), basic("ada:secret")));
        let env = ChainEnv::new();
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Continue(_)));
        let mut headers = Vec::new();
        apply_response_headers(chain.iter(), &req, &mut headers);
        assert!(headers.iter().any(|(name, value)| name == "x-content-type-options" && value == "nosniff"));
        assert!(headers.iter().any(|(name, _)| name == "x-frame-options"));
    }

    #[test]
    fn an_override_charges_the_shared_rate_only_for_admitted_requests() {
        let config = pinghub_config::load_yaml(r#"
entryPoints:
  web:
    address: 127.0.0.1:8080
http:
  middlewares:
    upload:
      rateLimit:
        average: 1
        burst: 1
        sourceOverrides:
          - name: runners
            sourceRange: [192.0.2.0/24]
            limits: { average: 1, burst: 1, totalAverage: 1, totalBurst: 2 }
"#).unwrap();
        let compiled = pinghub_config::compile(&config, 1);
        let pinghub_config::Middleware::RateLimit { rate_limit } = &config.http.middlewares["upload"] else {
            panic!("expected rate middleware");
        };
        let mut rate_limit = rate_limit.clone();
        rate_limit.source_overrides = compiled.rate_overrides["upload"].clone();
        let store = RateStore::default();
        let decide = |ip: &str| {
            let ip = ip.parse().unwrap();
            store.decide_with_sources("upload", ip, &rate_limit, Some(SourceAddresses { peer: Some(ip), ..Default::default() })).allowed
        };
        assert!(decide("192.0.2.1"));
        assert!(!decide("192.0.2.1"));
        assert!(decide("192.0.2.2"));
        assert!(!decide("192.0.2.3"));
        assert!(decide("198.51.100.1"));
        assert!(!decide("198.51.100.1"));
    }

    #[test]
    fn a_full_rate_table_refuses_a_new_address() {
        let store = RateStore::with_cap(1);
        let limit = pinghub_config::RateLimit { average: 1, burst: 1, status: 429, source_overrides: Default::default() };
        let first = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let second = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        assert!(store.allow("app", first, &limit));
        assert!(!store.allow("app", first, &limit));
        assert!(!store.allow("app", second, &limit));
        assert!(!store.allow("app", first, &limit));
    }

    #[test]
    fn a_full_inflight_table_refuses_a_new_key() {
        let store = InflightStore::with_cap(1);
        assert!(store.try_enter("a", 2));
        assert!(!store.try_enter("b", 2));
        assert!(store.try_enter("a", 2));
        store.release("a");
        store.release("a");
        assert!(store.try_enter("b", 2));
        assert_eq!(store.used.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_dropped_inflight_hold_frees_the_slot() {
        let store = Arc::new(InflightStore::with_cap(1));
        assert!(store.try_enter("a", 1));
        let hold = InflightHold { store: Arc::clone(&store), key: "a".into() };
        assert!(!store.try_enter("b", 1));
        drop(hold);
        assert!(store.try_enter("b", 1));
        assert_eq!(store.used.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_full_rate_table_forgets_an_idle_client() {
        let store = RateStore::with_cap(2);
        let limit = pinghub_config::RateLimit { average: 1, burst: 1, status: 429, source_overrides: Default::default() };
        let first = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let second = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let third = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));
        assert!(store.allow("app", first, &limit));
        assert!(store.allow("app", second, &limit));
        assert!(store.allow("app", third, &limit));
        assert_eq!(store.ordinary.used.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn rate_limits_for_many_clients_run_together() {
        let store = Arc::new(RateStore::with_cap(64));
        let limit = pinghub_config::RateLimit { average: 10, burst: 10, status: 429, source_overrides: Default::default() };
        let mut threads = Vec::new();
        for index in 0..16u8 {
            let store = Arc::clone(&store);
            let limit = limit.clone();
            threads.push(std::thread::spawn(move || {
                let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, index));
                for _ in 0..20 {
                    let _ = store.allow("app", ip, &limit);
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
    }

    #[test]
    fn ip_allow_and_rate_limit() {
        let chain = vec![Middleware::IpAllowList {
            ip_allow_list: IpAllowList::new(vec!["203.0.113.0/24".into()]),
        }];
        let mut req = request();
        let env = ChainEnv::new();
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Continue(_)));
        req.client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Respond(reply) if reply.status == 403));
        let allow = IpAllowList::new(vec!["203.0.113.0/24".into(), "198.51.100.2".into()]);
        let before = Arc::strong_count(&allow.nets);
        assert!(ip_allowed(&allow, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
        assert!(ip_allowed(&allow, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
        assert_eq!(Arc::strong_count(&allow.nets), before);
        assert!(ip_allowed(&allow, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
        assert!(!ip_allowed(&allow, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3))));
        let deny = Middleware::IpDenyList { ip_deny_list: IpDenyList::new(vec!["203.0.113.9".into()]) };
        let mut blocked = request();
        blocked.client_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        assert!(matches!(apply_expanded(&[deny.clone()], &mut blocked, &env), ChainOutcome::Respond(reply) if reply.status == 403));
        assert!(matches!(apply_expanded(&[deny], &mut req, &env), ChainOutcome::Continue(_)));

        let limit = Middleware::RateLimit {
            rate_limit: pinghub_config::RateLimit { average: 1, burst: 1, status: 429, source_overrides: Default::default() },
        };
        let mut req = request();
        match apply_expanded(&[limit.clone()], &mut req, &env) {
            ChainOutcome::Continue(effects) => {
                let rate = effects.rate.expect("rate stamp");
                assert_eq!(rate.limit, 1);
                assert_eq!(rate.remaining, 0);
            }
            other => panic!("expected continue, got {other:?}"),
        }
        match apply_expanded(&[limit], &mut req, &env) {
            ChainOutcome::Respond(reply) => {
                assert_eq!(reply.status, 429);
                assert!(reply.headers.iter().any(|(name, _)| name.as_ref() == "retry-after"));
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "ratelimit-remaining" && value.as_ref() == "0"));
            }
            other => panic!("expected 429, got {other:?}"),
        }
        let busy = Middleware::RateLimit {
            rate_limit: pinghub_config::RateLimit { average: 1, burst: 0, status: 503, source_overrides: Default::default() },
        };
        let mut crowded = request();
        let _ = apply_expanded(&[busy.clone()], &mut crowded, &env);
        match apply_expanded(&[busy], &mut crowded, &env) {
            ChainOutcome::Respond(reply) => assert_eq!(reply.status, 503),
            other => panic!("expected 503, got {other:?}"),
        }

        let gate = Middleware::InFlightReq { in_flight_req: pinghub_config::InFlightReq { amount: 1 } };
        let mut first = request();
        let held = apply_expanded(&[gate.clone()], &mut first, &env);
        assert!(matches!(held, ChainOutcome::Continue(_)));
        let mut second = request();
        match apply_expanded(&[gate], &mut second, &env) {
            ChainOutcome::Respond(reply) => {
                assert_eq!(reply.status, 503);
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "retry-after" && value.as_ref() == "1"));
            }
            other => panic!("expected 503, got {other:?}"),
        }
        drop(held);
    }

    #[test]
    fn the_cache_forgets_the_oldest_body_when_the_byte_budget_is_full() {
        let store = ResponseCacheStore::with_budget(10);
        store.insert("a".into(), 200, Vec::new(), vec![1; 6], std::time::Duration::from_secs(30), 8);
        store.insert("b".into(), 200, Vec::new(), vec![2; 6], std::time::Duration::from_secs(30), 8);
        assert!(store.get("a").is_none());
        assert_eq!(store.get("b").unwrap().body.as_slice(), &[2; 6]);
        store.insert("huge".into(), 200, Vec::new(), vec![0; 11], std::time::Duration::from_secs(30), 8);
        assert!(store.get("huge").is_none());
        assert!(store.get("b").is_some());
    }

    #[test]
    fn the_cache_budget_includes_the_key_and_the_headers() {
        let store = ResponseCacheStore::with_budget(20);
        store.insert("short".into(), 200, vec![("etag".into(), "\"a\"".into())], b"hi".to_vec(), std::time::Duration::from_secs(30), 8);
        assert!(store.get("short").is_some());
        let big_key = "k".repeat(18);
        store.insert(big_key.clone(), 200, Vec::new(), b"abcd".to_vec(), std::time::Duration::from_secs(30), 8);
        assert!(store.get(&big_key).is_none());
        store.insert("next-key".into(), 200, Vec::new(), vec![0; 12], std::time::Duration::from_secs(30), 8);
        assert!(store.get("short").is_none());
        assert_eq!(store.get("next-key").unwrap().body.len(), 12);
    }

    #[test]
    fn a_compressed_cache_hit_is_kept_for_the_next_client() {
        let store = ResponseCacheStore::with_budget(64);
        store.insert("k".into(), 200, Vec::new(), b"hello hello hello hello".to_vec(), std::time::Duration::from_secs(30), 4);
        let compressed = Arc::new(b"small-gzip".to_vec());
        store.remember_encoded("k", "gzip", Arc::clone(&compressed));
        let again = store.encoded("k", "gzip").unwrap();
        assert!(Arc::ptr_eq(&again, &compressed));
        store.remember_encoded("k", "gzip", Arc::new(b"other".to_vec()));
        assert!(Arc::ptr_eq(&store.encoded("k", "gzip").unwrap(), &compressed));
        let tight = ResponseCacheStore::with_budget(1 + b"hello hello hello hello".len());
        tight.insert("k".into(), 200, Vec::new(), b"hello hello hello hello".to_vec(), std::time::Duration::from_secs(30), 4);
        tight.remember_encoded("k", "gzip", Arc::new(b"more".to_vec()));
        assert!(tight.encoded("k", "gzip").is_none());
    }

    #[test]
    fn a_cache_hit_reuses_header_text() {
        let store = ResponseCacheStore::with_budget(1024);
        store.insert("k".into(), 200, vec![("content-type".into(), "text/plain".into()), ("etag".into(), "\"abc\"".into())], b"hello".to_vec(), std::time::Duration::from_secs(30), 4);
        let hit = store.get("k").unwrap();
        let reply = cached_reply(hit, "GET", &[]);
        let stored = store.get("k").unwrap();
        let reply_type = reply.headers.iter().find(|(name, _)| name.as_ref() == "content-type").unwrap();
        let stored_type = stored.headers.iter().find(|(name, _)| name.as_ref() == "content-type").unwrap();
        assert!(Arc::ptr_eq(&reply_type.0, &stored_type.0));
        assert!(Arc::ptr_eq(&reply_type.1, &stored_type.1));
        let reply_tag = reply.headers.iter().find(|(name, _)| name.as_ref() == "etag").unwrap();
        let stored_tag = stored.headers.iter().find(|(name, _)| name.as_ref() == "etag").unwrap();
        assert!(Arc::ptr_eq(&reply_tag.1, &stored_tag.1));
        assert_eq!(reply.body.as_slice(), b"hello");
    }

    #[test]
    fn a_cache_hit_shares_the_stored_body() {
        let store = ResponseCacheStore::with_budget(1024);
        store.insert("k".into(), 200, vec![("content-type".into(), "text/plain".into())], b"hello".to_vec(), std::time::Duration::from_secs(30), 4);
        let first = store.get("k").unwrap();
        let second = store.get("k").unwrap();
        assert!(Arc::ptr_eq(&first.body, &second.body));
        assert!(Arc::ptr_eq(&first.headers, &second.headers));
        assert_eq!(first.body.as_slice(), b"hello");
        assert!(first.fresh);
        let store = Arc::new(store);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&store);
            tasks.push(std::thread::spawn(move || store.get("k").unwrap().body));
        }
        for task in tasks {
            let body = task.join().unwrap();
            assert!(Arc::ptr_eq(&body, &store.get("k").unwrap().body));
        }
    }

    #[test]
    fn an_expired_response_is_kept_until_the_origin_can_replace_it() {
        let store = ResponseCacheStore::with_budget(1024);
        store.insert("k".into(), 200, Vec::new(), b"saved".to_vec(), std::time::Duration::from_secs(30), 4);
        assert!(store.stale("k").is_none());
        store.force_stale("k");
        assert!(store.get("k").is_none());
        let stale = store.stale("k").unwrap();
        assert!(!stale.fresh);
        assert_eq!(stale.body.as_slice(), b"saved");
        let reply = cached_reply(store.stale("k").unwrap(), "GET", &[]);
        assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "x-cache" && value.as_ref() == "STALE"));
        assert!(Arc::ptr_eq(&stale.body, &store.stale("k").unwrap().body));
        store.bury("k");
        assert!(store.stale("k").is_none());
        assert!(store.get("k").is_none());
    }

    #[test]
    fn a_not_modified_origin_keeps_the_stored_body() {
        let store = ResponseCacheStore::with_budget(1024);
        store.insert(
            "k".into(),
            200,
            vec![("etag".into(), "\"abc\"".into()), ("content-type".into(), "text/plain".into())],
            b"saved".to_vec(),
            std::time::Duration::from_secs(30),
            4,
        );
        let original = store.get("k").unwrap().body;
        store.force_stale("k");
        assert!(store.get("k").is_none());
        assert_eq!(store.validators("k").0.as_deref(), Some("\"abc\""));
        assert!(store.renew("k", std::time::Duration::from_secs(30), &[("etag".into(), "\"abd\"".into())]));
        let renewed = store.get("k").unwrap();
        assert!(renewed.fresh);
        assert!(Arc::ptr_eq(&original, &renewed.body));
        assert!(renewed.headers.iter().any(|(name, value)| name.as_ref() == "etag" && value.as_ref() == "\"abd\""));
    }

    #[test]
    fn a_cached_response_tells_its_age() {
        let store = ResponseCacheStore::with_budget(1024);
        store.insert("k".into(), 200, vec![("content-type".into(), "text/plain".into())], b"saved".to_vec(), std::time::Duration::from_secs(30), 4);
        store.age_by("k", std::time::Duration::from_secs(12));
        let hit = store.get("k").unwrap();
        assert_eq!(hit.age_secs, 12);
        let reply = cached_reply(hit, "GET", &[]);
        assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "age" && value.as_ref() == "12"));
        let conditional = cached_reply(
            store.get("k").unwrap(),
            "GET",
            &[("if-none-match".into(), "*".into())],
        );
        assert_eq!(conditional.status, 304);
        assert!(conditional.headers.iter().any(|(name, value)| name.as_ref() == "age" && value.as_ref() == "12"));
    }

    fn cached(headers: Vec<(String, String)>, body: &'static [u8]) -> CachedResponse {
        CachedResponse { status: 200, headers: Arc::new(share_headers(headers)), body: Arc::new(body.to_vec()), fresh: true, age_secs: 0 }
    }

    #[test]
    fn a_client_that_already_has_the_response_gets_no_body() {
        let hit = cached(vec![("etag".into(), "\"abc\"".into()), ("cache-control".into(), "max-age=30".into())], b"saved");
        let same = cached_reply(hit.clone(), "GET", &[("if-none-match".into(), "W/\"abc\"".into())]);
        assert_eq!(same.status, 304);
        assert!(same.body.is_empty());
        assert!(same.headers.iter().any(|(name, value)| name.as_ref() == "etag" && value.as_ref() == "\"abc\""));
        assert!(same.headers.iter().any(|(name, value)| name.as_ref() == "x-cache" && value.as_ref() == "HIT"));
        let other = cached_reply(hit, "GET", &[("if-none-match".into(), "\"nope\"".into())]);
        assert_eq!(other.status, 200);
        assert_eq!(other.body.as_slice(), b"saved");
    }

    #[test]
    fn a_cached_body_can_answer_a_byte_range() {
        let hit = cached(vec![("etag".into(), "\"abc\"".into()), ("content-type".into(), "text/plain".into())], b"abcdef");
        let original = Arc::clone(&hit.body);
        let part = cached_reply(hit.clone(), "GET", &[("range".into(), "bytes=1-3".into())]);
        assert_eq!(part.status, 206);
        assert!(Arc::ptr_eq(&part.body, &original));
        assert_eq!(part.bytes(), b"bcd");
        assert!(part.headers.iter().any(|(name, value)| name.as_ref() == "content-range" && value.as_ref() == "bytes 1-3/6"));
        assert!(part.headers.iter().any(|(name, value)| name.as_ref() == "content-length" && value.as_ref() == "3"));
        assert!(part.headers.iter().any(|(name, value)| name.as_ref() == "accept-ranges" && value.as_ref() == "bytes"));
        let tail = cached_reply(hit.clone(), "GET", &[("range".into(), "bytes=-2".into())]);
        assert_eq!(tail.status, 206);
        assert!(Arc::ptr_eq(&tail.body, &original));
        assert_eq!(tail.bytes(), b"ef");
        let missing = cached_reply(hit.clone(), "GET", &[("range".into(), "bytes=10-12".into())]);
        assert_eq!(missing.status, 416);
        assert!(missing.headers.iter().any(|(name, value)| name.as_ref() == "content-range" && value.as_ref() == "bytes */6"));
        let multi = cached_reply(hit.clone(), "GET", &[("range".into(), "bytes=0-1,4-5".into())]);
        assert_eq!(multi.status, 200);
        assert_eq!(multi.body.as_slice(), b"abcdef");
        let whole = cached_reply(hit.clone(), "GET", &[("range".into(), "bytes=0-".into()), ("if-range".into(), "\"other\"".into())]);
        assert_eq!(whole.status, 200);
        assert_eq!(whole.body.as_slice(), b"abcdef");
        let head = cached_reply(hit, "HEAD", &[("range".into(), "bytes=0-1".into())]);
        assert_eq!(head.status, 206);
        assert!(head.body.is_empty());
        assert!(head.headers.iter().any(|(name, value)| name.as_ref() == "content-length" && value.as_ref() == "2"));
    }

    #[test]
    fn an_older_client_copy_is_replaced_and_a_current_one_is_not() {
        let hit = cached(
            vec![("last-modified".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into())],
            b"saved",
        );
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784111777));
        let current = cached_reply(hit.clone(), "GET", &[("if-modified-since".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into())]);
        assert_eq!(current.status, 304);
        let stale_client = cached_reply(hit.clone(), "GET", &[("if-modified-since".into(), "Sun, 06 Nov 1994 08:49:36 GMT".into())]);
        assert_eq!(stale_client.status, 200);
        assert_eq!(stale_client.body.as_slice(), b"saved");
        let etag_wins = cached_reply(
            cached(vec![("etag".into(), "\"abc\"".into()), ("last-modified".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into())], b"saved"),
            "GET",
            &[
                ("if-none-match".into(), "\"other\"".into()),
                ("if-modified-since".into(), "Tue, 01 Jan 2030 00:00:00 GMT".into()),
            ],
        );
        assert_eq!(etag_wins.status, 200);
        let _ = hit;
    }

    #[tokio::test]
    async fn one_miss_fills_the_cache_for_the_waiter() {
        let store = ResponseCacheStore::with_budget(1024);
        assert!(matches!(store.join("app\n/a\n"), CacheSlot::Lead));
        let CacheSlot::Wait(wait) = store.join("app\n/a\n") else {
            panic!("the second request should wait for the first miss");
        };
        store.insert("app\n/a\n".into(), 200, Vec::new(), b"shared".to_vec(), std::time::Duration::from_secs(30), 4);
        store.publish("app\n/a\n");
        let body = store.wait_for("app\n/a\n", wait).await.unwrap().body;
        assert_eq!(body.as_slice(), b"shared");
        assert!(Arc::ptr_eq(&body, &store.get("app\n/a\n").unwrap().body));
        assert!(matches!(store.join("app\n/a\n"), CacheSlot::Lead));
        store.publish("app\n/a\n");
    }

    #[test]
    fn cache_misses_for_different_keys_do_not_share_one_flight() {
        let store = Arc::new(ResponseCacheStore::with_budget(1024));
        let mut threads = Vec::new();
        for index in 0..16 {
            let store = Arc::clone(&store);
            threads.push(std::thread::spawn(move || {
                let key = format!("key-{index}");
                assert!(matches!(store.join(&key), CacheSlot::Lead));
                store.publish(&key);
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(matches!(store.join("after"), CacheSlot::Lead));
        store.publish("after");
    }

    #[tokio::test]
    async fn a_waiter_continues_when_the_leader_stores_nothing() {
        let store = ResponseCacheStore::with_budget(1024);
        assert!(matches!(store.join("k"), CacheSlot::Lead));
        let CacheSlot::Wait(wait) = store.join("k") else {
            panic!("the second request should wait");
        };
        store.publish("k");
        assert!(store.wait_for("k", wait).await.is_none());
    }

    #[tokio::test]
    async fn a_parked_waiter_wakes_when_the_leader_stores_the_body() {
        let store = Arc::new(ResponseCacheStore::with_budget(1024));
        assert!(matches!(store.join("k"), CacheSlot::Lead));
        let CacheSlot::Wait(wait) = store.join("k") else {
            panic!("the second request should wait");
        };
        let follower = Arc::clone(&store);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let notified = wait.notify.notified();
            let _ = ready_tx.send(());
            notified.await;
            follower.get("k").unwrap().body
        });
        ready_rx.await.unwrap();
        store.insert("k".into(), 200, Vec::new(), b"awake".to_vec(), std::time::Duration::from_secs(30), 4);
        store.publish("k");
        let body = tokio::time::timeout(std::time::Duration::from_secs(2), task).await.unwrap().unwrap();
        assert_eq!(body.as_slice(), b"awake");
    }

    #[test]
    fn cache_skips_cookies_and_serves_the_second_get() {
        let spec = pinghub_config::ResponseCache { ttl_seconds: 30, max_object_bytes: 1024, max_entries: 4 };
        let chain = vec![Middleware::ResponseCache { response_cache: spec }];
        let env = ChainEnv::new();
        let mut req = request();
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Continue(effects) if effects.cache.is_some()));
        let Step::Continue { cache: Some(plan), .. } = cache_step(&req, &env, &ResponseCache::default()) else { panic!("cache miss"); };
        env.cache.insert(
            plan.key,
            200,
            vec![("content-type".into(), "text/plain".into())],
            b"hello".to_vec(),
            std::time::Duration::from_secs(30),
            4,
        );
        match apply_expanded(&chain, &mut req, &env) {
            ChainOutcome::Respond(reply) => {
                assert_eq!(reply.status, 200);
                assert_eq!(reply.body.as_slice(), b"hello");
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "x-cache" && value.as_ref() == "HIT"));
            }
            other => panic!("expected hit, got {other:?}"),
        }
        req.headers.push(("accept-encoding".into(), "identity".into()));
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Continue(_)));
        req.headers.pop();
        req.generation += 1;
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Continue(_)));
        req.headers.push(("cookie".into(), "session=1".into()));
        assert!(matches!(apply_expanded(&chain, &mut req, &env), ChainOutcome::Continue(effects) if effects.cache.is_none()));
    }

    #[test]
    fn private_and_no_store_responses_are_not_cached() {
        assert_eq!(cache_ttl(&[("cache-control".into(), "max-age=10".into())], 60), Some(10));
        assert_eq!(cache_ttl(&[("cache-control".into(), "private, max-age=10".into())], 60), None);
        assert_eq!(cache_ttl(&[("cache-control".into(), "no-store".into())], 60), None);
        assert_eq!(cache_ttl(&[("set-cookie".into(), "a=b".into())], 60), None);
        assert_eq!(cache_ttl(&[("vary".into(), "accept-encoding".into())], 15), Some(15));
        assert_eq!(cache_ttl(&[("vary".into(), "cookie".into())], 15), None);
        assert_eq!(cache_ttl(&[], 0), None);
    }

    #[test]
    fn error_page_keeps_the_status_and_api_key_gates() {
        let chain = vec![
            Middleware::Errors { errors: pinghub_config::ErrorsMw { status: vec!["403".into()], body: "nope {status}".into() } },
            Middleware::IpAllowList { ip_allow_list: IpAllowList::new(vec!["127.0.0.1/32".into()]) },
        ];
        let mut req = request();
        let env = ChainEnv::new();
        match apply_expanded(&chain, &mut req, &env) {
            ChainOutcome::Respond(reply) => {
                assert_eq!(reply.status, 403);
                assert_eq!(reply.body.as_slice(), b"nope 403");
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "cache-control" && value.as_ref() == "no-store"));
            }
            other => panic!("expected error page, got {other:?}"),
        }

        let keys = vec![Middleware::ApiKey {
            api_key: pinghub_config::ApiKeyMw { header: "x-api-key".into(), keys: vec!["abcdsecret".into()] },
        }];
        assert!(matches!(apply_expanded(&keys, &mut req, &env), ChainOutcome::Respond(reply) if reply.status == 401));
        req.headers.push(("x-api-key".into(), "abcdsecret".into()));
        assert!(matches!(apply_expanded(&keys, &mut req, &env), ChainOutcome::Continue(_)));
        req.headers.clear();
        req.headers.push(("authorization".into(), "Bearer abcdsecret".into()));
        let bearer = vec![Middleware::ApiKey {
            api_key: pinghub_config::ApiKeyMw { header: "authorization".into(), keys: vec!["abcdsecret".into()] },
        }];
        assert!(matches!(apply_expanded(&bearer, &mut req, &env), ChainOutcome::Continue(_)));
    }

    #[test]
    fn mirror_is_recorded_without_answering() {
        let chain = vec![Middleware::Mirror {
            mirror: pinghub_config::MirrorMw { address: "http://127.0.0.1:9/shadow".into(), percent: 25, include_body: false },
        }];
        let mut req = request();
        match apply_expanded(&chain, &mut req, &ChainEnv::new()) {
            ChainOutcome::Continue(effects) => {
                assert_eq!(effects.mirrors.len(), 1);
                assert_eq!(effects.mirrors[0].percent, 25);
                assert!(!effects.mirrors[0].include_body);
            }
            other => panic!("expected continue, got {other:?}"),
        }
    }

    #[test]
    fn regex_rewrites_reuse_the_compiled_pattern() {
        let replace = Middleware::ReplacePathRegex {
            replace_path_regex: pinghub_config::ReplacePathRegex {
                regex: r"^/old/(.*)$".into(),
                replacement: "/new/$1".into(),
            },
        };
        let strip = Middleware::StripPrefixRegex {
            strip_prefix_regex: pinghub_config::StripPrefixRegex {
                regex: vec![r"^/api/v[0-9]+".into(), r"^/legacy".into()],
            },
        };
        let mut req = request();
        req.path = "/old/post".into();
        assert!(matches!(apply_expanded(&[replace.clone()], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));
        assert_eq!(req.path, "/new/post");
        req.path = "/stay".into();
        assert!(matches!(apply_expanded(&[replace], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));
        assert_eq!(req.path, "/stay");

        req.path = "/api/v2/items".into();
        assert!(matches!(apply_expanded(&[strip.clone()], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));
        assert_eq!(req.path, "/items");
        req.path = "/legacy".into();
        assert!(matches!(apply_expanded(&[strip.clone()], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));
        assert_eq!(req.path, "/");
        req.path = "/keep/api/v2".into();
        assert!(matches!(apply_expanded(&[strip], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));
        assert_eq!(req.path, "/keep/api/v2");
    }

    #[test]
    fn the_smaller_body_cap_wins() {
        let loose = pinghub_config::Middleware::MaxBody { max_body: pinghub_config::MaxBody { bytes: 4_000 } };
        let tight = pinghub_config::Middleware::MaxBody { max_body: pinghub_config::MaxBody { bytes: 500 } };
        let other = pinghub_config::Middleware::Compress { compress: pinghub_config::CompressMw {} };
        assert_eq!(route_body_limit([&loose, &other, &tight]), Some(500));
        assert_eq!(route_body_limit([&other]), None);
        let hide = pinghub_config::Middleware::Headers {
            headers: pinghub_config::HeadersMw {
                hidden_response_headers: vec!["X-Backend".into(), "x-backend".into(), " ".into()],
                ..pinghub_config::HeadersMw::default()
            },
        };
        assert_eq!(hidden_response_headers([&hide, &other]), vec!["X-Backend".to_string()]);
        let clear = pinghub_config::Middleware::Headers {
            headers: pinghub_config::HeadersMw {
                custom_request_headers: [("Accept-Encoding".into(), String::new()), ("X-Trace".into(), "1".into()), ("Host".into(), String::new())].into_iter().collect(),
                ..pinghub_config::HeadersMw::default()
            },
        };
        assert_eq!(stripped_request_headers([&clear]), vec!["Accept-Encoding".to_string()]);
        let mut req = request();
        req.headers.push(("accept-encoding".into(), "gzip".into()));
        assert!(matches!(apply_expanded(&[clear], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));
        assert!(header(&req, "accept-encoding").is_none());
        assert_eq!(header(&req, "x-trace"), Some("1"));
    }

    #[test]
    fn redirect_regex_and_maintenance() {
        let redirect = Middleware::RedirectRegex {
            redirect_regex: pinghub_config::RedirectRegex {
                pattern: r"^/old/(.*)$".into(),
                replacement: "/new/$1".into(),
                permanent: true,
            },
        };
        let mut req = request();
        req.path = "/old/post".into();
        match apply_expanded(&[redirect.clone()], &mut req, &ChainEnv::new()) {
            ChainOutcome::Respond(reply) => {
                assert_eq!(reply.status, 301);
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "location" && value.as_ref() == "http://app.example.com/new/post"));
            }
            other => panic!("expected redirect, got {other:?}"),
        }
        req.path = "/stay".into();
        assert!(matches!(apply_expanded(&[redirect], &mut req, &ChainEnv::new()), ChainOutcome::Continue(_)));

        let down = Middleware::Maintenance {
            maintenance: pinghub_config::MaintenanceMw { retry_after: 15, body: "back in {retry}".into() },
        };
        match apply_expanded(&[down], &mut request(), &ChainEnv::new()) {
            ChainOutcome::Respond(reply) => {
                assert_eq!(reply.status, 503);
                assert_eq!(reply.body.as_slice(), b"back in 15");
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "retry-after" && value.as_ref() == "15"));
                assert!(reply.headers.iter().any(|(name, value)| name.as_ref() == "cache-control" && value.as_ref() == "no-store"));
            }
            other => panic!("expected maintenance, got {other:?}"),
        }
    }

    #[test]
    fn an_error_page_parses_its_statuses_once() {
        let items = vec!["500-599".to_string(), "404".to_string()];
        let (first, reused) = super::take_status_ranges(&items).unwrap();
        assert!(!reused);
        assert_eq!(first, vec![(500, 599), (404, 404)]);
        let (second, reused) = super::take_status_ranges(&items).unwrap();
        assert!(reused);
        assert_eq!(second, first);
        assert!(super::take_status_ranges(&["0".to_string()]).is_err());
    }

    #[test]
    fn a_redirect_pattern_is_compiled_once() {
        let pattern = r"^/archive/(\d+)$";
        let (first, reused) = super::take_redirect(pattern).unwrap();
        assert!(!reused);
        assert!(first.is_match("/archive/9"));
        let (second, reused) = super::take_redirect(pattern).unwrap();
        assert!(reused);
        assert!(second.is_match("/archive/9"));
        assert!(super::take_redirect("(").is_none());
    }

    #[test]
    fn a_refreshed_cache_entry_keeps_its_place_ahead_of_older_ones() {
        let store = ResponseCacheStore::with_budget(64 * 1024);
        let ttl = std::time::Duration::from_secs(30);
        store.insert("a".into(), 200, Vec::new(), b"a".to_vec(), ttl, 2);
        store.insert("b".into(), 200, Vec::new(), b"b".to_vec(), ttl, 2);
        store.insert("a".into(), 200, Vec::new(), b"aa".to_vec(), ttl, 2);
        store.insert("c".into(), 200, Vec::new(), b"c".to_vec(), ttl, 2);
        assert!(store.get("a").is_some());
        assert!(store.get("b").is_none());
        assert!(store.get("c").is_some());
        assert_eq!(store.get("a").unwrap().body.as_slice(), b"aa");
    }

    #[test]
    fn purge_drops_one_path() {
        let env = ChainEnv::new();
        env.cache.insert("app.test\n/a\n".into(), 200, Vec::new(), b"a".to_vec(), std::time::Duration::from_secs(30), 8);
        env.cache.insert("app.test\n/b\n".into(), 200, Vec::new(), b"b".to_vec(), std::time::Duration::from_secs(30), 8);
        assert_eq!(env.cache.purge("app.test", "/a"), 1);
        assert!(env.cache.get("app.test\n/a\n").is_none());
        assert!(env.cache.get("app.test\n/b\n").is_some());
        assert_eq!(env.cache.purge("", ""), 1);
        assert!(env.cache.get("app.test\n/b\n").is_none());
    }

    #[test]
    fn a_cors_and_sts_header_is_built_once() {
        let spec = pinghub_config::HeadersMw {
            sts_seconds: Some(15552001),
            access_control_allow_origin_list: vec!["*".into()],
            access_control_allow_methods: vec!["GET".into(), "LOCK".into()],
            access_control_allow_headers: vec!["x-request-id".into()],
            ..pinghub_config::HeadersMw::default()
        };
        let (first, reused) = super::take_prepared_headers(&spec);
        assert!(!reused);
        assert_eq!(first.sts.as_deref(), Some("max-age=15552001"));
        assert_eq!(first.methods, "GET, LOCK");
        assert_eq!(first.allow_headers, "x-request-id");
        let (_second, reused) = super::take_prepared_headers(&spec);
        assert!(reused);
        let mut req = request();
        req.headers.push(("origin".into(), "https://app.example".into()));
        let mut headers = Vec::new();
        super::write_response_headers(&spec, &req, &mut headers);
        assert!(headers.iter().any(|(name, value)| name == "strict-transport-security" && value == "max-age=15552001"));
        assert!(headers.iter().any(|(name, value)| name == "access-control-allow-origin" && value == "*"));
        assert!(headers.iter().any(|(name, value)| name == "access-control-allow-methods" && value == "GET, LOCK"));
        assert!(headers.iter().any(|(name, value)| name == "access-control-allow-headers" && value == "x-request-id"));
    }

    #[test]
    fn a_refused_reply_reuses_its_body() {
        let first = text(403, "forbidden");
        let second = text(403, "forbidden");
        assert!(std::sync::Arc::ptr_eq(&first.body, &second.body));
        assert_eq!(first.body.as_slice(), b"forbidden");
        let limited = super::reply_static(429, Vec::new(), b"too many requests");
        let again = super::reply_static(429, Vec::new(), b"too many requests");
        assert!(std::sync::Arc::ptr_eq(&limited.body, &again.body));
        assert_eq!(limited.body.as_slice(), b"too many requests");
    }

    #[test]
    fn a_basic_password_is_encoded_once() {
        let users = vec!["ada:secret-once".to_string()];
        let (first, reused) = super::take_basic_secrets(&users);
        assert!(!reused);
        let (second, reused) = super::take_basic_secrets(&users);
        assert!(reused);
        assert_eq!(first.as_ref(), second.as_ref());
        let auth = BasicAuth { users };
        assert!(super::basic_ok(&auth, Some(&basic("ada:secret-once"))));
        assert!(super::basic_ok(&auth, Some(&format!("basic {}", first[0]))));
        assert!(!super::basic_ok(&auth, Some("Basic bm90LXRoZS1wYXNzd29yZA==")));
        assert!(!super::basic_ok(&auth, None));
    }

    fn basic(pair: &str) -> String {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
        )
    }

    fn btree_map_from() -> std::collections::BTreeMap<String, String> {
        let mut map = std::collections::BTreeMap::new();
        map.insert("X-From".into(), "pinghub".into());
        map
    }
}
