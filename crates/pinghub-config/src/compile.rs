use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;

use pinghub_match::{self, Expr};

use crate::model::*;
use crate::parse_duration;
use crate::source_policy::{ConcurrentOverride, OverrideRegistry, RateOverride, SourceOverrides};
use crate::validate::{parse_listen, parse_upstream, UpstreamTarget};

#[derive(Debug, Clone)]
pub struct CompiledSnapshot {
    pub version: u64,
    pub config: Config,
    /// Trusted proxy networks, parsed once when the snapshot is built.
    pub trusted_proxies: Vec<IpNet>,
    pub routers: Vec<CompiledRouter>,
    /// Host buckets for the routers above. Built with them, in the same order.
    pub route_index: pinghub_match::RouteIndex,
    pub services: HashMap<String, CompiledService>,
    pub entry_points: HashMap<String, CompiledEntry>,
    /// Listener names grouped by port. A specific address comes before a wildcard on the same port.
    pub listeners: HashMap<u16, Arc<[Arc<str>]>>,
    pub rate_overrides: BTreeMap<String, SourceOverrides<RateOverride>>,
    override_registry: Arc<OverrideRegistry>,
}

#[derive(Debug, Clone)]
pub struct CompiledEntry {
    pub name: Arc<str>,
    pub address: String,
    pub listen: std::net::SocketAddr,
    pub tls: bool,
    pub redirect_to: Option<CompiledRedirect>,
    pub max_body_bytes: Option<u64>,
    pub connection_limits: crate::ListenerConnectionLimits,
    pub concurrency_overrides: SourceOverrides<ConcurrentOverride>,
    /// Present when the listener copies raw bytes instead of speaking HTTP.
    pub tcp_target: Option<std::net::SocketAddr>,
    /// Networks allowed to send a PROXY header. Empty means the header is not accepted.
    pub proxy_protocol: Vec<ipnet::IpNet>,
    /// When set, the TLS handshake requires a client certificate signed by this CA.
    pub client_ca_pem: String,
}

#[derive(Debug, Clone)]
pub struct CompiledRedirect {
    pub scheme: String,
    pub port: u16,
    pub permanent: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledRouter {
    pub name: Arc<str>,
    pub entry_points: Vec<String>,
    /// The route is attached to every listener, so the request path does not scan `entry_points`.
    pub all_entry_points: bool,
    pub expr: Expr,
    pub priority: i64,
    pub service: Arc<str>,
    pub middlewares: Vec<(String, Middleware)>,
    pub access_policy: Option<crate::access::CompiledAccessPolicy>,
    pub cert_resolver: Option<String>,
    pub certificate_names: Vec<String>,
    pub retries: u32,
    /// The request path copies headers only when a middleware or the service reads them.
    pub reads_request_headers: bool,
    /// A mirror or forward-auth check needs every request header.
    pub copy_all_headers: bool,
    /// Header names to copy when `copy_all_headers` is false.
    pub header_names: Arc<[Arc<str>]>,
    /// A retry middleware allows a second try for methods that are not normally retried.
    pub allow_any_method_retry: bool,
    /// Upstream statuses that count as a failed try. Empty means 502, 503, and 504.
    pub retry_statuses: Arc<[u16]>,
    /// A header middleware replaces request headers.
    pub rewrites_request_headers: bool,
    pub has_rate_overrides: bool,
    /// A header middleware adds response headers.
    pub writes_response_headers: bool,
}

#[derive(Debug, Clone)]
pub struct CompiledService {
    pub name: Arc<str>,
    pub strategy: Strategy,
    pub pass_host_header: bool,
    pub health_check: Option<CompiledHealth>,
    pub sticky_cookie: Option<String>,
    pub retries: u32,
    pub dial_timeout: Duration,
    pub response_timeout: Duration,
    pub stream_timeout: Duration,
    pub max_connections: usize,
    /// Zero means the upstream response body is not capped.
    pub max_response_bytes: u64,
    /// The first bytes of a new connection are a PROXY protocol header.
    pub proxy_protocol: bool,
    pub upstream_tls: Option<UpstreamTls>,
    pub servers: Vec<CompiledServer>,
    pub children: Vec<CompiledChild>,
    pub pin: Option<CompiledPin>,
}

#[derive(Debug, Clone)]
pub struct CompiledChild {
    pub name: String,
    pub weight: u32,
}

#[derive(Debug, Clone)]
pub struct CompiledPin {
    pub header: String,
    pub value: String,
    pub service: String,
}

#[derive(Debug, Clone)]
pub struct CompiledHealth {
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub fails: u32,
    /// Empty means 200 through 399.
    pub statuses: Vec<(u16, u16)>,
}

#[derive(Debug, Clone)]
pub struct CompiledServer {
    pub url: String,
    pub weight: u32,
    pub target: UpstreamTarget,
    pub tls_slot: Option<String>,
}

impl CompiledServer {
    pub fn slot_key(&self) -> &str {
        self.tls_slot.as_deref().unwrap_or(&self.url)
    }
}

fn tls_slot(url: &str, tls: &crate::UpstreamTls) -> String {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    tls.ca_pem.hash(&mut hasher);
    tls.cert_pem.hash(&mut hasher);
    tls.key_pem.hash(&mut hasher);
    tls.server_name.hash(&mut hasher);
    format!("{url}|{:016x}", hasher.finish())
}

/// `config` must already have passed [`crate::validate`].
pub fn compile(config: &Config, version: u64) -> CompiledSnapshot {
    compile_with_registry(config, version, Arc::new(OverrideRegistry::default()), None)
}

/// Preserve live override budgets across Apply and history restore.
pub fn compile_next(config: &Config, version: u64, previous: &CompiledSnapshot) -> CompiledSnapshot {
    compile_with_registry(config, version, Arc::clone(&previous.override_registry), Some(previous))
}

fn compile_with_registry(
    config: &Config, version: u64, override_registry: Arc<OverrideRegistry>, previous: Option<&CompiledSnapshot>,
) -> CompiledSnapshot {
    let previous_policies = previous.into_iter().flat_map(|snapshot| &snapshot.routers)
        .filter_map(|router| Some((router.name.as_ref(), router.access_policy.as_ref()?)))
        .collect::<HashMap<_, _>>();
    let rate_overrides: BTreeMap<_, _> = config.http.middlewares.iter().filter_map(|(name, middleware)| {
        let Middleware::RateLimit { rate_limit } = middleware else { return None };
        if rate_limit.source_overrides.is_empty() {
            return None;
        }
        let mut rules = rate_limit.source_overrides.clone();
        rules.seal(&override_registry, &format!("rate:{name}"));
        Some((name.clone(), rules))
    }).collect();
    let entry_points = config
        .entry_points
        .iter()
        .map(|(name, entry)| {
            let listen = parse_listen(&entry.address).expect("validated address");
            let redirect_to = entry.http.redirections.as_ref().and_then(|item| {
                let redirect = item.entry_point.as_ref()?;
                let dest = config.entry_points.get(&redirect.to)?;
                let dest_listen = parse_listen(&dest.address)?;
                Some(CompiledRedirect {
                    scheme: redirect.scheme.clone(),
                    port: dest_listen.port(),
                    permanent: redirect.permanent,
                })
            });
            let tcp_target = entry
                .tcp
                .as_ref()
                .map(|tcp| parse_listen(&tcp.target).expect("validated tcp target"));
            let mut connection_limits = entry.connection_limits.clone();
            if !connection_limits.source_overrides.is_empty() {
                connection_limits.source_overrides.seal(&override_registry, &format!("connection:{name}"));
            }
            let mut concurrency_overrides = entry.http.concurrency_overrides.clone();
            if !concurrency_overrides.is_empty() {
                concurrency_overrides.seal(&override_registry, &format!("request:{name}"));
            }
            (
                name.clone(),
                CompiledEntry {
                    name: Arc::<str>::from(name.as_str()),
                    address: entry.address.clone(),
                    listen,
                    tls: entry.http.tls.is_some(),
                    redirect_to,
                    max_body_bytes: (!entry.http.disable_body_limit).then_some(entry.http.max_body_bytes),
                    connection_limits,
                    concurrency_overrides,
                    tcp_target,
                    proxy_protocol: entry
                        .proxy_protocol
                        .as_ref()
                        .map(|item| item.trusted.iter().filter_map(|net| net.parse().ok()).collect())
                        .unwrap_or_default(),
                    client_ca_pem: entry
                        .http
                        .tls
                        .as_ref()
                        .map(|tls| tls.client_ca_pem.trim().to_string())
                        .unwrap_or_default(),
                },
            )
        })
        .collect::<HashMap<_, _>>();
    let listeners = listener_index(&entry_points);

    let services = config
        .http
        .services
        .iter()
        .map(|(name, service)| {
            (
                name.clone(),
                if let Some(weighted) = &service.weighted {
                    CompiledService {
                        name: Arc::<str>::from(name.as_str()),
                        strategy: Strategy::RoundRobin,
                        pass_host_header: true,
                        health_check: None,
                        sticky_cookie: None,
                        retries: 0,
                        dial_timeout: Duration::from_secs(3),
                        response_timeout: Duration::from_secs(60),
                        stream_timeout: Duration::from_secs(3600),
                        max_connections: 128,
                        max_response_bytes: 0,
                        proxy_protocol: false,
                        upstream_tls: None,
                        servers: Vec::new(),
                        children: weighted
                            .services
                            .iter()
                            .map(|member| CompiledChild {
                                name: member.name.clone(),
                                weight: member.weight.max(1),
                            })
                            .collect(),
                        pin: weighted.pin.as_ref().map(|pin| CompiledPin {
                            header: pin.header.clone(),
                            value: pin.value.clone(),
                            service: pin.service.clone(),
                        }),
                    }
                } else {
                    let lb = &service.load_balancer;
                    CompiledService {
                        name: Arc::<str>::from(name.as_str()),
                        strategy: lb.strategy,
                        pass_host_header: lb.pass_host_header,
                        health_check: lb.health_check.as_ref().map(|health| CompiledHealth {
                            path: health.path.clone(),
                            interval: parse_duration(&health.interval).unwrap_or(Duration::from_secs(10)),
                            timeout: parse_duration(&health.timeout).unwrap_or(Duration::from_secs(2)),
                            fails: health.fails.max(1),
                            statuses: health.statuses.iter().filter_map(|item| crate::parse_health_status(item)).collect(),
                        }),
                        sticky_cookie: lb.sticky.as_ref().map(|sticky| sticky.cookie.name.clone()),
                        retries: lb.retries,
                        dial_timeout: parse_duration(&lb.dial_timeout).unwrap_or(Duration::from_secs(3)),
                        response_timeout: parse_duration(&lb.response_timeout)
                            .unwrap_or(Duration::from_secs(60)),
                        stream_timeout: parse_duration(&lb.stream_timeout).unwrap_or(Duration::from_secs(3600)),
                        max_connections: lb.max_connections.max(1) as usize,
                        max_response_bytes: lb.max_response_bytes,
                        proxy_protocol: lb.proxy_protocol,
                        upstream_tls: lb.tls.clone(),
                        servers: lb
                            .servers
                            .iter()
                            .filter_map(|server| {
                                parse_upstream(&server.url).map(|target| CompiledServer {
                                    url: server.url.clone(),
                                    weight: server.weight.max(1),
                                    // Health, thresholds and in-flight counts belong to the service.
                                    // Compute this once, outside the request path.
                                    tls_slot: Some(format!("{name:?}|{:?}|{}|{}",
                                        lb.health_check, lb.proxy_protocol,
                                        lb.tls.as_ref().filter(|_| target.tls)
                                            .map(|tls| tls_slot(&server.url, tls)).unwrap_or_else(|| server.url.clone()))),
                                    target,
                                })
                            })
                            .collect(),
                        children: Vec::new(),
                        pin: None,
                    }
                },
            )
        })
        .collect::<HashMap<_, _>>();

    let mut routers = Vec::new();
    for (name, router) in &config.http.routers {
        let Ok(expr) = pinghub_match::parse(&router.rule) else {
            continue;
        };
        let priority = router
            .priority
            .map(|value| value.saturating_mul(1_000_000_000))
            .unwrap_or_else(|| pinghub_match::specificity(&expr));
        let mut middlewares = expand_chain(&router.middlewares, &config.http.middlewares);
        seal_source_policies(&mut middlewares, &rate_overrides);
        let retries = middlewares.iter().rev().find_map(|(_, item)| match item {
            Middleware::Retry { retry } => Some(retry.attempts),
            _ => None,
        });
        let service_retries = services
            .get(&router.service)
            .map(|service| service.retries)
            .unwrap_or(0);
        let all_entry_points = router.entry_points.is_empty();
        let entry_points = if all_entry_points { Vec::new() } else { router.entry_points.clone() };
        let (copy_all_headers, header_names) = header_plan(&middlewares, &services, &router.service);
        let reads_request_headers = copy_all_headers || !header_names.is_empty();
        let allow_any_method_retry = allows_any_method_retry(&middlewares);
        let rewrites_request_headers = rewrites_request_headers(&middlewares);
        let writes_response_headers = writes_response_headers(&middlewares);
        let retry_statuses = compiled_retry_statuses(&middlewares);
        let has_rate_overrides = middlewares.iter().any(|(_, middleware)| {
            matches!(middleware, Middleware::RateLimit { rate_limit } if !rate_limit.source_overrides.is_empty())
        });
        let cert_resolver = router.tls.as_ref().and_then(|tls| tls.cert_resolver.clone());
        let dns = cert_resolver.as_ref().and_then(|name| config.certificates_resolvers.get(name))
            .is_some_and(|resolver| resolver.acme.dns_challenge.is_some());
        let certificate_names = if dns {
            pinghub_match::dns_certificate_names(&expr)
        } else {
            pinghub_match::certificate_names(&expr)
        };
        routers.push(CompiledRouter {
            name: Arc::<str>::from(name.as_str()),
            entry_points,
            all_entry_points,
            certificate_names,
            expr,
            priority,
            service: services
                .get(router.service.as_str())
                .map(|item| Arc::clone(&item.name))
                .unwrap_or_else(|| Arc::from(router.service.as_str())),
            middlewares,
            access_policy: router.access_policy.as_ref().map(|policy| {
                crate::access::CompiledAccessPolicy::new(policy, previous_policies.get(name.as_str()).copied())
            }),
            has_rate_overrides,
            cert_resolver,
            retries: retries.unwrap_or(service_retries),
            reads_request_headers,
            copy_all_headers,
            header_names,
            allow_any_method_retry,
            retry_statuses,
            rewrites_request_headers,
            writes_response_headers,
        });
    }
    // Names break ties only. Subtracting a route's map index can move a
    // short prefix behind a catch-all as unrelated routes are added.
    routers.sort_by(|left, right| {
        right.priority.cmp(&left.priority).then_with(|| {
            // Preserve the order of explicit weights even at saturation.
            if matches!(left.priority, i64::MIN | i64::MAX) {
                let weights = &config.http.routers;
                let l = weights[left.name.as_ref()].priority;
                let r = weights[right.name.as_ref()].priority;
                return r.cmp(&l).then_with(|| left.name.cmp(&right.name));
            }
            left.name.cmp(&right.name)
        })
    });
    let route_index = pinghub_match::RouteIndex::build(routers.iter().map(|router| &router.expr));

    CompiledSnapshot {
        version,
        config: config.clone(),
        routers,
        route_index,
        services,
        entry_points,
        listeners,
        trusted_proxies: config.trusted_proxies.iter().map(|raw| trusted_net(raw)).collect(),
        rate_overrides,
        override_registry,
    }
}

fn listener_index(entries: &HashMap<String, CompiledEntry>) -> HashMap<u16, Arc<[Arc<str>]>> {
    let mut ordered: Vec<&CompiledEntry> = entries.values().collect();
    ordered.sort_by(|left, right| {
        left.listen
            .port()
            .cmp(&right.listen.port())
            .then(left.listen.ip().is_unspecified().cmp(&right.listen.ip().is_unspecified()))
            .then(left.name.cmp(&right.name))
    });
    let mut grouped: HashMap<u16, Vec<Arc<str>>> = HashMap::new();
    for entry in ordered {
        grouped.entry(entry.listen.port()).or_default().push(Arc::clone(&entry.name));
    }
    grouped.into_iter().map(|(port, names)| (port, Arc::<[Arc<str>]>::from(names))).collect()
}

fn trusted_net(raw: &str) -> ipnet::IpNet {
    let raw = raw.trim();
    raw.parse::<ipnet::IpNet>()
        .or_else(|_| raw.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
        .expect("validated trusted proxy")
}

fn allows_any_method_retry(middlewares: &[(String, Middleware)]) -> bool {
    middlewares.iter().any(|(_, item)| matches!(item, Middleware::Retry { .. }))
}

fn rewrites_request_headers(middlewares: &[(String, Middleware)]) -> bool {
    middlewares.iter().any(|(_, item)| matches!(item, Middleware::Headers { headers } if !headers.custom_request_headers.is_empty()))
}

fn writes_response_headers(middlewares: &[(String, Middleware)]) -> bool {
    middlewares.iter().any(|(_, item)| match item {
        Middleware::Headers { headers } => {
            !headers.custom_response_headers.is_empty()
                || !headers.hidden_response_headers.is_empty()
                || headers.sts_seconds.is_some()
                || headers.content_type_nosniff
                || headers.frame_deny
                || headers.referrer_policy.is_some()
                || !headers.access_control_allow_origin_list.is_empty()
        }
        _ => false,
    })
}

fn header_plan(middlewares: &[(String, Middleware)], services: &HashMap<String, CompiledService>, start: &str) -> (bool, Arc<[Arc<str>]>) {
    let mut all = false;
    let mut names: Vec<Arc<str>> = Vec::new();
    let add = |names: &mut Vec<Arc<str>>, name: &str| {
        if name.is_empty() || names.iter().any(|have| have.as_ref().eq_ignore_ascii_case(name)) {
            return;
        }
        names.push(Arc::from(name));
    };
    for (_, item) in middlewares {
        match item {
            Middleware::Mirror { .. } | Middleware::ForwardAuth { .. } => all = true,
            Middleware::BasicAuth { .. } => add(&mut names, "authorization"),
            Middleware::ApiKey { api_key } => {
                let name = if api_key.header.is_empty() { "x-api-key" } else { api_key.header.as_str() };
                add(&mut names, name);
            }
            Middleware::ResponseCache { .. } => {
                for name in ["authorization", "cookie", "accept-encoding", "cache-control", "pragma", "if-none-match", "if-modified-since", "range", "if-range"] {
                    add(&mut names, name);
                }
            }
            Middleware::Headers { headers } if headers.access_control_allow_origin_list.iter().any(|item| item != "*") => {
                add(&mut names, "origin");
            }
            _ => {}
        }
    }
    let mut pending = vec![start];
    let mut seen = 0u32;
    while let Some(name) = pending.pop() {
        seen += 1;
        if seen > 16 {
            all = true;
            break;
        }
        let Some(service) = services.get(name) else { continue };
        if service.sticky_cookie.is_some() {
            add(&mut names, "cookie");
        }
        if let Some(pin) = &service.pin {
            add(&mut names, &pin.header);
        }
        for child in &service.children {
            pending.push(child.name.as_str());
        }
    }
    if all {
        names.clear();
    }
    (all, Arc::from(names))
}

fn seal_source_policies(
    middlewares: &mut [(String, Middleware)], rate_overrides: &BTreeMap<String, SourceOverrides<RateOverride>>,
) {
    for (name, item) in middlewares {
        match item {
            Middleware::IpAllowList { ip_allow_list } => ip_allow_list.seal(),
            Middleware::IpDenyList { ip_deny_list } => ip_deny_list.seal(),
            Middleware::RateLimit { rate_limit } => {
                if let Some(rules) = rate_overrides.get(name) {
                    rate_limit.source_overrides = rules.clone();
                }
            }
            _ => {}
        }
    }
}

fn compiled_retry_statuses(middlewares: &[(String, Middleware)]) -> Arc<[u16]> {
    let listed = middlewares.iter().rev().find_map(|(_, item)| {
        let Middleware::Retry { retry } = item else { return None };
        Some(retry.statuses.iter().filter_map(|text| retry_code(text)).collect::<Vec<_>>())
    });
    match listed {
        Some(codes) if !codes.is_empty() => Arc::from(codes),
        _ => Arc::from([502u16, 503, 504].as_slice()),
    }
}

fn retry_code(text: &str) -> Option<u16> {
    let text = text.trim().strip_prefix("http_").unwrap_or(text.trim());
    let code = text.parse::<u16>().ok()?;
    (100..600).contains(&code).then_some(code)
}

fn expand_chain(names: &[String], all: &BTreeMap<String, Middleware>) -> Vec<(String, Middleware)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for name in names {
        push_expanded(name, all, &mut out, &mut seen);
    }
    out
}

fn push_expanded(
    name: &str,
    all: &BTreeMap<String, Middleware>,
    out: &mut Vec<(String, Middleware)>,
    seen: &mut BTreeSet<String>,
) {
    if !seen.insert(name.to_string()) {
        return;
    }
    let Some(middleware) = all.get(name) else {
        return;
    };
    match middleware {
        Middleware::Chain { chain } => {
            for child in &chain.middlewares {
                push_expanded(child, all, out, seen);
            }
        }
        other => out.push((name.to_string(), other.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, EntryPoint, LoadBalancer, Router, Service};

    #[test]
    fn dns_challenge_enables_wildcards_and_round_trips_through_nginx() {
        let yaml = r#"
entryPoints:
  secure:
    address: "127.0.0.1:8443"
    http:
      tls: {}
certificatesResolvers:
  dns:
    acme:
      ca: letsencrypt-staging
      email: ops@example.test
      dnsChallenge:
        hookEnv: PINGHUB_DNS_HOOK_TEST
http:
  routers:
    app:
      rule: Host(`*.example.test`)
      entryPoints: [secure]
      service: app
      tls:
        certResolver: dns
  services:
    app:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:3000
"#;
        let config = crate::load_yaml(yaml).unwrap();
        assert_eq!(compile(&config, 1).routers[0].certificate_names, ["*.example.test"]);
        let from_nginx = crate::from_nginx(&crate::to_nginx(&config)).unwrap();
        assert_eq!(from_nginx.certificates_resolvers, config.certificates_resolvers);
        assert!(crate::load_yaml(&yaml.replace("PINGHUB_DNS_HOOK_TEST", "PATH")).is_err());
        let mut http_only = config;
        http_only.certificates_resolvers.get_mut("dns").unwrap().acme.dns_challenge = None;
        assert!(compile(&http_only, 1).routers[0].certificate_names.is_empty());
    }

    #[test]
    fn a_health_check_keeps_only_named_statuses() {
        let mut config = Config::default();
        let mut balancer = LoadBalancer::default();
        balancer.health_check = Some(crate::HealthCheck {
            path: "/health".into(),
            interval: "10s".into(),
            timeout: "2s".into(),
            fails: 2,
            statuses: vec!["200".into(), "204".into(), "300-399".into(), "nope".into()],
        });
        config.http.services.insert("app".into(), Service { load_balancer: balancer, weighted: None });
        let snapshot = compile(&config, 1);
        let health = snapshot.services["app"].health_check.as_ref().unwrap();
        assert_eq!(health.statuses, vec![(200, 200), (204, 204), (300, 399)]);
        assert_eq!(crate::parse_health_status("0"), None);
    }

    #[test]
    fn unrelated_routers_cannot_displace_a_short_prefix() {
        let mut config = Config::default();
        config.http.routers.clear();
        let route = |rule: &str, priority| Router {
            rule: rule.into(),
            entry_points: Vec::new(),
            middlewares: Vec::new(),
            service: "app".into(),
            access_policy: None,
            priority,
            tls: None,
        };
        let host = "Host(`bench.test`)";
        let ws = "Host(`bench.test`) && PathPrefix(`/ws`)";
        config.http.routers.insert("default".into(), route(host, None));
        config.http.routers.insert("ws".into(), route(ws, None));
        for n in 0..6 {
            assert_eq!(compile(&config, 1).routers[0].name.as_ref(), "ws");
            config.http.routers.insert(format!("other-{n}"), route("Host(`x`)", None));
        }
        config.http.routers.insert("websocket".into(), route(ws, None));
        assert_eq!(compile(&config, 1).routers[0].name.as_ref(), "websocket");
        config.http.routers.insert("default".into(), route(host, Some(200)));
        assert_eq!(compile(&config, 1).routers[0].name.as_ref(), "default");
        config.http.routers.insert("a".into(), route(host, Some(i64::MAX - 1)));
        config.http.routers.insert("z".into(), route(host, Some(i64::MAX)));
        config.http.routers.insert("last".into(), route(host, Some(i64::MIN)));
        let snapshot = compile(&config, 1);
        assert_eq!(snapshot.routers[0].name.as_ref(), "z");
        assert_eq!(snapshot.routers.last().unwrap().name.as_ref(), "last");
    }

    #[test]
    fn a_compiled_name_is_shared_with_its_router() {
        let mut config = Config::default();
        config.http.services.insert(
            "app".into(),
            Service { load_balancer: LoadBalancer::default(), weighted: None },
        );
        config.http.routers.insert(
            "web".into(),
            Router {
                access_policy: None,
                rule: "Host(`localhost`)".into(),
                entry_points: Vec::new(),
                middlewares: Vec::new(),
                service: "app".into(),
                priority: None,
                tls: None,
            },
        );
        let snapshot = compile(&config, 1);
        let router = snapshot.routers.iter().find(|item| item.name.as_ref() == "web").expect("router");
        let service = snapshot.services.get("app").expect("service");
        assert!(Arc::ptr_eq(&router.service, &service.name));
        config.http.services.insert("other".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        let both = compile(&config, 3);
        assert!(both.services.contains_key("app"));
        assert!(both.services.contains_key("other"));
        assert_eq!(both.services.len(), 2);
        let again = Arc::clone(&router.name);
        assert!(Arc::ptr_eq(&router.name, &again));
        config.entry_points.insert(
            "web".into(),
            EntryPoint {
                connection_limits: Default::default(),
                address: "127.0.0.1:8080".into(),
                http: Default::default(),
                tcp: None,
                proxy_protocol: None,
            },
        );
        let snapshot = compile(&config, 2);
        let entry = snapshot.entry_points.get("web").expect("entry");
        let copied = Arc::clone(&entry.name);
        assert!(Arc::ptr_eq(&entry.name, &copied));
        assert_eq!(copied.as_ref(), "web");
        assert!(!router.reads_request_headers);
        let indexed = snapshot.listeners.get(&8080).expect("port");
        assert_eq!(indexed.len(), 1);
        assert!(Arc::ptr_eq(&indexed[0], &entry.name));
    }

    #[test]
    fn a_specific_listener_is_indexed_ahead_of_the_wildcard() {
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
        config.entry_points.insert(
            "other".into(),
            EntryPoint { connection_limits: Default::default(), address: "0.0.0.0:9090".into(), http: Default::default(), tcp: None, proxy_protocol: None },
        );
        let snapshot = compile(&config, 1);
        let web = snapshot.listeners.get(&8080).expect("8080");
        assert_eq!(web.as_ref(), ["local".into(), "any".into()]);
        assert_eq!(snapshot.listeners.get(&9090).expect("9090").as_ref(), ["other".into()]);
        assert!(snapshot.listeners.get(&7).is_none());
    }

    #[test]
    fn a_plain_route_does_not_plan_to_copy_headers() {
        let mut config = Config::default();
        config.http.services.insert("app".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        config.http.middlewares.insert("zip".into(), Middleware::Compress { compress: CompressMw {} });
        config.http.routers.insert("web".into(), Router {
            access_policy: None,
            rule: "Host(`localhost`)".into(),
            entry_points: Vec::new(),
            middlewares: vec!["zip".into()],
            service: "app".into(),
            priority: None,
            tls: None,
        });
        let plain = compile(&config, 1);
        assert!(!plain.routers[0].reads_request_headers);
        assert!(plain.routers[0].all_entry_points);
        assert!(plain.routers[0].entry_points.is_empty());
        assert!(!plain.routers[0].allow_any_method_retry);
        assert!(!plain.routers[0].rewrites_request_headers);
        assert!(!plain.routers[0].writes_response_headers);
        config.http.middlewares.insert("gate".into(), Middleware::BasicAuth { basic_auth: BasicAuth { users: vec!["ada:secret".into()] } });
        config.http.routers.get_mut("web").unwrap().middlewares.push("gate".into());
        let gated = compile(&config, 2);
        assert!(gated.routers[0].reads_request_headers);
        assert!(!gated.routers[0].copy_all_headers);
        assert_eq!(gated.routers[0].header_names.iter().map(|name| name.as_ref()).collect::<Vec<_>>(), vec!["authorization"]);
        config.http.routers.get_mut("web").unwrap().middlewares.clear();
        config.http.services.get_mut("app").unwrap().load_balancer.sticky = Some(Sticky { cookie: StickyCookie { name: "srv".into() } });
        let sticky = compile(&config, 3);
        assert!(sticky.routers[0].reads_request_headers);
        assert_eq!(sticky.routers[0].header_names.iter().map(|name| name.as_ref()).collect::<Vec<_>>(), vec!["cookie"]);
        config.http.middlewares.insert(
            "copy".into(),
            Middleware::Mirror { mirror: MirrorMw { address: "http://127.0.0.1:9/".into(), percent: 100, include_body: false } },
        );
        config.http.routers.get_mut("web").unwrap().middlewares.push("copy".into());
        let mirrored = compile(&config, 4);
        assert!(mirrored.routers[0].copy_all_headers);
        assert!(mirrored.routers[0].header_names.is_empty());
        config.http.routers.get_mut("web").unwrap().entry_points = vec!["web".into()];
        let pinned = compile(&config, 5);
        assert!(!pinned.routers[0].all_entry_points);
        assert_eq!(pinned.routers[0].entry_points, vec!["web".to_string()]);
        config.http.middlewares.insert("again".into(), Middleware::Retry { retry: RetryMw { attempts: 2, statuses: Vec::new() } });
        config.http.middlewares.insert(
            "helmet".into(),
            Middleware::Headers { headers: HeadersMw { content_type_nosniff: true, ..HeadersMw::default() } },
        );
        let web = config.http.routers.get_mut("web").unwrap();
        web.middlewares.push("again".into());
        web.middlewares.push("helmet".into());
        web.middlewares.push("copy".into());
        let planned = compile(&config, 6);
        assert!(planned.routers[0].allow_any_method_retry);
        assert!(planned.routers[0].writes_response_headers);
        assert!(!planned.routers[0].rewrites_request_headers);
    }

    #[test]
    fn an_allow_list_is_parsed_when_the_route_is_compiled() {
        let mut config = Config::default();
        config.http.services.insert("app".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        config.http.middlewares.insert(
            "allow".into(),
            Middleware::IpAllowList {
                ip_allow_list: IpAllowList { source_range: vec!["203.0.113.0/24".into()], nets: std::sync::Arc::from([]) },
            },
        );
        config.http.routers.insert("web".into(), Router {
            access_policy: None,
            rule: "Host(`localhost`)".into(),
            entry_points: Vec::new(),
            middlewares: vec!["allow".into()],
            service: "app".into(),
            priority: None,
            tls: None,
        });
        let snapshot = compile(&config, 1);
        let Middleware::IpAllowList { ip_allow_list } = &snapshot.routers[0].middlewares[0].1 else {
            panic!("allow list missing");
        };
        let client: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert!(ip_allow_list.nets.iter().any(|net| net.contains(&client)));
        assert_eq!(std::sync::Arc::strong_count(&ip_allow_list.nets), 1);
    }

    #[test]
    fn a_cache_route_copies_validators_and_ranges() {
        let mut config = Config::default();
        config.http.services.insert("app".into(), Service { load_balancer: LoadBalancer::default(), weighted: None });
        config.http.middlewares.insert("hot".into(), Middleware::ResponseCache { response_cache: ResponseCache::default() });
        config.http.routers.insert("web".into(), Router {
            access_policy: None,
            rule: "Host(`localhost`)".into(),
            entry_points: Vec::new(),
            middlewares: vec!["hot".into()],
            service: "app".into(),
            priority: None,
            tls: None,
        });
        let snapshot = compile(&config, 1);
        let names: Vec<_> = snapshot.routers[0].header_names.iter().map(|name| name.as_ref()).collect();
        for name in ["if-none-match", "if-modified-since", "range", "if-range", "cache-control", "pragma"] {
            assert!(names.contains(&name), "{names:?}");
        }
        assert!(!snapshot.routers[0].copy_all_headers);
    }

    #[test]
    fn a_service_can_ask_for_the_proxy_protocol() {
        let mut config = Config::default();
        config.http.services.insert(
            "app".into(),
            Service {
                load_balancer: LoadBalancer {
                    proxy_protocol: true,
                    servers: vec![UpstreamServer { url: "http://10.0.0.8:8080".into(), weight: 1 }],
                    ..LoadBalancer::default()
                },
                weighted: None,
            },
        );
        let snapshot = compile(&config, 1);
        assert!(snapshot.services["app"].proxy_protocol);
    }
}
