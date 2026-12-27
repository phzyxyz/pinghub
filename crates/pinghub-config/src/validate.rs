use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use ipnet::IpNet;
use serde::Deserialize;

use crate::model::*;
use crate::parse_duration;
use crate::source_policy::{validate_overrides, AddressSource};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub path: String,
    pub message: String,
}

pub fn load_yaml(yaml: &str) -> Result<Config, Vec<ValidationError>> {
    let config: Config = serde_yaml::from_str(yaml).map_err(|error| {
        vec![ValidationError {
            path: String::new(),
            message: error.to_string(),
        }]
    })?;
    let errors = validate(&config);
    if errors.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

/// Drafts may carry redactions. An active configuration must never use
/// a display marker as a password or key.
pub fn require_resolved_credentials(config: &Config) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();
    for (name, middleware) in &config.http.middlewares {
        let masked = match middleware {
            Middleware::ApiKey { api_key } => api_key.keys.iter().any(|k| k == "***" || k.ends_with(":***")),
            Middleware::BasicAuth { basic_auth } => basic_auth.users.iter()
                .any(|u| u.split_once(':').is_some_and(|(_, secret)| secret == "***")),
            _ => false,
        };
        if masked {
            errors.push(err(&format!("http.middlewares.{name}"), "Unknown saved credential. Reload or enter a new value."));
        }
    }
    for (name, service) in &config.http.services {
        if service.load_balancer.tls.as_ref().is_some_and(|tls| tls.key_pem == "***") {
            errors.push(err(&format!("http.services.{name}"), "Unknown saved client key. Reload or supply the key."));
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

pub fn validate(config: &Config) -> Vec<ValidationError> {
    let mut errors = Vec::new();
    if config.docker_discovery.len() > DOCKER_DISCOVERY_GROUPS {
        errors.push(err("dockerDiscovery", "approve at most 32 container services"));
    }
    for (name, approval) in &config.docker_discovery {
        let route = config.http.routers.get(&format!("docker-discovery-{name}"));
        if route.is_some_and(|route| route.access_policy != approval.access_policy) {
            errors.push(err(&format!("dockerDiscovery.{name}.accessPolicy"),
                "keep the managed container route and its approval on the same access policy"));
        }
        if route.is_none() {
            if let Some(policy) = &approval.access_policy {
                for (field, message) in policy.validate() {
                    errors.push(err(&format!("dockerDiscovery.{name}.accessPolicy.{field}"), message));
                }
            }
        }
        if let Some(network) = &approval.network {
            if !crate::DiscoveryNetwork::valid_name(&network.name)
                || !crate::DiscoveryNetwork::valid_id(&network.id)
                || !approval.published_ports.is_empty()
                || network.addresses.len() > DOCKER_DISCOVERY_REPLICAS
                || network.addresses.iter().any(|ip| !crate::DiscoveryNetwork::private_address(*ip))
                || network.addresses.windows(2).any(|pair| pair[0] >= pair[1])
            {
                errors.push(err(&format!("dockerDiscovery.{name}.network"), "invalid private bridge approval"));
            }
        }
        if !DockerApproval::valid_group(name) || !DockerApproval::valid_hostname(&approval.hostname)
            || !DockerApproval::valid_engine_id(&approval.engine_id) || approval.entry_point.is_empty()
            || approval.container_port == 0 || approval.published_ports.len() > DOCKER_DISCOVERY_REPLICAS
            || approval.published_ports.contains(&0) || approval.published_ports.windows(2).any(|pair| pair[0] >= pair[1])
        {
            errors.push(err(&format!("dockerDiscovery.{name}"), "invalid container route approval"));
        }
    }
    if config.observe.max_in_flight == 0 {
        errors.push(err("observe.maxInFlight", "must be at least 1"));
    }
    if config.observe.max_in_flight_per_client == 0 {
        errors.push(err("observe.maxInFlightPerClient", "must be at least 1"));
    }
    if !config.observe.traces.trim().is_empty() && parse_trace_endpoint(&config.observe.traces).is_none() {
        errors.push(err("observe.traces", "use http://host:port/v1/traces"));
    }
    if !config.observe.traces_ca_pem.trim().is_empty() && !config.observe.traces_ca_pem.contains("BEGIN CERTIFICATE") {
        errors.push(err("observe.tracesCaPem", "paste a PEM certificate"));
    }
    if config.observe.max_in_flight_per_client > config.observe.max_in_flight {
        errors.push(err(
            "observe.maxInFlightPerClient",
            "cannot be higher than observe.maxInFlight",
        ));
    }
    if config.observe.workload_metrics.len() > 128 {
        errors.push(err("observe.workloadMetrics", "configure up to 128 exporters"));
    }
    for (name, exporter) in &config.observe.workload_metrics {
        let path = format!("observe.workloadMetrics.{name}");
        if exporter.endpoint.len() > 512 || exporter.endpoint.contains(['?', '#', '@', '\\', '\n', '\r'])
            || parse_trace_endpoint(&exporter.endpoint).is_none() {
            errors.push(err(&format!("{path}.endpoint"), "use an HTTP or HTTPS metrics URL without credentials or a query"));
        }
        let selectors = [&exporter.connections, &exporter.operations, &exporter.requests, &exporter.worker_pid_label];
        if selectors.into_iter().flatten().any(|selector| selector.is_empty() || selector.len() > 128 ||
            !selector.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b':')) {
            errors.push(err(&path, "use Prometheus metric or label names"));
        }
        if exporter.connections.is_none() && exporter.operations.is_none() && exporter.requests.is_none() {
            errors.push(err(&path, "select at least one metric to read"));
        }
        if exporter.worker_pid_label.is_some() && exporter.requests.is_none() {
            errors.push(err(&path, "workerPidLabel requires a request counter"));
        }
    }
    if config.entry_points.is_empty() {
        errors.push(err("", "at least one entrypoint is required"));
    }
    for (name, entry) in &config.entry_points {
        let conn_sources = if entry.proxy_protocol.is_some() && entry.tcp.is_none() {
            &[AddressSource::Peer, AddressSource::ProxyClient][..]
        } else {
            &[AddressSource::Peer][..]
        };
        let request_sources = if entry.tcp.is_some() {
            &[][..]
        } else if entry.proxy_protocol.is_some() {
            &[AddressSource::Peer, AddressSource::ProxyClient, AddressSource::ForwardedClient][..]
        } else {
            &[AddressSource::Peer, AddressSource::ForwardedClient][..]
        };
        validate_overrides(&entry.connection_limits.source_overrides, &format!("entryPoints.{name}.connectionLimits.sourceOverrides"), conn_sources, &mut errors);
        validate_overrides(&entry.http.concurrency_overrides, &format!("entryPoints.{name}.http.concurrencyOverrides"), request_sources, &mut errors);
        if let Some(proxy) = &entry.proxy_protocol {
            if proxy.trusted.is_empty() {
                errors.push(err(&format!("entryPoints.{name}.proxyProtocol.trusted"), "name at least one network"));
            }
            for (index, net) in proxy.trusted.iter().enumerate() {
                if net.parse::<ipnet::IpNet>().is_err() {
                    errors.push(err(
                        &format!("entryPoints.{name}.proxyProtocol.trusted[{index}]"),
                        format!("`{net}` is not a network such as 10.0.0.0/8"),
                    ));
                }
            }
        }
        if let Some(tls) = &entry.http.tls {
            let pem = tls.client_ca_pem.trim();
            if !pem.is_empty() && !pem.contains("BEGIN CERTIFICATE") {
                errors.push(err(
                    &format!("entryPoints.{name}.http.tls.clientCaPem"),
                    "must be a PEM certificate",
                ));
            }
        }
        if parse_listen(&entry.address).is_none() {
            errors.push(err(
                &format!("entryPoints.{name}.address"),
                format!("cannot parse listen address `{}`", entry.address),
            ));
        }
        if let Some(tcp) = &entry.tcp {
            if entry.http.tls.is_none() {
                errors.push(err(
                    &format!("entryPoints.{name}.tcp"),
                    "a byte tunnel terminates TLS. Enable tls on this entrypoint",
                ));
            }
            if entry
                .http
                .redirections
                .as_ref()
                .and_then(|item| item.entry_point.as_ref())
                .is_some()
            {
                errors.push(err(
                    &format!("entryPoints.{name}.tcp"),
                    "a byte tunnel cannot redirect",
                ));
            }
            if parse_listen(&tcp.target).is_none() {
                errors.push(err(
                    &format!("entryPoints.{name}.tcp.target"),
                    format!("cannot parse target `{}`", tcp.target),
                ));
            }
        }
        if let Some(redirect) = entry
            .http
            .redirections
            .as_ref()
            .and_then(|item| item.entry_point.as_ref())
        {
            if !config.entry_points.contains_key(&redirect.to) {
                errors.push(err(
                    &format!("entryPoints.{name}.http.redirections.entryPoint.to"),
                    format!("unknown entrypoint `{}`", redirect.to),
                ));
            }
            if redirect.scheme != "http" && redirect.scheme != "https" {
                errors.push(err(
                    &format!("entryPoints.{name}.http.redirections.entryPoint.scheme"),
                    "scheme must be http or https",
                ));
            }
        }
    }

    for (name, resolver) in &config.certificates_resolvers {
        let ca = resolver.acme.ca.as_str();
        let known = matches!(
            ca,
            "internal" | "letsencrypt" | "letsencrypt-staging"
        ) || ca.starts_with("https://");
        if !known {
            errors.push(err(
                &format!("certificatesResolvers.{name}.acme.ca"),
                "use internal, letsencrypt, letsencrypt-staging, or an https directory URL",
            ));
        }
        if ca != "internal" && resolver.acme.email.is_empty() {
            errors.push(err(
                &format!("certificatesResolvers.{name}.acme.email"),
                "an email is required for a public ACME account",
            ));
        }
        if let Some(dns) = &resolver.acme.dns_challenge {
            let path = format!("certificatesResolvers.{name}.acme.dnsChallenge");
            if ca == "internal" || resolver.acme.http_challenge.is_some() {
                errors.push(err(&path, "select DNS-01 by itself on an ACME resolver"));
            }
            if !dns.hook_env.starts_with("PINGHUB_DNS_HOOK_")
                || dns.hook_env.len() <= "PINGHUB_DNS_HOOK_".len()
                || dns.hook_env.len() > 96
                || !dns.hook_env.bytes().all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            {
                errors.push(err(&format!("{path}.hookEnv"), "name a PINGHUB_DNS_HOOK_ environment variable"));
            }
        }
        if let Some(challenge) = &resolver.acme.http_challenge {
            if !config.entry_points.contains_key(&challenge.entry_point) {
                errors.push(err(
                    &format!("certificatesResolvers.{name}.acme.httpChallenge.entryPoint"),
                    format!("unknown entrypoint `{}`", challenge.entry_point),
                ));
            } else if config
                .entry_points
                .get(&challenge.entry_point)
                .is_some_and(|entry| entry.tcp.is_some())
            {
                errors.push(err(
                    &format!("certificatesResolvers.{name}.acme.httpChallenge.entryPoint"),
                    "http-01 cannot run on a byte tunnel",
                ));
            }
        }
    }

    for (name, service) in &config.http.services {
        let path = format!("http.services.{name}.loadBalancer");
        let lb = &service.load_balancer;
        if service.weighted.is_some() && !lb.servers.is_empty() {
            errors.push(err(&format!("http.services.{name}"), "a service is either weighted or a load balancer"));
        }
        if let Some(weighted) = &service.weighted {
            validate_weighted(name, weighted, config, &mut errors, &mut Vec::new());
            continue;
        }
        if lb.max_connections == 0 {
            errors.push(err(&format!("{path}.maxConnections"), "must be at least 1"));
        }
        if lb.servers.is_empty() {
            errors.push(err(&path, "add at least one server"));
        }
        if let Some(tls) = &lb.tls {
            validate_upstream_tls(&path, tls, &mut errors);
        }
        for (index, server) in lb.servers.iter().enumerate() {
            if parse_upstream(&server.url).is_none() {
                errors.push(err(
                    &format!("{path}.servers[{index}].url"),
                    format!("url must be http://host:port or https://host:port, got `{}`", server.url),
                ));
            }
            if server.weight == 0 {
                errors.push(err(
                    &format!("{path}.servers[{index}].weight"),
                    "weight must be at least 1",
                ));
            }
        }
        if parse_duration(&lb.dial_timeout).is_err() {
            errors.push(err(&format!("{path}.dialTimeout"), "invalid duration"));
        }
        if parse_duration(&lb.response_timeout).is_err() {
            errors.push(err(&format!("{path}.responseTimeout"), "invalid duration"));
        }
        if parse_duration(&lb.stream_timeout).is_err() {
            errors.push(err(&format!("{path}.streamTimeout"), "invalid duration"));
        }
        if let Some(health) = &lb.health_check {
            if !health.path.starts_with('/') || health.path.contains('#') || health.path.chars().any(|c| c.is_control() || c.is_whitespace()) {
                errors.push(err(
                    &format!("{path}.healthCheck.path"),
                    "use a path starting with / without spaces, control characters or fragments",
                ));
            }
            if !parse_duration(&health.interval).is_ok_and(|d| !d.is_zero() && std::time::Instant::now().checked_add(d).is_some()) {
                errors.push(err(&format!("{path}.healthCheck.interval"), "invalid duration"));
            }
            if !parse_duration(&health.timeout).is_ok_and(|d| !d.is_zero() && std::time::Instant::now().checked_add(d).is_some()) {
                errors.push(err(&format!("{path}.healthCheck.timeout"), "invalid duration"));
            }
            for status in &health.statuses {
                if crate::parse_health_status(status).is_none() {
                    errors.push(err(&format!("{path}.healthCheck.statuses"), "use 200 or 200-299"));
                }
            }
        }
    }

    for (name, middleware) in &config.http.middlewares {
        validate_middleware(name, middleware, &config.http.middlewares, &mut errors, &mut Vec::new());
    }

    if config.http.routers.values().filter(|router| router.access_policy.is_some()).count() > 32 {
        errors.push(err("http.routers", "configure access policies on at most 32 routes"));
    }
    for (name, router) in &config.http.routers {
        let path = format!("http.routers.{name}");
        if let Some(policy) = &router.access_policy {
            for (field, message) in policy.validate() {
                errors.push(err(&format!("{path}.accessPolicy.{field}"), message));
            }
            crate::access::validate_route(config, router, &path, &mut errors);
        }
        if pinghub_match::parse(&router.rule).is_err() {
            errors.push(err(
                &format!("{path}.rule"),
                format!("cannot parse rule `{}`", router.rule),
            ));
        }
        if !config.http.services.contains_key(&router.service) {
            errors.push(err(
                &format!("{path}.service"),
                format!("unknown service `{}`", router.service),
            ));
        }
        for entry in &router.entry_points {
            if !config.entry_points.contains_key(entry) {
                errors.push(err(
                    &format!("{path}.entryPoints"),
                    format!("unknown entrypoint `{entry}`"),
                ));
            } else if config.entry_points.get(entry).is_some_and(|item| item.tcp.is_some()) {
                errors.push(err(
                    &format!("{path}.entryPoints"),
                    format!("`{entry}` is a byte tunnel, not an http router"),
                ));
            }
        }
        for middleware in &router.middlewares {
            if !config.http.middlewares.contains_key(middleware) {
                errors.push(err(
                    &format!("{path}.middlewares"),
                    format!("unknown middleware `{middleware}`"),
                ));
            }
        }
        if let Some(resolver) = router.tls.as_ref().and_then(|tls| tls.cert_resolver.as_ref()) {
            if !config.certificates_resolvers.contains_key(resolver) {
                errors.push(err(
                    &format!("{path}.tls.certResolver"),
                    format!("unknown certificate resolver `{resolver}`"),
                ));
            }
        }
    }

    for cidr in &config.trusted_proxies {
        if cidr.parse::<IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
            errors.push(err(
                "trustedProxies",
                format!("`{cidr}` is not an IP or CIDR"),
            ));
        }
    }

    if parse_listen(&config.admin.address).is_none() {
        errors.push(err(
            "admin.address",
            format!("cannot parse `{}`", config.admin.address),
        ));
    }
    errors
}

fn header_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn valid_path_regex(pattern: &str) -> bool {
    !pattern.is_empty() && regex::Regex::new(pattern).is_ok()
}

fn validate_middleware(
    name: &str,
    middleware: &Middleware,
    all: &BTreeMap<String, Middleware>,
    errors: &mut Vec<ValidationError>,
    stack: &mut Vec<String>,
) {
    let path = format!("http.middlewares.{name}");
    if stack.iter().any(|seen| seen == name) {
        errors.push(err(&path, format!("chain cycle through `{name}`")));
        return;
    }
    match middleware {
        Middleware::StripPrefix { strip_prefix } => {
            if strip_prefix.prefixes.is_empty() {
                errors.push(err(&path, "stripPrefix needs a prefix"));
            }
            for prefix in &strip_prefix.prefixes {
                if !prefix.starts_with('/') {
                    errors.push(err(&path, "prefixes must start with /"));
                }
            }
        }
        Middleware::AddPrefix { add_prefix } => {
            if !add_prefix.prefix.starts_with('/') {
                errors.push(err(&path, "prefix must start with /"));
            }
        }
        Middleware::ReplacePath { replace_path } => {
            if !replace_path.path.starts_with('/') {
                errors.push(err(&path, "path must start with /"));
            }
        }
        Middleware::RedirectScheme { redirect_scheme } => {
            if redirect_scheme.scheme != "http" && redirect_scheme.scheme != "https" {
                errors.push(err(&path, "scheme must be http or https"));
            }
        }
        Middleware::BasicAuth { basic_auth } => {
            if basic_auth.users.is_empty() {
                errors.push(err(&path, "basicAuth needs at least one user"));
            }
            for user in &basic_auth.users {
                if !user.split_once(':').is_some_and(|(name, password)| {
                    !name.trim().is_empty() && !password.trim().is_empty()
                }) {
                    errors.push(err(&path, "Each basicAuth user needs a name and a password."));
                }
            }
        }
        Middleware::IpAllowList { ip_allow_list } => {
            if ip_allow_list.source_range.is_empty() {
                errors.push(err(&path, "ipAllowList needs a source range"));
            }
            for cidr in &ip_allow_list.source_range {
                if cidr.parse::<IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
                    errors.push(err(&path, format!("`{cidr}` is not an IP or CIDR")));
                }
            }
        }
        Middleware::IpDenyList { ip_deny_list } => {
            if ip_deny_list.source_range.is_empty() {
                errors.push(err(&path, "ipDenyList needs a source range"));
            }
            for cidr in &ip_deny_list.source_range {
                if cidr != "all" && cidr.parse::<IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
                    errors.push(err(&path, format!("`{cidr}` is not an IP or CIDR")));
                }
            }
        }
        Middleware::RateLimit { rate_limit } => {
            validate_overrides(&rate_limit.source_overrides, &format!("{path}.rateLimit.sourceOverrides"),
                &[AddressSource::Peer, AddressSource::ProxyClient, AddressSource::ForwardedClient], errors);
            if rate_limit.average == 0 && rate_limit.burst == 0 {
                errors.push(err(&path, "rateLimit average or burst must be greater than 0"));
            }
            if !(400..600).contains(&rate_limit.status) {
                errors.push(err(&path, "rateLimit status must be from 400 to 599"));
            }
        }
        Middleware::InFlightReq { in_flight_req } => {
            if in_flight_req.amount == 0 {
                errors.push(err(&path, "inFlightReq amount must be greater than 0"));
            }
        }
        Middleware::Retry { retry } => {
            for status in &retry.statuses {
                let text = status.trim().strip_prefix("http_").unwrap_or(status.trim());
                if text.parse::<u16>().ok().is_none_or(|code| !(100..600).contains(&code)) {
                    errors.push(err(&path, "retry status must look like 502 or http_502"));
                }
            }
            if retry.attempts == 0 {
                errors.push(err(&path, "retry attempts must be greater than 0"));
            }
        }
        Middleware::ForwardAuth { forward_auth } => {
            if !(forward_auth.address.starts_with("http://") && forward_auth.address.contains('/')) {
                errors.push(err(&path, "forwardAuth address must be an http:// URL"));
            }
            // These names are stripped from the client and may be replaced
            // by auth responses. Never give an identity provider control of
            // routing, protocol negotiation or request framing.
            for name in &forward_auth.auth_response_headers {
                let allowed = http::HeaderName::from_bytes(name.as_bytes()).is_ok_and(|header| {
                    !matches!(header.as_str(),
                        "host" | "content-length" | "transfer-encoding" | "connection" |
                        "keep-alive" | "proxy-connection" | "upgrade" | "te" | "trailer" |
                        "expect" | "proxy-authenticate" | "proxy-authorization")
                });
                if !allowed {
                    errors.push(err(&path, "forwardAuth.authResponseHeaders must contain valid end-to-end headers other than Host, Content-Length or Expect"));
                }
            }
        }
        Middleware::ResponseCache { response_cache } => {
            if response_cache.max_object_bytes == 0 || response_cache.max_entries == 0 {
                errors.push(err(&path, "responseCache needs a max object size and a max entry count"));
            }
        }
        Middleware::Errors { errors: spec } => {
            if spec.status.is_empty() {
                errors.push(err(&path, "errors needs at least one status"));
            }
            if parse_status_ranges(&spec.status).is_err() {
                errors.push(err(&path, "errors status must look like 404 or 500-599"));
            }
        }
        Middleware::Mirror { mirror } => {
            if !(mirror.address.starts_with("http://") && mirror.address.contains('/')) {
                errors.push(err(&path, "mirror address must be an http:// URL"));
            }
            if mirror.percent == 0 || mirror.percent > 100 {
                errors.push(err(&path, "mirror percent must be from 1 to 100"));
            }
        }
        Middleware::ApiKey { api_key } => {
            if api_key.keys.is_empty() || api_key.keys.iter().any(|k| k.trim().is_empty()) {
                errors.push(err(&path, "apiKey needs at least one key and no empty values."));
            }
            if api_key.header.is_empty() || api_key.header.chars().any(|ch| ch.is_whitespace() || ch == ':') {
                errors.push(err(&path, "apiKey header must be a single token"));
            }
        }
        Middleware::ReplacePathRegex { replace_path_regex } => {
            if !valid_path_regex(&replace_path_regex.regex) {
                errors.push(err(&path, "replacePathRegex needs a valid regular expression"));
            }
        }
        Middleware::StripPrefixRegex { strip_prefix_regex } => {
            if strip_prefix_regex.regex.is_empty() || strip_prefix_regex.regex.iter().any(|pattern| !valid_path_regex(pattern)) {
                errors.push(err(&path, "stripPrefixRegex needs a valid regular expression"));
            }
        }
        Middleware::MaxBody { max_body } => {
            if max_body.bytes == 0 {
                errors.push(err(&path, "maxBody must be at least 1 byte"));
            }
        }
        Middleware::RedirectRegex { redirect_regex } => {
            if regex::Regex::new(&redirect_regex.pattern).is_err() {
                errors.push(err(&path, "redirectRegex pattern is not a valid regular expression"));
            }
            if redirect_regex.replacement.is_empty() {
                errors.push(err(&path, "redirectRegex needs a replacement"));
            }
        }
        Middleware::Maintenance { maintenance } => {
            if maintenance.retry_after == 0 {
                errors.push(err(&path, "maintenance retryAfter must be at least 1 second"));
            }
        }
        Middleware::Chain { chain } => {
            stack.push(name.to_string());
            let mut seen = BTreeSet::new();
            for child in &chain.middlewares {
                if !seen.insert(child) {
                    errors.push(err(&path, format!("duplicate chained middleware `{child}`")));
                }
                match all.get(child) {
                    None => errors.push(err(&path, format!("unknown middleware `{child}`"))),
                    Some(next) => validate_middleware(child, next, all, errors, stack),
                }
            }
            stack.pop();
        }
        Middleware::Headers { headers } => {
            for name in &headers.hidden_response_headers {
                if !header_token(name) {
                    errors.push(err(&path, "hidden response header must be a token"));
                }
            }
        }
        Middleware::Compress { .. } => {}
    }
}

fn validate_weighted(
    name: &str,
    weighted: &crate::WeightedSet,
    config: &Config,
    errors: &mut Vec<ValidationError>,
    stack: &mut Vec<String>,
) {
    let path = format!("http.services.{name}.weighted");
    if weighted.services.is_empty() {
        errors.push(err(&path, "add at least one service"));
        return;
    }
    if !stack.iter().any(|item| item == name) {
        stack.push(name.to_string());
    }
    for (index, member) in weighted.services.iter().enumerate() {
        if member.weight == 0 {
            errors.push(err(&format!("{path}.services[{index}].weight"), "weight must be at least 1"));
        }
        if member.name == name || stack.iter().any(|item| item == &member.name) && member.name != name {
            errors.push(err(&format!("{path}.services[{index}].name"), format!("`{}` makes a cycle", member.name)));
            continue;
        }
        match config.http.services.get(&member.name) {
            None => errors.push(err(&format!("{path}.services[{index}].name"), format!("unknown service `{}`", member.name))),
            Some(child) => {
                if let Some(next) = &child.weighted {
                    if stack.iter().any(|item| item == &member.name) {
                        errors.push(err(&format!("{path}.services[{index}].name"), format!("`{}` makes a cycle", member.name)));
                    } else {
                        validate_weighted(&member.name, next, config, errors, stack);
                    }
                }
            }
        }
    }
    if let Some(pin) = &weighted.pin {
        if pin.header.is_empty() || pin.value.is_empty() {
            errors.push(err(&format!("{path}.pin"), "pin needs a header and a value"));
        }
        if !weighted.services.iter().any(|member| member.name == pin.service) {
            errors.push(err(&format!("{path}.pin.service"), format!("`{}` is not one of the weighted services", pin.service)));
        }
    }
    stack.pop();
}

pub fn parse_status_ranges(items: &[String]) -> Result<Vec<(u16, u16)>, ()> {
    let mut ranges = Vec::new();
    for item in items {
        let item = item.trim();
        if let Some((left, right)) = item.split_once('-') {
            let start: u16 = left.trim().parse().map_err(|_| ())?;
            let end: u16 = right.trim().parse().map_err(|_| ())?;
            if start == 0 || end < start {
                return Err(());
            }
            ranges.push((start, end));
        } else {
            let code: u16 = item.parse().map_err(|_| ())?;
            if code == 0 {
                return Err(());
            }
            ranges.push((code, code));
        }
    }
    if ranges.is_empty() {
        return Err(());
    }
    Ok(ranges)
}

pub fn parse_listen(raw: &str) -> Option<SocketAddr> {
    let raw = raw.trim();
    if let Some(port) = raw.strip_prefix(':') {
        return format!("0.0.0.0:{port}").parse().ok();
    }
    raw.parse().ok()
}

pub fn parse_upstream(raw: &str) -> Option<UpstreamTarget> {
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return None;
    };
    let (authority, _path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.is_empty() || authority.contains('@') || authority.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (host, port) = if let Some(host) = authority.strip_prefix('[') {
        let (host, port) = host.split_once("]:")?;
        (host.to_string(), port.parse().ok()?)
    } else {
        let (host, port) = authority.split_once(':')?;
        if host.is_empty() {
            return None;
        }
        (host.to_string(), port.parse().ok()?)
    };
    Some(UpstreamTarget {
        tls,
        host,
        port,
        sni: if tls {
            authority
                .split_once(':')
                .map(|(host, _)| host.trim_matches(['[', ']']).to_string())
                .unwrap_or_else(|| authority.to_string())
        } else {
            String::new()
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub sni: String,
}

fn validate_upstream_tls(path: &str, tls: &crate::UpstreamTls, errors: &mut Vec<ValidationError>) {
    let ca = !tls.ca_pem.trim().is_empty();
    let cert = !tls.cert_pem.trim().is_empty();
    let key = !tls.key_pem.trim().is_empty();
    if !ca && !cert && !key && tls.server_name.trim().is_empty() {
        errors.push(err(&format!("{path}.tls"), "add a CA or a client certificate"));
    }
    if cert != key {
        errors.push(err(
            &format!("{path}.tls"),
            "a client certificate and its private key are set together",
        ));
    }
    if ca && !tls.ca_pem.contains("BEGIN CERTIFICATE") {
        errors.push(err(&format!("{path}.tls.caPem"), "paste a PEM certificate"));
    }
    if cert && !tls.cert_pem.contains("BEGIN CERTIFICATE") {
        errors.push(err(&format!("{path}.tls.certPem"), "paste a PEM certificate"));
    }
    if key && !tls.key_pem.contains("PRIVATE KEY") {
        errors.push(err(&format!("{path}.tls.keyPem"), "paste a PEM private key"));
    }
    let name = tls.server_name.trim();
    if name.contains([' ', '/', '\\', ':']) || name.len() > 253 {
        errors.push(err(&format!("{path}.tls.serverName"), "use a hostname such as backend.internal"));
    }
}

pub fn parse_trace_endpoint(raw: &str) -> Option<(bool, String, u16, String)> {
    let raw = raw.trim();
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return None;
    };
    if rest.is_empty() || rest.contains(['@', '#', '\\']) || rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    if authority.contains('?') { return None; }
    let path = if path.is_empty() { "/v1/traces".into() } else { format!("/{path}") };
    let default = if tls { 443 } else { 4318 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (addr, suffix) = bracketed.split_once(']')?;
        let ip = addr.parse::<std::net::Ipv6Addr>().ok()?;
        let port = if suffix.is_empty() { default } else { suffix.strip_prefix(':')?.parse().ok()? };
        (ip.to_string(), port)
    } else {
        if authority.contains(['[', ']']) { return None; }
        match authority.split_once(':') {
            Some((name, port)) => (name.to_owned(), port.parse().ok()?),
            None => (authority.to_owned(), default),
        }
    };
    if host.is_empty() || port == 0 { return None; }
    Some((tls, host, port, path))
}

fn err(path: &str, message: impl Into<String>) -> ValidationError {
    ValidationError {
        path: path.to_string(),
        message: message.into(),
    }
}

/// Used by tests that want the raw deserializer error path to stay private.
#[allow(dead_code)]
fn _touch_deserialize() {
    let _ = Config::deserialize(serde_yaml::Value::Null);
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
entryPoints:
  web:
    address: ":8080"
  websecure:
    address: "127.0.0.1:8443"
    http:
      tls: {}
certificatesResolvers:
  local:
    acme:
      ca: internal
      storage: ./data/certs
http:
  routers:
    app:
      rule: Host(`localhost`) && PathPrefix(`/`)
      entryPoints: [websecure]
      service: app
      tls:
        certResolver: local
  services:
    app:
      loadBalancer:
        strategy: roundRobin
        servers:
          - url: http://127.0.0.1:3000
"#;

    #[test]
    fn probe_inputs_and_collector_authorities_are_bounded() {
        for field in [r#"path: "/ok\r\nHost: other""#, "path: /bad#fragment",
            "path: /ok, interval: 0s", "path: /ok, timeout: 0s"] {
            let yaml = OK.replace("strategy: roundRobin", &format!("healthCheck: {{{field}}}"));
            assert!(load_yaml(&yaml).unwrap_err().iter().any(|e| e.path.contains("healthCheck")));
        }
        assert!(parse_upstream("http://invalid host:80").is_none());
        assert_eq!(parse_trace_endpoint("https://[::1]/").unwrap().2, 443);
        for value in ["http://host:0", "https://user@host", "http://host/path\r\nx", "http://[bad]:80"] {
            assert!(parse_trace_endpoint(value).is_none());
        }
    }

    #[test]
    fn accepts_the_sample() {
        let config = load_yaml(OK).unwrap();
        assert_eq!(config.http.routers["app"].service, "app");
    }

    #[test]
    fn reject_empty_credentials_and_keep_malformed_values_out_of_errors() {
        for entry in ["apiKey: { keys: ['   '] }", "basicAuth: { users: ['name:'] }",
                      "basicAuth: { users: ['private-test-value'] }"] {
            let yaml = OK.replace("  routers:", &format!("  middlewares:\n    gate:\n      {entry}\n  routers:"));
            let errors = load_yaml(&yaml).unwrap_err();
            assert!(errors.iter().any(|err| err.path == "http.middlewares.gate"));
            assert!(errors.iter().all(|err| !err.message.contains("private-test-value")));
        }
    }

    #[test]
    fn forward_auth_may_replace_identity_but_not_request_framing() {
        let config = |name: &str| OK.replace("  routers:", &format!(
            "  middlewares:\n    auth:\n      forwardAuth:\n        address: http://localhost/check\n        authResponseHeaders: ['{name}']\n  routers:"
        ));
        load_yaml(&config("X-Team")).unwrap();
        for name in ["Host", "Content-Length", "TRANSFER-encoding", "Connection", "Upgrade", "bad name"] {
            assert!(load_yaml(&config(name)).is_err(), "{name}");
        }
    }

    #[test]
    fn rejects_unknown_fields_bad_rules_and_dangling_refs() {
        let yaml = r#"
entryPoints:
  web:
    address: ":80"
http:
  routers:
    app:
      rule: "Nope(`x`)"
      service: missing
      middlewares: [gone]
      tls:
        certResolver: gone
  services:
    empty:
      loadBalancer:
        servers: []
"#;
        let errors = load_yaml(yaml).unwrap_err();
        let blob = errors
            .iter()
            .map(|error| format!("{} {}", error.path, error.message))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(blob.contains("cannot parse rule"), "{blob}");
        assert!(blob.contains("unknown service"), "{blob}");
        assert!(blob.contains("unknown middleware"), "{blob}");
        assert!(blob.contains("unknown certificate resolver"), "{blob}");
        assert!(blob.contains("at least one server"), "{blob}");
    }

    #[test]
    fn rejects_unknown_yaml_fields() {
        let yaml = r#"
entryPoints:
  web:
    address: ":80"
surprise: true
"#;
        let errors = load_yaml(yaml).unwrap_err();
        assert!(!errors.is_empty());
    }

    #[test]
    fn parses_upstream_urls() {
        let target = parse_upstream("https://origin.internal:8443").unwrap();
        assert!(target.tls);
        assert_eq!(target.host, "origin.internal");
        assert_eq!(target.port, 8443);
        assert!(parse_upstream("127.0.0.1:3000").is_none());
    }

    #[test]
    fn upstream_tls_needs_a_pair_and_a_real_pem() {
        let yaml = r#"
entryPoints:
  web:
    address: "127.0.0.1:8080"
http:
  routers:
    app:
      rule: Host(`localhost`)
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: https://127.0.0.1:8443
        tls:
          certPem: "not a certificate"
          keyPem: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"
          serverName: "bad name"
"#;
        let errors = load_yaml(yaml).unwrap_err();
        let blob = errors.iter().map(|error| format!("{} {}", error.path, error.message)).collect::<Vec<_>>().join("\n");
        assert!(blob.contains("paste a PEM certificate"), "{blob}");
        assert!(blob.contains("hostname"), "{blob}");
    }

    #[test]
    fn a_zero_connection_ceiling_is_refused() {
        let mut config = load_yaml(OK).unwrap();
        assert_eq!(config.observe.max_in_flight, 4096);
        assert_eq!(config.observe.max_in_flight_per_client, 256);
        config.observe.max_in_flight = 0;
        let errors = validate(&config);
        assert!(errors.iter().any(|error| error.path == "observe.maxInFlight"));
        config.observe.traces = "ftp://collector.example/v1/traces".into();
        let errors = validate(&config);
        assert!(errors.iter().any(|error| error.path == "observe.traces"));
        config.observe.max_in_flight = 4096;
        config.observe.traces = "https://collector.example/v1/traces".into();
        assert!(validate(&config).iter().all(|error| error.path != "observe.traces"));
        config.observe.traces_ca_pem = "not a cert".into();
        assert!(validate(&config).iter().any(|error| error.path == "observe.tracesCaPem"));
        config.observe.traces_ca_pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into();
        assert!(validate(&config).iter().all(|error| error.path != "observe.tracesCaPem"));
        config.observe.traces = "http://127.0.0.1:4318/v1/traces".into();
        assert!(validate(&config).iter().all(|error| error.path != "observe.traces"));
    }

    #[test]
    fn a_database_tunnel_is_tls_bytes_not_http() {
        let mut config = load_yaml(OK).unwrap();
        config.entry_points.insert(
            "db".into(),
            crate::EntryPoint {
                connection_limits: Default::default(),
                address: "127.0.0.1:5432".into(),
                http: crate::EntryPointHttp {
                    redirections: None,
                    tls: Some(crate::EntrypointTls::default()),
                    max_body_bytes: 32 * 1024 * 1024,
                    disable_body_limit: false,
                    concurrency_overrides: Default::default(),
                },
                tcp: Some(crate::EntryPointTcp { target: "127.0.0.1:54329".into() }),
                proxy_protocol: None,
            },
        );
        assert!(validate(&config).is_empty());
        let compiled = crate::compile(&config, 1);
        assert_eq!(compiled.entry_points["db"].tcp_target.unwrap().port(), 54329);
        config.entry_points.get_mut("db").unwrap().http.tls = None;
        let errors = validate(&config);
        assert!(errors.iter().any(|error| error.message.contains("terminates TLS")));
        config.entry_points.get_mut("db").unwrap().http.tls = Some(crate::EntrypointTls::default());
        config.http.routers.get_mut("app").unwrap().entry_points = vec!["db".into()];
        let errors = validate(&config);
        assert!(errors.iter().any(|error| error.message.contains("byte tunnel")));
    }

    #[test]
    fn a_client_ca_must_be_a_certificate() {
        let yaml = r#"
entryPoints:
  web:
    address: "127.0.0.1:8443"
    http:
      tls:
        clientCaPem: "not a certificate"
"#;
        let errors = load_yaml(yaml).unwrap_err();
        assert!(errors.iter().any(|error| error.message.contains("PEM certificate")));
        let ok = r#"
entryPoints:
  web:
    address: "127.0.0.1:8443"
    http:
      tls: {}
"#;
        assert!(load_yaml(ok).is_ok());
    }
}
