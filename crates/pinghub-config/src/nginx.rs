//! Nginx-shaped view of the same proxy config the GUI edits.
//! `listen`, `server_name`, `location`, `upstream`, and `proxy_pass` round-trip.
//! A `pinghub_*` directive keeps a Pinghub field that nginx does not name.

use std::collections::BTreeMap;

use crate::{
    AcmeConfig, AddPrefix, AdminConfig, BasicAuth, CertResolver, Chain, CompressMw, Config,
    DnsChallenge, EntryPoint, EntryPointHttp, EntryRedirect, EntrypointTls, HeadersMw, HealthCheck, HttpChallenge,
    ApiKeyMw, ErrorsMw, HttpConfig, InFlightReq, IpAllowList, IpDenyList, LoadBalancer, MaxBody, Middleware, MirrorMw,
    ProxyProtocol, RateLimit, Redirections, ReplacePath, ReplacePathRegex, ResponseCache, RetryMw, Router, RouterTls, Service, Sticky,
    StickyCookie, Strategy, StripPrefix, StripPrefixRegex, UpstreamServer,
};

pub fn to_nginx(config: &Config) -> String {
    let mut out = String::from("# Pinghub proxy, written as nginx.\n# Apply stores this as the live snapshot. The other pages edit that same snapshot.\n\n");
    if config.entry_points.values().any(|entry| {
        !entry.connection_limits.source_overrides.is_empty() || !entry.http.concurrency_overrides.is_empty()
    }) || config.http.middlewares.values().any(|item| {
        matches!(item, Middleware::RateLimit { rate_limit } if !rate_limit.source_overrides.is_empty())
    }) {
        out.push_str("# Manage source limit overrides in the YAML view. This export omits their definitions.\n\n");
    }
    out.push_str(&format!("pinghub_admin {};\n\n", q(&config.admin.address)));
    for proxy in &config.trusted_proxies {
        out.push_str(&format!("set_real_ip_from {};\n", q(proxy)));
    }
    if !config.trusted_proxies.is_empty() {
        out.push('\n');
    }
    if config.observe.access_log {
        out.push_str("pinghub_access_log on;\n\n");
    }
    if !config.docker_discovery.is_empty() {
        if let Ok(owners) = serde_json::to_string(&config.docker_discovery) {
            out.push_str(&format!("pinghub_docker_discovery {};\n\n", q(&owners)));
        }
    }
    if !config.observe.traces.trim().is_empty() {
        out.push_str(&format!("pinghub_traces {};\n\n", q(config.observe.traces.trim())));
    }
    for (name, entry) in &config.entry_points {
        if let Some(proxy) = &entry.proxy_protocol {
            let nets = proxy.trusted.iter().map(|item| q(item)).collect::<Vec<_>>().join(" ");
            out.push_str(&format!("pinghub_proxy_protocol {} {nets};\n", q(name)));
        }
    }
    for (name, resolver) in &config.certificates_resolvers {
        out.push_str(&format!("pinghub_acme {} {{\n    email {};\n    ca {};\n    storage {};\n", q(name), q(&resolver.acme.email), q(&resolver.acme.ca), q(&resolver.acme.storage)));
        if let Some(challenge) = &resolver.acme.http_challenge {
            out.push_str(&format!("    http_challenge {};\n", q(&challenge.entry_point)));
        }
        if let Some(challenge) = &resolver.acme.dns_challenge {
            out.push_str(&format!("    dns_challenge_hook_env {};\n", q(&challenge.hook_env)));
        }
        out.push_str("}\n\n");
    }
    for (name, middleware) in &config.http.middlewares {
        emit_middleware(name, middleware, &mut out);
    }
    for (name, service) in &config.http.services {
        if let Some(weighted) = &service.weighted {
            emit_weighted(name, weighted, &mut out);
        } else {
            emit_upstream(name, &service.load_balancer, &mut out);
        }
    }
    let mut used = std::collections::BTreeSet::new();
    for (name, entry) in &config.entry_points {
        if let Some(tcp) = &entry.tcp {
            out.push_str("stream {\n    server {\n");
            out.push_str(&format!(
                "        listen {} ssl;\n        proxy_pass {};\n        pinghub_entrypoint {};\n",
                q(&entry.address),
                q(&tcp.target),
                q(name)
            ));
            out.push_str("    }\n}\n\n");
            used.insert(name.clone());
        }
    }
    for (name, entry) in &config.entry_points {
        if entry.tcp.is_some() {
            continue;
        }
        if entry.http.redirections.as_ref().and_then(|item| item.entry_point.as_ref()).is_some() {
            emit_redirect_server(name, entry, &mut out);
            used.insert(name.clone());
        }
    }
    let mut groups: BTreeMap<String, Vec<(String, Router)>> = BTreeMap::new();
    for (name, router) in &config.http.routers {
        let key = group_key(router);
        groups.entry(key).or_default().push((name.clone(), router.clone()));
    }
    for routers in groups.values() {
        emit_server(&config.entry_points, routers, &mut out);
    }
    for (name, entry) in &config.entry_points {
        if used.contains(name) {
            continue;
        }
        let referenced = config.http.routers.values().any(|router| router.entry_points.iter().any(|item| item == name));
        if !referenced {
            emit_bare_server(name, entry, &mut out);
        }
    }
    out
}

/// Import the reverse-proxy subset of a native config or an nginx -T export.
pub fn from_nginx_import(text: &str) -> Result<Config, String> {
    let (first, files) = nginx_export_files(text);
    let root = files.get(&first).ok_or("Nginx export is empty.")?;
    let expanded = expand_import(tokenize(root)?, &files, 0)?;
    let mut http = Vec::new();
    for item in expanded {
        match item {
            Node::Block { name, body, .. } if name == "http" => http.extend(body),
            Node::Block { name, .. } if name == "events" => {},
            Node::Dir { name, .. } if matches!(name.as_str(), "user" | "pid" | "worker_processes" | "worker_rlimit_nofile" | "error_log") => {},
            other => http.push(other),
        }
    }
    let mut translated = String::new();
    write_import(http, &mut translated, false)?;
    from_nginx(&translated)
}

/// Collect public certificate paths without reading certificate or private key files.
pub fn nginx_certificate_references(text: &str) -> Vec<String> {
    let (_, files) = nginx_export_files(text);
    let mut references = std::collections::BTreeSet::new();
    let mut nodes: Vec<_> = files
        .values()
        .filter_map(|body| tokenize(body).ok())
        .flatten()
        .collect();
    while let Some(node) = nodes.pop() {
        match node {
            Node::Block { body, .. } => nodes.extend(body),
            Node::Dir { name, args } if name == "ssl_certificate" => {
                if let [path] = args.as_slice() {
                    if path.len() <= 1024
                        && !path.contains(['\r', '\n'])
                        && !path.starts_with("data:")
                        && !path.starts_with("engine:")
                        && !path.starts_with("store:")
                    {
                        references.insert(path.clone());
                    }
                }
            }
            _ => {}
        }
    }
    references.into_iter().take(64).collect()
}

fn nginx_export_files(text: &str) -> (String, BTreeMap<String, String>) {
    let mut files = BTreeMap::<String, String>::new();
    let mut first = String::new();
    let mut current = String::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("# configuration file ").and_then(|value| value.strip_suffix(':')) {
            if first.is_empty() { first = name.into(); }
            current = name.into();
        } else {
            let body = files.entry(current.clone()).or_default();
            body.push_str(line);
            body.push('\n');
        }
    }
    (first, files)
}

/// Return the first independently translatable reverse-proxy server for a draft
/// export when the complete configuration requires manual work.
pub fn partial_nginx_import(text: &str) -> Option<Config> {
    let (_, fragments) = nginx_export_files(text);
    let mut parts = Vec::new();
    for text in fragments.values() {
        if let Ok(nodes) = tokenize(text) {
            for node in nodes {
                match node {
                    Node::Block { ref name, body, .. } if name == "http" => parts.extend(body),
                    node => parts.push(node),
                }
            }
        }
    }
    for part in parts {
        if !matches!(&part, Node::Block { name, .. } if name == "server") { continue; }
        let mut draft = String::new();
        if write_import(vec![part], &mut draft, false).is_ok() {
            if let Ok(config) = from_nginx(&draft) {
                if !config.http.routers.is_empty() && crate::validate(&config).is_empty() {
                    return Some(config);
                }
            }
        }
    }
    None
}

fn expand_import(nodes: Vec<Node>, files: &BTreeMap<String, String>, depth: usize) -> Result<Vec<Node>, String> {
    if depth > 16 { return Err("Nginx include nesting exceeds 16 levels.".into()); }
    let mut output = Vec::new();
    for node in nodes {
        match node {
            Node::Dir { name, args } if name == "include" => {
                let pattern = one(&args, "include")?;
                if pattern.ends_with("mime.types") { continue; }
                let matches: Vec<_> = files.iter().filter(|(name, _)| include_matches(&pattern, name)).collect();
                if matches.is_empty() { return Err(format!("Nginx include {pattern} was not present in the effective export.")); }
                for (_, body) in matches {
                    output.extend(expand_import(tokenize(body)?, files, depth + 1)?);
                }
            }
            Node::Block { name, args, body } => {
                output.push(Node::Block { name, args, body: expand_import(body, files, depth + 1)? });
            }
            other => output.push(other),
        }
    }
    Ok(output)
}

fn include_matches(pattern: &str, path: &str) -> bool {
    let path = if pattern.starts_with('/') { path } else {
        let components = pattern.split('/').count();
        let start = path.rmatch_indices('/').nth(components - 1).map_or(0, |(index, _)| index + 1);
        &path[start..]
    };
    match pattern.split_once('*') {
        Some((prefix, suffix)) => path.strip_prefix(prefix).and_then(|tail| tail.strip_suffix(suffix))
            .is_some_and(|fragment| !fragment.contains('/')),
        None => path == pattern,
    }
}

fn write_import(nodes: Vec<Node>, text: &mut String, server: bool) -> Result<(), String> {
    use std::fmt::Write;
    for node in nodes {
        match node {
            Node::Dir { name, mut args } => {
                if matches!(name.as_str(), "access_log" | "error_log" | "log_format" | "default_type" | "sendfile" | "tcp_nopush" | "tcp_nodelay" | "keepalive_timeout" | "types_hash_max_size") {
                    continue;
                }
                if server && matches!(name.as_str(), "ssl_certificate" | "ssl_certificate_key") {
                    continue;
                }
                if name == "listen" {
                    if let Some(addr) = args.first_mut().filter(|value| value.parse::<u16>().is_ok()) {
                        *addr = format!("0.0.0.0:{addr}");
                    }
                }
                if name == "proxy_pass" && args.first().is_some_and(|url| {
                    url.contains('$') || url.split_once("://").is_some_and(|(_, rest)| rest.contains('/'))
                }) {
                    return Err("Nginx proxy_pass URI rewriting needs manual translation.".into());
                }
                if name == "return" && !matches!(args.as_slice(), [code, target] if (code == "301" || code == "302") && target == "https://$host$request_uri") {
                    return Err("This Nginx return directive requires manual translation.".into());
                }
                let _ = writeln!(text, "{name} {};", args.iter().map(|value| q(value)).collect::<Vec<_>>().join(" "));
            }
            Node::Block { name, args, body } => {
                let _ = writeln!(text, "{name} {} {{", args.iter().map(|value| q(value)).collect::<Vec<_>>().join(" "));
                write_import(body, text, name == "server")?;
                text.push_str("}\n");
            }
        }
    }
    Ok(())
}

pub fn from_nginx(text: &str) -> Result<Config, String> {
    let nodes = tokenize(text)?;
    let nodes = if nodes.len() == 1 {
        if let Node::Block { name, body, .. } = &nodes[0] {
            if name == "http" { body.clone() } else { nodes }
        } else { nodes }
    } else { nodes };
    let mut config = Config {
        entry_points: BTreeMap::new(),
        certificates_resolvers: BTreeMap::new(),
        http: HttpConfig::default(),
        admin: AdminConfig::default(),
        trusted_proxies: Vec::new(),
        observe: crate::ObserveConfig::default(),
        traffic_protection: Default::default(),
        docker_discovery: Default::default(),
        managed_routes: Default::default(),
    };
    let mut servers = Vec::new();
    let mut proxy_protocol = Vec::new();
    for node in &nodes {
        match node {
            Node::Dir { name, args } if name == "pinghub_admin" => {
                config.admin.address = one(args, "pinghub_admin")?;
            }
            Node::Dir { name, args } if name == "set_real_ip_from" => {
                config.trusted_proxies.push(one(args, "set_real_ip_from")?);
            }
            Node::Dir { name, args } if name == "pinghub_access_log" => {
                config.observe.access_log = one(args, "pinghub_access_log")? != "off";
            }
            Node::Dir { name, args } if name == "pinghub_docker_discovery" => {
                config.docker_discovery = serde_json::from_str(&one(args, "pinghub_docker_discovery")?)
                    .map_err(|_| "invalid pinghub_docker_discovery ownership data")?;
            }
            Node::Dir { name, args } if name == "pinghub_traces" => {
                config.observe.traces = one(args, "pinghub_traces")?;
            }
            Node::Dir { name, args } if name == "pinghub_proxy_protocol" => {
                if args.len() < 2 {
                    return Err("pinghub_proxy_protocol needs an entrypoint and a network".into());
                }
                proxy_protocol.push((args[0].clone(), args[1..].to_vec()));
            }
            Node::Block { name, args, body } if name == "pinghub_acme" => {
                let id = one(args, "pinghub_acme")?;
                config.certificates_resolvers.insert(id, parse_acme(body)?);
            }
            Node::Block { name, args, body } if name == "pinghub_middleware" => {
                let id = one(args, "pinghub_middleware")?;
                let (main, extra) = parse_middleware_block(&id, body)?;
                for (extra_name, middleware) in extra {
                    config.http.middlewares.insert(extra_name, middleware);
                }
                config.http.middlewares.insert(id, main);
            }
            Node::Block { name, args, body } if name == "upstream" => {
                let id = one(args, "upstream")?;
                config.http.services.insert(id, parse_service_block(body)?);
            }
            Node::Block { name, body, .. } if name == "server" => servers.push(body),
            Node::Dir { name, .. } => return Err(format!("unknown directive `{name}`")),
            Node::Block { name, .. } => return Err(format!("unknown block `{name}`")),
        }
    }
    for body in &servers {
        apply_server(&mut config, body)?;
    }
    for (name, trusted) in proxy_protocol {
        let Some(entry) = config.entry_points.get_mut(&name) else {
            return Err(format!("unknown entrypoint `{name}`"));
        };
        entry.proxy_protocol = Some(ProxyProtocol { trusted });
    }
    Ok(config)
}

fn emit_middleware(name: &str, middleware: &Middleware, out: &mut String) {
    out.push_str(&format!("pinghub_middleware {} {{\n", q(name)));
    match middleware {
        Middleware::StripPrefix { strip_prefix } => {
            for prefix in &strip_prefix.prefixes {
                out.push_str(&format!("    strip_prefix {};\n", q(prefix)));
            }
        }
        Middleware::AddPrefix { add_prefix } => out.push_str(&format!("    add_prefix {};\n", q(&add_prefix.prefix))),
        Middleware::ReplacePath { replace_path } => out.push_str(&format!("    replace_path {};\n", q(&replace_path.path))),
        Middleware::ReplacePathRegex { replace_path_regex } => out.push_str(&format!(
            "    pinghub_replace_path_regex {} {};\n",
            q(&replace_path_regex.regex),
            q(&replace_path_regex.replacement)
        )),
        Middleware::StripPrefixRegex { strip_prefix_regex } => {
            for pattern in &strip_prefix_regex.regex {
                out.push_str(&format!("    pinghub_strip_prefix_regex {};\n", q(pattern)));
            }
        }
        Middleware::RedirectScheme { redirect_scheme } => {
            out.push_str(&format!("    redirect_scheme {}{}", q(&redirect_scheme.scheme), if redirect_scheme.permanent { " permanent" } else { "" }));
            if let Some(port) = redirect_scheme.port {
                out.push_str(&format!(" port={port}"));
            }
            out.push_str(";\n");
        }
        Middleware::Headers { headers } => {
            for (key, value) in &headers.custom_request_headers {
                out.push_str(&format!("    proxy_set_header {} {};\n", q(key), q(value)));
            }
            for (key, value) in &headers.custom_response_headers {
                out.push_str(&format!("    add_header {} {};\n", q(key), q(value)));
            }
            for name in &headers.hidden_response_headers {
                out.push_str(&format!("    proxy_hide_header {};\n", q(name)));
            }
            if let Some(seconds) = headers.sts_seconds {
                out.push_str(&format!("    add_header Strict-Transport-Security {};\n", q(&format!("max-age={seconds}"))));
            }
            if headers.content_type_nosniff {
                out.push_str("    add_header X-Content-Type-Options nosniff;\n");
            }
            if headers.frame_deny {
                out.push_str("    add_header X-Frame-Options DENY;\n");
            }
            if let Some(policy) = &headers.referrer_policy {
                out.push_str(&format!("    add_header Referrer-Policy {};\n", q(policy)));
            }
            for origin in &headers.access_control_allow_origin_list {
                out.push_str(&format!("    add_header Access-Control-Allow-Origin {};\n", q(origin)));
            }
            if !headers.access_control_allow_methods.is_empty() {
                out.push_str(&format!("    add_header Access-Control-Allow-Methods {};\n", q(&headers.access_control_allow_methods.join(","))));
            }
            if !headers.access_control_allow_headers.is_empty() {
                out.push_str(&format!("    add_header Access-Control-Allow-Headers {};\n", q(&headers.access_control_allow_headers.join(","))));
            }
        }
        Middleware::Compress { .. } => out.push_str("    gzip on;\n"),
        Middleware::BasicAuth { basic_auth } => {
            for user in &basic_auth.users {
                out.push_str(&format!("    auth_basic {};\n", q(user)));
            }
        }
        Middleware::IpAllowList { ip_allow_list } => {
            for range in &ip_allow_list.source_range {
                out.push_str(&format!("    allow {};\n", q(range)));
            }
        }
        Middleware::IpDenyList { ip_deny_list } => {
            for range in &ip_deny_list.source_range {
                out.push_str(&format!("    deny {};\n", q(range)));
            }
        }
        Middleware::RateLimit { rate_limit } => {
            out.push_str(&format!("    limit_req {} burst={}", rate_limit.average, rate_limit.burst));
            if rate_limit.status != 429 {
                out.push_str(&format!(" status={}", rate_limit.status));
            }
            out.push_str(";\n");
        }
        Middleware::InFlightReq { in_flight_req } => out.push_str(&format!("    limit_conn {};\n", in_flight_req.amount)),
        Middleware::MaxBody { max_body } => out.push_str(&format!("    client_max_body_size {};\n", body_size(max_body.bytes))),
        Middleware::Retry { retry } => {
            out.push_str(&format!("    proxy_next_upstream {}", retry.attempts));
            for status in &retry.statuses {
                out.push(' ');
                out.push_str(status);
            }
            out.push_str(";\n");
        }
        Middleware::ForwardAuth { forward_auth } => out.push_str(&format!("    auth_request {};\n", q(&forward_auth.address))),
        Middleware::ResponseCache { response_cache } => out.push_str(&format!(
            "    proxy_cache {} max={} entries={};\n",
            response_cache.ttl_seconds, response_cache.max_object_bytes, response_cache.max_entries
        )),
        Middleware::Errors { errors } => {
            out.push_str(&format!("    error_page {};\n", errors.status.iter().map(|item| q(item)).collect::<Vec<_>>().join(" ")));
            if !errors.body.is_empty() {
                out.push_str(&format!("    pinghub_error_body {};\n", q(&errors.body)));
            }
        }
        Middleware::Mirror { mirror } => out.push_str(&format!(
            "    mirror {} percent={}{};\n",
            q(&mirror.address),
            mirror.percent,
            if mirror.include_body { " body" } else { "" }
        )),
        Middleware::ApiKey { api_key } => {
            out.push_str(&format!("    pinghub_api_header {};\n", q(&api_key.header)));
            out.push_str(&format!("    api_key {};\n", api_key.keys.iter().map(|item| q(item)).collect::<Vec<_>>().join(" ")));
        }
        Middleware::RedirectRegex { redirect_regex } => out.push_str(&format!(
            "    rewrite {} {}{};\n",
            q(&redirect_regex.pattern),
            q(&redirect_regex.replacement),
            if redirect_regex.permanent { " permanent" } else { "" }
        )),
        Middleware::Maintenance { maintenance } => {
            out.push_str(&format!("    pinghub_maintenance {};\n", maintenance.retry_after));
            if !maintenance.body.is_empty() {
                out.push_str(&format!("    pinghub_maintenance_body {};\n", q(&maintenance.body)));
            }
        }
        Middleware::Chain { chain } => out.push_str(&format!("    pinghub_chain {};\n", chain.middlewares.iter().map(|item| q(item)).collect::<Vec<_>>().join(" "))),
    }
    out.push_str("}\n\n");
}

fn emit_upstream(name: &str, balancer: &LoadBalancer, out: &mut String) {
    out.push_str(&format!("upstream {} {{\n    pinghub_strategy {};\n", q(name), strategy_name(balancer.strategy)));
    if !balancer.pass_host_header {
        out.push_str("    pinghub_pass_host off;\n");
    }
    out.push_str(&format!("    pinghub_retries {};\n    pinghub_response_timeout {};\n    pinghub_stream_timeout {};\n    pinghub_dial_timeout {};\n", balancer.retries, q(&balancer.response_timeout), q(&balancer.stream_timeout), q(&balancer.dial_timeout)));
    if balancer.max_response_bytes > 0 {
        out.push_str(&format!("    pinghub_max_response {};\n", balancer.max_response_bytes));
    }
    if balancer.proxy_protocol {
        out.push_str("    pinghub_proxy_protocol on;\n");
    }
    if let Some(health) = &balancer.health_check {
        out.push_str(&format!("    pinghub_health path={} interval={} timeout={} fails={}", q(&health.path), q(&health.interval), q(&health.timeout), health.fails));
        if !health.statuses.is_empty() {
            out.push_str(" statuses=");
            out.push_str(&q(&health.statuses.join(",")));
        }
        out.push_str(";\n");
    }
    if let Some(sticky) = &balancer.sticky {
        out.push_str(&format!("    sticky cookie {};\n", q(&sticky.cookie.name)));
    }
    for server in &balancer.servers {
        out.push_str(&format!("    server {} weight={};\n", q(&server.url), server.weight));
    }
    out.push_str("}\n\n");
}

fn emit_redirect_server(name: &str, entry: &EntryPoint, out: &mut String) {
    let target = entry.http.redirections.as_ref().and_then(|item| item.entry_point.as_ref());
    let Some(target) = target else { return };
    let permanent = target.permanent;
    out.push_str("server {\n");
    out.push_str(&format!("    listen {};\n    pinghub_entrypoint {};\n", q(&entry.address), q(name)));
    out.push_str(&format!("    client_max_body_size {};\n", body_size(entry.http.max_body_bytes)));
    out.push_str(&format!("    return {} {}://$host$request_uri;\n", if permanent { "301" } else { "302" }, target.scheme));
    out.push_str(&format!("    pinghub_redirect {};\n}}\n\n", q(&target.to)));
}

fn emit_bare_server(name: &str, entry: &EntryPoint, out: &mut String) {
    out.push_str("server {\n");
    out.push_str(&format!("    listen {}{};\n    pinghub_entrypoint {};\n", q(&entry.address), if entry.http.tls.is_some() { " ssl" } else { "" }, q(name)));
    out.push_str(&format!("    client_max_body_size {};\n}}\n\n", body_size(entry.http.max_body_bytes)));
}

fn emit_server(entries: &BTreeMap<String, EntryPoint>, routers: &[(String, Router)], out: &mut String) {
    let Some((_, first)) = routers.first() else { return };
    out.push_str("server {\n");
    for entry_name in &first.entry_points {
        if let Some(entry) = entries.get(entry_name) {
            out.push_str(&format!("    listen {}{};\n    pinghub_entrypoint {};\n", q(&entry.address), if entry.http.tls.is_some() { " ssl" } else { "" }, q(entry_name)));
            out.push_str(&format!("    client_max_body_size {};\n", body_size(entry.http.max_body_bytes)));
        }
    }
    if let Some(shape) = simple_shape(&first.rule) {
        if shape.hosts.is_empty() {
            out.push_str("    server_name _;\n");
        } else {
            out.push_str(&format!("    server_name {};\n", shape.hosts.iter().map(|host| q(host)).collect::<Vec<_>>().join(" ")));
        }
    } else {
        out.push_str("    server_name _;\n");
    }
    if let Some(tls) = &first.tls {
        if let Some(resolver) = &tls.cert_resolver {
            out.push_str(&format!("    ssl_certificate_resolver {};\n", q(resolver)));
        }
    }
    for (name, router) in routers {
        let shape = simple_shape(&router.rule);
        let (modifier, path) = match &shape {
            Some(shape) => (if shape.exact { "= ".to_string() } else { String::new() }, shape.path.clone()),
            None => (String::new(), "/".into()),
        };
        out.push_str(&format!("\n    location {modifier}{} {{\n        pinghub_router {};\n", q(&path), q(name)));
        if let Some(policy) = &router.access_policy {
            let encoded = serde_json::to_string(policy).expect("serializable access policy");
            out.push_str(&format!("        pinghub_access_policy {};\n", q(&encoded)));
        }
        if let Some(priority) = router.priority {
            out.push_str(&format!("        pinghub_priority {priority};\n"));
        }
        if shape.is_none() {
            out.push_str(&format!("        pinghub_rule {};\n", q(&router.rule)));
        }
        if !router.middlewares.is_empty() {
            out.push_str(&format!("        pinghub_middleware {};\n", router.middlewares.iter().map(|item| q(item)).collect::<Vec<_>>().join(" ")));
        }
        out.push_str(&format!("        proxy_pass {};\n    }}\n", q(&format!("http://{}", router.service))));
    }
    out.push_str("}\n\n");
}

fn group_key(router: &Router) -> String {
    let hosts = simple_shape(&router.rule).map(|shape| shape.hosts.join(",")).unwrap_or_else(|| format!("rule:{}", router.rule));
    let tls = router.tls.as_ref().and_then(|item| item.cert_resolver.clone()).unwrap_or_default();
    format!("{}|{}|{tls}", router.entry_points.join(","), hosts)
}

struct Shape {
    hosts: Vec<String>,
    path: String,
    exact: bool,
}

fn simple_shape(rule: &str) -> Option<Shape> {
    let parts: Vec<&str> = rule.split("&&").map(str::trim).filter(|part| !part.is_empty()).collect();
    let mut hosts = Vec::new();
    let mut path = None;
    let mut exact = false;
    for part in parts {
        if let Some(list) = host_list(part) {
            hosts.extend(list);
        } else if let Some(value) = arg_call(part, "PathPrefix") {
            if path.is_some() { return None; }
            path = Some(value);
        } else if let Some(value) = arg_call(part, "Path") {
            if path.is_some() { return None; }
            path = Some(value);
            exact = true;
        } else {
            return None;
        }
    }
    Some(Shape { hosts, path: path.unwrap_or_else(|| "/".into()), exact })
}

fn host_list(part: &str) -> Option<Vec<String>> {
    let mut hosts = Vec::new();
    for item in part.split("||") {
        hosts.push(arg_call(item.trim(), "Host")?);
    }
    Some(hosts)
}

fn arg_call(part: &str, name: &str) -> Option<String> {
    let rest = part.trim().strip_prefix(name)?.trim().strip_prefix('(')?.trim().strip_suffix(')')?.trim();
    let rest = rest.strip_prefix('`')?.strip_suffix('`')?;
    Some(rest.to_string())
}

#[derive(Clone)]
enum Node {
    Dir { name: String, args: Vec<String> },
    Block { name: String, args: Vec<String>, body: Vec<Node> },
}

fn tokenize(text: &str) -> Result<Vec<Node>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut index = 0;
    fn skip(chars: &[char], index: &mut usize) {
        loop {
            while *index < chars.len() && chars[*index].is_whitespace() { *index += 1; }
            if *index < chars.len() && chars[*index] == '#' {
                while *index < chars.len() && chars[*index] != '\n' { *index += 1; }
                continue;
            }
            break;
        }
    }
    fn word(chars: &[char], index: &mut usize) -> Result<String, String> {
        skip(chars, index);
        if *index >= chars.len() { return Err("unexpected end of nginx config".into()); }
        let start = chars[*index];
        if start == '"' || start == '\'' {
            let quote = start;
            *index += 1;
            let mut out = String::new();
            while *index < chars.len() {
                let ch = chars[*index];
                *index += 1;
                if ch == '\\' && quote == '"' && *index < chars.len() {
                    out.push(chars[*index]);
                    *index += 1;
                    continue;
                }
                if ch == quote { return Ok(out); }
                out.push(ch);
            }
            return Err("unterminated string".into());
        }
        let mut out = String::new();
        while *index < chars.len() {
            let ch = chars[*index];
            if ch.is_whitespace() || ch == ';' || ch == '{' || ch == '}' || ch == '#' { break; }
            out.push(ch);
            *index += 1;
        }
        if out.is_empty() { return Err("expected a word".into()); }
        Ok(out)
    }
    fn parse_list(chars: &[char], index: &mut usize) -> Result<Vec<Node>, String> {
        let mut nodes = Vec::new();
        loop {
            skip(chars, index);
            if *index >= chars.len() || chars[*index] == '}' { break; }
            let name = word(chars, index)?;
            let mut args = Vec::new();
            loop {
                skip(chars, index);
                if *index >= chars.len() { return Err(format!("`{name}` is not finished")); }
                if chars[*index] == ';' { *index += 1; nodes.push(Node::Dir { name, args }); break; }
                if chars[*index] == '{' {
                    *index += 1;
                    let body = parse_list(chars, index)?;
                    skip(chars, index);
                    if *index >= chars.len() || chars[*index] != '}' { return Err(format!("`{name}` is missing `}}`")); }
                    *index += 1;
                    nodes.push(Node::Block { name, args, body });
                    break;
                }
                args.push(word(chars, index)?);
            }
        }
        Ok(nodes)
    }
    let nodes = parse_list(&chars, &mut index)?;
    skip(&chars, &mut index);
    if index != chars.len() { return Err("unexpected text after the nginx config".into()); }
    Ok(nodes)
}

struct Listen {
    address: String,
    ssl: bool,
    name: Option<String>,
}

fn parse_listen(args: &[String]) -> Result<Listen, String> {
    let address = args.first().cloned().ok_or("listen needs an address")?;
    let mut ssl = false;
    let mut name = None;
    for arg in args.iter().skip(1) {
        if arg == "ssl" { ssl = true; }
        else if let Some(value) = arg.strip_prefix("entrypoint=") { name = Some(value.to_string()); }
        else { return Err(format!("unknown listen flag `{arg}`")); }
    }
    Ok(Listen { address, ssl, name })
}

fn ensure_entry(config: &mut Config, listen: &Listen) -> Result<String, String> {
    if let Some((name, _)) = config.entry_points.iter().find(|(_, entry)| entry.address == listen.address) {
        if let Some(explicit) = &listen.name {
            if explicit != name { return Err(format!("listen {} is already entrypoint `{name}`", listen.address)); }
        }
        return Ok(name.clone());
    }
    let name = listen.name.clone().unwrap_or_else(|| auto_entry_name(&listen.address, listen.ssl, &config.entry_points));
    config.entry_points.insert(name.clone(), EntryPoint {
        connection_limits: Default::default(),
        address: listen.address.clone(),
        tcp: None,
        proxy_protocol: None,
        http: EntryPointHttp { redirections: None, tls: if listen.ssl { Some(EntrypointTls::default()) } else { None }, max_body_bytes: 32 * 1024 * 1024, disable_body_limit: false, concurrency_overrides: Default::default() },
    });
    Ok(name)
}

fn auto_entry_name(address: &str, ssl: bool, existing: &BTreeMap<String, EntryPoint>) -> String {
    let port = address.rsplit(':').next().unwrap_or("0");
    let base = if ssl { "websecure" } else if port == "80" || port == "8080" { "web" } else { "ep" };
    let mut name = if base == "ep" { format!("ep_{port}") } else { base.to_string() };
    let mut n = 2;
    while existing.contains_key(&name) {
        name = format!("{base}_{n}");
        n += 1;
    }
    name
}

fn apply_server(config: &mut Config, body: &Vec<Node>) -> Result<(), String> {
    let mut listens = Vec::new();
    let mut pending_name = None;
    let mut names = Vec::new();
    let mut body_limit = None;
    let mut redirect: Option<(bool, String, String)> = None;
    let mut resolver = None;
    let mut locations = Vec::new();
    for node in body {
        match node {
            Node::Dir { name, args } if name == "listen" => {
                let mut listen = parse_listen(args)?;
                if listen.name.is_none() { listen.name = pending_name.take(); }
                listens.push(listen);
            }
            Node::Dir { name, args } if name == "pinghub_entrypoint" => {
                let explicit = one(args, "pinghub_entrypoint")?;
                if let Some(listen) = listens.last_mut() { listen.name = Some(explicit); }
                else { pending_name = Some(explicit); }
            }
            Node::Dir { name, args } if name == "server_name" => names = args.clone(),
            Node::Dir { name, args } if name == "client_max_body_size" => body_limit = Some(parse_size(&one(args, "client_max_body_size")?)?),
            Node::Dir { name, args } if name == "return" => {
                let code = args.first().ok_or("return needs a status")?;
                let target = args.get(1).cloned().unwrap_or_default();
                let scheme = if target.starts_with("http://") { "http" } else { "https" };
                redirect = Some((code == "301" || code == "308", scheme.into(), String::new()));
            }
            Node::Dir { name, args } if name == "pinghub_redirect" => {
                if let Some(item) = redirect.as_mut() { item.2 = one(args, "pinghub_redirect")?; }
            }
            Node::Dir { name, args } if name == "ssl_certificate_resolver" => resolver = Some(one(args, "ssl_certificate_resolver")?),
            Node::Block { name, args, body } if name == "location" => locations.push((args.clone(), body)),
            Node::Dir { name, .. } => return Err(format!("unknown server directive `{name}`")),
            Node::Block { name, .. } => return Err(format!("unknown server block `{name}`")),
        }
    }
    if listens.is_empty() { return Err("server needs a listen".into()); }
    let mut entry_names = Vec::new();
    for listen in &listens {
        let name = ensure_entry(config, listen)?;
        if let Some(limit) = body_limit {
            if let Some(entry) = config.entry_points.get_mut(&name) { entry.http.max_body_bytes = limit; }
        }
        if listen.ssl {
            if let Some(entry) = config.entry_points.get_mut(&name) { entry.http.tls = Some(EntrypointTls::default()); }
        }
        entry_names.push(name);
    }
    if let Some((permanent, scheme, mut to)) = redirect {
        if to.is_empty() { to = "websecure".into(); }
        let first = entry_names[0].clone();
        if let Some(entry) = config.entry_points.get_mut(&first) {
            entry.http.redirections = Some(Redirections { entry_point: Some(EntryRedirect { to, scheme, permanent }) });
        }
    }
    for (args, body) in locations {
        apply_location(config, &entry_names, &names, resolver.clone(), args, body)?;
    }
    Ok(())
}

fn apply_location(config: &mut Config, entries: &[String], names: &[String], resolver: Option<String>, args: Vec<String>, body: &Vec<Node>) -> Result<(), String> {
    let (exact, path) = match args.as_slice() {
        [flag, path] if flag == "=" => (true, path.clone()),
        [path] => (false, path.clone()),
        _ => return Err("location needs a path".into()),
    };
    let mut router_name = None;
    let mut access_policy = None;
    let mut rule = None;
    let mut priority = None;
    let mut middlewares = Vec::new();
    let mut proxy = None;
    let mut inline = Vec::new();
    for node in body {
        match node {
            Node::Dir { name, args } if name == "pinghub_router" => router_name = Some(one(args, "pinghub_router")?),
            Node::Dir { name, args } if name == "pinghub_access_policy" => {
                access_policy = Some(serde_json::from_str(&one(args, "pinghub_access_policy")?)
                    .map_err(|_| "invalid pinghub_access_policy")?);
            }
            Node::Dir { name, args } if name == "pinghub_rule" => rule = Some(one(args, "pinghub_rule")?),
            Node::Dir { name, args } if name == "pinghub_priority" => priority = Some(one(args, "pinghub_priority")?.parse().map_err(|_| "priority must be a number".to_string())?),
            Node::Dir { name, args } if name == "pinghub_middleware" => middlewares.extend(args.clone()),
            Node::Dir { name, args } if name == "proxy_pass" => proxy = Some(one(args, "proxy_pass")?),
            Node::Dir { name, args } => inline.push(Node::Dir { name: name.clone(), args: args.clone() }),
            Node::Block { name, .. } => return Err(format!("unknown location block `{name}`")),
        }
    }
    let proxy = proxy.ok_or("location needs proxy_pass")?;
    let service = if let Some(name) = proxy.strip_prefix("http://").filter(|name| !name.contains('/') && !name.contains(':')) {
        name.to_string()
    } else if config.http.services.contains_key(&proxy) {
        proxy
    } else {
        let base = router_name.clone().unwrap_or_else(|| sanitize(&format!("svc_{path}")));
        let mut service_name = base.clone();
        let mut suffix = 2;
        while config.http.services.contains_key(&service_name) {
            service_name = format!("{base}_{suffix}");
            suffix += 1;
        }
        let url = if proxy.contains("://") { proxy } else { format!("http://{proxy}") };
        config.http.services.entry(service_name.clone()).or_insert_with(|| Service {
            load_balancer: LoadBalancer { servers: vec![UpstreamServer { url, weight: 1 }], ..LoadBalancer::default() },
            weighted: None,
        });
        service_name
    };
    if !inline.is_empty() {
        let base = format!("{}_inline", router_name.clone().unwrap_or_else(|| sanitize(&path)));
        let mut id = base.clone();
        let mut suffix = 2;
        while config.http.middlewares.contains_key(&id) {
            id = format!("{base}_{suffix}");
            suffix += 1;
        }
        let (main, extra) = parse_middleware_block(&id, &inline)?;
        for (name, middleware) in extra { config.http.middlewares.insert(name, middleware); }
        config.http.middlewares.insert(id.clone(), main);
        middlewares.push(id);
    }
    let rule = rule.unwrap_or_else(|| {
        let hosts: Vec<_> = names.iter().filter(|name| name.as_str() != "_").map(|name| format!("Host(`{name}`)")).collect();
        let path_rule = if exact { format!("Path(`{path}`)") } else { format!("PathPrefix(`{path}`)") };
        match hosts.as_slice() {
            [] => path_rule,
            [one] => format!("{one} && {path_rule}"),
            _ => format!("({}) && {path_rule}", hosts.join(" || ")),
        }
    });
    let name = router_name.unwrap_or_else(|| unique_router(&config.http.routers, &sanitize(&format!("{}_{}", entries.first().map(String::as_str).unwrap_or("r"), path))));
    let tls = if entries.iter().any(|name| config.entry_points.get(name).is_some_and(|entry| entry.http.tls.is_some())) || resolver.is_some() {
        Some(RouterTls { cert_resolver: resolver })
    } else { None };
    config.http.routers.insert(name, Router { rule, entry_points: entries.to_vec(), middlewares, service, access_policy, priority, tls });
    Ok(())
}

fn emit_weighted(name: &str, weighted: &crate::WeightedSet, out: &mut String) {
    let members = weighted.services.iter().map(|member| format!("{}={}", q(&member.name), member.weight)).collect::<Vec<_>>().join(" ");
    out.push_str(&format!("upstream {} {{\n    pinghub_weighted {members};\n", q(name)));
    if let Some(pin) = &weighted.pin {
        out.push_str(&format!("    pinghub_pin {} {} {};\n", q(&pin.header), q(&pin.value), q(&pin.service)));
    }
    out.push_str("}\n\n");
}

fn parse_service_block(body: &[Node]) -> Result<Service, String> {
    let mut members = Vec::new();
    let mut pin = None;
    let mut saw_weighted = false;
    for node in body {
        let Node::Dir { name, args } = node else { return Err("upstream only contains directives".into()); };
        match name.as_str() {
            "pinghub_weighted" => {
                saw_weighted = true;
                for arg in args {
                    let (member, weight) = arg.split_once('=').ok_or_else(|| format!("pinghub_weighted entry `{arg}` must look like name=weight"))?;
                    let weight = weight.parse().map_err(|_| "weight must be a number".to_string())?;
                    members.push(crate::WeightedMember { name: member.to_string(), weight });
                }
            }
            "pinghub_pin" => {
                if args.len() < 3 {
                    return Err("pinghub_pin needs a header, a value, and a service".into());
                }
                pin = Some(crate::ServicePin { header: args[0].clone(), value: args[1].clone(), service: args[2].clone() });
            }
            _ => {}
        }
    }
    if saw_weighted {
        if members.is_empty() {
            return Err("pinghub_weighted needs at least one service".into());
        }
        return Ok(Service { load_balancer: LoadBalancer::default(), weighted: Some(crate::WeightedSet { services: members, pin }) });
    }
    Ok(Service { load_balancer: parse_upstream(body)?, weighted: None })
}

fn parse_upstream(body: &[Node]) -> Result<LoadBalancer, String> {
    let mut balancer = LoadBalancer::default();
    for node in body {
        let Node::Dir { name, args } = node else { return Err("upstream only contains directives".into()); };
        match name.as_str() {
            "server" => {
                let url_raw = args.first().cloned().ok_or("server needs an address")?;
                let url = if url_raw.contains("://") { url_raw } else { format!("http://{url_raw}") };
                let mut weight = 1;
                for arg in args.iter().skip(1) {
                    if let Some(value) = arg.strip_prefix("weight=") { weight = value.parse().map_err(|_| "weight must be a number".to_string())?; }
                    else { return Err(format!("unknown server argument `{arg}`")); }
                }
                balancer.servers.push(UpstreamServer { url, weight });
            }
            "pinghub_strategy" => balancer.strategy = parse_strategy(&one(args, "pinghub_strategy")?),
            "least_conn" => balancer.strategy = Strategy::LeastConnections,
            "ip_hash" => balancer.strategy = Strategy::IpHash,
            "random" => balancer.strategy = Strategy::Random,
            "pinghub_pass_host" => balancer.pass_host_header = one(args, "pinghub_pass_host")? != "off",
            "pinghub_retries" => balancer.retries = one(args, "pinghub_retries")?.parse().map_err(|_| "retries must be a number".to_string())?,
            "pinghub_response_timeout" => balancer.response_timeout = one(args, "pinghub_response_timeout")?,
            "pinghub_stream_timeout" => balancer.stream_timeout = one(args, "pinghub_stream_timeout")?,
            "pinghub_dial_timeout" => balancer.dial_timeout = one(args, "pinghub_dial_timeout")?,
            "pinghub_max_response" => balancer.max_response_bytes = one(args, "pinghub_max_response")?.parse().map_err(|_| "max response must be a number".to_string())?,
            "pinghub_proxy_protocol" => balancer.proxy_protocol = one(args, "pinghub_proxy_protocol")? != "off",
            "pinghub_health" => balancer.health_check = Some(parse_health(args)?),
            "pinghub_weighted" | "pinghub_pin" => {}
            "sticky" => {
                let mut args = args.clone();
                if args.first().is_some_and(|item| item == "cookie") { args.remove(0); }
                balancer.sticky = Some(Sticky { cookie: StickyCookie { name: one(&args, "sticky")? } });
            }
            other => return Err(format!("unknown upstream directive `{other}`")),
        }
    }
    if balancer.servers.is_empty() { return Err("upstream needs a server".into()); }
    Ok(balancer)
}

fn parse_health(args: &[String]) -> Result<HealthCheck, String> {
    let mut health = HealthCheck { path: "/".into(), interval: "10s".into(), timeout: "2s".into(), fails: 2, statuses: Vec::new() };
    for arg in args {
        if let Some(value) = arg.strip_prefix("path=") { health.path = value.to_string(); }
        else if let Some(value) = arg.strip_prefix("interval=") { health.interval = value.to_string(); }
        else if let Some(value) = arg.strip_prefix("timeout=") { health.timeout = value.to_string(); }
        else if let Some(value) = arg.strip_prefix("fails=") { health.fails = value.parse().map_err(|_| "fails must be a number".to_string())?; }
        else if let Some(value) = arg.strip_prefix("statuses=") {
            health.statuses = value.split(',').map(|item| item.trim().to_string()).filter(|item| !item.is_empty()).collect();
        }
        else { return Err(format!("unknown health argument `{arg}`")); }
    }
    Ok(health)
}

fn parse_acme(body: &[Node]) -> Result<CertResolver, String> {
    let mut email = String::new();
    let mut ca = String::new();
    let mut storage = "./data/certs".into();
    let mut challenge = None;
    let mut dns_challenge = None;
    for node in body {
        let Node::Dir { name, args } = node else { return Err("pinghub_acme only contains directives".into()); };
        match name.as_str() {
            "email" => email = one(args, "email")?,
            "ca" => ca = one(args, "ca")?,
            "storage" => storage = one(args, "storage")?,
            "http_challenge" => challenge = Some(HttpChallenge { entry_point: one(args, "http_challenge")? }),
            "dns_challenge_hook_env" => dns_challenge = Some(DnsChallenge { hook_env: one(args, "dns_challenge_hook_env")? }),
            other => return Err(format!("unknown acme directive `{other}`")),
        }
    }
    if ca.is_empty() { return Err("pinghub_acme needs ca".into()); }
    Ok(CertResolver { acme: AcmeConfig { email, ca, storage, http_challenge: challenge, dns_challenge } })
}

fn parse_middleware_block(name: &str, body: &[Node]) -> Result<(Middleware, Vec<(String, Middleware)>), String> {
    let mut pieces: Vec<Middleware> = Vec::new();
    let mut headers = HeadersMw::default();
    let mut header_used = false;
    let mut users = Vec::new();
    let mut allows = Vec::new();
    let mut denies = Vec::new();
    let mut prefixes = Vec::new();
    let mut strip_regex = Vec::new();
    for node in body {
        let Node::Dir { name: directive, args } = node else { return Err("middleware blocks only contain directives".into()); };
        match directive.as_str() {
            "auth_basic" => users.push(one(args, "auth_basic")?),
            "allow" => allows.push(one(args, "allow")?),
            "deny" => denies.push(one(args, "deny")?),
            "gzip" => pieces.push(Middleware::Compress { compress: CompressMw {} }),
            "strip_prefix" => prefixes.push(one(args, "strip_prefix")?),
            "add_prefix" => pieces.push(Middleware::AddPrefix { add_prefix: AddPrefix { prefix: one(args, "add_prefix")? } }),
            "replace_path" => pieces.push(Middleware::ReplacePath { replace_path: ReplacePath { path: one(args, "replace_path")? } }),
            "pinghub_replace_path_regex" => {
                let regex = args.first().cloned().ok_or("pinghub_replace_path_regex needs a pattern")?;
                let replacement = args.get(1).cloned().ok_or("pinghub_replace_path_regex needs a replacement")?;
                pieces.push(Middleware::ReplacePathRegex { replace_path_regex: ReplacePathRegex { regex, replacement } });
            }
            "pinghub_strip_prefix_regex" => strip_regex.push(one(args, "pinghub_strip_prefix_regex")?),
            "redirect_scheme" => {
                let scheme = args.first().cloned().ok_or("redirect_scheme needs a scheme")?;
                let permanent = args.iter().any(|arg| arg == "permanent");
                let port = args.iter().find_map(|arg| arg.strip_prefix("port=")).map(|value| value.parse().map_err(|_| "port must be a number".to_string())).transpose()?;
                pieces.push(Middleware::RedirectScheme { redirect_scheme: crate::RedirectScheme { scheme, permanent, port } });
            }
            "limit_req" => {
                let average = args.first().ok_or("limit_req needs a rate")?.parse().map_err(|_| "limit_req rate must be a number".to_string())?;
                let burst = args.iter().find_map(|arg| arg.strip_prefix("burst=")).map(|value| value.parse().map_err(|_| "burst must be a number".to_string())).transpose()?.unwrap_or(0);
                let status = args.iter().find_map(|arg| arg.strip_prefix("status=")).map(|value| value.parse().map_err(|_| "status must be a number".to_string())).transpose()?.unwrap_or(429);
                pieces.push(Middleware::RateLimit { rate_limit: RateLimit { average, burst, status, source_overrides: Default::default() } });
            }
            "limit_conn" => pieces.push(Middleware::InFlightReq { in_flight_req: InFlightReq { amount: one(args, "limit_conn")?.parse().map_err(|_| "limit_conn must be a number".to_string())? } }),
            "client_max_body_size" => pieces.push(Middleware::MaxBody { max_body: MaxBody { bytes: parse_size(&one(args, "client_max_body_size")?)? } }),
            "proxy_next_upstream" => {
                let attempts = args.first().ok_or("proxy_next_upstream needs an attempt count")?.parse().map_err(|_| "attempts must be a number".to_string())?;
                let statuses = args.iter().skip(1).cloned().collect();
                pieces.push(Middleware::Retry { retry: RetryMw { attempts, statuses } });
            }
            "auth_request" => pieces.push(Middleware::ForwardAuth { forward_auth: crate::ForwardAuth { address: one(args, "auth_request")?, auth_response_headers: Vec::new() } }),
            "proxy_cache" => {
                let ttl = args.first().ok_or("proxy_cache needs a ttl")?.parse().map_err(|_| "proxy_cache ttl must be a number".to_string())?;
                let max_object_bytes = named_u64(args, "max")?.unwrap_or(256 * 1024);
                let max_entries = named_u64(args, "entries")?.unwrap_or(128) as u32;
                pieces.push(Middleware::ResponseCache { response_cache: ResponseCache { ttl_seconds: ttl, max_object_bytes, max_entries } });
            }
            "error_page" => pieces.push(Middleware::Errors { errors: ErrorsMw { status: args.clone(), body: String::new() } }),
            "pinghub_error_body" => {
                let body = one(args, "pinghub_error_body")?;
                let Some(Middleware::Errors { errors }) = pieces.iter_mut().rev().find(|item| matches!(item, Middleware::Errors { .. })) else {
                    return Err("pinghub_error_body needs a preceding error_page".into());
                };
                errors.body = body;
            }
            "mirror" => {
                let address = args.first().cloned().ok_or("mirror needs an address")?;
                let percent = named_u64(args, "percent")?.unwrap_or(100) as u8;
                let include_body = args.iter().any(|arg| arg == "body");
                pieces.push(Middleware::Mirror { mirror: MirrorMw { address, percent, include_body } });
            }
            "pinghub_api_header" => {
                let header = one(args, "pinghub_api_header")?;
                if let Some(Middleware::ApiKey { api_key }) = pieces.iter_mut().rev().find(|item| matches!(item, Middleware::ApiKey { .. })) {
                    api_key.header = header;
                } else {
                    pieces.push(Middleware::ApiKey { api_key: ApiKeyMw { header, keys: Vec::new() } });
                }
            }
            "api_key" => {
                if let Some(Middleware::ApiKey { api_key }) = pieces.iter_mut().rev().find(|item| matches!(item, Middleware::ApiKey { .. })) {
                    api_key.keys = args.clone();
                } else {
                    pieces.push(Middleware::ApiKey { api_key: ApiKeyMw { header: "x-api-key".into(), keys: args.clone() } });
                }
            }
            "rewrite" => {
                let pattern = args.first().cloned().ok_or("rewrite needs a pattern")?;
                let replacement = args.get(1).cloned().ok_or("rewrite needs a replacement")?;
                let permanent = args.iter().any(|arg| arg == "permanent");
                pieces.push(Middleware::RedirectRegex { redirect_regex: crate::RedirectRegex { pattern, replacement, permanent } });
            }
            "pinghub_maintenance" => pieces.push(Middleware::Maintenance { maintenance: crate::MaintenanceMw { retry_after: one(args, "pinghub_maintenance")?.parse().map_err(|_| "retry seconds must be a number".to_string())?, body: String::new() } }),
            "pinghub_maintenance_body" => {
                let body = one(args, "pinghub_maintenance_body")?;
                let Some(Middleware::Maintenance { maintenance }) = pieces.iter_mut().rev().find(|item| matches!(item, Middleware::Maintenance { .. })) else {
                    return Err("pinghub_maintenance_body needs a preceding pinghub_maintenance".into());
                };
                maintenance.body = body;
            }
            "pinghub_chain" => pieces.push(Middleware::Chain { chain: Chain { middlewares: args.clone() } }),
            "proxy_set_header" => {
                header_used = true;
                headers.custom_request_headers.insert(args.first().cloned().ok_or("proxy_set_header needs a name")?, args.get(1).cloned().unwrap_or_default());
            }
            "proxy_hide_header" => {
                header_used = true;
                headers.hidden_response_headers.push(one(args, "proxy_hide_header")?);
            }
            "add_header" => {
                header_used = true;
                let key = args.first().cloned().ok_or("add_header needs a name")?;
                let value = args.get(1).cloned().unwrap_or_default();
                match key.as_str() {
                    "Strict-Transport-Security" => headers.sts_seconds = value.strip_prefix("max-age=").and_then(|item| item.parse().ok()),
                    "X-Content-Type-Options" => headers.content_type_nosniff = true,
                    "X-Frame-Options" => headers.frame_deny = true,
                    "Referrer-Policy" => headers.referrer_policy = Some(value),
                    "Access-Control-Allow-Origin" => headers.access_control_allow_origin_list.push(value),
                    "Access-Control-Allow-Methods" => headers.access_control_allow_methods = value.split(',').map(|item| item.trim().to_string()).filter(|item| !item.is_empty()).collect(),
                    "Access-Control-Allow-Headers" => headers.access_control_allow_headers = value.split(',').map(|item| item.trim().to_string()).filter(|item| !item.is_empty()).collect(),
                    _ => { headers.custom_response_headers.insert(key, value); }
                }
            }
            other => return Err(format!("unknown middleware directive `{other}`")),
        }
    }
    if !users.is_empty() { pieces.push(Middleware::BasicAuth { basic_auth: BasicAuth { users } }); }
    if !allows.is_empty() { pieces.push(Middleware::IpAllowList { ip_allow_list: IpAllowList::new(allows) }); }
    if !denies.is_empty() {
        let ranges = denies.into_iter().flat_map(|item| if item == "all" { vec!["0.0.0.0/0".into(), "::/0".into()] } else { vec![item] }).collect();
        pieces.push(Middleware::IpDenyList { ip_deny_list: IpDenyList::new(ranges) });
    }
    if !prefixes.is_empty() { pieces.push(Middleware::StripPrefix { strip_prefix: StripPrefix { prefixes } }); }
    if !strip_regex.is_empty() { pieces.push(Middleware::StripPrefixRegex { strip_prefix_regex: StripPrefixRegex { regex: strip_regex } }); }
    if header_used { pieces.push(Middleware::Headers { headers }); }
    if pieces.is_empty() { return Err(format!("middleware `{name}` is empty")); }
    if pieces.len() == 1 { return Ok((pieces.remove(0), Vec::new())); }
    let mut extra = Vec::new();
    let mut chain = Vec::new();
    for (index, middleware) in pieces.into_iter().enumerate() {
        let part = format!("{name}_{}", index + 1);
        chain.push(part.clone());
        extra.push((part, middleware));
    }
    Ok((Middleware::Chain { chain: Chain { middlewares: chain } }, extra))
}

fn parse_strategy(name: &str) -> Strategy {
    match name {
        "least_conn" | "leastConnections" => Strategy::LeastConnections,
        "weighted" => Strategy::Weighted,
        "cookie" => Strategy::Cookie,
        "random" => Strategy::Random,
        "ip_hash" | "ipHash" => Strategy::IpHash,
        "first" => Strategy::First,
        _ => Strategy::RoundRobin,
    }
}

fn strategy_name(strategy: Strategy) -> &'static str {
    match strategy {
        Strategy::RoundRobin => "round_robin",
        Strategy::LeastConnections => "least_conn",
        Strategy::Weighted => "weighted",
        Strategy::Cookie => "cookie",
        Strategy::Random => "random",
        Strategy::IpHash => "ip_hash",
        Strategy::First => "first",
    }
}

fn parse_size(raw: &str) -> Result<u64, String> {
    let raw = raw.trim().to_ascii_lowercase();
    let (number, mul) = if let Some(number) = raw.strip_suffix('k') { (number, 1024) }
        else if let Some(number) = raw.strip_suffix('m') { (number, 1024 * 1024) }
        else if let Some(number) = raw.strip_suffix('g') { (number, 1024 * 1024 * 1024) }
        else { (raw.as_str(), 1) };
    let value: u64 = number.parse().map_err(|_| format!("bad size `{raw}`"))?;
    Ok(value.saturating_mul(mul))
}

fn body_size(bytes: u64) -> String {
    if bytes % (1024 * 1024) == 0 { format!("{}m", bytes / (1024 * 1024)) }
    else if bytes % 1024 == 0 { format!("{}k", bytes / 1024) }
    else { bytes.to_string() }
}

fn one(args: &[String], name: &str) -> Result<String, String> {
    args.first().cloned().ok_or_else(|| format!("`{name}` needs a value"))
}

fn named_u64(args: &[String], name: &str) -> Result<Option<u64>, String> {
    let prefix = format!("{name}=");
    match args.iter().find(|arg| arg.starts_with(&prefix)) {
        None => Ok(None),
        Some(arg) => arg[prefix.len()..].parse::<u64>().map(Some).map_err(|_| format!("{name} must be a number")),
    }
}

fn q(value: &str) -> String {
    if value.is_empty() || value.chars().any(|ch| ch.is_whitespace() || "\"'{};#".contains(ch)) {
        format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

fn sanitize(value: &str) -> String {
    let mut out: String = value.chars().map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }).collect();
    if out.is_empty() || !out.chars().next().is_some_and(|ch| ch.is_ascii_alphabetic()) { out.insert(0, 'r'); }
    out
}

fn unique_router(routers: &BTreeMap<String, Router>, base: &str) -> String {
    if !routers.contains_key(base) { return base.to_string(); }
    let mut n = 2;
    loop {
        let name = format!("{base}_{n}");
        if !routers.contains_key(&name) { return name; }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_round_trips_a_host_a_prefix_and_an_upstream() {
        let mut config = Config::default();
        config.http.services.insert("app".into(), Service { weighted: None, load_balancer: LoadBalancer {
            servers: vec![UpstreamServer { url: "http://127.0.0.1:3000".into(), weight: 2 }],
            strategy: Strategy::LeastConnections,
            max_response_bytes: 4096,
            ..LoadBalancer::default()
        }});
        config.http.middlewares.insert("gate".into(), Middleware::BasicAuth { basic_auth: BasicAuth { users: vec!["ada:***".into()] } });
        config.http.routers.insert("app".into(), Router {
            access_policy: None,
            rule: "Host(`localhost`) && PathPrefix(`/`)".into(),
            entry_points: vec!["websecure".into()],
            middlewares: vec!["gate".into()],
            service: "app".into(),
            priority: Some(10),
            tls: Some(RouterTls { cert_resolver: Some("local".into()) }),
        });
        let text = to_nginx(&config);
        assert!(text.contains("upstream app"));
        assert!(text.contains("server_name localhost"));
        assert!(text.contains("proxy_pass http://app"));
        let back = from_nginx(&text).unwrap();
        assert_eq!(back.http.routers["app"].rule, "Host(`localhost`) && PathPrefix(`/`)");
        assert_eq!(back.http.routers["app"].service, "app");
        assert_eq!(back.http.services["app"].load_balancer.servers[0].url, "http://127.0.0.1:3000");
        assert_eq!(back.http.services["app"].load_balancer.strategy, Strategy::LeastConnections);
        assert_eq!(back.http.services["app"].load_balancer.max_response_bytes, 4096);
        assert!(text.contains("pinghub_max_response 4096"));
        assert!(matches!(back.http.middlewares.get("gate"), Some(Middleware::BasicAuth { .. })));
        assert!(back.entry_points["web"].http.redirections.is_some());
    }

    #[test]
    fn a_handwritten_nginx_server_becomes_two_locations() {
        let text = r#"
            upstream api { server 10.0.0.8:8080; }
            server {
                listen 127.0.0.1:8080;
                server_name shop.test;
                location / { proxy_pass http://api; }
                location = /health { proxy_pass http://127.0.0.1:9000; }
            }
        "#;
        let config = from_nginx(text).unwrap();
        assert_eq!(config.http.services["api"].load_balancer.servers[0].url, "http://10.0.0.8:8080");
        let rules: Vec<_> = config.http.routers.values().map(|router| router.rule.clone()).collect();
        assert!(rules.iter().any(|rule| rule.contains("PathPrefix(`/`)")));
        assert!(rules.iter().any(|rule| rule.contains("Path(`/health`)")));
    }

    #[test]
    fn nginx_round_trips_upstream_proxy_protocol() {
        let text = "upstream app {\n    server 127.0.0.1:9;\n    pinghub_proxy_protocol on;\n}\n";
        let config = from_nginx(text).unwrap();
        assert!(config.http.services["app"].load_balancer.proxy_protocol);
        let again = to_nginx(&config);
        assert!(again.contains("pinghub_proxy_protocol on"));
        let back = from_nginx(&again).unwrap();
        assert!(back.http.services["app"].load_balancer.proxy_protocol);
    }

    #[test]
    fn cache_errors_mirror_and_api_key_round_trip() {
        let mut config = Config::default();
        config.http.middlewares.insert("hot".into(), Middleware::ResponseCache {
            response_cache: ResponseCache { ttl_seconds: 15, max_object_bytes: 1024, max_entries: 8 },
        });
        config.http.middlewares.insert("down".into(), Middleware::Errors {
            errors: ErrorsMw { status: vec!["502".into(), "500-599".into()], body: "status {status}".into() },
        });
        config.http.middlewares.insert("copy".into(), Middleware::Mirror {
            mirror: MirrorMw { address: "http://127.0.0.1:9/shadow".into(), percent: 10, include_body: false },
        });
        config.http.middlewares.insert("key".into(), Middleware::ApiKey {
            api_key: ApiKeyMw { header: "x-api-key".into(), keys: vec!["abcdsecret".into()] },
        });
        let text = to_nginx(&config);
        let back = from_nginx(&text).unwrap();
        assert!(matches!(back.http.middlewares.get("hot"), Some(Middleware::ResponseCache { response_cache }) if response_cache.ttl_seconds == 15 && response_cache.max_entries == 8));
        assert!(matches!(back.http.middlewares.get("down"), Some(Middleware::Errors { errors }) if errors.body == "status {status}" && errors.status.len() == 2));
        assert!(matches!(back.http.middlewares.get("copy"), Some(Middleware::Mirror { mirror }) if mirror.percent == 10 && !mirror.include_body));
        assert!(matches!(back.http.middlewares.get("key"), Some(Middleware::ApiKey { api_key }) if api_key.keys == vec!["abcdsecret".to_string()]));
    }

    #[test]
    fn path_regex_middlewares_round_trip() {
        let mut config = Config::default();
        config.http.middlewares.insert("move".into(), Middleware::ReplacePathRegex {
            replace_path_regex: ReplacePathRegex { regex: r"^/old/(.*)$".into(), replacement: "/new/$1".into() },
        });
        config.http.middlewares.insert("cut".into(), Middleware::StripPrefixRegex {
            strip_prefix_regex: StripPrefixRegex { regex: vec![r"^/api/v[0-9]+".into()] },
        });
        let back = from_nginx(&to_nginx(&config)).unwrap();
        assert!(matches!(back.http.middlewares.get("move"), Some(Middleware::ReplacePathRegex { replace_path_regex }) if replace_path_regex.replacement == "/new/$1"));
        assert!(matches!(back.http.middlewares.get("cut"), Some(Middleware::StripPrefixRegex { strip_prefix_regex }) if strip_prefix_regex.regex == vec!["^/api/v[0-9]+".to_string()]));
    }

    #[test]
    fn a_route_body_cap_round_trips() {
        let mut config = Config::default();
        config.http.middlewares.insert("upload".into(), Middleware::MaxBody { max_body: MaxBody { bytes: 1024 * 1024 } });
        let back = from_nginx(&to_nginx(&config)).unwrap();
        assert!(matches!(back.http.middlewares.get("upload"), Some(Middleware::MaxBody { max_body }) if max_body.bytes == 1024 * 1024));
    }

    #[test]
    fn a_hidden_response_header_round_trips() {
        let mut config = Config::default();
        config.http.middlewares.insert("quiet".into(), Middleware::Headers {
            headers: HeadersMw { hidden_response_headers: vec!["X-Backend".into()], ..HeadersMw::default() },
        });
        let back = from_nginx(&to_nginx(&config)).unwrap();
        let Some(Middleware::Headers { headers }) = back.http.middlewares.get("quiet") else { panic!("headers middleware missing"); };
        assert_eq!(headers.hidden_response_headers, vec!["X-Backend".to_string()]);
    }

    #[test]
    fn an_empty_request_header_round_trips_as_a_removal() {
        let mut config = Config::default();
        let mut headers = HeadersMw::default();
        headers.custom_request_headers.insert("Accept-Encoding".into(), String::new());
        config.http.middlewares.insert("plain".into(), Middleware::Headers { headers });
        let text = to_nginx(&config);
        assert!(text.contains("proxy_set_header Accept-Encoding \"\""));
        let back = from_nginx(&text).unwrap();
        let Some(Middleware::Headers { headers }) = back.http.middlewares.get("plain") else { panic!("headers middleware missing"); };
        assert_eq!(headers.custom_request_headers.get("Accept-Encoding").map(String::as_str), Some(""));
    }

    #[test]
    fn deny_and_retry_statuses_round_trip() {
        let mut config = Config::default();
        config.http.middlewares.insert("block".into(), Middleware::IpDenyList {
            ip_deny_list: IpDenyList::new(vec!["203.0.113.9".into()]),
        });
        config.http.middlewares.insert("again".into(), Middleware::Retry {
            retry: RetryMw { attempts: 2, statuses: vec!["http_500".into(), "http_502".into()] },
        });
        let back = from_nginx(&to_nginx(&config)).unwrap();
        assert!(matches!(back.http.middlewares.get("block"), Some(Middleware::IpDenyList { ip_deny_list }) if ip_deny_list.source_range == vec!["203.0.113.9".to_string()]));
        assert!(matches!(back.http.middlewares.get("again"), Some(Middleware::Retry { retry }) if retry.attempts == 2 && retry.statuses == vec!["http_500".to_string(), "http_502".to_string()]));
    }
}
