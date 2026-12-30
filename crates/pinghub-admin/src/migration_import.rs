use std::collections::BTreeMap;
use std::net::SocketAddr;

use pinghub_config::{
    Config, EntryPoint, EntryPointHttp, EntrypointTls, Router, Service, Strategy, UpstreamServer,
};
use serde::Deserialize;
use serde_json::Value;

mod caddy_input;

pub(crate) fn translate(
    kind: &str,
    text: &str,
    host: &str,
    listen: &str,
) -> Result<Config, String> {
    let imported = match kind {
        "nginx" => pinghub_config::from_nginx_import(text),
        "traefik" => traefik(text, listen),
        "caddy" => caddy(text),
        "apache" => apache(text),
        "tomcat" => tomcat(text, host, listen),
        _ => Err("Choose Nginx, Caddy, Traefik, Apache HTTP Server, or Tomcat.".into()),
    }?;
    if imported.http.routers.is_empty() {
        return Err("No supported reverse-proxy routes were found.".into());
    }
    let yaml = serde_yaml::to_string(&imported).map_err(|error| error.to_string())?;
    pinghub_config::load_yaml(&yaml).map_err(|errors| {
        errors
            .iter()
            .map(|error| format!("{}: {}", error.path, error.message))
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    Ok(imported)
}

fn route(
    config: &mut Config,
    address: &str,
    tls: bool,
    hosts: &[&str],
    path: &str,
    urls: &[String],
) -> Result<(), String> {
    let address = address
        .parse::<SocketAddr>()
        .map_err(|_| "Use an explicit listener address.")?;
    if urls.is_empty()
        || hosts.iter().any(|host| host.contains(['`', '*', '$']))
        || path.contains(['`', '$', '*'])
    {
        return Err(
            "A wildcard, dynamic matcher, or empty upstream needs manual translation.".into(),
        );
    }
    let entry = if let Some((name, existing)) = config
        .entry_points
        .iter()
        .find(|(_, value)| value.address == address.to_string())
    {
        if tls != existing.http.tls.is_some() {
            return Err("A listener mixes TLS and HTTP.".into());
        }
        name.clone()
    } else {
        let name = format!("listen-{}", config.entry_points.len() + 1);
        config.entry_points.insert(
            name.clone(),
            EntryPoint {
                connection_limits: Default::default(),
                address: address.to_string(),
                http: EntryPointHttp {
                    tls: tls.then(EntrypointTls::default),
                    ..Default::default()
                },
                tcp: None,
                proxy_protocol: None,
            },
        );
        name
    };
    let key = format!("route-{}", config.http.routers.len() + 1);
    let mut service: Service =
        serde_json::from_value(serde_json::json!({})).map_err(|e| e.to_string())?;
    service.load_balancer.servers = urls
        .iter()
        .map(|url| UpstreamServer {
            url: url.clone(),
            weight: 1,
        })
        .collect();
    config.http.services.insert(key.clone(), service);
    let prefix = format!("PathPrefix(`{path}`)");
    let rule = if hosts.is_empty() {
        prefix
    } else {
        let hosts = hosts
            .iter()
            .map(|host| format!("Host(`{host}`)"))
            .collect::<Vec<_>>()
            .join(" || ");
        format!("({hosts}) && {prefix}")
    };
    config.http.routers.insert(
        key.clone(),
        Router {
            access_policy: None,
            rule,
            entry_points: vec![entry],
            middlewares: vec![],
            service: key,
            priority: None,
            tls: None,
        },
    );
    Ok(())
}

// Deserialize only the supported routing surface. Missing restrictions may
// inherit a parent, but a present null, malformed list or unknown condition
// must never silently become a match-all route.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct CaddyConfig {
    apps: CaddyApps,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyApps {
    http: CaddyHttp,
    #[serde(default, rename = "tls")]
    _tls: CaddyDefaults,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CaddyDefaults {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyHttp {
    #[serde(deserialize_with = "unique_servers")]
    servers: BTreeMap<String, CaddyServer>,
}

fn unique_servers<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, CaddyServer>, D::Error> {
    struct Servers;
    impl<'de> serde::de::Visitor<'de> for Servers {
        type Value = BTreeMap<String, CaddyServer>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("unique Caddy server names")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut map: M,
        ) -> Result<Self::Value, M::Error> {
            let mut servers = BTreeMap::new();
            while let Some((name, server)) = map.next_entry()? {
                if servers.insert(name, server).is_some() {
                    return Err(serde::de::Error::custom("duplicate Caddy server"));
                }
            }
            Ok(servers)
        }
    }
    d.deserialize_map(Servers)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyServer {
    listen: Vec<String>,
    routes: Vec<CaddyRoute>,
    #[serde(default)]
    automatic_https: CaddyHttps,
    #[serde(default, deserialize_with = "present")]
    tls_connection_policies: Option<Vec<CaddyDefaults>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CaddyHttps {
    #[serde(default)]
    disable: bool,
    #[serde(default)]
    disable_redirects: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyRoute {
    #[serde(default, rename = "match", deserialize_with = "present")]
    conditions: Option<[CaddyMatcher; 1]>,
    handle: [CaddyHandler; 1],
    #[serde(default, rename = "terminal")]
    _terminal: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyMatcher {
    #[serde(default, deserialize_with = "present")]
    host: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    path: Option<[String; 1]>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyHandler {
    handler: String,
    #[serde(default, deserialize_with = "present")]
    routes: Option<Vec<CaddyRoute>>,
    #[serde(default, deserialize_with = "present")]
    upstreams: Option<Vec<CaddyUpstream>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaddyUpstream {
    dial: String,
}

fn caddy(text: &str) -> Result<Config, String> {
    let input = caddy_input::parse(text)?;
    let mut config = Config::default();
    config.entry_points.clear();
    // Bound expansion from repeated listeners, nested hosts and backend lists.
    let mut budget = 2 * 1024 * 1024;
    for server in input.apps.http.servers.values() {
        if server.listen.is_empty()
            || server
                .tls_connection_policies
                .as_ref()
                .is_some_and(|p| p.len() > 1)
        {
            return Err("Caddy listeners or TLS policies need manual translation.".into());
        }
        for addr in &server.listen {
            let tls = addr.ends_with(":443") || server.tls_connection_policies.is_some();
            if tls && !server.automatic_https.disable_redirects && !server.automatic_https.disable {
                return Err(
                    "Caddy automatic redirects require an explicit migration review.".into(),
                );
            }
            let mut visitor = CaddyImport {
                config: &mut config,
                bind: &normalize(addr),
                tls,
                budget: &mut budget,
            };
            visitor.visit(&server.routes, &[], None, 0)?;
        }
    }
    Ok(config)
}

struct CaddyImport<'a> {
    config: &'a mut Config,
    bind: &'a str,
    tls: bool,
    budget: &'a mut usize,
}

impl CaddyImport<'_> {
    fn charge(&mut self, cost: usize) -> Result<(), String> {
        *self.budget = self
            .budget
            .checked_sub(cost)
            .ok_or("Caddy route expansion exceeds the import limit.")?;
        Ok(())
    }

    fn visit(
        &mut self,
        routes: &[CaddyRoute],
        parent_hosts: &[&str],
        parent_path: Option<&str>,
        depth: usize,
    ) -> Result<(), String> {
        if depth > 16 || routes.is_empty() {
            return Err("Empty or deeply nested Caddy route list.".into());
        }
        for item in routes {
            self.charge(256)?;
            let matcher = item.conditions.as_ref().map(|[m]| m);
            let own_hosts;
            let hosts = match matcher.and_then(|m| m.host.as_ref()) {
                Some(names) => {
                    if !parent_hosts.is_empty()
                        || names.is_empty()
                        || names.iter().any(|s| {
                            s.is_empty()
                                || s.len() > 253
                                || !s
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                        })
                    {
                        return Err("Invalid, dynamic or nested Caddy hosts need review.".into());
                    }
                    own_hosts = names.iter().map(String::as_str).collect::<Vec<_>>();
                    own_hosts.as_slice()
                }
                None => parent_hosts,
            };
            let path = match matcher.and_then(|m| m.path.as_ref()) {
                Some([value]) => Some(
                    value
                        .strip_suffix('*')
                        .filter(|p| {
                            parent_path.is_none()
                                && p.starts_with('/')
                                && p.ends_with('/')
                                && !p.contains(['{', '}', '%', '?', '#', '\\'])
                                && !p.chars().any(char::is_control)
                        })
                        .ok_or("Exact, dynamic or nested Caddy path needs review.")?,
                ),
                None => parent_path,
            };
            let [handler] = &item.handle;
            match (
                handler.handler.as_str(),
                &handler.routes,
                &handler.upstreams,
            ) {
                ("subroute", Some(children), None) => {
                    self.visit(children, hosts, path, depth + 1)?
                }
                ("reverse_proxy", None, Some(upstreams)) => {
                    let path = path.unwrap_or("/");
                    self.charge(512 + path.len())?;
                    for host in hosts {
                        self.charge(host.len() + 16)?;
                    }
                    let mut urls = Vec::new();
                    for upstream in upstreams {
                        let dial = &upstream.dial;
                        self.charge(64 + dial.len())?;
                        if dial.contains(['{', '}', '/', '$', '@', '?', '#', '\\'])
                            || dial.chars().any(char::is_whitespace)
                        {
                            return Err("Dynamic Caddy upstream needs review.".into());
                        }
                        urls.push(format!("http://{dial}"));
                    }
                    route(self.config, self.bind, self.tls, hosts, path, &urls)?;
                    let key = format!("route-{}", self.config.http.routers.len());
                    if let Some(service) = self.config.http.services.get_mut(&key) {
                        service.load_balancer.strategy = Strategy::Random;
                    }
                }
                _ => return Err("Caddy handler requires manual translation.".into()),
            }
        }
        Ok(())
    }
}

fn traefik(text: &str, bind: &str) -> Result<Config, String> {
    let mut value: Value = serde_yaml::from_str(text)
        .map_err(|_| "Provide a Traefik YAML file-provider configuration.")?;
    let fields = value
        .as_object_mut()
        .ok_or("Traefik configuration must be a mapping.")?;
    if fields
        .keys()
        .any(|key| !["entryPoints", "http", "providers"].contains(&key.as_str()))
    {
        return Err("Traefik has additional configuration that needs review.".into());
    }
    if let Some(providers) = fields.remove("providers") {
        if providers
            .as_object()
            .is_none_or(|p| p.keys().any(|key| key != "file"))
        {
            return Err(
                "Traefik live discovery needs an explicit replacement before migration.".into(),
            );
        }
    }
    let entry_points = fields
        .entry("entryPoints")
        .or_insert_with(|| serde_json::json!({}));
    let entries = entry_points
        .as_object_mut()
        .ok_or("Invalid Traefik entrypoints.")?;
    for entry in entries.values_mut() {
        if entry
            .as_object()
            .is_none_or(|e| e.keys().any(|key| key != "address"))
        {
            return Err("Traefik entrypoint options need manual translation.".into());
        }
        if let Some(address) = entry.get("address").and_then(Value::as_str) {
            *entry = serde_json::json!({ "address": normalize(address) });
        }
    }
    if entries.is_empty() {
        if bind.is_empty() {
            return Err("Supply the listener from Traefik's static configuration.".into());
        }
        let router_map = fields
            .get_mut("http")
            .and_then(|http| http.get_mut("routers"))
            .and_then(Value::as_object_mut)
            .ok_or("Traefik configuration has no routers.")?;
        let mut aliases = BTreeMap::new();
        for router in router_map.values() {
            for entry in router
                .get("entryPoints")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                aliases.insert(entry.to_string(), ());
            }
        }
        if aliases.len() > 1 {
            return Err("Supply Traefik's named entrypoints to resolve multiple listeners.".into());
        }
        let alias = aliases.into_keys().next().unwrap_or_else(|| "web".into());
        fields.insert(
            "entryPoints".into(),
            serde_json::json!({(alias): {"address": normalize(bind)}}),
        );
    }
    if let Some(routers) = fields
        .get_mut("http")
        .and_then(|http| http.get_mut("routers"))
        .and_then(Value::as_object_mut)
    {
        for router in routers.values_mut() {
            if let Some(rule) = router.get("rule").and_then(Value::as_str) {
                // Traefik compares the original byte length before syntax conversion.
                let priority = match router.get("priority") {
                    None | Some(Value::Null) => 0,
                    Some(value) => value.as_i64().ok_or("Expected an integer Traefik priority.")?,
                };
                let priority = if priority == 0 { rule.len() as i64 } else { priority };
                if priority.unsigned_abs() > (i64::MAX as u64 / 1_000_000_000) - 1 {
                    return Err("Traefik priority exceeds Pinghub's supported range.".into());
                }
                router["rule"] = Value::String(traefik_rule(rule)?);
                router["priority"] = priority.into();
            }
        }
    }
    let imported: Config = serde_json::from_value(value)
        .map_err(|error| format!("Traefik option needs manual translation: {error}"))?;
    // A tie must not silently become a decision based on Pinghub's router names.
    let mut by_priority: BTreeMap<i64, Vec<(&str, &Router, pinghub_match::Expr)>> = BTreeMap::new();
    for (name, router) in &imported.http.routers {
        let expr = pinghub_match::parse(&router.rule).map_err(|e| e.to_string())?;
        let peers = by_priority.entry(router.priority.unwrap_or_default()).or_default();
        for (other_name, other, other_expr) in peers.iter() {
            let same_listener = router.entry_points.is_empty() || other.entry_points.is_empty()
                || router.entry_points.iter().any(|e| other.entry_points.contains(e));
            if same_listener && !disjoint(&expr, other_expr) {
                return Err(format!("Traefik routers {name} and {other_name} may overlap. Set distinct priorities before importing."));
            }
        }
        peers.push((name.as_str(), router, expr));
    }
    Ok(imported)
}

fn disjoint(a: &pinghub_match::Expr, b: &pinghub_match::Expr) -> bool {
    use pinghub_match::Expr::*;
    match (a, b) {
        (And(xs), y) | (y, And(xs)) => xs.iter().any(|x| disjoint(x, y)),
        (Host(x), Host(y)) => !x.contains('*') && !y.contains('*') && !x.eq_ignore_ascii_case(y),
        (Method(x), Method(y)) => !x.eq_ignore_ascii_case(y),
        (Path(x), Path(y)) => x != y,
        (Path(x), PathPrefix(y)) | (PathPrefix(y), Path(x)) => !x.starts_with(y),
        (PathPrefix(x), PathPrefix(y)) => !x.starts_with(y) && !y.starts_with(x),
        _ => false,
    }
}

fn traefik_rule(rule: &str) -> Result<String, String> {
    let backtick = char::from(96);
    let mut delimiter = None;
    let mut normalized = String::with_capacity(rule.len());
    let mut letters = rule.chars();
    while let Some(letter) = letters.next() {
        match (letter, delimiter) {
            ('"', None) => {
                delimiter = Some('"');
                normalized.push(backtick);
            }
            (ch, None) if ch == backtick => {
                delimiter = Some(backtick);
                normalized.push(ch);
            }
            (ch, Some(active)) if ch == active => {
                delimiter = None;
                normalized.push(backtick);
            }
            ('\\', Some('"')) => {
                let next = letters.next().ok_or("Incomplete Traefik match string.")?;
                if !matches!(next, '\\' | '"') {
                    return Err("Escaped Traefik match string needs review.".into());
                }
                normalized.push(next);
            }
            (ch, Some('"')) if ch == backtick => {
                return Err("Literal backticks in Traefik match strings need review.".into())
            }
            (ch, _) => normalized.push(ch),
        }
    }
    if delimiter.is_some() {
        return Err("Incomplete Traefik match string.".into());
    }
    Ok(normalized)
}

fn normalize(address: &str) -> String {
    if let Some(port) = address
        .strip_prefix(':')
        .or_else(|| address.strip_prefix("*:"))
    {
        format!("0.0.0.0:{port}")
    } else if address.parse::<u16>().is_ok() {
        format!("0.0.0.0:{address}")
    } else {
        address.into()
    }
}

fn apache(text: &str) -> Result<Config, String> {
    let mut config = Config::default();
    config.entry_points.clear();
    let mut current = None;
    let mut names = Vec::new();
    let mut routes: Vec<(&str, String)> = Vec::new();
    let mut tls = false;
    let mut preserve_host = false;
    let mut listeners = std::collections::BTreeSet::new();
    let mut primary = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(address) = line
            .strip_prefix("<VirtualHost ")
            .and_then(|text| text.strip_suffix('>'))
        {
            if current.replace(normalize(address.trim())).is_some() {
                return Err("Nested virtual hosts need review.".into());
            }
            continue;
        }
        if line.eq_ignore_ascii_case("</VirtualHost>") {
            let addr = current
                .take()
                .ok_or("Unexpected end of Apache virtual host.")?;
            if routes.is_empty() {
                return Err(
                    "A virtual host serves content outside the reverse-proxy subset.".into(),
                );
            }
            for (path, url) in routes.drain(..) {
                route(&mut config, &addr, tls, &names, path, &[url])?;
                let key = format!("route-{}", config.http.routers.len());
                if let Some(service) = config.http.services.get_mut(&key) {
                    service.load_balancer.pass_host_header = preserve_host;
                }
            }
            preserve_host = false;
            primary = false;
            names.clear();
            tls = false;
            continue;
        }
        let words: Vec<_> = line
            .split_whitespace()
            .map(|value| value.trim_matches('"'))
            .collect();
        match words.as_slice() {
            [directive, name]
                if directive.eq_ignore_ascii_case("ServerName") && current.is_some() =>
            {
                if primary || name.is_empty() {
                    return Err("Supply one nonempty ServerName and use ServerAlias for aliases.".into());
                }
                primary = true;
                names.push(*name)
            }
            [directive, values @ ..]
                if directive.eq_ignore_ascii_case("ServerAlias") && current.is_some() =>
            {
                if values.is_empty() || values.contains(&"") {
                    return Err("Supply a nonempty ServerAlias.".into());
                }
                names.extend_from_slice(values)
            }
            [directive, path, url]
                if directive.eq_ignore_ascii_case("ProxyPass") && current.is_some() =>
            {
                let rest = url
                    .split_once("://")
                    .map(|(_, rest)| rest)
                    .ok_or("Invalid Apache upstream.")?;
                if !["/", ""].contains(&rest.find('/').map(|index| &rest[index..]).unwrap_or(""))
                    || *path != "/"
                {
                    return Err("Apache prefix rewriting needs manual translation.".into());
                }
                if !routes.is_empty() {
                    return Err("Multiple Apache catch-all proxies need an explicit routing decision.".into());
                }
                routes.push((*path, url.trim_end_matches('/').to_string()));
            }
            [directive, path, url] if directive.eq_ignore_ascii_case("ProxyPassReverse") => {
                if !routes.iter().any(|(prefix, upstream)| {
                    *prefix == *path && upstream == url.trim_end_matches('/')
                }) {
                    return Err(
                        "Apache reverse redirect rewriting needs manual translation.".into(),
                    );
                }
            }
            [directive, value]
                if directive.eq_ignore_ascii_case("ProxyPreserveHost") && current.is_some() =>
            {
                if !value.eq_ignore_ascii_case("on") && !value.eq_ignore_ascii_case("off") {
                    return Err("ProxyPreserveHost must be On or Off.".into());
                }
                preserve_host = value.eq_ignore_ascii_case("on")
            }
            [directive, value]
                if directive.eq_ignore_ascii_case("SSLEngine")
                    && current.is_some() =>
            {
                if !value.eq_ignore_ascii_case("on") && !value.eq_ignore_ascii_case("off") {
                    return Err("Unsupported SSLEngine policy.".into());
                }
                tls = value.eq_ignore_ascii_case("on");
            }
            [directive, value] if directive.eq_ignore_ascii_case("Listen") && current.is_none() => {
                let addr = normalize(value).parse::<SocketAddr>()
                    .map_err(|_| "Supply an explicit Apache Listen address or port.")?;
                if addr.port() == 0 || !listeners.insert(addr) {
                    return Err("Supply distinct, fixed Apache Listen addresses.".into());
                }
            }
            [directive, _]
                if matches!(
                    directive.to_ascii_lowercase().as_str(),
                    "serverroot"
                        | "pidfile"
                        | "errorlog"
                        | "loglevel"
                        | "serveradmin"
                        | "sslcertificatefile"
                        | "sslcertificatekeyfile"
                ) => {}
            [directive, _, _]
                if directive.eq_ignore_ascii_case("LoadModule")
                    || directive.eq_ignore_ascii_case("CustomLog") => {}
            _ => {
                return Err(format!(
                    "Apache directive {} needs manual translation.",
                    words[0]
                ))
            }
        }
    }
    if current.is_some() {
        return Err("Apache virtual host is incomplete.".into());
    }
    // Listen controls the actual bind, even for wildcard virtual hosts.
    // Never turn a private listener into a public wildcard during takeover.
    if listeners.is_empty() {
        return Err("Include the Apache Listen directives to confirm the bind addresses.".into());
    }
    {
        let mut used = std::collections::BTreeSet::new();
        for entry in config.entry_points.values_mut() {
            let addr = entry.address.parse::<SocketAddr>().map_err(|_| "Invalid listener.")?;
            let mut candidates = listeners.iter().filter(|l| l.port() == addr.port());
            let bound = candidates.next().ok_or("Apache virtual host has no matching Listen port.")?;
            if candidates.next().is_some() || (!addr.ip().is_unspecified() && bound != &addr)
                || !used.insert(*bound)
            {
                return Err("Apache binding is ambiguous. Review Listen and VirtualHost addresses.".into());
            }
            entry.address = bound.to_string();
        }
        if used != listeners {
            return Err("Additional Apache listeners need review.".into());
        }
    }
    Ok(config)
}

fn tomcat(text: &str, host: &str, bind: &str) -> Result<Config, String> {
    if host.is_empty() || bind.is_empty() {
        return Err("Set a Pinghub listener and a route hostname for Tomcat.".into());
    }
    let document =
        roxmltree::Document::parse(text).map_err(|_| "Provide a valid Tomcat server.xml.")?;
    let mut connectors = document.descendants().filter(|node| {
        node.has_tag_name("Connector")
            && node.attribute("SSLEnabled").unwrap_or("false").eq_ignore_ascii_case("false")
            && matches!(
                node.attribute("protocol"),
                None | Some("HTTP/1.1")
                    | Some("org.apache.coyote.http11.Http11NioProtocol")
                    | Some("org.apache.coyote.http11.Http11Nio2Protocol")
            )
    });
    let connector = connectors.next().filter(|_| connectors.next().is_none())
        .ok_or("Supply a Tomcat server.xml with exactly one plain HTTP connector.")?;
    let port = connector.attribute("port").and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p != 0).ok_or("Supply a fixed Tomcat connector port.")?;
    if document.root_element().attribute("portOffset").unwrap_or("0") != "0" {
        return Err("Resolve Tomcat's port offset before attaching the application.".into());
    }
    let mut address = connector.attribute("address").unwrap_or("127.0.0.1")
        .parse::<std::net::IpAddr>().map_err(|_| "Resolve Tomcat's connector address first.")?;
    if address.is_unspecified() {
        address = if address.is_ipv4() { std::net::Ipv4Addr::LOCALHOST.into() }
            else { std::net::Ipv6Addr::LOCALHOST.into() };
    }
    if !address.is_loopback() {
        return Err("Confirm a non-loopback Tomcat upstream manually.".into());
    }
    let upstream = SocketAddr::new(address, port);
    let mut config = Config::default();
    config.entry_points.clear();
    route(
        &mut config,
        &normalize(bind),
        false,
        &[host],
        "/",
        &[format!("http://{upstream}")],
    )?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_effective_exports_include_virtual_hosts_without_merging_origins() {
        let config = translate("nginx", r#"
# configuration file /etc/nginx/nginx.conf:
events {}
http { include /etc/nginx/sites/*.conf; }
# configuration file /etc/nginx/sites/one.conf:
server { listen 127.0.0.1:18080; server_name one.test; location / { proxy_pass http://127.0.0.1:18081; } }
# configuration file /etc/nginx/sites/two.conf:
server { listen 127.0.0.1:18080; server_name two.test; location / { proxy_pass http://127.0.0.1:18082; } }
"#, "", "").unwrap();
        assert_eq!(config.entry_points.len(), 1);
        assert_eq!(config.http.routers.len(), 2);
        assert_eq!(config.http.services.len(), 2);
        let upstreams: Vec<_> = config
            .http
            .services
            .values()
            .map(|service| service.load_balancer.servers[0].url.as_str())
            .collect();
        assert!(upstreams.contains(&"http://127.0.0.1:18081"));
        assert!(upstreams.contains(&"http://127.0.0.1:18082"));
        let certificates = pinghub_config::nginx_certificate_references(r#"
# configuration file /etc/nginx/sites/secure.conf:
server {
    ssl_certificate "/srv/certs/example cert.pem";
    ssl_certificate_key "/srv/certs/private.key";
    ssl_certificate "data:embedded";
}
"#);
        assert_eq!(certificates, ["/srv/certs/example cert.pem"]);
    }

    #[test]
    fn caddy_never_drops_malformed_or_unsupported_conditions() {
        let valid = r#"{"apps":{"http":{"servers":{"one":{"listen":[":8080"],"routes":[{"match":[{"host":["app.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"path":["/api/*"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:8088"}]}]}]}]}]}}}}}"#;
        let parsed = translate("caddy", valid, "", "").unwrap();
        let rule = &parsed.http.routers["route-1"].rule;
        assert!(rule.contains("app.test") && rule.contains("/api/"));
        for (old, new) in [
            (r#"["app.test"]"#, "null"),
            (r#"["app.test"]"#, "[]"),
            (r#"["app.test"]"#, r#"["app.test", 4]"#),
            (r#"["app.test"]"#, r#"["{dynamic}"]"#),
            (r#""match""#, r#""match":null,"match""#),
            (r#""host""#, r#""method":["GET"],"host""#),
            (r#""host""#, r#""host":[], "host""#),
            (r#"["/api/*"]"#, "null"),
            (r#"["/api/*"]"#, r#"["/*", "/api/*"]"#),
            (r#"[":8080"]"#, r#"[":8080", 42]"#),
            (r#""dial""#, r#""max_requests":5,"dial""#),
            (r#""upstreams""#, r#""transport":{},"upstreams""#),
        ] {
            assert!(translate("caddy", &valid.replace(old, new), "", "").is_err(), "{new}");
        }
    }

    #[test]
    fn caddy_requires_named_objects_and_one_complete_document() {
        let apps = r#"{"http":{"servers":{"routes":{"listen":[":8080"],"routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"127.0.0.1:8088"}]}]}]}}}}"#;
        let valid = format!(r#"{{"admin":{{"listen":"localhost:2019"}},"apps":{apps}}}"#);
        assert!(translate("caddy", &valid, "", "").is_ok());
        for invalid in [
            format!("[{apps}]"),
            valid.replace(r#"{"dial":"127.0.0.1:8088"}"#, r#"["127.0.0.1:8088"]"#),
            valid.replace(r#""routes":{"listen""#, r#""routes":{"listen":[":80"],"listen""#),
            format!("{valid} {{}}"),
        ] {
            assert!(translate("caddy", &invalid, "", "").is_err());
        }
    }

    #[test]
    fn caddy_and_traefik_translate_file_provider_routes() {
        let caddy = translate("caddy", r#"{
            "apps": {"http": {"servers": {"fixture": {"listen": [":18080"],
            "routes": [{"match": [{"host": ["test.example"], "path": ["/api/*"]}],
            "handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:18081"}]}]}]}}}}
        }"#, "", "").unwrap();
        assert_eq!(caddy.http.routers.len(), 1);
        let client_auth = translate("caddy", r#"{
            "apps": {"http": {"servers": {"fixture": {"listen": [":443"],
            "automatic_https": {"disable_redirects": true},
            "tls_connection_policies": [{"client_authentication": {"mode": "require_and_verify"}}],
            "routes": [{"handle": [{"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:18081"}]}]}]}}}}
        }"#, "", "").unwrap_err();
        assert!(client_auth.contains("client authentication"));
        let traefik = translate(
            "traefik",
            r#"
http:
  routers:
    route:
      entryPoints: [web]
      rule: Host("fixture.test")
      service: backend
  services:
    backend:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:18081
"#,
            "",
            "127.0.0.1:18080",
        )
        .unwrap();
        assert_eq!(traefik.entry_points["web"].address, "127.0.0.1:18080");
        assert!(translate("traefik", "providers:\n  docker: {}\n", "", "").is_err());
    }

    #[test]
    fn traefik_preserves_source_ordering_before_compilation() {
        let input = r#"
http:
  routers:
    exact:
      rule: Host("app.test") && Path("/api")
      service: backend
    prefix:
      priority: 0
      rule: Host("app.test") && PathPrefix("/api")
      service: backend
  services:
    backend:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:18081"}]
"#;
        let import = |source: &str| translate("traefik", source, "", "127.0.0.1:18080");
        let first = |config: &Config| pinghub_config::compile(config, 1).routers[0].name.to_string();
        assert_eq!(first(&import(input).unwrap()), "prefix");
        assert_eq!(first(&import(&input.replace("priority: 0", "priority: 1")).unwrap()), "exact");
        assert_eq!(first(&import(&input.replace("priority: 0", "priority: -1")).unwrap()), "exact");
        assert!(import(&input.replace("priority: 0", "priority: 9223372036854775807")).is_err());
        let tied = input.replace("PathPrefix", "Path");
        assert!(import(&tied).unwrap_err().contains("distinct priorities"));
        assert!(import(&tied.replacen("app.test", "api.test", 1)).is_ok());
    }

    #[test]
    fn apache_respects_private_listeners_and_refuses_incomplete_takeovers() {
        let source = "Listen 127.0.0.1:8080\n<VirtualHost *:8080>\nServerName app.test\nProxyPass / http://127.0.0.1:9000/\n</VirtualHost>";
        let config = apache(source).unwrap();
        assert_eq!(config.entry_points["listen-1"].address, "127.0.0.1:8080");
        for line in ["ServerName b.test", "ProxyPass / http://127.0.0.1:9080/", "ProxyPreserveHost maybe"] {
            assert!(apache(&source.replace("</VirtualHost>", &format!("{line}\n</VirtualHost>"))).is_err());
        }
        assert!(apache(source.split_once('\n').unwrap().1).is_err());
        assert!(apache(&format!("{source}\nListen 127.0.0.1:8080")).is_err());
        assert!(apache(&source.replace("8080", "0")).is_err());
        assert!(apache(&format!("{source}\nListen 9090")).is_err());
        assert!(apache(&source.replace("*:8080", "*:8081")).is_err());
    }

    #[test]
    fn tomcat_does_not_guess_ports_or_expose_remote_targets() {
        let parse = |s: &str| tomcat(s, "fixture.test", "127.0.0.1:18080");
        let xml = r#"<Server><Connector address="::1" port="8080" /></Server>"#;
        assert_eq!(parse(xml).unwrap().http.services["route-1"].load_balancer.servers[0].url, "http://[::1]:8080");
        for handler in ["Http11NioProtocol", "Http11Nio2Protocol"] {
            let protocol = format!(r#"Connector protocol="org.apache.coyote.http11.{handler}""#);
            assert!(parse(&xml.replace("Connector", &protocol)).is_ok());
        }
        for value in [xml.replace("::1","192.0.2.4"), xml.replace("8080","0"),
            xml.replace("Connector", r#"Connector protocol="custom.NonHttpHandler""#),
            xml.replace("Connector", r#"Connector protocol="HTTP/2""#),
            xml.replace("<Server>",r#"<Server portOffset="1">"#),
            xml.replace("Connector",r#"Connector SSLEnabled="True""#),
            xml.replace("</Server>",r#"<Connector port="dynamic"/></Server>"#)] {
            assert!(parse(&value).is_err());
        }
    }

    #[test]
    fn apache_and_tomcat_keep_application_endpoints() {
        let apache = translate(
            "apache",
            r#"
Listen 18080
<VirtualHost *:18080>
    ServerName fixture.test
    ProxyPass / http://127.0.0.1:18081/
    ProxyPassReverse / http://127.0.0.1:18081/
</VirtualHost>
"#,
            "",
            "",
        )
        .unwrap();
        assert!(
            !apache.http.services["route-1"]
                .load_balancer
                .pass_host_header
        );
        let tomcat = translate("tomcat", r#"<Server><Service name="Catalina"><Connector port="18081" protocol="HTTP/1.1" /></Service></Server>"#,
            "fixture.test", "127.0.0.1:18080").unwrap();
        assert_eq!(
            tomcat.http.services["route-1"].load_balancer.servers[0].url,
            "http://127.0.0.1:18081"
        );
    }
}
