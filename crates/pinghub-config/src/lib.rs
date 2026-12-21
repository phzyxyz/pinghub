//! File configuration: Traefik's nouns, Caddy's defaults.

pub mod access;
mod compile;
mod history;
mod model;
mod nginx;
mod source_policy;
mod validate;

pub use compile::{
    compile, compile_next, CompiledEntry, CompiledHealth, CompiledRedirect, CompiledRouter, CompiledServer,
    CompiledService, CompiledSnapshot,
};
pub use history::{write_atomic, HistoryAudit, HistoryItem, HistoryStore};
pub use model::*;
pub use source_policy::{
    AddressSource, CompiledOverride, CompiledOverrides, ConcurrentOverride, OverrideBucket,
    OverrideCapacity, OverrideHold, OverrideMode, OverrideRuntime, OverrideSelection, OverrideStats,
    RateOverride, SourceAddresses, SourceOverride, SourceOverrides,
};
pub use nginx::{from_nginx, from_nginx_import, nginx_certificate_references, partial_nginx_import, to_nginx};
pub use pinghub_match::{Expr, ParseError};
pub use validate::{load_yaml, require_resolved_credentials, parse_listen, parse_status_ranges, parse_trace_endpoint, parse_upstream, validate, UpstreamTarget, ValidationError};

/// Names that Apply would add, remove, or change. Compare all values but report names only, including for rotated secrets.
pub fn diff_configs(current: &Config, next: &Config) -> ConfigDiff {
    let mut report = ConfigDiff::default();
    if current.admin != next.admin {
        report.changed.push("admin address (restart required)".into());
    }
    if current.trusted_proxies != next.trusted_proxies {
        report.changed.push("trusted proxies".into());
    }
    if current.observe != next.observe {
        report.changed.push("observation and workload settings".into());
    }
    push_diff("certificate resolver", &current.certificates_resolvers, &next.certificates_resolvers, &mut report);
    push_diff("managed route", &current.managed_routes, &next.managed_routes, &mut report);
    push_diff("entrypoint", &current.entry_points, &next.entry_points, &mut report);
    if current.traffic_protection != next.traffic_protection
        || current.observe.max_in_flight != next.observe.max_in_flight
        || current.observe.max_in_flight_per_client != next.observe.max_in_flight_per_client
    {
        report.changed.push("traffic protection".into());
    }
    if current.docker_discovery != next.docker_discovery {
        report.changed.push("Container discovery approvals".into());
    }
    push_diff("router", &current.http.routers, &next.http.routers, &mut report);
    push_diff("service", &current.http.services, &next.http.services, &mut report);
    push_diff("middleware", &current.http.middlewares, &next.http.middlewares, &mut report);
    report
}

pub fn redact(config: &Config) -> Config {
    redacted_config(config)
}

fn redacted_config(config: &Config) -> Config {
    let mut clone = config.clone();
    for middleware in clone.http.middlewares.values_mut() {
        *middleware = middleware.redacted();
    }
    for service in clone.http.services.values_mut() {
        if let Some(tls) = &mut service.load_balancer.tls {
            if !tls.key_pem.is_empty() {
                tls.key_pem = "***".into();
            }
        }
    }
    clone
}

fn push_diff<T: PartialEq>(
    kind: &str,
    current: &std::collections::BTreeMap<String, T>,
    next: &std::collections::BTreeMap<String, T>,
    report: &mut ConfigDiff,
) {
    for name in current.keys() {
        if !next.contains_key(name) {
            report.removed.push(format!("{kind} {name}"));
        } else if current.get(name) != next.get(name) {
            report.changed.push(format!("{kind} {name}"));
        }
    }
    for name in next.keys() {
        if !current.contains_key(name) {
            report.added.push(format!("{kind} {name}"));
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

use std::time::Duration;

/// Parse `10s`, `500ms`, `2m`, or a bare number of seconds.
pub fn parse_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("duration is empty".into());
    }
    if let Some(value) = raw.strip_suffix('h') {
        if !value.ends_with('m') && !value.ends_with('s') {
            let hours: u64 = value
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration `{raw}`"))?;
            return Ok(Duration::from_secs(hours.saturating_mul(3600)));
        }
    }
    if let Some(value) = raw.strip_suffix("ms") {
        let millis: u64 = value
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{raw}`"))?;
        return Ok(Duration::from_millis(millis));
    }
    if let Some(value) = raw.strip_suffix('m') {
        if !value.ends_with('s') {
            let minutes: u64 = value
                .trim()
                .parse()
                .map_err(|_| format!("invalid duration `{raw}`"))?;
            return Ok(Duration::from_secs(minutes.saturating_mul(60)));
        }
    }
    if let Some(value) = raw.strip_suffix('s') {
        let seconds: u64 = value
            .trim()
            .parse()
            .map_err(|_| format!("invalid duration `{raw}`"))?;
        return Ok(Duration::from_secs(seconds));
    }
    let seconds: u64 = raw
        .parse()
        .map_err(|_| format!("invalid duration `{raw}`"))?;
    Ok(Duration::from_secs(seconds))
}

pub fn format_duration(duration: Duration) -> String {
    let millis = duration.as_millis();
    if millis > 0 && millis < 1000 && duration.subsec_millis() != 0 && millis % 1000 != 0 {
        return format!("{millis}ms");
    }
    if duration.as_secs() > 0 && duration.as_secs() % 60 == 0 && duration.subsec_nanos() == 0 {
        let minutes = duration.as_secs() / 60;
        if minutes > 0 && minutes < 60 {
            return format!("{minutes}m");
        }
    }
    format!("{}s", duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintained_yaml_preserves_existing_configs_and_rejects_ambiguous_input() {
        for text in [include_str!("../../../config.example.yaml"), include_str!("../../../config.server.yaml")] {
            let original: Config = serde_yaml::from_str(text).unwrap();
            let encoded = serde_yaml::to_string(&original).unwrap();
            assert_eq!(serde_yaml::from_str::<Config>(&encoded).unwrap(), original);
        }
        for invalid in [
            "admin: {}\nadmin: {}",
            "trustedProxies: [",
            "unknownSetting: true",
            "admin: {}\n---\nadmin: {}",
            "trustedProxies: *unresolved",
        ] {
            assert!(serde_yaml::from_str::<Config>(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn traffic_protection_round_trips_inherited_custom_and_disabled_values() {
        let config = crate::load_yaml(r#"
entryPoints:
  web:
    address: 127.0.0.1:8080
    connectionLimits:
      total: 200
      perIp: off
    http:
      disableBodyLimit: true
trafficProtection:
  tcpConnections: 1000
  inFlightRequests: off
  loginLockout:
    enabled: false
"#).unwrap();
        assert_eq!(crate::TrafficLimit::resolve(config.traffic_protection.in_flight_requests, 4096), None);
        assert_eq!(crate::TrafficLimit::resolve(config.traffic_protection.connections_per_ip, 64), Some(64));
        assert!(!config.traffic_protection.login_lockout.unwrap().enabled);
        let compiled = crate::compile(&config, 1);
        let web = &compiled.entry_points["web"];
        assert_eq!(web.max_body_bytes, None);
        assert_eq!(crate::TrafficLimit::resolve(web.connection_limits.total, 1000), Some(200));
        assert_eq!(crate::TrafficLimit::resolve(web.connection_limits.per_ip, 64), None);
        assert_eq!(crate::load_yaml(&serde_yaml::to_string(&config).unwrap()).unwrap(), config);
        assert!(crate::load_yaml("trafficProtection: { tcpConnections: 0 }").is_err());
    }

    #[test]
    fn diff_names_an_added_router_and_a_changed_timeout_without_the_password() {
        let mut current = Config::default();
        current.http.services.insert("app".into(), Service {
            load_balancer: LoadBalancer {
                servers: vec![UpstreamServer { url: "http://127.0.0.1:3000".into(), weight: 1 }],
                response_timeout: "60s".into(),
                ..LoadBalancer::default()
            },
            weighted: None,
        });
        current.http.middlewares.insert("gate".into(), Middleware::BasicAuth {
            basic_auth: BasicAuth { users: vec!["ada:secret".into()] },
        });
        let mut next = current.clone();
        next.http.services.get_mut("app").unwrap().load_balancer.response_timeout = "5s".into();
        next.http.routers.insert("web".into(), Router {
            access_policy: None,
            rule: "Host(`localhost`)".into(),
            entry_points: vec!["web".into()],
            middlewares: Vec::new(),
            service: "app".into(),
            priority: None,
            tls: None,
        });
        let report = diff_configs(&current, &next);
        assert!(report.added.iter().any(|item| item == "router web"));
        assert!(report.changed.iter().any(|item| item == "service app"));
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("secret"));
        assert_eq!(parse_duration("1h").unwrap().as_secs(), 3600);
    }
}
