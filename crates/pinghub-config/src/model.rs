use std::sync::Arc;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use crate::{ConcurrentOverride, RateOverride, SourceOverrides};
use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64};

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub entry_points: BTreeMap<String, EntryPoint>,
    #[serde(default)]
    pub certificates_resolvers: BTreeMap<String, CertResolver>,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub admin: AdminConfig,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub observe: ObserveConfig,
    #[serde(default, skip_serializing_if = "TrafficProtection::is_empty")]
    pub traffic_protection: TrafficProtection,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub docker_discovery: BTreeMap<String, DockerApproval>,
    /// Last host and destination assigned by managed route attachment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub managed_routes: BTreeMap<String, ManagedRoute>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManagedRoute {
    pub host: String,
    pub upstream: String,
}

impl Default for Config {
    fn default() -> Self {
        let mut entry_points = BTreeMap::new();
        entry_points.insert(
            "web".into(),
            EntryPoint {
                connection_limits: Default::default(),
                address: "127.0.0.1:8080".into(),
                tcp: None,
                proxy_protocol: None,
                http: EntryPointHttp {
                    redirections: Some(Redirections {
                        entry_point: Some(EntryRedirect {
                            to: "websecure".into(),
                            scheme: "https".into(),
                            permanent: true,
                        }),
                    }),
                    tls: None,
                    max_body_bytes: 32 * 1024 * 1024,
                    disable_body_limit: false,
                    concurrency_overrides: Default::default(),
                },
            },
        );
        entry_points.insert(
            "websecure".into(),
            EntryPoint {
                connection_limits: Default::default(),
                address: "127.0.0.1:8443".into(),
                tcp: None,
                proxy_protocol: None,
                http: EntryPointHttp {
                    redirections: None,
                    tls: Some(EntrypointTls::default()),
                    max_body_bytes: 32 * 1024 * 1024,
                    disable_body_limit: false,
                    concurrency_overrides: Default::default(),
                },
            },
        );
        Self {
            entry_points,
            certificates_resolvers: BTreeMap::new(),
            http: HttpConfig::default(),
            admin: AdminConfig::default(),
            trusted_proxies: Vec::new(),
            observe: ObserveConfig::default(),
            traffic_protection: TrafficProtection::default(),
            docker_discovery: BTreeMap::new(),
            managed_routes: BTreeMap::new(),
        }
    }
}

pub const DOCKER_DISCOVERY_GROUPS: usize = 32;
pub const DOCKER_DISCOVERY_REPLICAS: usize = 16;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiscoveryEngine {
    #[default]
    Docker,
    Podman,
}

impl DiscoveryEngine {
    fn is_docker(&self) -> bool {
        *self == Self::Docker
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiscoveryNetwork {
    pub name: String,
    pub id: String,
    pub addresses: Vec<std::net::IpAddr>,
}

impl DiscoveryNetwork {
    pub fn valid_name(name: &str) -> bool {
        (1..=64).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
            && !matches!(name, "bridge" | "podman" | "host" | "none" | "pasta" | "slirp4netns")
    }

    pub fn valid_id(id: &str) -> bool {
        id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    pub fn private_address(address: std::net::IpAddr) -> bool {
        match address {
            std::net::IpAddr::V4(address) => address.is_private(),
            std::net::IpAddr::V6(address) => address.is_unique_local(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DockerApproval {
    #[serde(default, skip_serializing_if = "DiscoveryEngine::is_docker")]
    pub engine: DiscoveryEngine,
    pub engine_id: String,
    pub hostname: String,
    pub entry_point: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_resolver: Option<String>,
    pub container_port: u16,
    #[serde(default)]
    pub published_ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<DiscoveryNetwork>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_policy: Option<crate::access::AccessPolicy>,
}

impl DockerApproval {
    pub fn targets(&self) -> Vec<std::net::SocketAddr> {
        use std::net::{Ipv4Addr, SocketAddr};
        match &self.network {
            Some(network) => network.addresses.iter()
                .map(|ip| SocketAddr::new(*ip, self.container_port)).collect(),
            None => self.published_ports.iter()
                .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, *port))).collect(),
        }
    }

    pub fn valid_group(name: &str) -> bool {
        (1..=32).contains(&name.len())
            && name.as_bytes()[0].is_ascii_lowercase()
            && name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            && !name.ends_with('-')
    }

    pub fn valid_hostname(host: &str) -> bool {
        (1..=253).contains(&host.len()) && host.split('.').all(|part| {
            (1..=63).contains(&part.len()) && !part.starts_with('-') && !part.ends_with('-')
                && part.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    }

    pub fn valid_engine_id(id: &str) -> bool {
        (1..=96).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b':')
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WorkloadProfile { Http, Grpc, Static, Database, Stream, Tcp, Worker }

impl WorkloadProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http", Self::Grpc => "grpc", Self::Static => "static",
            Self::Database => "database", Self::Stream => "stream", Self::Tcp => "tcp", Self::Worker => "worker",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkloadMetrics {
    /// Operator-provided Prometheus-compatible HTTP exposition endpoint.
    pub endpoint: String,
    #[serde(default)]
    pub connections: Option<String>,
    #[serde(default)]
    pub operations: Option<String>,
    #[serde(default)]
    pub requests: Option<String>,
    #[serde(default)]
    pub worker_pid_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObserveConfig {
    /// Append one JSON object per request to `data/access.jsonl`.
    #[serde(default)]
    pub access_log: bool,
    /// Keep a bounded, in-memory summary of recent requests for the console.
    #[serde(default)]
    pub request_inspector: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workload_routes: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workload_profiles: BTreeMap<String, WorkloadProfile>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workload_metrics: BTreeMap<String, WorkloadMetrics>,
    /// Requests being handled at once. The next one gets 503 until a slot frees.
    #[serde(default = "default_in_flight")]
    pub max_in_flight: u32,
    /// In-flight requests from one client address. The table is fixed-size.
    #[serde(default = "default_per_client")]
    pub max_in_flight_per_client: u32,
    /// OTLP/HTTP collector. Empty leaves tracing off. `http://host:port/v1/traces`.
    #[serde(default)]
    pub traces: String,
    /// PEM certificate for an HTTPS collector that is not signed by a public CA.
    #[serde(default)]
    pub traces_ca_pem: String,
}

fn default_in_flight() -> u32 {
    4096
}

fn default_per_client() -> u32 {
    256
}

impl Default for ObserveConfig {
    fn default() -> Self {
        Self {
            access_log: false,
            request_inspector: false,
            workload_routes: BTreeMap::new(),
            workload_profiles: BTreeMap::new(),
            workload_metrics: BTreeMap::new(),
            max_in_flight: default_in_flight(),
            max_in_flight_per_client: default_per_client(),
            traces: String::new(),
            traces_ca_pem: String::new(),
        }
    }
}

/// Resource ceilings accept a positive count or the explicit value `off`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum TrafficLimit {
    Count(NonZeroU32),
    Disabled(DisabledLimit),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DisabledLimit {
    Off,
}

impl TrafficLimit {
    pub fn resolve(policy: Option<Self>, default: u32) -> Option<u32> {
        match policy {
            Some(Self::Count(value)) => Some(value.get()),
            Some(Self::Disabled(_)) => None,
            None => Some(default),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TrafficProtection {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_connections: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_connections: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quic_requests: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_connections: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connections_per_ip: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_flight_requests: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_flight_requests_per_ip: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_lockout: Option<LoginLockout>,
}

impl TrafficProtection {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct LoginLockout {
    pub enabled: bool,
    pub failed_attempts: NonZeroU32,
    pub lock_seconds: NonZeroU64,
}

impl Default for LoginLockout {
    fn default() -> Self {
        Self { enabled: true, failed_attempts: NonZeroU32::new(5).unwrap(), lock_seconds: NonZeroU64::new(300).unwrap() }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerConnectionLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub per_ip: Option<TrafficLimit>,
    #[serde(skip_serializing_if = "SourceOverrides::is_empty")]
    pub source_overrides: SourceOverrides<ConcurrentOverride>,
}

impl ListenerConnectionLimits {
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryPoint {
    pub address: String,
    #[serde(default, skip_serializing_if = "ListenerConnectionLimits::is_empty")]
    pub connection_limits: ListenerConnectionLimits,
    #[serde(default)]
    pub http: EntryPointHttp,
    /// When set, this listener is a TLS byte tunnel. HTTP is not spoken on it.
    #[serde(default)]
    pub tcp: Option<EntryPointTcp>,
    /// When set, the first bytes must be a PROXY header from one of these networks.
    #[serde(default)]
    pub proxy_protocol: Option<ProxyProtocol>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyProtocol {
    pub trusted: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryPointTcp {
    /// `host:port` that receives the raw bytes after TLS ends. Keep this on loopback.
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryPointHttp {
    #[serde(default)]
    pub redirections: Option<Redirections>,
    #[serde(default)]
    pub tls: Option<EntrypointTls>,
    /// Reject requests whose `Content-Length` exceeds this. Default 32 MiB.
    #[serde(default = "default_body")]
    pub max_body_bytes: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_body_limit: bool,
    #[serde(default, skip_serializing_if = "SourceOverrides::is_empty")]
    pub concurrency_overrides: SourceOverrides<ConcurrentOverride>,
}

impl Default for EntryPointHttp {
    fn default() -> Self {
        Self {
            redirections: None,
            tls: None,
            max_body_bytes: default_body(),
            disable_body_limit: false,
            concurrency_overrides: Default::default(),
        }
    }
}

fn default_body() -> u64 {
    32 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Redirections {
    #[serde(default)]
    pub entry_point: Option<EntryRedirect>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryRedirect {
    pub to: String,
    #[serde(default = "https_scheme")]
    pub scheme: String,
    #[serde(default = "yes")]
    pub permanent: bool,
}

fn https_scheme() -> String {
    "https".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntrypointTls {
    /// PEM certificates. When set, the handshake requires a client certificate they sign.
    #[serde(default)]
    pub client_ca_pem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertResolver {
    pub acme: AcmeConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AcmeConfig {
    #[serde(default)]
    pub email: String,
    /// `internal`, `letsencrypt`, `letsencrypt-staging`, or an ACME directory URL.
    pub ca: String,
    #[serde(default = "default_storage")]
    pub storage: String,
    #[serde(default)]
    pub http_challenge: Option<HttpChallenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_challenge: Option<DnsChallenge>,
}

fn default_storage() -> String {
    "./data/certs".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpChallenge {
    pub entry_point: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsChallenge {
    /// Name of an operator-configured executable in the daemon environment.
    pub hook_env: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default)]
    pub routers: BTreeMap<String, Router>,
    #[serde(default)]
    pub services: BTreeMap<String, Service>,
    #[serde(default)]
    pub middlewares: BTreeMap<String, Middleware>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Router {
    pub rule: String,
    #[serde(default)]
    pub entry_points: Vec<String>,
    #[serde(default)]
    pub middlewares: Vec<String>,
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_policy: Option<crate::access::AccessPolicy>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub tls: Option<RouterTls>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouterTls {
    #[serde(default)]
    pub cert_resolver: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Service {
    #[serde(default)]
    pub load_balancer: LoadBalancer,
    /// When set, this service picks one of these services. It has no sockets of its own.
    #[serde(default)]
    pub weighted: Option<WeightedSet>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WeightedSet {
    pub services: Vec<WeightedMember>,
    #[serde(default)]
    pub pin: Option<ServicePin>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WeightedMember {
    pub name: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServicePin {
    pub header: String,
    pub value: String,
    pub service: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LoadBalancer {
    #[serde(default)]
    pub strategy: Strategy,
    #[serde(default = "yes")]
    pub pass_host_header: bool,
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
    #[serde(default)]
    pub sticky: Option<Sticky>,
    /// Extra attempts after the first connection failure. Idempotent methods only.
    #[serde(default = "default_retries")]
    pub retries: u32,
    #[serde(default = "default_timeout")]
    pub response_timeout: String,
    /// Upstream read timeout for WebSocket, SSE, gRPC, and the TCP tunnel. Ordinary HTTP keeps `responseTimeout`.
    #[serde(default = "default_stream")]
    pub stream_timeout: String,
    #[serde(default = "default_dial")]
    pub dial_timeout: String,
    /// In-flight requests to one upstream address. Further requests skip it.
    #[serde(default = "default_max_conn")]
    pub max_connections: u32,
    /// Largest upstream response body, in bytes. Zero means no cap.
    #[serde(default)]
    pub max_response_bytes: u64,
    /// Send a PROXY protocol header when a connection to this service opens.
    /// Each client keeps its own connection, so the address stays that client's.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Client certificate and CA for `https://` servers.
    #[serde(default)]
    pub tls: Option<UpstreamTls>,
    pub servers: Vec<UpstreamServer>,
}

fn default_retries() -> u32 {
    1
}
fn default_timeout() -> String {
    "60s".into()
}
fn default_stream() -> String {
    "1h".into()
}
fn default_dial() -> String {
    "3s".into()
}
fn default_max_conn() -> u32 {
    128
}

impl Default for LoadBalancer {
    fn default() -> Self {
        Self {
            strategy: Strategy::RoundRobin,
            pass_host_header: true,
            health_check: None,
            sticky: None,
            retries: default_retries(),
            response_timeout: default_timeout(),
            stream_timeout: default_stream(),
            dial_timeout: default_dial(),
            max_connections: default_max_conn(),
            max_response_bytes: 0,
            proxy_protocol: false,
            tls: None,
            servers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamTls {
    /// PEM certificates the proxy trusts for this service. Empty uses the system roots.
    #[serde(default)]
    pub ca_pem: String,
    /// PEM client certificate the proxy presents. Leaf first.
    #[serde(default)]
    pub cert_pem: String,
    /// PEM private key for `certPem`.
    #[serde(default)]
    pub key_pem: String,
    /// Name to send and check. Empty uses the host in the server URL.
    #[serde(default)]
    pub server_name: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum Strategy {
    #[default]
    RoundRobin,
    LeastConnections,
    Weighted,
    Cookie,
    Random,
    IpHash,
    First,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HealthCheck {
    pub path: String,
    #[serde(default = "default_interval")]
    pub interval: String,
    #[serde(default = "default_health_timeout")]
    pub timeout: String,
    #[serde(default = "default_fails")]
    pub fails: u32,
    /// Empty accepts 200 through 399. Otherwise each item is `200` or `200-299`.
    #[serde(default)]
    pub statuses: Vec<String>,
}

pub fn parse_health_status(text: &str) -> Option<(u16, u16)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some((start, end)) = text.split_once('-') {
        let start = start.trim().parse::<u16>().ok()?;
        let end = end.trim().parse::<u16>().ok()?;
        return (start > 0 && start <= end).then_some((start, end));
    }
    let code = text.parse::<u16>().ok()?;
    (code > 0).then_some((code, code))
}

fn default_interval() -> String {
    "10s".into()
}
fn default_health_timeout() -> String {
    "2s".into()
}
fn default_fails() -> u32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sticky {
    pub cookie: StickyCookie,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StickyCookie {
    #[serde(default = "default_cookie")]
    pub name: String,
}

fn default_cookie() -> String {
    "pinghub_sticky".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamServer {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

fn default_weight() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", untagged)]
pub enum Middleware {
    StripPrefix {
        #[serde(rename = "stripPrefix")]
        strip_prefix: StripPrefix,
    },
    AddPrefix {
        #[serde(rename = "addPrefix")]
        add_prefix: AddPrefix,
    },
    ReplacePath {
        #[serde(rename = "replacePath")]
        replace_path: ReplacePath,
    },
    ReplacePathRegex {
        #[serde(rename = "replacePathRegex")]
        replace_path_regex: ReplacePathRegex,
    },
    StripPrefixRegex {
        #[serde(rename = "stripPrefixRegex")]
        strip_prefix_regex: StripPrefixRegex,
    },
    RedirectScheme {
        #[serde(rename = "redirectScheme")]
        redirect_scheme: RedirectScheme,
    },
    Headers {
        headers: HeadersMw,
    },
    Compress {
        compress: CompressMw,
    },
    BasicAuth {
        #[serde(rename = "basicAuth")]
        basic_auth: BasicAuth,
    },
    IpAllowList {
        #[serde(rename = "ipAllowList")]
        ip_allow_list: IpAllowList,
    },
    IpDenyList {
        #[serde(rename = "ipDenyList")]
        ip_deny_list: IpDenyList,
    },
    RateLimit {
        #[serde(rename = "rateLimit")]
        rate_limit: RateLimit,
    },
    InFlightReq {
        #[serde(rename = "inFlightReq")]
        in_flight_req: InFlightReq,
    },
    MaxBody {
        #[serde(rename = "maxBody")]
        max_body: MaxBody,
    },
    Retry {
        retry: RetryMw,
    },
    Chain {
        chain: Chain,
    },
    ForwardAuth {
        #[serde(rename = "forwardAuth")]
        forward_auth: ForwardAuth,
    },
    ResponseCache {
        #[serde(rename = "responseCache")]
        response_cache: ResponseCache,
    },
    Errors {
        errors: ErrorsMw,
    },
    Mirror {
        mirror: MirrorMw,
    },
    ApiKey {
        #[serde(rename = "apiKey")]
        api_key: ApiKeyMw,
    },
    RedirectRegex {
        #[serde(rename = "redirectRegex")]
        redirect_regex: RedirectRegex,
    },
    Maintenance {
        maintenance: MaintenanceMw,
    },
}

impl Middleware {
    pub fn kind_name(&self) -> &'static str {
        match self {
            Middleware::StripPrefix { .. } => "stripPrefix",
            Middleware::AddPrefix { .. } => "addPrefix",
            Middleware::ReplacePath { .. } => "replacePath",
            Middleware::ReplacePathRegex { .. } => "replacePathRegex",
            Middleware::StripPrefixRegex { .. } => "stripPrefixRegex",
            Middleware::RedirectScheme { .. } => "redirectScheme",
            Middleware::Headers { .. } => "headers",
            Middleware::Compress { .. } => "compress",
            Middleware::BasicAuth { .. } => "basicAuth",
            Middleware::IpAllowList { .. } => "ipAllowList",
            Middleware::IpDenyList { .. } => "ipDenyList",
            Middleware::RateLimit { .. } => "rateLimit",
            Middleware::InFlightReq { .. } => "inFlightReq",
            Middleware::MaxBody { .. } => "maxBody",
            Middleware::Retry { .. } => "retry",
            Middleware::Chain { .. } => "chain",
            Middleware::ForwardAuth { .. } => "forwardAuth",
            Middleware::ResponseCache { .. } => "responseCache",
            Middleware::Errors { .. } => "errors",
            Middleware::Mirror { .. } => "mirror",
            Middleware::ApiKey { .. } => "apiKey",
            Middleware::RedirectRegex { .. } => "redirectRegex",
            Middleware::Maintenance { .. } => "maintenance",
        }
    }

    /// A copy safe to send to the browser. Basic-auth passwords are removed.
    pub fn redacted(&self) -> Self {
        let mut clone = self.clone();
        if let Middleware::BasicAuth { basic_auth } = &mut clone {
            basic_auth.users = basic_auth
                .users
                .iter()
                .map(|user| {
                    let name = user.split_once(':').map(|(name, _)| name).unwrap_or(user);
                    format!("{name}:***")
                })
                .collect();
        }
        if let Middleware::ApiKey { api_key } = &mut clone {
            api_key.keys = api_key.keys.iter().map(|key| redact_key(key)).collect();
        }
        clone
    }
}

fn redact_key(key: &str) -> String {
    let prefix: String = key.chars().take(4).collect();
    if prefix.chars().count() < 4 {
        "***".into()
    } else {
        format!("{prefix}:***")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StripPrefix {
    pub prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AddPrefix {
    pub prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplacePath {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplacePathRegex {
    pub regex: String,
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StripPrefixRegex {
    pub regex: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RedirectScheme {
    pub scheme: String,
    #[serde(default = "yes")]
    pub permanent: bool,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeadersMw {
    #[serde(default)]
    pub custom_request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub custom_response_headers: BTreeMap<String, String>,
    /// Upstream response headers to drop before Pinghub adds its own.
    #[serde(default)]
    pub hidden_response_headers: Vec<String>,
    #[serde(default)]
    pub sts_seconds: Option<u64>,
    #[serde(default)]
    pub content_type_nosniff: bool,
    #[serde(default)]
    pub frame_deny: bool,
    #[serde(default)]
    pub referrer_policy: Option<String>,
    #[serde(default)]
    pub access_control_allow_origin_list: Vec<String>,
    #[serde(default)]
    pub access_control_allow_methods: Vec<String>,
    #[serde(default)]
    pub access_control_allow_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompressMw {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BasicAuth {
    /// `user:password` entries. The admin API never returns the password.
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpAllowList {
    pub source_range: Vec<String>,
    /// Parsed once when the route is compiled. Empty means the ranges have not been sealed yet.
    #[serde(skip, default = "empty_nets")]
    pub nets: Arc<[IpNet]>,
}

fn empty_nets() -> Arc<[IpNet]> {
    Arc::from([])
}

impl PartialEq for IpAllowList {
    fn eq(&self, other: &Self) -> bool {
        self.source_range == other.source_range
    }
}

impl IpAllowList {
    pub fn new(source_range: Vec<String>) -> Self {
        let mut list = Self { source_range, nets: empty_nets() };
        list.seal();
        list
    }

    /// Parse `source_range` into `nets` so a request does not parse or lock.
    pub fn seal(&mut self) {
        if !self.nets.is_empty() || self.source_range.is_empty() {
            return;
        }
        self.nets = seal_nets(&self.source_range);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IpDenyList {
    pub source_range: Vec<String>,
    #[serde(skip, default = "empty_nets")]
    pub nets: Arc<[IpNet]>,
}

impl PartialEq for IpDenyList {
    fn eq(&self, other: &Self) -> bool {
        self.source_range == other.source_range
    }
}

impl IpDenyList {
    pub fn new(source_range: Vec<String>) -> Self {
        let mut list = Self { source_range, nets: empty_nets() };
        list.seal();
        list
    }

    pub fn seal(&mut self) {
        if !self.nets.is_empty() || self.source_range.is_empty() {
            return;
        }
        self.nets = seal_nets(&self.source_range);
    }
}

fn seal_nets(ranges: &[String]) -> Arc<[IpNet]> {
    ranges
        .iter()
        .filter_map(|raw| raw.parse::<IpNet>().ok().or_else(|| raw.parse::<std::net::IpAddr>().ok().map(IpNet::from)))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimit {
    /// Sustained requests per second for each client address.
    pub average: u32,
    /// Burst above the sustained rate.
    #[serde(default)]
    pub burst: u32,
    /// Status returned when the client is over the limit. Nginx calls this `limit_req_status`.
    #[serde(default = "default_limit_status")]
    pub status: u16,
    #[serde(default, skip_serializing_if = "SourceOverrides::is_empty")]
    pub source_overrides: SourceOverrides<RateOverride>,
}

fn default_limit_status() -> u16 {
    429
}


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InFlightReq {
    pub amount: u32,
}

/// Largest request body this route accepts. The entry point cap still applies, so a route can only be stricter.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MaxBody {
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetryMw {
    pub attempts: u32,
    /// Empty keeps 502, 503, and 504. Each item is `500` or `http_500`.
    #[serde(default)]
    pub statuses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Chain {
    pub middlewares: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ForwardAuth {
    /// `http://auth-service/verify`. Each check opens its own connection.
    pub address: String,
    /// Copied from the auth response onto the upstream request. Inbound copies are removed first.
    #[serde(default)]
    pub auth_response_headers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResponseCache {
    /// Used when the origin sends no freshness lifetime. `s-maxage` and `max-age` win when they are shorter.
    #[serde(default = "default_cache_ttl")]
    pub ttl_seconds: u64,
    #[serde(default = "default_cache_object")]
    pub max_object_bytes: u64,
    #[serde(default = "default_cache_entries")]
    pub max_entries: u32,
}

fn default_cache_ttl() -> u64 {
    30
}

fn default_cache_object() -> u64 {
    256 * 1024
}

fn default_cache_entries() -> u32 {
    128
}

impl Default for ResponseCache {
    fn default() -> Self {
        Self {
            ttl_seconds: default_cache_ttl(),
            max_object_bytes: default_cache_object(),
            max_entries: default_cache_entries(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ErrorsMw {
    /// `404`, `500-599`. The status sent to the client stays the origin status.
    pub status: Vec<String>,
    /// HTML or text. `{status}` is replaced. Empty uses a short built-in page.
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorMw {
    /// `http://host[:port]/path`. One new connection. The mirror response is discarded.
    pub address: String,
    /// Share of requests to copy, from 1 to 100.
    #[serde(default = "full_percent")]
    pub percent: u8,
    /// A request that already has a body is never copied, so the primary upload stays intact.
    #[serde(default)]
    pub include_body: bool,
}

fn full_percent() -> u8 {
    100
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiKeyMw {
    /// Compared with this header. `authorization` also accepts `Bearer <key>`.
    #[serde(default = "default_api_header")]
    pub header: String,
    pub keys: Vec<String>,
}

fn default_api_header() -> String {
    "x-api-key".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RedirectRegex {
    pub pattern: String,
    pub replacement: String,
    #[serde(default = "yes")]
    pub permanent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MaintenanceMw {
    #[serde(default = "default_retry_after")]
    pub retry_after: u64,
    /// `{retry}` is replaced with the retry delay in seconds.
    #[serde(default)]
    pub body: String,
}

fn default_retry_after() -> u64 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default = "default_admin_addr")]
    pub address: String,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            address: default_admin_addr(),
        }
    }
}

fn default_admin_addr() -> String {
    "127.0.0.1:9080".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn middleware_json_uses_camel_case_keys() {
        let raw = r#"{"basicAuth":{"users":["ada:secret"]}}"#;
        let parsed: Middleware = serde_json::from_str(raw).unwrap();
        assert!(matches!(parsed, Middleware::BasicAuth { .. }));
        assert_eq!(serde_json::to_string(&parsed).unwrap(), raw);

        let listed: Middleware = serde_json::from_str(r#"{"ipAllowList":{"sourceRange":["10.0.0.0/8"]}}"#).unwrap();
        assert!(matches!(listed, Middleware::IpAllowList { .. }));
    }
}
