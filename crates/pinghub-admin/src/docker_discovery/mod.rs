use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router as Api};
use pinghub_config::{
    Config, DockerApproval, LoadBalancer, Router, RouterTls, Service, UpstreamServer,
    DOCKER_DISCOVERY_GROUPS,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;

use crate::{commit_locked, msg, Admin};

mod engine;

const REFRESH: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const REVIEW_AGE: Duration = Duration::from_secs(60);

pub(crate) struct Discovery {
    endpoint: Option<String>,
    invalid_endpoint: bool,
    operation: Mutex<()>,
    runtime: Mutex<Runtime>,
}

#[derive(Default)]
struct Runtime {
    connected: Option<bool>,
    issue: Option<&'static str>,
    pending_absence: BTreeMap<String, DockerApproval>,
    held: BTreeMap<String, &'static str>,
    next_review: u64,
    review: Option<Review>,
}

impl Discovery {
    pub(crate) fn from_env() -> Self {
        let setting = std::env::var("PINGHUB_DOCKER_DISCOVERY_HOST")
            .ok()
            .filter(|value| !value.is_empty());
        let invalid_endpoint = setting
            .as_deref()
            .is_some_and(|endpoint| !engine::local_endpoint(endpoint));
        let endpoint = setting.filter(|_| !invalid_endpoint);
        Self {
            endpoint,
            invalid_endpoint,
            operation: Mutex::new(()),
            runtime: Mutex::new(Runtime::default()),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.endpoint.is_some()
    }

    pub(crate) async fn diagnostic(&self) -> (&'static str, &'static str) {
        let Some(endpoint) = &self.endpoint else {
            return if self.invalid_endpoint {
                ("warning", "The configured Docker endpoint is invalid.")
            } else {
                ("skipped", "Docker discovery is disabled.")
            };
        };
        let Ok(_operation) = self.operation.try_lock() else {
            return ("skipped", "An inventory check is already in progress. Run again to check connectivity.");
        };
        match tokio::time::timeout(Duration::from_secs(3), engine::identity(endpoint)).await {
            Ok(Ok(_)) => ("pass", "The configured Docker engine responded."),
            _ => ("fail", "The configured Docker engine did not respond."),
        }
    }

    async fn scan(&self) -> Result<Inventory, &'static str> {
        let Some(endpoint) = &self.endpoint else {
            return Err("Enable the local Docker discovery endpoint first.");
        };
        let scan = engine::inventory(endpoint).await;
        let mut runtime = self.runtime.lock().await;
        runtime.connected = Some(scan.is_ok());
        runtime.issue = scan.as_ref().err().copied();
        if scan.is_err() {
            runtime.pending_absence.clear();
        }
        scan
    }
}

struct Inventory {
    engine: String,
    groups: BTreeMap<String, Group>,
    ignored: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Group {
    hostname: Option<String>,
    container_port: Option<u16>,
    members: Vec<(String, u16)>,
    blocked: Option<&'static str>,
}

impl Group {
    fn block(&mut self, reason: &'static str) {
        self.blocked.get_or_insert(reason);
    }

    fn ports(&self) -> Vec<u16> {
        let mut ports: Vec<_> = self.members.iter().map(|(_, port)| *port).collect();
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Listener {
    entry_point: String,
    cert_resolver: Option<String>,
}

#[derive(Clone)]
struct Review {
    id: u64,
    created: Instant,
    listener: Listener,
    engine: String,
    groups: BTreeMap<String, Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Choice {
    preview_id: u64,
    service: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    service: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Candidate<'a> {
    service: &'a str,
    hostname: Option<&'a str>,
    container_port: Option<u16>,
    published_ports: Vec<u16>,
    blocked: Option<&'static str>,
    managed: bool,
}

pub(crate) fn routes(app: Api<Arc<Admin>>) -> Api<Arc<Admin>> {
    app.route("/api/docker-discovery", get(status))
        .route("/api/docker-discovery/preview", post(preview))
        .route("/api/docker-discovery/approve", post(approve))
        .route("/api/docker-discovery/release", post(release))
}

async fn status(State(state): State<Arc<Admin>>) -> Response {
    let discovery = &state.docker_discovery;
    let runtime = discovery.runtime.lock().await;
    let snapshot = state.snapshot.load();
    let config = &snapshot.config;
    let entry_points: Vec<_> = config
        .entry_points
        .iter()
        .filter(|(_, entry)| {
            entry.tcp.is_none()
                && !entry
                    .http
                    .redirections
                    .as_ref()
                    .is_some_and(|redirects| redirects.entry_point.is_some())
        })
        .map(|(name, entry)| json!({"name":name,"tls":entry.http.tls.is_some()}))
        .collect();
    let managed: Vec<_> = config
        .docker_discovery
        .iter()
        .map(|(name, approval)| {
            let warning = if !owns(config, name, approval) {
                Some("The generated route was edited. Automatic changes are suspended.")
            } else if !discovery.enabled() {
                Some("Discovery is disabled. The last applied route is retained.")
            } else if runtime.connected == Some(false) {
                Some("Docker is disconnected. The last applied route is retained.")
            } else {
                runtime.held.get(name).copied()
            };
            json!({
                "service":name, "hostname":approval.hostname, "entryPoint":approval.entry_point,
                "publishedPorts":approval.published_ports,"warning":warning,
            })
        })
        .collect();
    let phase = match (discovery.enabled(), runtime.connected) {
        (false, _) => "disabled",
        (true, None) => "idle",
        (true, Some(true)) => "connected",
        (true, Some(false)) => "disconnected",
    };
    let issue = if discovery.invalid_endpoint {
        Some("Configure a local Unix socket or Windows named pipe for Docker discovery.")
    } else {
        runtime.issue
    };
    Json(json!({
        "enabled":discovery.enabled(), "phase":phase, "issue":issue, "managed":managed,
        "entryPoints":entry_points, "certResolvers":config.certificates_resolvers.keys().collect::<Vec<_>>(),
    })).into_response()
}

async fn preview(State(state): State<Arc<Admin>>, Json(listener): Json<Listener>) -> Response {
    if let Err(reason) = listener_ready(&state.snapshot.load().config, &listener) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, reason);
    }
    let Ok(_guard) = state.docker_discovery.operation.try_lock() else {
        return busy();
    };
    let inventory = match state.docker_discovery.scan().await {
        Ok(found) => found,
        Err(reason) => return error(StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    let snapshot = state.snapshot.load_full();
    let config = &snapshot.config;
    if let Err(reason) = listener_ready(config, &listener) {
        return error(StatusCode::CONFLICT, reason);
    }
    let mut runtime = state.docker_discovery.runtime.lock().await;
    runtime.next_review += 1;
    let id = runtime.next_review;
    let rows: Vec<_> = inventory
        .groups
        .iter()
        .map(|(name, group)| {
            let managed = config.docker_discovery.contains_key(name);
            Candidate {
                service: name,
                hostname: group.hostname.as_deref(),
                container_port: group.container_port,
                published_ports: group.ports(),
                blocked: review_blocker(config, &listener, &inventory, name, group),
                managed,
            }
        })
        .collect();
    let result =
        Json(json!({"id":id,"listener":listener,"candidates":rows,"ignored":inventory.ignored}))
            .into_response();
    runtime.review = Some(Review {
        id,
        created: Instant::now(),
        listener,
        engine: inventory.engine,
        groups: inventory.groups,
    });
    result
}

async fn approve(State(state): State<Arc<Admin>>, Json(choice): Json<Choice>) -> Response {
    let Ok(_operation) = state.docker_discovery.operation.try_lock() else {
        return busy();
    };
    let review = state.docker_discovery.runtime.lock().await.review.clone();
    let Some(review) = review
        .filter(|review| review.id == choice.preview_id && review.created.elapsed() < REVIEW_AGE)
    else {
        return error(
            StatusCode::CONFLICT,
            "The preview expired or changed. Preview the route again.",
        );
    };
    let inventory = match state.docker_discovery.scan().await {
        Ok(found) => found,
        Err(reason) => return error(StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    let Some(group) = inventory.groups.get(&choice.service).filter(|group| {
        review.engine == inventory.engine && review.groups.get(&choice.service) == Some(*group)
    }) else {
        return error(
            StatusCode::CONFLICT,
            "Docker changed since review. Preview the route again.",
        );
    };
    let ports = group.ports();
    {
        let config = &state.snapshot.load().config;
        if let Some(reason) =
            review_blocker(config, &review.listener, &inventory, &choice.service, group)
        {
            return error(StatusCode::CONFLICT, reason);
        }
    }
    if !engine::reachable(&ports).await {
        return error(
            StatusCode::CONFLICT,
            "An upstream is unreachable. Existing routes were retained.",
        );
    }
    let _write = state.write.lock().await;
    if review.created.elapsed() >= REVIEW_AGE {
        return error(
            StatusCode::CONFLICT,
            "The preview expired. Preview the route again.",
        );
    }
    let mut config = state.snapshot.load().config.clone();
    if let Some(reason) = review_blocker(
        &config,
        &review.listener,
        &inventory,
        &choice.service,
        group,
    ) {
        return error(StatusCode::CONFLICT, reason);
    }
    let approval = DockerApproval {
        engine_id: inventory.engine.clone(),
        hostname: group.hostname.clone().unwrap_or_default(),
        entry_point: review.listener.entry_point,
        cert_resolver: review.listener.cert_resolver,
        container_port: group.container_port.unwrap_or_default(),
        published_ports: ports,
        access_policy: config.docker_discovery.get(&choice.service).and_then(|approval| approval.access_policy.clone()),
    };
    install(&mut config, &choice.service, approval);
    let result = commit_locked(&state, config).await;
    if result.status().is_success() {
        return Json(json!({"message":"The approved Docker route is active."})).into_response();
    }
    result
}

async fn release(State(state): State<Arc<Admin>>, Json(choice): Json<Release>) -> Response {
    let _write = state.write.lock().await;
    let mut config = state.snapshot.load().config.clone();
    if config.docker_discovery.remove(&choice.service).is_none() {
        return error(
            StatusCode::NOT_FOUND,
            "No Docker approval exists for this service.",
        );
    }
    let result = commit_locked(&state, config).await;
    if result.status().is_success() {
        return Json(
            json!({"message":"Docker management released. The existing route was retained."}),
        )
        .into_response();
    }
    result
}

pub(crate) async fn watch(state: Arc<Admin>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
        if state.snapshot.load().config.docker_discovery.is_empty() {
            delay = REFRESH;
            continue;
        }
        let Ok(_operation) = state.docker_discovery.operation.try_lock() else {
            delay = REFRESH;
            continue;
        };
        match state.docker_discovery.scan().await {
            Ok(inventory) => {
                if *shutdown.borrow() {
                    return;
                }
                update(&state, inventory).await;
                delay = REFRESH;
            }
            Err(_) => delay = (delay.max(REFRESH) * 2).min(MAX_BACKOFF),
        }
    }
}

async fn update(state: &Arc<Admin>, inventory: Inventory) {
    let snapshot = state.snapshot.load_full();
    let mut runtime = state.docker_discovery.runtime.lock().await;
    let previously_absent = std::mem::take(&mut runtime.pending_absence);
    let mut pending_absence = BTreeMap::new();
    let mut held = BTreeMap::new();
    let mut changes = Vec::new();
    drop(runtime);
    for (name, approval) in &snapshot.config.docker_discovery {
        let desired = match next_ports(&snapshot.config, &inventory, name, approval) {
            Ok(ports) => ports,
            Err(reason) => {
                held.insert(name.clone(), reason);
                continue;
            }
        };
        if desired == approval.published_ports {
            continue;
        }
        if desired.is_empty() && previously_absent.get(name) != Some(approval) {
            pending_absence.insert(name.clone(), approval.clone());
            held.insert(
                name.clone(),
                "Waiting for another complete scan before withdrawing the route.",
            );
            continue;
        }
        let fresh = desired
            .iter()
            .copied()
            .filter(|port| !approval.published_ports.contains(port))
            .collect::<Vec<_>>();
        if !engine::reachable(&fresh).await {
            held.insert(
                name.clone(),
                "A replacement upstream is unreachable. The last route was retained.",
            );
            continue;
        }
        changes.push((name.clone(), approval.clone(), desired));
    }
    if !changes.is_empty() {
        let _write = state.write.lock().await;
        let mut config = state.snapshot.load().config.clone();
        let mut applied = Vec::new();
        for (name, mut approval, ports) in changes {
            if config.docker_discovery.get(&name) == Some(&approval)
                && next_ports(&config, &inventory, &name, &approval).is_ok_and(|next| next == ports)
            {
                approval.published_ports = ports;
                install(&mut config, &name, approval);
                applied.push(name);
            }
        }
        if !applied.is_empty() && !commit_locked(state, config).await.status().is_success() {
            for name in applied {
                held.insert(
                    name,
                    "The route update could not be applied. The last route was retained.",
                );
            }
        }
    }
    let mut runtime = state.docker_discovery.runtime.lock().await;
    runtime.pending_absence = pending_absence;
    runtime.held = held;
}

fn next_ports(
    config: &Config,
    inventory: &Inventory,
    name: &str,
    approval: &DockerApproval,
) -> Result<Vec<u16>, &'static str> {
    if approval.engine_id != inventory.engine {
        return Err("The Docker engine identity changed. The last route was retained.");
    }
    if !owns(config, name, approval) {
        return Err("The generated route was edited. Automatic changes are suspended.");
    }
    let listener = Listener {
        entry_point: approval.entry_point.clone(),
        cert_resolver: approval.cert_resolver.clone(),
    };
    listener_ready(config, &listener)?;
    let Some(group) = inventory.groups.get(name) else {
        return Ok(Vec::new());
    };
    if let Some(reason) = group.blocked {
        return Err(reason);
    }
    if group.hostname.as_ref() != Some(&approval.hostname)
        || group.container_port != Some(approval.container_port)
    {
        return Err(
            "The approved hostname or container port changed. The last route was retained.",
        );
    }
    if host_conflict(
        config,
        &approval.hostname,
        &approval.entry_point,
        &object_name(name),
    ) {
        return Err("Another route can match the hostname. The last route was retained.");
    }
    Ok(group.ports())
}

fn review_blocker(
    config: &Config,
    listener: &Listener,
    inventory: &Inventory,
    name: &str,
    group: &Group,
) -> Option<&'static str> {
    if let Some(reason) = group.blocked {
        return Some(reason);
    }
    if let Err(reason) = listener_ready(config, listener) {
        return Some(reason);
    }
    if config.docker_discovery.contains_key(name) {
        return Some("This service already has a Docker approval.");
    }
    if config.docker_discovery.len() >= DOCKER_DISCOVERY_GROUPS {
        return Some("The maximum of 32 approved Docker services has been reached.");
    }
    let object = object_name(name);
    if config.http.routers.contains_key(&object)
        || config.http.services.contains_key(&object)
        || referenced(config, &object)
    {
        return Some("The generated router or service name is already in use.");
    }
    let Some(host) = group.hostname.as_deref() else {
        return Some("Supply an exact hostname before approving the route.");
    };
    if inventory
        .groups
        .iter()
        .any(|(other, item)| other != name && item.hostname.as_deref() == Some(host))
    {
        return Some("Multiple Docker service groups claim this hostname.");
    }
    if host_conflict(config, host, &listener.entry_point, &object) {
        return Some("An existing route can match this hostname on the selected entrypoint.");
    }
    // An approved route can be temporarily withdrawn while its containers are
    // stopped. Its hostname is still reserved for when the group returns.
    if config
        .docker_discovery
        .values()
        .any(|approval| approval.hostname == host && approval.entry_point == listener.entry_point)
    {
        return Some("Another Docker approval already reserves this hostname.");
    }
    None
}

fn listener_ready(config: &Config, listener: &Listener) -> Result<(), &'static str> {
    let Some(entry) = config.entry_points.get(&listener.entry_point) else {
        return Err("Select an existing HTTP entrypoint.");
    };
    if entry.tcp.is_some()
        || entry
            .http
            .redirections
            .as_ref()
            .is_some_and(|redirects| redirects.entry_point.is_some())
    {
        return Err("Select an entrypoint that serves HTTP routes directly.");
    }
    match (entry.http.tls.is_some(), &listener.cert_resolver) {
        (true, Some(resolver)) if config.certificates_resolvers.contains_key(resolver) => Ok(()),
        (true, _) => Err("Select a configured certificate resolver for HTTPS."),
        (false, None) => Ok(()),
        (false, Some(_)) => Err("Select an HTTPS entrypoint to use a certificate resolver."),
    }
}

fn host_conflict(config: &Config, host: &str, entry_point: &str, object: &str) -> bool {
    config.http.routers.iter().any(|(name, router)| {
        name != object
            && (router.entry_points.is_empty()
                || router.entry_points.iter().any(|entry| entry == entry_point))
            && pinghub_match::parse(&router.rule)
                .map_or(true, |rule| !pinghub_match::misses_host(&rule, host))
    })
}

fn referenced(config: &Config, object: &str) -> bool {
    config
        .http
        .routers
        .iter()
        .any(|(name, router)| name != object && router.service == object)
        || config
            .http
            .services
            .values()
            .filter_map(|service| service.weighted.as_ref())
            .any(|set| set.services.iter().any(|member| member.name == object))
}

fn owns(config: &Config, name: &str, approval: &DockerApproval) -> bool {
    let object = object_name(name);
    if referenced(config, &object) {
        return false;
    }
    let router = config.http.routers.get(&object);
    let service = config.http.services.get(&object);
    if approval.published_ports.is_empty() {
        router.is_none() && service.is_none()
    } else {
        router == Some(&generated_router(&object, approval))
            && service == Some(&generated_service(approval))
    }
}

pub(crate) fn object_name(name: &str) -> String {
    format!("docker-discovery-{name}")
}

fn generated_router(object: &str, approval: &DockerApproval) -> Router {
    Router {
        access_policy: approval.access_policy.clone(),
        rule: format!("Host(`{}`) && PathPrefix(`/`)", approval.hostname),
        entry_points: vec![approval.entry_point.clone()],
        service: object.to_owned(),
        middlewares: Vec::new(),
        priority: None,
        tls: approval.cert_resolver.clone().map(|resolver| RouterTls {
            cert_resolver: Some(resolver),
        }),
    }
}

fn generated_service(approval: &DockerApproval) -> Service {
    let servers = approval
        .published_ports
        .iter()
        .map(|port| UpstreamServer {
            url: format!("http://127.0.0.1:{port}"),
            weight: 1,
        })
        .collect();
    Service {
        load_balancer: LoadBalancer {
            servers,
            ..LoadBalancer::default()
        },
        weighted: None,
    }
}

fn install(config: &mut Config, name: &str, approval: DockerApproval) {
    let object = object_name(name);
    if approval.published_ports.is_empty() {
        config.http.routers.remove(&object);
        config.http.services.remove(&object);
    } else {
        config
            .http
            .routers
            .insert(object.clone(), generated_router(&object, &approval));
        config
            .http
            .services
            .insert(object, generated_service(&approval));
    }
    config.docker_discovery.insert(name.to_owned(), approval);
}

fn busy() -> Response {
    error(
        StatusCode::CONFLICT,
        "A Docker inventory check is already in progress. Try again shortly.",
    )
}

fn error(code: StatusCode, reason: &'static str) -> Response {
    (code, Json(msg(reason))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> Config {
        let mut config = Config::default();
        config
            .entry_points
            .get_mut("web")
            .unwrap()
            .http
            .redirections = None;
        config
    }

    fn approval() -> DockerApproval {
        DockerApproval {
            access_policy: None,
            engine_id: "engine-one".into(),
            hostname: "site.test".into(),
            entry_point: "web".into(),
            cert_resolver: None,
            container_port: 8080,
            published_ports: vec![41200],
        }
    }

    #[test]
    fn ordinary_and_wildcard_routes_are_protected() {
        let approved = approval();
        let mut config = config();
        let mut router = generated_router("manual", &approved);
        router.rule = "Host(`*.test`) && PathPrefix(`/docs`)".into();
        config.http.routers.insert("manual".into(), router);
        assert!(host_conflict(
            &config,
            "site.test",
            "web",
            "docker-discovery-site"
        ));
        assert!(!host_conflict(
            &config,
            "site.test",
            "websecure",
            "docker-discovery-site"
        ));
        assert!(!host_conflict(
            &config,
            "other.localhost",
            "web",
            "docker-discovery-site"
        ));
        config.http.routers.get_mut("manual").unwrap().rule = "PathPrefix(`/`)".into();
        assert!(host_conflict(
            &config,
            "other.localhost",
            "web",
            "docker-discovery-site"
        ));
    }

    #[test]
    fn a_different_engine_or_manual_edit_preserves_the_applied_route() {
        let mut config = config();
        let approved = approval();
        install(&mut config, "site", approved.clone());
        let mut inventory = Inventory {
            engine: "engine-two".into(),
            groups: BTreeMap::new(),
            ignored: 0,
        };
        assert!(next_ports(&config, &inventory, "site", &approved).is_err());
        inventory.engine = approved.engine_id.clone();
        assert_eq!(
            next_ports(&config, &inventory, "site", &approved).unwrap(),
            Vec::<u16>::new()
        );
        config
            .http
            .routers
            .get_mut("docker-discovery-site")
            .unwrap()
            .priority = Some(1);
        assert!(next_ports(&config, &inventory, "site", &approved).is_err());
        assert_eq!(config.docker_discovery["site"].published_ports, [41200]);
    }

    #[test]
    fn approvals_round_trip_with_the_existing_config_formats() {
        let mut config = config();
        let approved = approval();
        install(&mut config, "site", approved.clone());
        let yaml = serde_yaml::to_string(&config).unwrap();
        let restored = pinghub_config::load_yaml(&yaml).unwrap();
        assert!(owns(&restored, "site", &approved));
        let legacy = pinghub_config::from_nginx(&pinghub_config::to_nginx(&config)).unwrap();
        assert_eq!(legacy.docker_discovery, config.docker_discovery);
        assert_eq!(legacy.http.routers, config.http.routers);
        assert_eq!(legacy.http.services, config.http.services);
        assert!(owns(&legacy, "site", &approved));
    }
}
