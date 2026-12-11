use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router as Api};
use pinghub_config::{
    Config, DiscoveryEngine, DiscoveryNetwork, DockerApproval, LoadBalancer, Router, RouterTls,
    Service, UpstreamServer, DOCKER_DISCOVERY_GROUPS,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Mutex;

use crate::{commit_locked, msg, Admin};

mod engine;
#[cfg(unix)]
mod socket;

const REFRESH: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const REVIEW_AGE: Duration = Duration::from_secs(60);
const MAX_NETWORKS: usize = 8;

pub(crate) struct Discovery {
    engine: Option<engine::Engine>,
    issue: Option<&'static str>,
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
        let host = std::env::var("PINGHUB_DISCOVERY_HOST")
            .ok()
            .or_else(|| std::env::var("PINGHUB_DOCKER_DISCOVERY_HOST").ok());
        let kind = std::env::var("PINGHUB_DISCOVERY_ENGINE").ok();
        let networks = std::env::var("PINGHUB_DISCOVERY_NETWORKS").ok();
        let (engine, issue) = match settings(host, kind.as_deref(), networks.as_deref()) {
            Ok(engine) => (engine, None),
            Err(issue) => (None, Some(issue)),
        };
        Self {
            engine,
            issue,
            operation: Mutex::new(()),
            runtime: Mutex::new(Runtime::default()),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.engine.is_some()
    }

    pub(crate) fn diagnostic_title(&self) -> &'static str {
        match self.engine.as_ref().map(|engine| engine.kind) {
            Some(DiscoveryEngine::Podman) => "Podman connectivity",
            _ => "Docker connectivity",
        }
    }

    pub(crate) async fn diagnostic(&self) -> (&'static str, &'static str) {
        let Some(engine) = &self.engine else {
            return self
                .issue
                .map_or(("skipped", "Container discovery is disabled."), |issue| {
                    ("warning", issue)
                });
        };
        let Ok(_operation) = self.operation.try_lock() else {
            return (
                "skipped",
                "An inventory check is already in progress. Run again to check connectivity.",
            );
        };
        match tokio::time::timeout(Duration::from_secs(3), engine.identity()).await {
            Ok(Ok(_)) => ("pass", "The configured container engine responded."),
            _ => ("fail", "The configured container engine did not respond."),
        }
    }

    async fn scan(&self) -> Result<Inventory, &'static str> {
        let Some(engine) = &self.engine else {
            return Err("Enable a local container discovery endpoint first.");
        };
        let scan = engine.inventory().await;
        let mut runtime = self.runtime.lock().await;
        runtime.connected = Some(scan.is_ok());
        runtime.issue = scan.as_ref().err().copied();
        if scan.is_err() {
            runtime.pending_absence.clear();
        }
        scan
    }
}

fn settings(
    host: Option<String>,
    kind: Option<&str>,
    networks: Option<&str>,
) -> Result<Option<engine::Engine>, &'static str> {
    let kind = match kind.unwrap_or("docker") {
        "docker" => DiscoveryEngine::Docker,
        "podman" => DiscoveryEngine::Podman,
        _ => return Err("Choose docker or podman for PINGHUB_DISCOVERY_ENGINE."),
    };
    let networks: BTreeSet<_> = networks
        .filter(|value| !value.trim().is_empty())
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_owned())
        .collect();
    if networks.len() > MAX_NETWORKS
        || networks
            .iter()
            .any(|name| !DiscoveryNetwork::valid_name(name))
    {
        return Err("Name up to eight custom bridges in PINGHUB_DISCOVERY_NETWORKS.");
    }
    let Some(endpoint) = host.filter(|value| !value.is_empty()) else {
        return if networks.is_empty() {
            Ok(None)
        } else {
            Err("Configure a local engine socket for private discovery.")
        };
    };
    if !engine::local_endpoint(&endpoint) {
        return Err("Configure a local Unix socket or Docker named pipe for container discovery.");
    }
    if (kind == DiscoveryEngine::Podman || !networks.is_empty())
        && (!cfg!(unix) || engine::unix_socket(&endpoint).is_none())
    {
        return Err("Podman and private bridge discovery require a local Unix socket.");
    }
    Ok(Some(engine::Engine {
        kind,
        endpoint,
        networks,
    }))
}

struct Inventory {
    kind: DiscoveryEngine,
    engine: String,
    bridges: BTreeMap<String, engine::Bridge>,
    groups: BTreeMap<String, Group>,
    ignored: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Group {
    hostname: Option<String>,
    container_port: Option<u16>,
    network: Option<String>,
    members: Vec<(String, SocketAddr)>,
    blocked: Option<&'static str>,
}

impl Group {
    fn block(&mut self, reason: &'static str) {
        self.blocked.get_or_insert(reason);
    }

    fn targets(&self) -> Vec<SocketAddr> {
        self.members
            .iter()
            .map(|(_, target)| *target)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn ports(&self) -> Vec<u16> {
        if self.network.is_some() {
            return Vec::new();
        }
        self.targets()
            .into_iter()
            .map(|target| target.port())
            .collect()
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
    version: u64,
    kind: DiscoveryEngine,
    engine: String,
    bridge_ids: BTreeMap<String, String>,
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
    engine: DiscoveryEngine,
    network: Option<&'a str>,
    targets: Vec<SocketAddr>,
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
                Some("The engine is disconnected. The last applied route is retained.")
            } else {
                runtime.held.get(name).copied()
            };
            json!({
                "service":name, "hostname":approval.hostname, "entryPoint":approval.entry_point,
                "publishedPorts":approval.published_ports,"warning":warning,
                "engine":approval.engine, "network":approval.network.as_ref().map(|network| &network.name),
                "targets":approval.targets(),
            })
        })
        .collect();
    let phase = match (discovery.enabled(), runtime.connected) {
        (false, _) => "disabled",
        (true, None) => "idle",
        (true, Some(true)) => "connected",
        (true, Some(false)) => "disconnected",
    };
    let issue = discovery.issue.or(runtime.issue);
    Json(json!({
        "enabled":discovery.enabled(), "phase":phase, "issue":issue, "managed":managed,
        "engine":discovery.engine.as_ref().map(|engine| engine.kind),
        "networks":discovery.engine.as_ref().map(|engine| &engine.networks),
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
    let mut inventory = match state.docker_discovery.scan().await {
        Ok(found) => found,
        Err(reason) => return error(StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    let snapshot = state.snapshot.load_full();
    let config = &snapshot.config;
    if let Err(reason) = listener_ready(config, &listener) {
        return error(StatusCode::CONFLICT, reason);
    }
    let targets = inventory
        .groups
        .iter()
        .filter(|(name, group)| {
            group.network.is_some()
                && review_blocker(config, &listener, &inventory, name, group).is_none()
        })
        .flat_map(|(_, group)| group.targets())
        .collect::<Vec<_>>();
    let unreachable = match engine::unreachable(targets).await {
        Ok(failed) => failed,
        Err(reason) => return error(StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    for group in inventory.groups.values_mut() {
        if group.network.is_some()
            && group
                .members
                .iter()
                .any(|(_, target)| unreachable.contains(target))
        {
            group.block("Pinghub cannot reach the private target. Check its bridge attachment and listening port.");
        }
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
                engine: inventory.kind,
                network: group.network.as_deref(),
                targets: group.targets(),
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
        version: snapshot.version,
        kind: inventory.kind,
        engine: inventory.engine,
        bridge_ids: inventory
            .bridges
            .into_iter()
            .map(|(name, bridge)| (name, bridge.id))
            .collect(),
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
    if review.version != state.snapshot.load().version {
        return error(
            StatusCode::CONFLICT,
            "Configuration changed. Preview the route again.",
        );
    }
    let inventory = match state.docker_discovery.scan().await {
        Ok(found) => found,
        Err(reason) => return error(StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    let Some(group) = inventory.groups.get(&choice.service).filter(|group| {
        review.kind == inventory.kind
            && review.engine == inventory.engine
            && review.groups.get(&choice.service) == Some(*group)
            && group.network.as_ref().is_none_or(|name| {
                inventory.bridges.get(name).map(|bridge| &bridge.id) == review.bridge_ids.get(name)
            })
    }) else {
        return error(
            StatusCode::CONFLICT,
            "The engine inventory changed since review. Preview the route again.",
        );
    };
    let targets = group.targets();
    {
        let config = &state.snapshot.load().config;
        if let Some(reason) =
            review_blocker(config, &review.listener, &inventory, &choice.service, group)
        {
            return error(StatusCode::CONFLICT, reason);
        }
    }
    if !engine::unreachable(targets.iter().copied())
        .await
        .is_ok_and(|failed| failed.is_empty())
    {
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
    let snapshot = state.snapshot.load_full();
    if review.version != snapshot.version {
        return error(
            StatusCode::CONFLICT,
            "Configuration changed. Preview the route again.",
        );
    }
    let mut config = snapshot.config.clone();
    if let Some(reason) = review_blocker(
        &config,
        &review.listener,
        &inventory,
        &choice.service,
        group,
    ) {
        return error(StatusCode::CONFLICT, reason);
    }
    let network = match &group.network {
        Some(name) => {
            let Some(bridge) = inventory.bridges.get(name) else {
                return error(StatusCode::CONFLICT, "The reviewed bridge is unavailable.");
            };
            Some(DiscoveryNetwork {
                name: name.clone(),
                id: bridge.id.clone(),
                addresses: targets.iter().map(SocketAddr::ip).collect(),
            })
        }
        None => None,
    };
    let approval = DockerApproval {
        engine: inventory.kind,
        engine_id: inventory.engine.clone(),
        hostname: group.hostname.clone().unwrap_or_default(),
        entry_point: review.listener.entry_point,
        cert_resolver: review.listener.cert_resolver,
        container_port: group.container_port.unwrap_or_default(),
        published_ports: group.ports(),
        network,
        access_policy: None,
    };
    install(&mut config, &choice.service, approval);
    let result = commit_locked(&state, config).await;
    if result.status().is_success() {
        return Json(json!({"message":"The approved container route is active."})).into_response();
    }
    result
}

async fn release(State(state): State<Arc<Admin>>, Json(choice): Json<Release>) -> Response {
    let _write = state.write.lock().await;
    let mut config = state.snapshot.load().config.clone();
    if config.docker_discovery.remove(&choice.service).is_none() {
        return error(
            StatusCode::NOT_FOUND,
            "No discovery approval exists for this service.",
        );
    }
    let result = commit_locked(&state, config).await;
    if result.status().is_success() {
        return Json(
            json!({"message":"Container management released. The existing route was retained."}),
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
        let desired = match next_targets(&snapshot.config, &inventory, name, approval) {
            Ok(targets) => targets,
            Err(reason) => {
                held.insert(name.clone(), reason);
                continue;
            }
        };
        let previous = approval.targets();
        if desired == previous {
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
            .filter(|target| !previous.contains(target))
            .collect::<Vec<_>>();
        if !engine::unreachable(fresh)
            .await
            .is_ok_and(|failed| failed.is_empty())
        {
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
        for (name, mut approval, targets) in changes {
            if config.docker_discovery.get(&name) == Some(&approval)
                && next_targets(&config, &inventory, &name, &approval)
                    .is_ok_and(|next| next == targets)
            {
                if let Some(network) = &mut approval.network {
                    network.addresses = targets.iter().map(SocketAddr::ip).collect();
                } else {
                    approval.published_ports = targets.iter().map(SocketAddr::port).collect();
                }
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

fn next_targets(
    config: &Config,
    inventory: &Inventory,
    name: &str,
    approval: &DockerApproval,
) -> Result<Vec<SocketAddr>, &'static str> {
    if approval.engine != inventory.kind || approval.engine_id != inventory.engine {
        return Err("The engine identity changed. The last route was retained.");
    }
    if let Some(network) = &approval.network {
        if inventory
            .bridges
            .get(&network.name)
            .is_none_or(|bridge| bridge.id != network.id)
        {
            return Err("The approved bridge is unavailable or its identity changed. The last route was retained.");
        }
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
        || group.network.as_ref() != approval.network.as_ref().map(|network| &network.name)
    {
        return Err(
            "The approved hostname, container port, or network changed. The last route was retained.",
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
    Ok(group.targets())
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
        return Some("This service already has a discovery approval.");
    }
    if config.docker_discovery.len() >= DOCKER_DISCOVERY_GROUPS {
        return Some("The maximum of 32 approved container services has been reached.");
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
        return Some("Multiple service groups claim this hostname.");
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
        return Some("Another discovery approval already reserves this hostname.");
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
    if approval.targets().is_empty() {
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
        .targets()
        .into_iter()
        .map(|address| UpstreamServer {
            url: format!("http://{address}"),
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
    if approval.targets().is_empty() {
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
        "An engine inventory check is already in progress. Try again shortly.",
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
            engine: DiscoveryEngine::Docker,
            network: None,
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
            kind: DiscoveryEngine::Docker,
            bridges: BTreeMap::new(),
            groups: BTreeMap::new(),
            ignored: 0,
        };
        assert!(next_targets(&config, &inventory, "site", &approved).is_err());
        inventory.engine = approved.engine_id.clone();
        assert_eq!(
            next_targets(&config, &inventory, "site", &approved).unwrap(),
            Vec::<SocketAddr>::new()
        );
        config
            .http
            .routers
            .get_mut("docker-discovery-site")
            .unwrap()
            .priority = Some(1);
        assert!(next_targets(&config, &inventory, "site", &approved).is_err());
        assert_eq!(config.docker_discovery["site"].published_ports, [41200]);
    }

    #[test]
    fn private_routes_keep_their_ownership_and_survive_changed_or_missing_bridges() {
        let mut config = config();
        let network = DiscoveryNetwork {
            name: "app-edge".into(),
            id: "a".repeat(64),
            addresses: vec!["10.89.0.2".parse().unwrap(), "fd89::2".parse().unwrap()],
        };
        let approved = DockerApproval {
            engine: DiscoveryEngine::Podman,
            access_policy: Some(pinghub_config::access::AccessPolicy::default()),
            network: Some(network.clone()),
            published_ports: Vec::new(),
            ..approval()
        };
        install(&mut config, "site", approved.clone());
        let saved = pinghub_config::load_yaml(&serde_yaml::to_string(&config).unwrap()).unwrap();
        assert!(owns(&saved, "site", &approved));
        assert!(saved.http.routers["docker-discovery-site"]
            .access_policy
            .is_some());
        assert_eq!(
            saved.http.services["docker-discovery-site"]
                .load_balancer
                .servers[1]
                .url,
            "http://[fd89::2]:8080"
        );
        let mut inventory = Inventory {
            kind: DiscoveryEngine::Podman,
            engine: approved.engine_id.clone(),
            groups: BTreeMap::new(),
            bridges: BTreeMap::new(),
            ignored: 0,
        };
        assert!(next_targets(&config, &inventory, "site", &approved).is_err());
        inventory.bridges.insert(
            network.name,
            engine::Bridge {
                id: "b".repeat(64),
                subnets: Vec::new(),
            },
        );
        assert!(next_targets(&config, &inventory, "site", &approved).is_err());
        inventory.bridges.get_mut("app-edge").unwrap().id = network.id;
        assert!(next_targets(&config, &inventory, "site", &approved)
            .unwrap()
            .is_empty());
        inventory.groups.insert(
            "site".into(),
            Group {
                hostname: Some(approved.hostname.clone()),
                container_port: Some(8080),
                network: Some("app-edge".into()),
                members: vec![("replacement".into(), "10.89.0.7:8080".parse().unwrap())],
                blocked: None,
            },
        );
        assert_eq!(
            next_targets(&config, &inventory, "site", &approved).unwrap(),
            ["10.89.0.7:8080".parse::<SocketAddr>().unwrap()]
        );
        inventory.kind = DiscoveryEngine::Docker;
        assert!(next_targets(&config, &inventory, "site", &approved).is_err());
        let legacy = pinghub_config::from_nginx(&pinghub_config::to_nginx(&config)).unwrap();
        assert!(owns(&legacy, "site", &approved));
        assert_eq!(legacy.docker_discovery, config.docker_discovery);
    }

    #[test]
    fn local_engine_settings_require_an_explicit_socket_and_custom_networks() {
        assert!(settings(None, None, None).unwrap().is_none());
        assert!(settings(None, Some("podman"), Some("app-edge")).is_err());
        assert!(settings(Some("tcp://127.0.0.1:2375".into()), None, None).is_err());
        assert!(settings(Some("unix:///tmp/docker.sock".into()), None, Some("bridge")).is_err());
        #[cfg(unix)]
        {
            let engine = settings(
                Some("unix:///tmp/podman.sock".into()),
                Some("podman"),
                Some("app-a, app-b"),
            )
            .unwrap()
            .unwrap();
            assert_eq!(engine.kind, DiscoveryEngine::Podman);
            assert_eq!(engine.networks.len(), 2);
        }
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
