mod lifecycle;
pub(crate) mod publish;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as IdPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pinghub_config::{parse_listen, parse_upstream, write_atomic};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::process::Command;

use crate::{
    fresh_token,
    host::{attach_locked, detach, detach_locked, owned},
    msg, Admin,
};

pub fn routes(app: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    app.route("/api/deployments", get(index).post(save))
        .route("/api/deployments/preview-plan", post(preview))
        .route("/api/deployments/{name}", get(detail))
        .route("/api/deployments/{name}/archive", post(archive))
        .route(
            "/api/deployments/{name}/actions/{action}",
            post(lifecycle::action),
        )
        .route("/api/deployments/{name}/check", post(lifecycle::check))
        .route(
            "/api/publishers/{kind}/{name}",
            post(publish::rotate).delete(publish::revoke),
        )
        .route("/api/deployments/{name}/apply", post(apply))
        .route("/api/deployments/{name}/rollback", post(rollback))
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Engine {
    Docker,
    Podman,
}

impl Engine {
    fn program(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
        }
    }
}

#[derive(Clone, Copy, Serialize)]
struct Recipe {
    id: &'static str,
    title: &'static str,
    workload: &'static str,
    summary: &'static str,
    #[serde(rename = "private")]
    private: bool,
    versions: &'static [&'static str],
    repository: &'static str,
    port: u16,
    memory: u32,
}

const CATALOG: &[Recipe] = &[
    Recipe {
        id: "image",
        title: "Container image",
        workload: "http",
        summary: "Prebuilt HTTP service",
        private: false,
        versions: &["image"],
        repository: "",
        port: 8080,
        memory: 256,
    },
    Recipe {
        id: "worker",
        title: "Background worker",
        workload: "worker",
        summary: "No incoming traffic",
        private: false,
        versions: &["image"],
        repository: "",
        port: 0,
        memory: 256,
    },
    Recipe {
        id: "pgvector",
        title: "PostgreSQL + pgvector",
        workload: "database",
        summary: "SQL and vector search together",
        private: true,
        versions: &["1.0.0-pg19", "1.0.0-pg18", "pg17", "pg16"],
        repository: "docker.io/pgvector/pgvector",
        port: 5432,
        memory: 512,
    },
    Recipe {
        id: "qdrant",
        title: "Qdrant",
        workload: "database",
        summary: "Dedicated vector search",
        private: true,
        versions: &["v1.20.4", "v1.16.3", "v1.15.5"],
        repository: "docker.io/qdrant/qdrant",
        port: 6333,
        memory: 1024,
    },
    Recipe {
        id: "postgres",
        title: "PostgreSQL",
        workload: "database",
        summary: "Relational database",
        private: true,
        versions: &["19.0", "18.7", "17", "16"],
        repository: "docker.io/library/postgres",
        port: 5432,
        memory: 384,
    },
    Recipe {
        id: "valkey",
        title: "Valkey",
        workload: "database",
        summary: "Cache and background job queues",
        private: true,
        versions: &["9.2.2-alpine", "8.1-alpine"],
        repository: "docker.io/valkey/valkey",
        port: 6379,
        memory: 256,
    },
    Recipe {
        id: "mysql",
        title: "MySQL Community",
        workload: "database",
        summary: "Relational database",
        private: true,
        versions: &["9.7.4.1", "26.10.0.1", "8.4"],
        repository: "docker.io/library/mysql",
        port: 3306,
        memory: 768,
    },
];

#[derive(Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Spec {
    recipe: String,
    version: String,
    engine: Engine,
    #[serde(default)]
    image: String,
    #[serde(default)]
    existing: String,
    #[serde(default)]
    hostname: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    certificate_resolver: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    acme_email: String,
    #[serde(default = "default_readiness")]
    readiness: String,
    #[serde(default)]
    host_port: Option<u16>,
    #[serde(default)]
    memory_mib: Option<u32>,
    #[serde(default)]
    cpus: Option<f32>,
    #[serde(default)]
    container_port: Option<u16>,
    #[serde(default)]
    environment: BTreeMap<String, String>,
    #[serde(default)]
    secret_refs: Vec<String>,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    storage_path: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    grace_seconds: Option<u16>,
}

fn default_readiness() -> String {
    "/".into()
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    phase: String,
    at_unix: u64,
    message: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Revision {
    spec: Spec,
    image: String,
    compose: String,
    #[serde(default)]
    slot: Option<String>,
}

// Persist only route ownership, never a copy of credentials or policy.
#[derive(Deserialize, Serialize)]
struct RouteChange {
    before: Option<pinghub_config::ManagedRoute>,
    after: Option<pinghub_config::ManagedRoute>,
}

impl RouteChange {
    fn accepts(&self, live: Option<&pinghub_config::ManagedRoute>) -> bool {
        live == self.before.as_ref() || live == self.after.as_ref()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    name: String,
    draft: Spec,
    current: Option<Revision>,
    previous: Option<Revision>,
    pending: Option<Revision>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    route_change: Option<RouteChange>,
    events: Vec<Event>,
    #[serde(default)]
    stopped: bool,
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    publisher: String,
    #[serde(default)]
    last_request: Option<String>,
    #[serde(default)]
    operation: Option<String>,
    #[serde(default)]
    retired: bool,
    #[serde(default)]
    saved_route: Option<pinghub_config::Router>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Draft {
    name: String,
    spec: Spec,
    #[serde(default)]
    start: bool,
    #[serde(default)]
    create_only: bool,
    #[serde(default)]
    reviewed_revision: Option<String>,
    #[serde(default)]
    generation: Option<u64>,
}

impl Record {
    fn event(
        &mut self,
        root: &Path,
        phase: &str,
        message: impl Into<String>,
    ) -> Result<(), String> {
        let at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.events.push(Event {
            phase: phase.into(),
            at_unix,
            message: message.into(),
        });
        if self.events.len() > 128 {
            self.events.remove(0);
        }
        self.generation = self.generation.saturating_add(1);
        self.persist(root)
    }

    fn persist(&self, root: &Path) -> Result<(), String> {
        let text =
            serde_json::to_vec(self).map_err(|_| "Could not encode the deployment record.")?;
        let directory = plan_directory(root, &self.name, false)?;
        write_atomic(&directory.join("deployment.json"), &text)
            .map_err(|_| "Could not save the deployment record.".into())
    }

    fn phase(&self) -> &str {
        self.events
            .last()
            .map(|event| event.phase.as_str())
            .unwrap_or("draft")
    }

    fn active(&self) -> bool {
        matches!(
            self.phase(),
            "queued" | "preparing" | "starting" | "reverting" | "changing"
        )
    }

    fn runtime(&self) -> &'static str {
        if self.phase() == "recoveryRequired" {
            return "unknown";
        }
        if self.retired {
            return "removed";
        }
        if self.stopped {
            return "stopped";
        }
        let Some(active) = &self.current else {
            return "inactive";
        };
        if !active.spec.existing.is_empty() {
            return "external";
        }
        "deployed"
    }

    fn summary(&self) -> Value {
        let active = self
            .current
            .as_ref()
            .map(|r| &r.spec)
            .unwrap_or(&self.draft);
        let template = recipe(&active.recipe).ok();
        json!({
            "name": self.name, "phase": self.phase(), "runtime": self.runtime(),
            "spec": {"hostname":active.hostname, "existing":active.existing, "engine":active.engine},
            "template": {"title":template.map_or("Unknown service", |r| r.title), "private":template.is_some_and(|r| r.private)},
            "updated":self.events.last().map(|step| step.at_unix)
        })
    }

    fn reset_publisher_draft(&mut self) {
        // A rejected pipeline image must not strand subsequent publishes
        // behind an unsaved edit. Keep human-authored drafts intact.
        if self.last_request.is_some() {
            if let Some(active) = &self.current {
                self.draft = active.spec.clone();
            }
        }
    }

    fn view(&self, export: bool) -> Value {
        let template = recipe(&self.draft.recipe).ok();
        let compose = if export {
            template
                .and_then(|recipe| compose(&self.draft, &export_image(self, recipe), false).ok())
        } else {
            None
        };
        let secrets = template.map(secret_keys).unwrap_or_default();
        let mut secrets: Vec<String> = secrets.into_iter().map(str::to_owned).collect();
        secrets.extend(
            self.draft
                .secret_refs
                .iter()
                .map(|key| format!("PH_SECRET_{key}")),
        );
        let connection = self
            .current
            .as_ref()
            .filter(|_| export && !self.stopped && self.phase() != "recoveryRequired")
            .and_then(|revision| {
                let recipe = recipe(&revision.spec.recipe).ok()?;
                if !recipe.private || !revision.spec.existing.is_empty() {
                    return None;
                }
                let project = project(&self.name, None);
                let address = if revision.compose.contains("COMPOSE_PROJECT_NAME") {
                    format!("{project}-app:{}", recipe.port)
                } else {
                    format!("app:{}", recipe.port)
                };
                Some(json!({ "network": format!("{project}_default"), "address": address }))
            });
        json!({
            "name": self.name, "spec": self.draft, "template": template, "phase": self.phase(), "events": self.events,
            "connection": connection, "runtime": self.runtime(), "generation": self.generation,
            "current": self.current.as_ref().map(|r| &r.spec), "publisherEnabled": !self.publisher.is_empty(),
            "lastAction": self.events.iter().rev().find(|e| e.phase != "draft"),
            "retired": self.retired, "operation": self.operation,
            "pendingChanges": self.current.as_ref().is_some_and(|r| r.spec != self.draft),
            "canArchive": !self.retired && self.current.is_none() && self.pending.is_none() && !self.active() && self.phase() != "recoveryRequired",
            "imagePolicy": template.map(|r| {
                if !self.draft.existing.is_empty() { "Existing service" }
                else if is_digest(&export_image(self, r)) { "Pinned digest" }
                else { "Mutable tag in export · resolved before managed launch" }
            }),
            "compose": compose, "secrets": secrets,
            "healthy": self.current.as_ref().filter(|_| self.phase() != "recoveryRequired").map(|revision| &revision.image),
            "canRollback": self.previous.is_some() || self.phase() == "recoveryRequired",
        })
    }
}

fn root(state: &Admin) -> PathBuf {
    state.history.root().join("deployments")
}

fn execution_engine() -> Option<Engine> {
    match std::env::var("PINGHUB_DEPLOYMENT_ENGINE").as_deref() {
        Ok("docker") => Some(Engine::Docker),
        Ok("podman") => Some(Engine::Podman),
        _ => None,
    }
}

fn recipe(id: &str) -> Result<Recipe, String> {
    CATALOG
        .iter()
        .find(|recipe| recipe.id == id)
        .copied()
        .ok_or_else(|| "Unknown deployment template.".into())
}

fn allowed_networks() -> Vec<String> {
    std::env::var("PINGHUB_DEPLOYMENT_NETWORKS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|n| network_name(n))
        .take(16)
        .map(str::to_owned)
        .collect()
}

fn network_name(name: &str) -> bool {
    name.len() <= 128
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn slug(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && name.starts_with(|letter: char| letter.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

// Only accept an existing real child of the daemon's deployment directory.
// On create, validate the parent before creating anything beneath it.
fn child_directory(root: &Path, child: &str, create: bool) -> Result<PathBuf, String> {
    let dir = root.join(child);
    for path in [root, dir.as_path()] {
        if create {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.recursive(true).create(path).map_err(|_| "Cannot create deployment directory.")?;
        }
        pinghub_private::state_directory(path).map_err(|_| "Invalid deployment directory.")?;
    }
    Ok(dir)
}

fn plan_directory(root: &Path, name: &str, create: bool) -> Result<PathBuf, String> {
    if !slug(name) {
        return Err("Unknown deployment.".into());
    }
    child_directory(root, name, create)
}

fn read_record(root: &Path, name: &str) -> Result<Record, String> {
    let dir = plan_directory(root, name, false)?;
    let data = pinghub_private::read_private(&dir.join("deployment.json"))
        .map_err(|_| "Cannot read the deployment record.")?
        .ok_or("Unknown deployment.")?;
    let record: Record =
        serde_json::from_str(&data).map_err(|_| "Could not read the deployment record.")?;
    if record.name != name {
        return Err("The deployment name does not match its directory.".into());
    }
    recipe(&record.draft.recipe)?;
    for revision in [&record.current, &record.previous, &record.pending]
        .into_iter()
        .flatten()
    {
        recipe(&revision.spec.recipe)?;
    }
    Ok(record)
}

pub(crate) fn has_records(state: &Admin) -> bool {
    // Handoff is only safe when we can prove there are no managed workloads.
    // A record that this build cannot decode may still own a running service.
    match std::fs::read_dir(root(state)) {
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        Ok(mut entries) => entries.any(|entry| match entry {
            Err(_) => true,
            Ok(entry) => entry.file_name() != ".archive" && record_present(&entry.path()),
        }),
    }
}

fn record_present(dir: &Path) -> bool {
    match std::fs::symlink_metadata(dir.join("deployment.json")) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

fn all(root: &Path) -> Vec<Record> {
    inventory(root).0
}

pub(super) async fn recovery_counts(state: &Admin) -> Option<(usize, usize)> {
    let root = root(state);
    tokio::task::spawn_blocking(move || {
        if let Err(error) = std::fs::read_dir(&root) {
            if error.kind() != std::io::ErrorKind::NotFound { return (0, 1); }
        }
        let (records, unreadable) = inventory(&root);
        let interrupted = records.iter().filter(|record| record.phase() == "recoveryRequired").count();
        (interrupted, unreadable)
    }).await.ok()
}

fn inventory(root: &Path) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut unreadable = 0;
    if let Err(e) = pinghub_private::state_directory(root) {
        return (records, usize::from(e.kind() != std::io::ErrorKind::NotFound));
    }
    for entry in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| slug(name)) else {
            continue;
        };
        match read_record(root, name) {
            Ok(record) => records.push(record),
            Err(_) if record_present(&entry.path()) => unreadable += 1,
            Err(_) => {}
        }
    }
    records.sort_by(|a, b| a.name.cmp(&b.name));
    (records, unreadable)
}

#[derive(Deserialize, Default)]
struct ListOptions {
    #[serde(default)]
    summary: bool,
}

async fn index(
    State(state): State<Arc<Admin>>,
    axum::extract::Query(opts): axum::extract::Query<ListOptions>,
) -> Response {
    let base = root(&state);
    let Ok((items, unreadable)) = tokio::task::spawn_blocking(move || {
        let (records, unreadable) = inventory(&base);
        let items = records
            .iter()
            .map(|r| {
                if opts.summary {
                    r.summary()
                } else {
                    r.view(false)
                }
            })
            .collect::<Vec<_>>();
        (items, unreadable)
    })
    .await
    else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not load the deployment inventory.",
        );
    };
    let mut related = Vec::new();
    if opts.summary {
        for (name, host) in state.host.site_inventory() {
            related.push(json!({"type":"sites","name":name, "detail":host}));
        }
        for (name, count) in state
            .supervisor
            .process_projects(&state.host.grouped_processes())
        {
            related.push(json!({"type":"projects","name":name,"detail":count}));
        }
        for (name, count) in state.host.stack_inventory() {
            related.push(json!({"type":"stacks","name":name,"detail":count}));
        }
        for (name, approval) in &state.snapshot.load().config.docker_discovery {
            related.push(json!({"type":"discover","name":name,"detail":approval.hostname}));
        }
    }
    Json(json!({
        "issuers": state.snapshot.load().config.certificates_resolvers.iter()
            .map(|(name,r)| json!({"name":name,"ca":r.acme.ca})).collect::<Vec<_>>(),
        "catalog": CATALOG, "executionEngine": execution_engine(),
        "network": std::env::var("PINGHUB_DEPLOYMENT_NETWORK").ok(),
        "networks": allowed_networks(),
        "deployments": items, "related": related, "unreadable": unreadable,
    }))
    .into_response()
}

fn stale(headers: &axum::http::HeaderMap, generation: u64) -> bool {
    headers
        .get("if-match")
        .is_some_and(|v| v.as_bytes() != format!(r#""{generation}""#).as_bytes())
}

async fn archive(
    State(state): State<Arc<Admin>>,
    IdPath(name): IdPath<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let _gate = state.deployment.lock().await;
    let base = root(&state);
    let Ok(record) = read_record(&base, &name) else {
        return problem(StatusCode::NOT_FOUND, "Unknown deployment.");
    };
    if stale(&headers, record.generation) {
        return problem(
            StatusCode::PRECONDITION_FAILED,
            "A newer plan exists. Refresh before archiving.",
        );
    }
    if record.retired
        || record.active()
        || record.current.is_some()
        || record.pending.is_some()
        || record.phase() == "recoveryRequired"
    {
        return problem(
            StatusCode::CONFLICT,
            "Only inactive plans without a deployment can be archived.",
        );
    }
    let move_plan = || -> Result<(), String> {
        let source = plan_directory(&base, &record.name, false)?;
        let archive = child_directory(&base, ".archive", true)?;
        let suffix = fresh_token().map_err(|_| "Cannot create archive identifier.")?;
        let target = archive.join(format!("{}-{suffix}", record.name));
        std::fs::rename(source, target).map_err(|_| "Cannot archive deployment.".into())
    };
    if move_plan().is_err() {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not archive the plan.",
        );
    }
    Json(json!({"archived": name})).into_response()
}

async fn detail(State(state): State<Arc<Admin>>, IdPath(name): IdPath<String>) -> Response {
    match read_record(&root(&state), &name) {
        Ok(record) => {
            let mut result = record.view(true);
            if let Some(active) = &record.current {
                let snapshot = state.snapshot.load();
                let key = format!("deployment-{name}");
                if let Some(route) = snapshot.config.http.routers.get(&key) {
                    result["listener"] = listener(&state, &snapshot.config, route, &active.spec.hostname);
                }
            }
            Json(result).into_response()
        },
        Err(error) => problem(StatusCode::NOT_FOUND, error),
    }
}

fn problem(code: StatusCode, error: impl Into<String>) -> Response {
    (code, Json(msg(error))).into_response()
}

fn is_digest(image: &str) -> bool {
    let Some((repository, digest)) = image.rsplit_once("@sha256:") else {
        return false;
    };
    !repository.is_empty()
        && !repository.starts_with('-')
        && repository.contains('/')
        && repository
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"./:_-".contains(&byte))
        && digest.len() == 64
        && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn repository(image: &str) -> &str {
    image.split('@').next().unwrap_or_default()
}

fn validate_options(s: &Spec, r: Recipe) -> Result<(), String> {
    let worker = r.id == "worker";
    if worker && (!s.hostname.is_empty() || !s.existing.is_empty() || s.host_port.is_some()) {
        return Err("Workers cannot receive inbound traffic.".into());
    }
    if (r.private || !s.existing.is_empty())
        && (!s.environment.is_empty()
            || !s.secret_refs.is_empty()
            || !s.command.is_empty()
            || !s.network.is_empty()
            || !s.storage_path.is_empty()
            || s.grace_seconds.is_some())
    {
        return Err("Custom container options require a managed app or worker.".into());
    }
    if !s.network.is_empty() && !allowed_networks().contains(&s.network) {
        return Err("Choose a network approved on this host.".into());
    }
    if !s.storage_path.is_empty()
        && (!s.storage_path.starts_with('/')
            || s.storage_path.len() > 150
            || s.storage_path[1..].split('/').any(|p| {
                p.is_empty()
                    || p == "."
                    || p == ".."
                    || !p
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
            }))
    {
        return Err("Use an absolute container directory for the named volume.".into());
    }
    let valid = |key: &str| {
        key.len() <= 80
            && key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    };
    if s.environment.len() + s.secret_refs.len() > 64
        || s.environment
            .iter()
            .any(|(k, v)| !valid(k) || v.len() > 4096 || v.contains('\0'))
        || s.secret_refs
            .iter()
            .any(|k| !valid(k) || s.environment.contains_key(k))
        || s.command.len() > 64
        || s.command.iter().any(|v| v.len() > 1024 || v.contains('\0'))
        || s.grace_seconds.is_some_and(|n| !(1..=90).contains(&n))
    {
        return Err("Invalid environment, secret reference, command or shutdown timeout.".into());
    }
    Ok(())
}

fn validate(spec: &Spec) -> Result<Recipe, String> {
    if (spec.hostname.is_empty() && !spec.certificate_resolver.is_empty()) ||
        (spec.certificate_resolver != "@public" && !spec.acme_email.is_empty()) ||
        spec.acme_email.len() > 254 || spec.certificate_resolver.len() > 256 {
        return Err("Review the domain and certificate selection.".into());
    }
    let mut recipe = recipe(&spec.recipe)?;
    if let Some(port) = spec.container_port {
        if port == 0 || recipe.private || recipe.id == "worker" {
            return Err("Enter a valid application port.".into());
        }
        recipe.port = port;
    }
    validate_options(spec, recipe)?;
    if !recipe.versions.contains(&spec.version.as_str()) {
        return Err("Select a supported runtime version.".into());
    }
    if !spec.hostname.is_empty()
        && (spec.hostname.len() > 253
            || spec.hostname.split('.').any(|label| {
                label.is_empty()
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            }))
    {
        return Err("Enter a valid route hostname.".into());
    }
    if !spec.readiness.starts_with('/')
        || spec.readiness.starts_with("//")
        || spec.readiness.len() > 128
        || !spec
            .readiness
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_/.".contains(&byte))
    {
        return Err("Enter a local readiness path such as /healthz.".into());
    }
    if spec
        .memory_mib
        .is_some_and(|memory| !(64..=32768).contains(&memory))
        || spec.cpus.is_some_and(|cpus| !(0.25..=32.0).contains(&cpus))
        || spec.host_port.is_some_and(|port| port < 1024)
    {
        return Err("The port or resource limit is outside this template's range.".into());
    }
    if recipe.private && (spec.host_port.is_some() || !spec.hostname.is_empty()) {
        return Err("This service uses a private container network.".into());
    }
    if !spec.existing.is_empty() {
        if recipe.id != "image"
            || !spec.image.is_empty()
            || spec.container_port.is_some()
            || spec.host_port.is_some()
            || spec.memory_mib.is_some()
            || spec.cpus.is_some()
        {
            return Err(
                "An existing endpoint requires only an HTTP origin and routing settings.".into(),
            );
        }
        parse_upstream(&spec.existing).ok_or_else(|| "Use an HTTP or HTTPS upstream origin.")?;
        let (_, authority) = spec.existing.split_once("://").unwrap_or_default();
        if !(spec.existing.starts_with("http://") || spec.existing.starts_with("https://"))
            || authority.contains(['@', '?', '#'])
            || authority.trim_end_matches('/').contains('/')
        {
            return Err(
                "Use an HTTP or HTTPS origin without credentials, a path, or a query.".into(),
            );
        }
    } else if !spec.image.is_empty()
        && (!is_digest(&spec.image)
            || !recipe.repository.is_empty()
                && spec.image.split('@').next() != Some(recipe.repository))
    {
        return Err("Enter a registry image digest from the selected catalog repository.".into());
    }
    Ok(recipe)
}

fn check_edit(
    draft: &Draft,
    record: Option<&Record>,
    template: Recipe,
) -> Result<(), &'static str> {
    let Some(record) = record else {
        if draft.generation.is_some() {
            return Err("The plan has been archived. Refresh before editing.");
        }
        return Ok(());
    };
    if draft.create_only || draft.start {
        return Err("A deployment with this name already exists.");
    }
    if record.draft.recipe != draft.spec.recipe {
        return Err("Create a separate plan for a different template.");
    }
    if draft.generation.is_some_and(|v| v != record.generation) {
        return Err("A newer change exists. Refresh this plan.");
    }
    if record.retired {
        return Err("Retained storage reserves this name.");
    }
    if record.active() || record.phase() == "recoveryRequired" {
        return Err("Resolve the active deployment or recovery first.");
    }
    if let Some(current) = &record.current {
        if current.spec.storage_path != draft.spec.storage_path
            || current.spec.recipe != draft.spec.recipe
            || current.spec.engine != draft.spec.engine
            || current.spec.existing.is_empty() != draft.spec.existing.is_empty()
            || template.private && current.spec.version != draft.spec.version
        {
            return Err("Create a separate deployment for a different owner, runtime, storage path or database version.");
        }
    }
    Ok(())
}

fn listener(state: &Admin, config: &pinghub_config::Config, route: &pinghub_config::Router, host: &str) -> Value {
    let resolver = route.tls.as_ref().and_then(|t| t.cert_resolver.as_ref());
    let acme = resolver.and_then(|key| config.certificates_resolvers.get(key)).map(|r| &r.acme);
    let issuer = acme.map(|a| if pinghub_acme::is_local_name(host) { "internal" } else { &a.ca });
    let current = route.tls.as_ref().and_then(|_| state.certs.get(host)).map(|r|
        json!({"issuer": r.issuer, "status":r.status, "expires": r.not_after_unix}));
    json!({"entry":route.entry_points, "tls":route.tls.is_some(), "policy":route.access_policy.is_some(),
        "issuer":issuer, "current":current, "resolver":resolver, "dns":acme.is_some_and(|a|a.dns_challenge.is_some())})
}

async fn preview(State(state): State<Arc<Admin>>, Json(draft): Json<Draft>) -> Response {
    if !slug(&draft.name) {
        return problem(StatusCode::BAD_REQUEST, "Invalid name.");
    }
    let spec = &draft.spec;
    let recipe = match validate(spec) {
        Ok(r) => r,
        Err(e) => return problem(StatusCode::BAD_REQUEST, e),
    };
    let base = root(&state);
    let record = read_record(&base, &draft.name).ok();
    if record.is_none() && record_present(&base.join(&draft.name)) {
        return problem(
            StatusCode::CONFLICT,
            "The existing deployment record could not be loaded.",
        );
    }
    if let Err(e) = check_edit(&draft, record.as_ref(), recipe) {
        return problem(StatusCode::CONFLICT, e);
    }
    let snapshot = state.snapshot.load_full();
    let mut candidate = snapshot.config.clone();
    let route = format!("deployment-{}", draft.name);
    let endpoint = if spec.existing.is_empty() {
        "http://127.0.0.1:8000"
    } else {
        &spec.existing
    };
    let export_only = spec.existing.is_empty() && execution_engine() != Some(spec.engine);
    let listener = if spec.hostname.is_empty() || export_only {
        None
    } else {
        if let Err(e) = crate::host::update_route(
            &mut candidate,
            &route,
            &spec.hostname.to_ascii_lowercase(),
            endpoint,
        ) {
            return problem(StatusCode::CONFLICT, e);
        }
        let host = spec.hostname.to_ascii_lowercase();
        if let Err(e) = crate::host::choose_certificate(&state, &mut candidate, &route, &host, &spec.certificate_resolver, &spec.acme_email) {
            return problem(StatusCode::CONFLICT, e);
        }
        if let Some(error) = pinghub_config::validate(&candidate).first() {
            return problem(StatusCode::CONFLICT, error.message.clone());
        }
        candidate.http.routers.get(&route).map(|r| listener(&state, &candidate, r, &host))
    };
    let external = !spec.existing.is_empty();
    Json(json!({"revision":crate::revision(&state, snapshot.version),"listener":listener,"external":external,"private":recipe.private,
        "inPlace":!external && (recipe.private || !spec.storage_path.is_empty() || recipe.id=="worker" ||
            (spec.host_port.is_some() && std::env::var_os("PINGHUB_DEPLOYMENT_NETWORK").is_none())),
        "exportOnly":export_only})).into_response()
}

async fn save(State(state): State<Arc<Admin>>, Json(draft): Json<Draft>) -> Response {
    if !slug(&draft.name) {
        return problem(
            StatusCode::BAD_REQUEST,
            "Use lowercase letters, numbers, and hyphens, starting with a letter.",
        );
    }
    if draft.spec.recipe == "worker" && draft.spec.container_port.is_some() {
        return problem(StatusCode::BAD_REQUEST, "Workers have no inbound port.");
    }
    let template = match validate(&draft.spec) {
        Ok(recipe) => recipe,
        Err(error) => return problem(StatusCode::BAD_REQUEST, error),
    };
    let _gate = state.deployment.lock().await;
    if draft.reviewed_revision.as_ref().is_some_and(|r| r != &crate::revision(&state, state.snapshot.load().version)) {
        return problem(StatusCode::CONFLICT, "Routes changed. Go back to settings and review the plan again.");
    }
    let root = root(&state);
    let existing = read_record(&root, &draft.name);
    if let Err(e) = check_edit(&draft, existing.as_ref().ok(), template) {
        return problem(StatusCode::CONFLICT, e);
    }
    let mut record = match existing {
        Ok(record) => record,
        Err(_) if record_present(&root.join(&draft.name)) => {
            return problem(
                StatusCode::CONFLICT,
                "The existing deployment record could not be loaded.",
            );
        }
        Err(_) if all(&root).len() >= 128 => {
            return problem(
                StatusCode::CONFLICT,
                "Local deployment history is full. Archive unused plans first.",
            );
        }
        Err(_) => Record {
            name: draft.name,
            draft: draft.spec.clone(),
            current: None,
            previous: None,
            pending: None,
            events: vec![],
            stopped: false,
            generation: 0,
            publisher: String::new(),
            last_request: None,
            operation: None,
            retired: false,
            saved_route: None,
            route_change: None,
        },
    };
    record.last_request = None;
    record.draft = draft.spec;
    if draft.start {
        if let Err(error) = can_start(&root, &record.draft) {
            return problem(StatusCode::CONFLICT, error);
        }
        if record.draft.existing.is_empty()
            && template.repository.is_empty()
            && record.draft.image.is_empty()
        {
            return problem(
                StatusCode::BAD_REQUEST,
                "Enter a registry image digest before deploying this application.",
            );
        }
    }
    if plan_directory(&root, &record.name, true).is_err() {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not open deployment history.",
        );
    }
    if draft.start {
        return enqueue(&state, root, record, false, false);
    }
    match record.event(&root, "draft", "Deployment plan saved") {
        Ok(()) => Json(record.view(true)).into_response(),
        Err(error) => problem(StatusCode::INTERNAL_SERVER_ERROR, error),
    }
}

async fn apply(
    State(state): State<Arc<Admin>>,
    IdPath(name): IdPath<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    begin(state, name, false, headers).await
}

async fn rollback(
    State(state): State<Arc<Admin>>,
    IdPath(name): IdPath<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    begin(state, name, true, headers).await
}

async fn begin(
    state: Arc<Admin>,
    name: String,
    rollback: bool,
    headers: axum::http::HeaderMap,
) -> Response {
    let _gate = state.deployment.lock().await;
    let root = root(&state);
    let mut record = match read_record(&root, &name) {
        Ok(record) => record,
        Err(error) => return problem(StatusCode::NOT_FOUND, error),
    };
    if stale(&headers, record.generation) {
        return problem(
            StatusCode::PRECONDITION_FAILED,
            "A newer release exists. Refresh before applying.",
        );
    }
    let recovering = record.phase() == "recoveryRequired";
    if record.retired || record.stopped || record.operation.is_some() {
        return problem(
            StatusCode::CONFLICT,
            "Resume or recover the lifecycle operation first.",
        );
    }
    if rollback && record.previous.is_none() && !recovering {
        return problem(
            StatusCode::CONFLICT,
            "There is no verified revision to restore.",
        );
    }
    if !rollback && recovering {
        return problem(
            StatusCode::CONFLICT,
            "Recover the pending revision before starting a new deployment.",
        );
    }
    let spec = if rollback && !recovering {
        &record.previous.as_ref().unwrap().spec
    } else {
        &record.draft
    };
    if let Err(error) = can_start(&root, spec) {
        return problem(StatusCode::CONFLICT, error);
    }
    record.last_request = None;
    enqueue(&state, root, record, rollback, recovering)
}

fn can_start(root: &Path, spec: &Spec) -> Result<(), &'static str> {
    if all(root).iter().any(Record::active) {
        return Err("A deployment is already running on this host.");
    }
    if spec.existing.is_empty() && execution_engine() != Some(spec.engine) {
        return Err("Export the Compose bundle or enable its selected host engine.");
    }
    Ok(())
}

fn enqueue(
    state: &Arc<Admin>,
    root: PathBuf,
    mut record: Record,
    rollback: bool,
    recovering: bool,
) -> Response {
    if let Err(error) = record.event(&root, "queued", "Deployment queued") {
        return problem(StatusCode::INTERNAL_SERVER_ERROR, error);
    }
    let response = (StatusCode::ACCEPTED, Json(record.view(false))).into_response();
    let state = state.clone();
    state.clone().spawn_transaction(async move {
        if recovering {
            recover(&state, &root, &mut record, "Recovery requested").await;
        } else if let Err(error) = execute(&state, &root, &mut record, rollback).await {
            if record.pending.is_some() {
                recover(&state, &root, &mut record, error).await;
            } else {
                record.reset_publisher_draft();
                let _ = record.event(&root, "failed", error);
            }
        }
    });
    response
}

async fn execute(
    state: &Arc<Admin>,
    root: &Path,
    record: &mut Record,
    rollback: bool,
) -> Result<(), String> {
    record.event(
        root,
        "preparing",
        "Checking the template and deployment engine",
    )?;
    let revision = if rollback {
        record
            .previous
            .clone()
            .ok_or("No verified revision is available.")?
    } else {
        let template = validate(&record.draft)?;
        make_revision(root, &record.name, template, &record.draft).await?
    };
    if rollback && revision.spec.existing.is_empty() {
        ensure_credentials(
            &root.join(&record.name),
            recipe(&revision.spec.recipe)?,
            &revision.spec,
        )?;
    }
    if record.current.is_none() && revision.spec.existing.is_empty() {
        check_project_available(&record.name, &revision).await?;
    }
    let route = format!("deployment-{}", record.name);
    let before = state.snapshot.load().config.managed_routes.get(&route).cloned();
    if record.current.is_none() && before.is_some() {
        return Err("A managed route already occupies this deployment name.".into());
    }
    record.pending = Some(revision.clone());
    if let Err(error) = record.event(
        root, "starting", "Starting the selected revision and checking readiness",
    ) {
        record.pending = None;
        return Err(error);
    }
    if let Some(endpoint) = prepare_revision(root, &record.name, &revision).await? {
        let spec = &revision.spec;
        let after = destination(spec, &endpoint);
        {
            let _write = state.write.lock().await;
            if state.snapshot.load().config.managed_routes.get(&route) != before.as_ref() {
                return Err("The route changed during startup. Review its destination.".into());
            }
            record.route_change = Some(RouteChange { before, after });
            record.persist(root)?;
            switch_locked(state, &route, spec, &endpoint, None).await?;
        }
        if record.current.is_some() && !spec.hostname.is_empty() {
            // Keep the previous project alive until a second, independent connection succeeds.
            tokio::time::sleep(Duration::from_millis(500)).await;
            http_ready(&format!("{endpoint}{}", spec.readiness), 2).await
                .map_err(|reason| format!("Replacement failed after route activation. {reason}"))?;
        }
    }
    let _gate = state.deployment.lock().await;
    let write = state.write.lock().await;
    if let Some(change) = &record.route_change {
        let snapshot = state.snapshot.load_full();
        owned(&snapshot.config, &route)?;
        if snapshot.config.managed_routes.get(&route) != change.after.as_ref() {
            return Err("The deployment destination changed during verification.".into());
        }
    }
    let prior = record.current.clone();
    let draft = record.draft.clone();
    let publisher = record.publisher.clone();
    if rollback {
        record.draft = revision.spec.clone();
    }
    if let Some(old) = &prior {
        if repository(&old.image) != repository(&revision.image) {
            record.publisher.clear();
        }
    }
    let older = record.previous.clone();
    record.previous = record.current.replace(revision.clone());
    record.pending = None;
    let change = record.route_change.take();
    if let Err(error) = record.event(root, "healthy", "Readiness checks passed") {
        record.route_change = change;
        record.draft = draft;
        record.publisher = publisher;
        record.current = prior;
        record.previous = older;
        record.pending = Some(revision);
        return Err(error);
    }
    drop(write);
    if let Some(prior) = &prior {
        if separate_projects(prior, &revision) {
            if let Err(error) = stop_revision(root, &record.name, prior).await {
                let _ = record.event(
                    root,
                    "healthy",
                    format!(
                        "New revision is serving. The previous container remains running. {error}"
                    ),
                );
            }
        }
    }
    Ok(())
}

async fn recover(state: &Arc<Admin>, root: &Path, record: &mut Record, message: impl Into<String>) {
    let message = message.into();
    // The pending revision is already durable. A full journal must not
    // prevent us from restoring traffic to the last working application.
    let _ = record.event(root, "reverting", message.clone());
    let result = async {
        let route = format!("deployment-{}", record.name);
        if let Some(previous) = &record.current {
            if previous.spec.existing.is_empty() {
                ensure_credentials(
                    &root.join(&record.name),
                    recipe(&previous.spec.recipe)?,
                    &previous.spec,
                )?;
            }
            if let Some(endpoint) = prepare_revision(root, &record.name, previous).await? {
                let _write = state.write.lock().await;
                let snapshot = state.snapshot.load_full();
                let live = snapshot.config.managed_routes.get(&route);
                if let Some(change) = &record.route_change {
                    if !change.accepts(live) || (live.is_none() && change.before.is_some()) {
                        return Err("Route changed or was removed. Review its destination and access policy before restoring.".into());
                    }
                    switch_locked(state, &route, &previous.spec, &endpoint, None).await?;
                } else if live != destination(&previous.spec, &endpoint).as_ref() {
                    return Err("Cannot confirm the prior route. Review it before stopping the candidate.".into());
                }
            }
        } else {
            let _write = state.write.lock().await;
            let snapshot = state.snapshot.load_full();
            if let Some(live) = snapshot.config.managed_routes.get(&route) {
                if !record.route_change.as_ref().is_some_and(|c| c.before.is_none() && c.after.as_ref() == Some(live))
                    || !detach_locked(state, &route).await.status().is_success() {
                    return Err("Review the first deployment route before stopping its application.".into());
                }
            }
        }
        if let Some(pending) = &record.pending {
            if record
                .current
                .as_ref()
                .is_none_or(|current| separate_projects(current, pending))
            {
                stop_revision(root, &record.name, pending).await?;
            }
        }
        Ok::<(), String>(())
    }
    .await;
    match result {
        Ok(()) => {
            record.pending = None;
            record.route_change = None;
            record.reset_publisher_draft();
            let _ = record.event(
                root,
                "failed",
                format!("{message} Prior state restored."),
            );
        }
        Err(error) => {
            let _ = record.event(root, "recoveryRequired", error);
        }
    }
}

fn export_image(record: &Record, recipe: Recipe) -> String {
    if let Some(revision) = record
        .current
        .as_ref()
        .filter(|current| current.spec == record.draft)
    {
        return revision.image.clone();
    }
    if !record.draft.image.is_empty() {
        return record.draft.image.clone();
    }
    if recipe.repository.is_empty() {
        return secret_ref("PINGHUB_APP_IMAGE");
    }
    catalog_image(recipe, &record.draft.version)
}

fn catalog_image(recipe: Recipe, version: &str) -> String {
    let digest = match (recipe.id, version) {
        ("postgres", "19.0") => {
            "4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e"
        }
        ("postgres", "18.7") => {
            "64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"
        }
        ("pgvector", "1.0.0-pg19") => {
            "982950097fbc56a7e66f3e2a064d767c7421bd58cf879d9ea1e4be403e2bb837"
        }
        ("pgvector", "1.0.0-pg18") => {
            "63e9cea029fb69c2afb405eadc3e39e40d0619028d7745d203c04fd3352d3f2d"
        }
        ("mysql", "9.7.4.1") => {
            "2649e23cc0ddb47550b1d4159662390e43a2326a190ae40365479ef94bded9c0"
        }
        ("mysql", "26.10.0.1") => {
            "b2d806b60b499a55279a781a292f057263190c4a769e81cd18af013b31ebee92"
        }
        ("qdrant", "v1.20.4") => {
            "82ffd84c4e2fff9634e7d2ef1e48c17f397585e0f96e6d90362b95c89d8e6439"
        }
        ("valkey", "9.2.2-alpine") => {
            "ae04a5023e8dcdcf6aee74542ca38e1e55769bad888e7b2fb99c232b6a63b21a"
        }
        ("valkey", "8.1-alpine") => {
            "bed06242130285d540e3ab29a3a4128b72a05aeef0753d89320d5c1bd9a3998f"
        }
        _ => return format!("{}:{version}", recipe.repository),
    };
    format!("{}@sha256:{digest}", recipe.repository)
}

fn secret_keys(recipe: Recipe) -> Vec<&'static str> {
    match recipe.id {
        "postgres" | "pgvector" => vec!["POSTGRES_PASSWORD"],
        "mysql" => vec!["MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD"],
        "qdrant" => vec!["QDRANT_API_KEY"],
        "valkey" => vec!["VALKEY_PASSWORD"],
        _ => vec![],
    }
}

fn secret_ref(name: &str) -> String {
    let open = '$'.to_string() + "{";
    format!("{open}{name}:?Provide {name}}}")
}

fn compose(spec: &Spec, image: &str, managed: bool) -> Result<String, String> {
    if !spec.existing.is_empty() {
        return Err("Existing service connections do not need Compose.".into());
    }
    let recipe = validate(spec)?;
    let mut environment = Map::new();
    let cpus = spec.cpus.unwrap_or(1.0);
    let mut container = json!({
        "image": image, "restart": "unless-stopped", "init": true,
        "mem_limit": format!("{}m", spec.memory_mib.unwrap_or(recipe.memory)),
        "cpus": cpus, "expose": [recipe.port],
    });
    if recipe.id == "worker" {
        container.as_object_mut().unwrap().remove("expose");
    }
    if !spec.command.is_empty() {
        container["command"] = json!(spec
            .command
            .iter()
            .map(|s| s.replace('$', "$$"))
            .collect::<Vec<_>>());
    }
    if let Some(seconds) = spec.grace_seconds {
        container["stop_grace_period"] = json!(format!("{seconds}s"));
    }
    let mut data_volume = None;
    match recipe.id {
        "postgres" | "pgvector" => {
            environment.insert("POSTGRES_USER".into(), json!("pinghub"));
            environment.insert("POSTGRES_DB".into(), json!("app"));
            environment.insert(
                "POSTGRES_PASSWORD".into(),
                json!(secret_ref("POSTGRES_PASSWORD")),
            );
            // The official images (including pgvector) moved PGDATA to
            // <major>/docker in 18. Mounting the old path loses writes on recreation.
            data_volume = Some(match spec.version.as_str() {
                "16" | "17" | "pg16" | "pg17" => "/var/lib/postgresql/data",
                _ => "/var/lib/postgresql",
            });
            container["healthcheck"] = json!({"test": ["CMD", "pg_isready", "-h", "127.0.0.1", "-U", "pinghub", "-d", "app"], "interval": "3s", "timeout": "2s", "retries": 20});
        }
        "mysql" => {
            environment.insert("MYSQL_DATABASE".into(), json!("app"));
            environment.insert("MYSQL_USER".into(), json!("pinghub"));
            environment.insert("MYSQL_PASSWORD".into(), json!(secret_ref("MYSQL_PASSWORD")));
            environment.insert(
                "MYSQL_ROOT_PASSWORD".into(),
                json!(secret_ref("MYSQL_ROOT_PASSWORD")),
            );
            data_volume = Some("/var/lib/mysql");
            container["healthcheck"] = json!({"test": ["CMD", "mysqladmin", "ping", "--host=127.0.0.1", "--silent"], "interval": "3s", "timeout": "2s", "retries": 30});
        }
        "qdrant" => {
            environment.insert(
                "QDRANT__SERVICE__API_KEY".into(),
                json!(secret_ref("QDRANT_API_KEY")),
            );
            data_volume = Some("/qdrant/storage");
        }
        "valkey" => {
            environment.insert(
                "VALKEY_PASSWORD".into(),
                json!(secret_ref("VALKEY_PASSWORD")),
            );
            data_volume = Some("/data");
            container["command"] = json!([
                "sh",
                "-ec",
                r#"umask 077
conf=$$(mktemp)
password_hash=$$(printf '%s' "$${VALKEY_PASSWORD}" | sha256sum | cut -d ' ' -f 1)
printf 'bind 0.0.0.0\nappendonly yes\nuser default on #%s ~* &* +@all\n' "$$password_hash" > "$$conf"
chown valkey:valkey "$$conf"
exec docker-entrypoint.sh valkey-server "$$conf""#
            ]);
            container["healthcheck"] = json!({
                "test": ["CMD-SHELL", r#"REDISCLI_AUTH="$${VALKEY_PASSWORD}" valkey-cli ping | grep -qx PONG"#],
                "interval": "3s", "timeout": "2s", "retries": 20,
            });
        }
        _ => {}
    }
    for (key, value) in &spec.environment {
        environment.insert(key.clone(), json!(value.replace('$', "$$")));
    }
    for key in &spec.secret_refs {
        environment.insert(key.clone(), json!(secret_ref(&format!("PH_SECRET_{key}"))));
    }
    if !environment.is_empty() {
        container["environment"] = Value::Object(environment);
    }
    let mut spec_doc = json!({ "services": { "app": container } });
    if recipe.private {
        let target =
            data_volume.ok_or("The private service template has no storage configured.")?;
        spec_doc["services"]["app"]["volumes"] = json!([format!("data:{target}")]);
        spec_doc["volumes"] = json!({ "data": {} });
        {
            let alias = format!("{}-app", secret_ref("COMPOSE_PROJECT_NAME"));
            spec_doc["services"]["app"]["networks"] = json!({ "default": { "aliases": [alias] } });
        }
    } else if recipe.id != "worker" {
        if let Some(network) = managed
            .then(|| std::env::var("PINGHUB_DEPLOYMENT_NETWORK").ok())
            .flatten()
        {
            if !network_name(&network) {
                return Err("Invalid approved host engine network name.".into());
            }
            let alias = format!("{}-app", secret_ref("COMPOSE_PROJECT_NAME"));
            spec_doc["services"]["app"]["networks"] = json!({ "proxy": { "aliases": [alias] } });
            spec_doc["networks"] = json!({ "proxy": { "external": true, "name": network } });
        } else {
            let port = if managed && spec.host_port.is_none() && spec.storage_path.is_empty() {
                String::new()
            } else {
                public_port(recipe, spec).to_string()
            };
            spec_doc["services"]["app"]["ports"] =
                json!([format!("127.0.0.1:{port}:{}", recipe.port)]);
        }
    }
    if !spec.network.is_empty() {
        spec_doc["networks"]["dependency"] = json!({"external":true,"name":spec.network});
        let service = &mut spec_doc["services"]["app"];
        if service.get("networks").is_none() {
            service["networks"] = json!({"default": {}});
        }
        service["networks"]["dependency"] = json!({});
    }
    if !spec.storage_path.is_empty() {
        spec_doc["services"]["app"]["volumes"] = json!([format!("appdata:{}", spec.storage_path)]);
        spec_doc["volumes"] = json!({"appdata": {}});
    }
    serde_yaml::to_string(&spec_doc).map_err(|_| "Could not generate a Compose bundle.".into())
}

fn public_port(recipe: Recipe, spec: &Spec) -> u16 {
    spec.host_port
        .unwrap_or_else(|| recipe.port.checked_add(10000).unwrap_or(recipe.port))
}

async fn make_revision(
    root: &Path,
    name: &str,
    recipe: Recipe,
    spec: &Spec,
) -> Result<Revision, String> {
    if !spec.existing.is_empty() {
        return Ok(Revision {
            spec: spec.clone(),
            image: String::new(),
            compose: String::new(),
            slot: None,
        });
    }
    let provider = spec.engine.program();
    let mut version = Command::new(provider);
    version.args(["compose", "version"]);
    run(
        version,
        15,
        "The configured engine did not provide Compose.",
    )
    .await?;
    let mut image = spec.image.clone();
    if image.is_empty() {
        if recipe.repository.is_empty() {
            return Err(
                "Build the application from its lockfile and enter its image digest.".into(),
            );
        }
        let reference = catalog_image(recipe, &spec.version);
        let mut pull = Command::new(provider);
        pull.args(["pull", &reference]);
        run(pull, 180, "Could not pull the selected catalog image.").await?;
        if is_digest(&reference) {
            image = reference;
        } else {
            let mut inspect = Command::new(provider);
            inspect.args([
                "image",
                "inspect",
                "--format",
                "{{json .RepoDigests}}",
                &reference,
            ]);
            let result = run(inspect, 15, "Could not verify the image digest.").await?;
            let digests: Vec<String> = serde_json::from_str(result.trim())
                .map_err(|_| "Could not read the resolved image digest.")?;
            image = digests
                .iter()
                .filter_map(|digest| digest.rsplit_once('@'))
                .find_map(|(repository, digest)| {
                    let same = repository == recipe.repository
                        || recipe.repository.strip_prefix("docker.io/") == Some(repository)
                        || recipe.repository.strip_prefix("docker.io/library/") == Some(repository);
                    let canonical = format!("{}@{digest}", recipe.repository);
                    (same && is_digest(&canonical)).then_some(canonical)
                })
                .ok_or(
                    "The engine did not identify an immutable digest in the catalog repository.",
                )?;
        }
    }
    let bundle = compose(spec, &image, true)?;
    ensure_credentials(&root.join(name), recipe, spec)?;
    let slot = (!recipe.private
        && spec.storage_path.is_empty()
        && recipe.id != "worker"
        && (spec.host_port.is_none() || std::env::var_os("PINGHUB_DEPLOYMENT_NETWORK").is_some()))
    .then(|| pinghub_private::random_hex::<5>()).transpose().map_err(|e| e.to_string())?;
    Ok(Revision {
        spec: spec.clone(),
        image,
        compose: bundle,
        slot,
    })
}

fn ensure_credentials(path: &Path, recipe: Recipe, spec: &Spec) -> Result<(), String> {
    pinghub_private::state_directory(path).map_err(|_| "Invalid credentials directory.")?;
    let file = path.join("credentials.env");
    let mut text = pinghub_private::read_private(&file)
        .map_err(|_| "Cannot read existing deployment credentials. Check the file and its permissions.")?
        .unwrap_or_default();
    for key in secret_keys(recipe) {
        let mut entries = text.lines().filter_map(|line| line.split_once('='))
            .filter(|(name, _)| name.trim() == key);
        if let Some((_, value)) = entries.next() {
            if entries.next().is_some() || value.trim().trim_matches(['\'', '"']).trim().is_empty() {
                return Err("Deployment credentials are empty or duplicated. Restore the credentials file.".into());
            }
            continue;
        }
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        let value = fresh_token().map_err(|e| e.to_string())?;
        text.push_str(&format!("{key}='{value}'\n"));
    }
    text = text
        .lines()
        .filter(|line| !line.starts_with("PH_SECRET_"))
        .map(|s| format!("{s}\n"))
        .collect();
    for key in &spec.secret_refs {
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Invalid deployment name.")?;
        let value = std::env::var(format!(
            "PINGHUB_SECRET_{}_{key}",
            name.replace('-', "_").to_uppercase()
        ))
        .map_err(|_| format!("Missing host secret for {key}."))?;
        if value.is_empty() || value.contains(['\n', '\r', '\'', '\\']) {
            return Err(
                "Use a nonempty single-line host secret without quotes or backslashes.".into(),
            );
        }
        text.push_str(&format!("PH_SECRET_{key}='{value}'\n"));
    }
    write_atomic(&file, text.as_bytes())
        .map_err(|_| "Could not prepare private engine credentials.".into())
}

fn project(name: &str, slot: Option<&str>) -> String {
    match slot {
        Some(slot) => format!("pinghub-{name}-{slot}"),
        None => format!("pinghub-{name}"),
    }
}

fn compose_file(slot: Option<&str>) -> String {
    slot.map_or_else(
        || "compose.yaml".to_string(),
        |slot| format!("compose-{slot}.yaml"),
    )
}

fn engine_command(engine: Engine, root: &Path, name: &str, slot: Option<&str>) -> Command {
    let mut command = Command::new(engine.program());
    command.current_dir(root.join(name)).arg("compose").args([
        "-p",
        &project(name, slot),
        "-f",
        &compose_file(slot),
        "--env-file",
        "credentials.env",
    ]);
    for name in [
        "POSTGRES_PASSWORD",
        "MYSQL_PASSWORD",
        "MYSQL_ROOT_PASSWORD",
        "QDRANT_API_KEY",
        "VALKEY_PASSWORD",
    ] {
        command.env_remove(name);
    }
    command
}

// Check before recording any intent to start or tear down this project.
// An unrelated Compose project must never become a failed deploy's cleanup.
async fn check_project_available(name: &str, revision: &Revision) -> Result<(), String> {
    let project = project(name, revision.slot.as_deref());
    let mut containers = Command::new(revision.spec.engine.program());
    containers.args([
        "ps",
        "-aq",
        "--filter",
        &format!("label=com.docker.compose.project={project}"),
    ]);
    if !run(containers, 8, "Cannot verify Compose project ownership.")
        .await?
        .trim()
        .is_empty()
    {
        return Err("An existing Compose project owns that name. Choose another name or connect through discovery.".into());
    }
    if revision.compose.contains("volumes:") {
        let mut volumes = Command::new(revision.spec.engine.program());
        volumes.args([
            "volume",
            "ls",
            "-q",
            "--filter",
            &format!("name={project}_"),
        ]);
        let names = run(volumes, 8, "Cannot check existing named volumes.").await?;
        if names
            .lines()
            .any(|s| s == format!("{project}_data") || s == format!("{project}_appdata"))
        {
            return Err(
                "A named volume already exists. Choose another name to keep the data isolated."
                    .into(),
            );
        }
    }
    Ok(())
}

fn separate_projects(left: &Revision, right: &Revision) -> bool {
    left.spec.existing.is_empty() && right.spec.existing.is_empty() && left.slot != right.slot
}

fn destination(spec: &Spec, endpoint: &str) -> Option<pinghub_config::ManagedRoute> {
    (!spec.hostname.is_empty()).then(|| pinghub_config::ManagedRoute {
        host: pinghub_match::normalize_host(&spec.hostname),
        upstream: endpoint.to_owned(),
    })
}

async fn switch_locked(state: &Arc<Admin>, route: &str, spec: &Spec, endpoint: &str,
    saved: Option<&pinghub_config::Router>) -> Result<(), String> {
    let response = if spec.hostname.is_empty() {
        detach_locked(state, route).await
    } else {
        attach_locked(state, route, &spec.hostname, endpoint, saved,
            &spec.certificate_resolver, &spec.acme_email).await
    };
    if !response.status().is_success() {
        return Err("Application reached readiness, but Pinghub could not update its route.".into());
    }
    Ok(())
}

// A missing executable cannot recover by retrying an HTTP check.
// Discard the response body, including error bodies. Only curl's three-digit status is captured.
async fn http_ready(url: &str, seconds: u64) -> Result<(), String> {
    let mut probe = Command::new("curl");
    probe.args(["-q", "--noproxy", "*", "--globoff", "--silent", "--output",
        if cfg!(windows) { "NUL" } else { "/dev/null" }, "--write-out", "%{http_code}",
        "--max-time", &seconds.to_string(), "--", url])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    let result = tokio::time::timeout(Duration::from_secs(seconds + 1), probe.output()).await
        .map_err(|_| "The readiness request timed out.")?
        .map_err(|_| "Cannot run curl for readiness. Check the daemon's PATH and permissions.")?;
    let code = std::str::from_utf8(&result.stdout).unwrap_or_default().trim().parse::<u16>().unwrap_or_default();
    match result.status.code() {
        Some(0) if (200..400).contains(&code) => Ok(()),
        Some(0) => Err(format!("HTTP {code}. Choose a path that returns 2xx or 3xx, such as /health.")),
        Some(6) => Err("The destination name could not be resolved.".into()),
        Some(7) => Err("Cannot connect. Check the port and address from the Pinghub host.".into()),
        Some(28) => Err("The readiness request timed out.".into()),
        Some(35 | 60) => Err("Upstream TLS failed. Check the certificate name and trust chain.".into()),
        _ => Err("No usable HTTP response. Check the protocol and endpoint.".into()),
    }
}

async fn activate_with_route(
    state: &Arc<Admin>,
    root: &Path,
    name: &str,
    revision: &Revision,
    saved: Option<&pinghub_config::Router>,
) -> Result<(), String> {
    let route = format!("deployment-{name}");
    let before = state.snapshot.load().config.managed_routes.get(&route).cloned();
    if let Some(endpoint) = prepare_revision(root, name, revision).await? {
        let _write = state.write.lock().await;
        if state.snapshot.load().config.managed_routes.get(&route) != before.as_ref() {
            return Err("Route changed during startup.".into());
        }
        switch_locked(state, &route, &revision.spec, &endpoint, saved).await?;
    }
    Ok(())
}

async fn prepare_revision(root: &Path, name: &str, revision: &Revision) -> Result<Option<String>, String> {
    let spec = &revision.spec;
    let recipe = validate(spec)?;
    let endpoint = if !spec.existing.is_empty() {
        spec.existing.trim_end_matches('/').to_owned()
    } else {
        if execution_engine() != Some(spec.engine) {
            return Err("The approved engine changed before activation.".into());
        }
        let slot = revision.slot.as_deref();
        write_atomic(
            &root.join(name).join(compose_file(slot)),
            revision.compose.as_bytes(),
        )
        .map_err(|_| "Could not write the selected Compose revision.")?;
        let mut command = engine_command(spec.engine, root, name, slot);
        // A detached runtime can keep the Compose provider's output pipes open.
        command.args(["up", "-d", "--no-build"]);
        run_command(
            command,
            false,
            150,
            "Compose could not activate the selected revision.",
        )
        .await?;
        if recipe.id == "worker" {
            return lifecycle::wait_worker(spec.engine, name, revision.slot.as_deref()).await.map(|_| None);
        }
        if recipe.private {
            return wait_private_service(spec.engine, name, recipe).await.map(|_| None);
        }
        let document: Value = serde_yaml::from_str(&revision.compose)
            .map_err(|_| "The stored Compose bundle could not be read.")?;
        if document["networks"]["proxy"]["external"].as_bool() == Some(true) {
            format!("http://{}-app:{}", project(name, slot), recipe.port)
        } else if revision.slot.is_some() {
            let mut command = Command::new(spec.engine.program());
            let id = deployment_container(spec.engine, name, slot).await?;
            command.args(["port", &id, &format!("{}/tcp", recipe.port)]);
            let mapping = run(command, 8, "Could not find the private application port.").await?;
            let address = mapping
                .lines()
                .find_map(|line| parse_listen(line.trim()))
                .filter(|address| address.ip().is_loopback())
                .ok_or("Compose did not report a loopback application port.")?;
            format!("http://{address}")
        } else {
            format!("http://127.0.0.1:{}", public_port(recipe, spec))
        }
    };
    let readiness = format!("{endpoint}{}", spec.readiness);
    let until = Instant::now() + Duration::from_secs(60);
    loop {
        match http_ready(&readiness, 2).await {
            Ok(()) => break,
            Err(reason) if Instant::now() >= until || (!spec.existing.is_empty() && reason.starts_with("HTTP 4")) ||
                reason.starts_with("Cannot run curl") => return Err(format!("Readiness {} failed. {reason}", spec.readiness)),
            Err(_) => {}
        }
        tokio::time::sleep(Duration::from_millis(650)).await;
    }
    Ok(Some(endpoint))
}

async fn deployment_container(
    engine: Engine,
    name: &str,
    slot: Option<&str>,
) -> Result<String, String> {
    let mut command = Command::new(engine.program());
    command.args([
        "ps",
        "--quiet",
        "--filter",
        &format!("label=com.docker.compose.project={}", project(name, slot)),
        "--filter",
        "label=com.docker.compose.service=app",
    ]);
    let result = run(command, 6, "Could not find the deployment container.").await?;
    let id = result.trim();
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "The deployment did not have exactly one running application container.".into(),
        );
    }
    Ok(id.to_owned())
}

async fn wait_private_service(engine: Engine, name: &str, recipe: Recipe) -> Result<(), String> {
    let seconds = match recipe.id {
        "mysql" => 120,
        _ => 70,
    };
    let until = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Ok(id) = deployment_container(engine, name, None).await {
            let mut check = Command::new(engine.program());
            let active_check = matches!(recipe.id, "qdrant" | "mysql") || engine == Engine::Podman;
            if recipe.id == "mysql" {
                // The bootstrap server may answer a local ping while the actual
                // database is still being initialized. Verify the app login over TCP.
                check.args(["exec", &id, "sh", "-ec", r#"MYSQL_PWD="$MYSQL_PASSWORD" exec mysql --protocol=TCP -h127.0.0.1 -u"$MYSQL_USER" --connect-timeout=3 "$MYSQL_DATABASE" -e 'SELECT 1'"#]);
            } else if recipe.id == "qdrant" {
                check.args(["exec", &id, "bash", "-c", r#"exec 3<>/dev/tcp/127.0.0.1/6333 && printf 'GET /readyz HTTP/1.1\r\nHost: localhost\r\napi-key: %s\r\nConnection: close\r\n\r\n' "$QDRANT__SERVICE__API_KEY" >&3 && IFS= read -r response <&3 && [[ "$response" == "HTTP/1.1 200 "* ]]"#]);
            } else if engine == Engine::Podman {
                // Rootless Podman can run without a systemd health timer.
                check.args(["healthcheck", "run", &id]);
            } else {
                check.args(["inspect", "--format", "{{.State.Health.Status}}", &id]);
            }
            if run(check, 8, "Private service readiness check failed.")
                .await
                .is_ok_and(|result| active_check || result.trim() == "healthy")
            {
                return Ok(());
            }
        }
        if Instant::now() >= until {
            return Err("The private service did not pass its readiness check.".into());
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
    }
}

async fn stop_revision(root: &Path, name: &str, revision: &Revision) -> Result<(), String> {
    if !revision.spec.existing.is_empty() {
        return Ok(());
    }
    if execution_engine() != Some(revision.spec.engine) {
        return Err("The host engine changed before recovery.".into());
    }
    let slot = revision.slot.as_deref();
    let work = plan_directory(root, name, false)?;
    let compose = work.join(compose_file(slot));
    if !compose.exists() {
        return Ok(());
    }
    let mut command = engine_command(revision.spec.engine, root, name, slot);
    command.args([
        "down",
        "--timeout",
        &revision.spec.grace_seconds.unwrap_or(15).to_string(),
    ]);
    run(
        command,
        u64::from(revision.spec.grace_seconds.unwrap_or(15)) + 20,
        "Could not stop the previous deployment. Its named data volumes were retained.",
    )
    .await?;
    if slot.is_some() {
        let _ = std::fs::remove_file(compose);
    }
    Ok(())
}

pub async fn reconcile(state: Arc<Admin>) {
    let root = root(&state);
    let _gate = state.deployment.lock().await;
    for mut record in all(&root).into_iter().filter(Record::active) {
        let phase = if record.pending.is_some() || record.operation.is_some() {
            "recoveryRequired"
        } else {
            "failed"
        };
        if phase == "failed" {
            record.reset_publisher_draft();
        }
        let _ = record.event(
            &root,
            phase,
            "Daemon restarted during deployment. Check the container state before retrying.",
        );
    }
}

async fn run(command: Command, seconds: u64, error: &str) -> Result<String, String> {
    run_command(command, true, seconds, error).await
}

async fn run_command(mut command: Command, capture: bool, seconds: u64, error: &str) -> Result<String, String> {
    use tokio::io::AsyncReadExt;
    const LIMIT: usize = 256 * 1024;
    pinghub_private::strip_secrets(command.as_std_mut());
    command.stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true)
        .stdout(if capture { Stdio::piped() } else { Stdio::null() });
    let mut child = command.spawn().map_err(|_| error.to_owned())?;
    let task = async {
        let mut bytes = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            stdout.take((LIMIT + 1) as u64).read_to_end(&mut bytes).await.map_err(|_| error.to_owned())?;
            if bytes.len() > LIMIT { return Err(format!("{error} Output exceeded 256 KiB.")); }
        }
        if !child.wait().await.map_err(|_| error.to_owned())?.success() { return Err(error.to_owned()); }
        String::from_utf8(bytes).map_err(|_| error.to_owned())
    };
    tokio::time::timeout(Duration::from_secs(seconds), task).await
        .map_err(|_| format!("{error} The operation timed out."))?
}

pub(crate) fn workloads(state: &Admin) -> Vec<(String, &'static str, String)> {
    all(&root(state))
        .into_iter()
        .filter_map(|record| {
            if record.retired {
                return None;
            }
            let active = record.current.as_ref()?;
            let kind = recipe(&active.spec.recipe).ok()?.workload;
            let runtime = record.runtime().to_owned();
            Some((record.name, kind, runtime))
        })
        .collect()
}

pub(crate) async fn database_counters(state: &Admin, name: &str) -> Option<(u64, u64)> {
    if std::env::var("PINGHUB_DEPLOYMENT_DB_METRICS").as_deref() != Ok("true") {
        return None;
    }
    let root = root(state);
    let record = read_record(&root, name).ok()?;
    let revision = record.current.as_ref()?;
    let spec = &revision.spec;
    if !matches!(spec.recipe.as_str(), "postgres" | "pgvector")
        || !spec.existing.is_empty()
        || execution_engine() != Some(spec.engine)
    {
        return None;
    }
    let id = deployment_container(spec.engine, name, None).await.ok()?;
    let mut query = Command::new(spec.engine.program());
    query.args(["exec", &id, "psql", "-XqAt", "-U", "pinghub", "-d", "app",
        "--set", "ON_ERROR_STOP=1", "--command",
        "SET statement_timeout TO '1s'; SET default_transaction_read_only TO on; SELECT numbackends, xact_commit + xact_rollback FROM pg_stat_database WHERE datname = current_database();"]);
    let text = run(query, 4, "Database statistics could not be sampled.")
        .await
        .ok()?;
    let (connections, transactions) = text.trim().split_once('|')?;
    Some((connections.parse().ok()?, transactions.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_only_accepts_the_recorded_route_owners() {
        let owner = |port| pinghub_config::ManagedRoute {
            host: "app.localhost".into(), upstream: format!("http://127.0.0.1:{port}"),
        };
        let change = RouteChange { before: Some(owner(80)), after: Some(owner(81)) };
        let encoded = serde_json::to_vec(&change).unwrap();
        let change: RouteChange = serde_json::from_slice(&encoded).unwrap();
        assert!(change.accepts(Some(&owner(80))) && change.accepts(Some(&owner(81))));
        assert!(!change.accepts(Some(&owner(82))) && !change.accepts(None));
    }

    #[test]
    fn deployment_choices_are_generic_apps_or_private_infrastructure() {
        let mut ids = CATALOG.iter().map(|r| r.id).collect::<Vec<_>>();
        ids.sort_unstable();
        assert_eq!(
            ids,
            ["image", "mysql", "pgvector", "postgres", "qdrant", "valkey", "worker"]
        );
        for recipe in CATALOG {
            assert_eq!(recipe.private, !recipe.repository.is_empty());
        }
    }

    #[test]
    fn catalog_defaults_and_postgres_storage_survive_export() {
        for entry in CATALOG.iter().filter(|r| r.private) {
            assert!(is_digest(&catalog_image(*entry, entry.versions[0])));
        }
        for (id, version, target) in [
            ("postgres", "16", "data:/var/lib/postgresql/data"),
            ("postgres", "17", "data:/var/lib/postgresql/data"),
            ("pgvector", "pg16", "data:/var/lib/postgresql/data"),
            ("pgvector", "pg17", "data:/var/lib/postgresql/data"),
            ("postgres", "18.7", "data:/var/lib/postgresql"),
            ("postgres", "19.0", "data:/var/lib/postgresql"),
            ("pgvector", "1.0.0-pg18", "data:/var/lib/postgresql"),
            ("pgvector", "1.0.0-pg19", "data:/var/lib/postgresql"),
        ] {
            let spec: Spec = serde_json::from_value(json!({
                "recipe": id, "version": version, "engine": "podman"
            }))
            .unwrap();
            let image = catalog_image(validate(&spec).unwrap(), version);
            if target == "data:/var/lib/postgresql" {
                assert!(is_digest(&image));
            }
            let yaml = compose(&spec, &image, false).unwrap();
            let doc: Value = serde_yaml::from_str(&yaml).unwrap();
            let app = &doc["services"]["app"];
            assert_eq!(app["volumes"], json!([target]));
            assert_eq!(app["image"], image);
            assert!(app.get("ports").is_none());
        }
    }

    #[test]
    fn deployment_directories_stay_under_the_controlled_root() {
        let dir = std::env::temp_dir().join(fresh_token().unwrap());
        let root = dir.join("deployments");
        for name in ["", "../other", "a/b", "a\\b", ".archive", "x:stream"] {
            assert!(plan_directory(&root, name, true).is_err());
        }
        let direct = plan_directory(&root, "web-1", true).unwrap();
        assert_eq!(direct, root.join("web-1"));
        #[cfg(unix)]
        {
            let outside = dir.join("outside");
            std::fs::create_dir(&outside).unwrap();
            for name in [".archive", "linked"] {
                std::os::unix::fs::symlink(&outside, root.join(name)).unwrap();
                assert!(child_directory(&root, name, true).is_err());
            }
            let link = dir.join("redirect");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(plan_directory(&link, "web", true).is_err());
            assert!(!outside.join("web").exists());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn engine_credentials_survive_reuse_and_fail_closed_on_invalid_input() {
        let dir = std::env::temp_dir().join(fresh_token().unwrap());
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("credentials.env");
        let spec: Spec = serde_json::from_value(json!({
            "recipe": "mysql", "version": "8.4", "engine": "docker"
        })).unwrap();
        let template = recipe("mysql").unwrap();
        ensure_credentials(&dir, template, &spec).unwrap();
        let first = std::fs::read_to_string(&file).unwrap();
        let values: Vec<_> = first.lines().map(|line| line.split_once('=').unwrap().1.trim_matches('\'')).collect();
        assert_eq!(values.len(), 2);
        assert!(values[0] != values[1] && values.iter().all(|v| v.len() == 64));
        ensure_credentials(&dir, template, &spec).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap() == first);
        for bad in [b"MYSQL_PASSWORD=''".as_slice(), b"MYSQL_PASSWORD=a\nMYSQL_PASSWORD=b", b"\xff"] {
            std::fs::write(&file, bad).unwrap();
            assert!(ensure_credentials(&dir, template, &spec).is_err());
            assert!(std::fs::read(&file).unwrap() == bad);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cache_bundle_has_private_storage_and_requires_credentials() {
        let (id, version, key, volume) = ("valkey", "8.1-alpine", "VALKEY_PASSWORD", "data:/data");
        let mut spec: Spec = serde_json::from_value(json!({
            "recipe": id, "version": version, "engine": "docker"
        }))
        .unwrap();
        let template = validate(&spec).unwrap();
        let image = catalog_image(template, version);
        assert!(is_digest(&image));
        let bundle = compose(&spec, &image, false).unwrap();
        let doc: Value = serde_yaml::from_str(&bundle).unwrap();
        let service = &doc["services"]["app"];
        assert!(service.get("ports").is_none());
        assert_eq!(service["image"], image);
        assert_eq!(service["volumes"][0], volume);
        assert_eq!(service["environment"][key], secret_ref(key));
        assert!(service["healthcheck"]["test"].is_array());
        spec.hostname = "public.example.test".into();
        assert!(validate(&spec).is_err());
    }

    #[test]
    fn database_bundle_retains_private_storage_and_uses_a_password_reference() {
        let spec: Spec =
            serde_json::from_value(json!({"recipe":"postgres", "version":"17", "engine":"podman"}))
                .unwrap();
        let encoded = compose(&spec, "postgres:17", false).unwrap();
        let compose: Value = serde_yaml::from_str(&encoded).unwrap();
        let service = &compose["services"]["app"];
        assert!(service.get("ports").is_none());
        assert!(service["volumes"][0].as_str().unwrap().starts_with("data:"));
        assert_eq!(service["healthcheck"]["test"][3], "127.0.0.1");
        assert!(service["environment"]["POSTGRES_PASSWORD"]
            .as_str()
            .unwrap()
            .contains("Provide"));
    }
}
