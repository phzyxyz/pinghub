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
    host::{attach_restoring, detach},
    msg, Admin,
};

pub fn routes(app: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    app.route("/api/deployments", get(index).post(save))
        .route("/api/deployments/preview-plan", post(preview))
        .route("/api/deployments/{name}", get(detail))
        .route("/api/deployments/{name}/dockerfile", get(dockerfile))
        .route(
            "/api/deployments/templates/{id}/dockerfile",
            get(template_dockerfile),
        )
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
    group: &'static str,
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
        id: "tcp-check",
        title: "TCP reachability",
        workload: "tcp",
        group: "checks",
        summary: "External endpoint only",
        private: true,
        versions: &["existing"],
        repository: "",
        port: 5432,
        memory: 0,
    },
    Recipe {
        id: "image",
        title: "Container image",
        workload: "http",
        group: "apps",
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
        group: "apps",
        summary: "No incoming traffic",
        private: false,
        versions: &["image"],
        repository: "",
        port: 0,
        memory: 256,
    },
    Recipe {
        id: "llama-cpp",
        title: "Local AI API",
        workload: "http",
        group: "ai",
        summary: "CPU inference with a starter model",
        private: true,
        versions: &["server-b12921"],
        repository: "ghcr.io/ggml-org/llama.cpp",
        port: 8080,
        memory: 2048,
    },
    Recipe {
        id: "pgvector",
        title: "PostgreSQL + pgvector",
        workload: "database",
        group: "ai",
        summary: "SQL and vector search together",
        private: true,
        versions: &["pg16", "pg17"],
        repository: "docker.io/pgvector/pgvector",
        port: 5432,
        memory: 512,
    },
    Recipe {
        id: "qdrant",
        title: "Qdrant",
        workload: "database",
        group: "ai",
        summary: "Dedicated vector search",
        private: true,
        versions: &["v1.15.5", "v1.16.3"],
        repository: "docker.io/qdrant/qdrant",
        port: 6333,
        memory: 1024,
    },
    Recipe {
        id: "nextjs",
        title: "Next.js",
        workload: "http",
        group: "apps",
        summary: "Full-stack React app",
        private: false,
        versions: &["24", "22"],
        repository: "",
        port: 3000,
        memory: 512,
    },
    Recipe {
        id: "fastapi",
        title: "FastAPI",
        workload: "http",
        group: "apps",
        summary: "Python APIs and AI backends",
        private: false,
        versions: &["3.12", "3.13"],
        repository: "",
        port: 8000,
        memory: 256,
    },
    Recipe {
        id: "streamlit",
        title: "Streamlit",
        workload: "http",
        group: "apps",
        summary: "Python demos and data apps",
        private: false,
        versions: &["3.13", "3.12"],
        repository: "",
        port: 8501,
        memory: 512,
    },
    Recipe {
        id: "nuxt",
        title: "Nuxt",
        workload: "http",
        group: "apps",
        summary: "Server-rendered Vue app",
        private: false,
        versions: &["22", "24"],
        repository: "",
        port: 3000,
        memory: 384,
    },
    Recipe {
        id: "express",
        title: "Node.js + Express",
        workload: "http",
        group: "apps",
        summary: "Node.js web API",
        private: false,
        versions: &["22", "24"],
        repository: "",
        port: 3000,
        memory: 256,
    },
    Recipe {
        id: "mern",
        title: "React + Express",
        workload: "http",
        group: "apps",
        summary: "React UI with a Node.js API",
        private: false,
        versions: &["22", "24"],
        repository: "",
        port: 3000,
        memory: 384,
    },
    Recipe {
        id: "postgres",
        title: "PostgreSQL",
        workload: "database",
        group: "data",
        summary: "Relational database",
        private: true,
        versions: &["16", "17"],
        repository: "docker.io/library/postgres",
        port: 5432,
        memory: 384,
    },
    Recipe {
        id: "valkey",
        title: "Valkey",
        workload: "database",
        group: "data",
        summary: "Cache and background job queues",
        private: true,
        versions: &["8.1-alpine"],
        repository: "docker.io/valkey/valkey",
        port: 6379,
        memory: 256,
    },
    Recipe {
        id: "mysql",
        title: "MySQL Community",
        workload: "database",
        group: "data",
        summary: "Relational database",
        private: true,
        versions: &["8.4"],
        repository: "docker.io/library/mysql",
        port: 3306,
        memory: 768,
    },
    Recipe {
        id: "react",
        title: "React + Vite",
        workload: "static",
        group: "sites",
        summary: "Static React site",
        private: false,
        versions: &["22", "24"],
        repository: "",
        port: 8080,
        memory: 128,
    },
    Recipe {
        id: "vue",
        title: "Vue + Vite",
        workload: "static",
        group: "sites",
        summary: "Static Vue site",
        private: false,
        versions: &["22", "24"],
        repository: "",
        port: 8080,
        memory: 128,
    },
];

const LEGACY_MEAN: Recipe = Recipe {
    id: "mean",
    title: "Angular + Express",
    workload: "http",
    group: "apps",
    summary: "Existing Angular deployment",
    private: false,
    versions: &["22", "24"],
    repository: "",
    port: 3000,
    memory: 384,
};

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
    #[serde(default = "default_readiness")]
    readiness: String,
    #[serde(default)]
    host_port: Option<u16>,
    #[serde(default)]
    memory_mib: Option<u32>,
    #[serde(default)]
    cpus: Option<f32>,
    #[serde(default)]
    workers: Option<u8>,
    #[serde(default)]
    connect_mongo: bool,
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

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    name: String,
    draft: Spec,
    current: Option<Revision>,
    previous: Option<Revision>,
    pending: Option<Revision>,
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
        write_atomic(&root.join(&self.name).join("deployment.json"), &text)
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
            "template": {"title":template.map_or("Legacy service", |r| r.title), "private":template.is_some_and(|r| r.private)},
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
            template.and_then(|recipe| {
                compose(recipe, &self.draft, &export_image(self, recipe), false).ok()
            })
        } else {
            None
        };
        let secrets = template
            .map(|recipe| secret_keys(recipe, &self.draft))
            .unwrap_or_default();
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
        .chain(std::iter::once(&LEGACY_MEAN))
        .find(|recipe| recipe.id == id)
        .copied()
        .ok_or_else(|| "Unknown deployment template.".into())
}

fn retired(id: &str) -> bool {
    matches!(id, "mean" | "mern" | "react" | "vue")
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

fn read_record(root: &Path, name: &str) -> Result<Record, String> {
    if !slug(name) {
        return Err("Unknown deployment.".into());
    }
    let data = std::fs::read(root.join(name).join("deployment.json"))
        .map_err(|_| "Unknown deployment.")?;
    serde_json::from_slice(&data).map_err(|_| "Could not read the deployment record.".into())
}

pub(crate) fn has_records(state: &Admin) -> bool {
    !all(&root(state)).is_empty()
}

fn all(root: &Path) -> Vec<Record> {
    let mut records: Vec<_> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| read_record(root, entry.file_name().to_str()?).ok())
        .collect();
    records.sort_by(|a, b| a.name.cmp(&b.name));
    records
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
    let Ok(items) = tokio::task::spawn_blocking(move || {
        all(&base)
            .iter()
            .map(|r| {
                if opts.summary {
                    r.summary()
                } else {
                    r.view(false)
                }
            })
            .collect::<Vec<_>>()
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
        for (name, count) in state.supervisor.process_projects() {
            related.push(json!({"type":"projects","name":name,"detail":count}));
        }
        for (name, count) in state.host.stack_inventory() {
            related.push(json!({"type":"stacks","name":name,"detail":count}));
        }
        for (name, approval) in &state.snapshot.load().config.docker_discovery {
            related.push(json!({"type":"discover","name":name,"detail":approval.hostname}));
        }
    }
    let catalog: Vec<_> = CATALOG.iter().filter(|t| !retired(t.id)).collect();
    Json(json!({
        "catalog": catalog, "executionEngine": execution_engine(),
        "network": std::env::var("PINGHUB_DEPLOYMENT_NETWORK").ok(),
        "networks": allowed_networks(),
        "deployments": items, "related": related,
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
    let archive = base.join(".archive");
    if std::fs::create_dir_all(&archive)
        .and_then(|_| {
            std::fs::rename(
                base.join(&name),
                archive.join(format!("{name}-{}", fresh_token())),
            )
        })
        .is_err()
    {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not archive the plan.",
        );
    }
    Json(json!({"archived": name})).into_response()
}

async fn detail(State(state): State<Arc<Admin>>, IdPath(name): IdPath<String>) -> Response {
    match read_record(&root(&state), &name) {
        Ok(record) => Json(record.view(true)).into_response(),
        Err(error) => problem(StatusCode::NOT_FOUND, error),
    }
}

async fn dockerfile(State(state): State<Arc<Admin>>, IdPath(name): IdPath<String>) -> Response {
    let revision = read_record(&root(&state), &name).ok();
    let template = revision
        .as_ref()
        .and_then(|deployment| recipe(&deployment.draft.recipe).ok());
    build_recipe(template)
}

async fn template_dockerfile(IdPath(id): IdPath<String>) -> Response {
    build_recipe(CATALOG.iter().find(|item| item.id == id).copied())
}

fn build_recipe(template: Option<Recipe>) -> Response {
    let Some(recipe) = template.filter(|recipe| {
        recipe.repository.is_empty() && !matches!(recipe.id, "worker" | "image" | "tcp-check")
    }) else {
        return problem(
            StatusCode::NOT_FOUND,
            "This deployment does not build an application image.",
        );
    };
    let script = match recipe.id {
        "react" | "vue" => {
            r#"ARG BUILD_IMAGE
ARG STATIC_IMAGE
FROM $BUILD_IMAGE AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build
FROM $STATIC_IMAGE
COPY --from=build /app/dist /srv
EXPOSE 8080
CMD ["httpd", "-f", "-p", "8080", "-h", "/srv"]
"#
        }
        "nextjs" => {
            r#"ARG BUILD_IMAGE
FROM $BUILD_IMAGE AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build && npm prune --omit=dev
FROM $BUILD_IMAGE
WORKDIR /app
COPY --from=build --chown=node:node /app ./
ENV NODE_ENV=production
ENV PORT=3000
USER node
EXPOSE 3000
CMD ["npm", "start", "--", "--hostname", "0.0.0.0"]
"#
        }
        "nuxt" => {
            r#"ARG BUILD_IMAGE
FROM $BUILD_IMAGE AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build
FROM $BUILD_IMAGE
WORKDIR /app
COPY --from=build /app/.output ./
ENV NITRO_HOST=0.0.0.0
EXPOSE 3000
CMD ["node", "server/index.mjs"]
"#
        }
        "streamlit" => {
            r#"ARG BUILD_IMAGE
FROM $BUILD_IMAGE
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.txt
COPY . .
ENV HOME=/tmp
USER 10001:10001
EXPOSE 8501
CMD ["python", "-m", "streamlit", "run", "streamlit_app.py", "--server.headless=true", "--server.address=0.0.0.0", "--server.port=8501"]
"#
        }
        "fastapi" => {
            r#"ARG BUILD_IMAGE
FROM $BUILD_IMAGE
WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --require-hashes -r requirements.txt
COPY . .
ENV WEB_CONCURRENCY=1
EXPOSE 8000
CMD ["sh", "-c", "exec python -m uvicorn app:app --host 0.0.0.0 --port 8000 --workers \"$WEB_CONCURRENCY\""]
"#
        }
        _ => {
            r#"ARG BUILD_IMAGE
FROM $BUILD_IMAGE AS build
WORKDIR /app
COPY . .
RUN npm ci && npm run build --if-present && npm prune --omit=dev
FROM $BUILD_IMAGE
WORKDIR /app
COPY --from=build /app ./
ENV HOST=0.0.0.0
EXPOSE 3000
CMD ["npm", "start"]
"#
        }
    };
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        script,
    )
        .into_response()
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
    if r.id == "tcp-check" && s.existing.is_empty() {
        return Err("A TCP check requires an existing endpoint.".into());
    }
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
        || spec
            .workers
            .is_some_and(|workers| recipe.id != "fastapi" || !(1..=32).contains(&workers))
        || spec.host_port.is_some_and(|port| port < 1024)
    {
        return Err(
            "The worker count, port, or resource limit is outside this template's range.".into(),
        );
    }
    if spec.connect_mongo && !matches!(recipe.id, "mern" | "mean") {
        return Err("This template does not support an external MongoDB connection.".into());
    }
    if recipe.private && (spec.host_port.is_some() || !spec.hostname.is_empty()) {
        return Err("This service uses a private container network.".into());
    }
    if !spec.existing.is_empty() {
        if !recipe.private {
            parse_upstream(&spec.existing)
                .ok_or_else(|| "Use an HTTP or HTTPS upstream origin.")?;
            let (_, authority) = spec.existing.split_once("://").unwrap_or_default();
            if !(spec.existing.starts_with("http://") || spec.existing.starts_with("https://"))
                || authority.contains(['@', '?', '#'])
                || authority.trim_end_matches('/').contains('/')
            {
                return Err(
                    "Use an HTTP or HTTPS origin without credentials, a path, or a query.".into(),
                );
            }
        } else {
            parse_listen(&spec.existing).ok_or_else(|| "Enter a private service IP and port.")?;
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
        if retired(template.id) {
            return Err("This deployment template has been retired.");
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
    if let Err(e) = check_edit(&draft, record.as_ref(), recipe) {
        return problem(StatusCode::CONFLICT, e);
    }
    let mut candidate = state.snapshot.load().config.clone();
    let route = format!("deployment-{}", draft.name);
    let endpoint = if spec.existing.is_empty() {
        "http://127.0.0.1:8000"
    } else {
        &spec.existing
    };
    let listener = if spec.hostname.is_empty() {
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
        candidate.http.routers.get(&route).map(|r|json!({"entry":r.entry_points, "tls":r.tls.is_some(), "policy":r.access_policy.is_some()}))
    };
    let external = !spec.existing.is_empty();
    Json(json!({"listener":listener,"external":external,"private":recipe.private,
        "inPlace":!external && (recipe.private || !spec.storage_path.is_empty() || recipe.id=="worker" ||
            (spec.host_port.is_some() && std::env::var_os("PINGHUB_DEPLOYMENT_NETWORK").is_none())),
        "exportOnly":!external && execution_engine()!=Some(spec.engine)})).into_response()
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
    let root = root(&state);
    let existing = read_record(&root, &draft.name);
    if let Err(e) = check_edit(&draft, existing.as_ref().ok(), template) {
        return problem(StatusCode::CONFLICT, e);
    }
    let mut record = match existing {
        Ok(record) => record,
        Err(_) if root.join(&draft.name).join("deployment.json").exists() => {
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
    if std::fs::create_dir_all(root.join(&record.name)).is_err() {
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
    tokio::spawn(async move {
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
    record.pending = Some(revision.clone());
    record.event(
        root,
        "starting",
        "Starting the selected revision and checking readiness",
    )?;
    activate(state, root, &record.name, &revision).await?;
    let _gate = state.deployment.lock().await;
    let prior = record.current.clone();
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
    let (phase, message) = if !revision.spec.existing.is_empty()
        && recipe(&revision.spec.recipe).is_ok_and(|r| r.private)
    {
        (
            "reachable",
            "TCP connection succeeded. Database credentials and operations were not tested.",
        )
    } else {
        ("healthy", "Readiness checks passed")
    };
    if let Err(error) = record.event(root, phase, message) {
        record.current = prior;
        record.previous = older;
        record.pending = Some(revision);
        return Err(error);
    }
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
    if record.event(root, "reverting", message).is_err() {
        return;
    }
    let result = async {
        if let Some(previous) = &record.current {
            if previous.spec.existing.is_empty() {
                ensure_credentials(
                    &root.join(&record.name),
                    recipe(&previous.spec.recipe)?,
                    &previous.spec,
                )?;
            }
            activate(state, root, &record.name, previous).await?;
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
            record.reset_publisher_draft();
            let _ = record.event(
                root,
                "failed",
                "The attempted deployment failed and the prior state was restored",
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
        ("llama-cpp", "server-b12921") => {
            "7749304db2a3d77d469eaebd7c7d094a54e132ad3e060955531bca4cdcba0373"
        }
        ("valkey", "8.1-alpine") => {
            "bed06242130285d540e3ab29a3a4128b72a05aeef0753d89320d5c1bd9a3998f"
        }
        _ => return format!("{}:{version}", recipe.repository),
    };
    format!("{}@sha256:{digest}", recipe.repository)
}

fn secret_keys(recipe: Recipe, spec: &Spec) -> Vec<&'static str> {
    match recipe.id {
        "postgres" | "pgvector" => vec!["POSTGRES_PASSWORD"],
        "mysql" => vec!["MYSQL_ROOT_PASSWORD", "MYSQL_PASSWORD"],
        "qdrant" => vec!["QDRANT_API_KEY"],
        "llama-cpp" => vec!["LLAMA_API_KEY"],
        "valkey" => vec!["VALKEY_PASSWORD"],
        "mern" | "mean" if spec.connect_mongo => vec!["MONGODB_URI"],
        _ => vec![],
    }
}

fn secret_ref(name: &str) -> String {
    let open = '$'.to_string() + "{";
    format!("{open}{name}:?Provide {name}}}")
}

fn compose(_recipe: Recipe, spec: &Spec, image: &str, managed: bool) -> Result<String, String> {
    if !spec.existing.is_empty() {
        return Err("Existing service connections do not need Compose.".into());
    }
    let recipe = validate(spec)?;
    let mut environment = Map::new();
    let cpus = spec
        .cpus
        .unwrap_or(if recipe.id == "llama-cpp" { 2.0 } else { 1.0 });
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
            data_volume = Some("/var/lib/postgresql/data");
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
        "llama-cpp" => {
            environment.insert("LLAMA_API_KEY".into(), json!(secret_ref("LLAMA_API_KEY")));
            environment.insert(
                "LLAMA_ARG_MODEL".into(),
                json!("/models/qwen2.5-0.5b-instruct-q4_k_m.gguf"),
            );
            environment.insert(
                "LLAMA_ARG_MODEL_URL".into(),
                json!("https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/resolve/9217f5db79a29953eb74d5343926648285ec7e67/qwen2.5-0.5b-instruct-q4_k_m.gguf"),
            );
            environment.insert("LLAMA_ARG_ALIAS".into(), json!("qwen2.5-0.5b-instruct"));
            environment.insert("LLAMA_ARG_CTX_SIZE".into(), json!("2048"));
            environment.insert("LLAMA_ARG_N_PARALLEL".into(), json!("1"));
            environment.insert(
                "LLAMA_ARG_THREADS".into(),
                json!(cpus.ceil().min(32.0).to_string()),
            );
            data_volume = Some("/models");
            container["healthcheck"] = json!({
                "test": ["CMD", "curl", "-qfsS", "http://127.0.0.1:8080/health"],
                "interval": "3s", "timeout": "2s", "retries": 5, "start_period": "5m",
            });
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
        "fastapi" => {
            if let Some(workers) = spec.workers {
                environment.insert("WEB_CONCURRENCY".into(), json!(workers.to_string()));
            }
        }
        "mern" | "mean" if spec.connect_mongo => {
            environment.insert("MONGODB_URI".into(), json!(secret_ref("MONGODB_URI")));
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
    let bundle = compose(recipe, spec, &image, true)?;
    ensure_credentials(&root.join(name), recipe, spec)?;
    let slot = (!recipe.private
        && spec.storage_path.is_empty()
        && recipe.id != "worker"
        && (spec.host_port.is_none() || std::env::var_os("PINGHUB_DEPLOYMENT_NETWORK").is_some()))
    .then(|| fresh_token()[..10].to_string());
    Ok(Revision {
        spec: spec.clone(),
        image,
        compose: bundle,
        slot,
    })
}

fn ensure_credentials(path: &Path, recipe: Recipe, spec: &Spec) -> Result<(), String> {
    let file = path.join("credentials.env");
    let mut text = std::fs::read_to_string(&file).unwrap_or_default();
    for key in secret_keys(recipe, spec) {
        if text
            .lines()
            .any(|line| line.split_once('=').is_some_and(|(name, _)| name == key))
        {
            continue;
        }
        let value = if key == "MONGODB_URI" {
            let value = std::env::var("PINGHUB_DEPLOYMENT_MONGODB_URI")
                .map_err(|_| "Set the existing MongoDB URI in the host environment.")?;
            if !(value.starts_with("mongodb://") || value.starts_with("mongodb+srv://"))
                || value.contains(['\n', '\r', '\''])
            {
                return Err("The host MongoDB URI has an invalid format.".into());
            }
            value
        } else {
            fresh_token()
        };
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
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("PH_SECRET_") {
            command.env_remove(key);
        }
    }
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
        "LLAMA_API_KEY",
        "VALKEY_PASSWORD",
        "MONGODB_URI",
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

async fn activate(
    state: &Arc<Admin>,
    root: &Path,
    name: &str,
    revision: &Revision,
) -> Result<(), String> {
    activate_with_route(state, root, name, revision, None).await
}

async fn activate_with_route(
    state: &Arc<Admin>,
    root: &Path,
    name: &str,
    revision: &Revision,
    saved: Option<&pinghub_config::Router>,
) -> Result<(), String> {
    let spec = &revision.spec;
    let recipe = validate(spec)?;
    let endpoint = if !spec.existing.is_empty() {
        if recipe.private {
            let address =
                parse_listen(&spec.existing).ok_or_else(|| "Invalid private service endpoint.")?;
            tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::TcpStream::connect(address),
            )
            .await
            .map_err(|_| "The existing service connection timed out.")?
            .map_err(|_| "The existing service endpoint is unavailable.")?;
            return Ok(());
        }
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
        command
            .args(["up", "-d", "--no-build"])
            // A detached runtime can keep the Compose provider's output pipes open.
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        run(
            command,
            150,
            "Compose could not activate the selected revision.",
        )
        .await?;
        if recipe.id == "worker" {
            return lifecycle::wait_worker(spec.engine, name, revision.slot.as_deref()).await;
        }
        if recipe.private {
            return wait_private_service(spec.engine, name, recipe).await;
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
        let mut probe = Command::new("curl");
        probe.args([
            "-q",
            "--noproxy",
            "*",
            "--fail",
            "--silent",
            "--max-time",
            "2",
            "--output",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
            "--",
            &readiness,
        ]);
        if run(probe, 3, "Application readiness probe failed.")
            .await
            .is_ok()
        {
            break;
        }
        if Instant::now() >= until {
            return Err("Application did not become ready on the configured path.".into());
        }
        tokio::time::sleep(Duration::from_millis(650)).await;
    }
    let route = format!("deployment-{name}");
    let changed = if !spec.hostname.is_empty() {
        attach_restoring(state, &route, &spec.hostname, &endpoint, saved)
            .await
            .status()
            .is_success()
    } else if state
        .snapshot
        .load()
        .config
        .http
        .routers
        .contains_key(&route)
    {
        detach(state, &route).await.status().is_success()
    } else {
        true
    };
    if !changed {
        return Err(
            "Application reached readiness, but Pinghub could not update its route.".into(),
        );
    }
    Ok(())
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
        "llama-cpp" => 320,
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
    let work = root.join(name);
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

async fn run(mut command: Command, seconds: u64, error: &str) -> Result<String, String> {
    command.stdin(Stdio::null()).kill_on_drop(true);
    let output = tokio::time::timeout(Duration::from_secs(seconds), command.output())
        .await
        .map_err(|_| format!("{error} The operation timed out."))?
        .map_err(|_| error.to_owned())?;
    if !output.status.success() || output.stdout.len() > 256 * 1024 {
        return Err(error.into());
    }
    String::from_utf8(output.stdout).map_err(|_| error.into())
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
    fn installed_template_catalog_retires_angular_without_breaking_existing_records() {
        assert!(!CATALOG.iter().any(|template| template.id == "mean"));
        assert_eq!(recipe("mean").unwrap().port, 3000);
        assert!(CATALOG.iter().any(|template| template.id == "nextjs"));
        assert!(CATALOG.iter().any(|template| template.id == "streamlit"));
    }

    #[test]
    fn ai_and_queue_bundles_have_private_storage_and_require_credentials() {
        for (id, version, key, volume) in [
            (
                "llama-cpp",
                "server-b12921",
                "LLAMA_API_KEY",
                "data:/models",
            ),
            ("valkey", "8.1-alpine", "VALKEY_PASSWORD", "data:/data"),
        ] {
            let mut spec: Spec = serde_json::from_value(json!({
                "recipe": id, "version": version, "engine": "docker"
            }))
            .unwrap();
            let template = validate(&spec).unwrap();
            let image = catalog_image(template, version);
            assert!(is_digest(&image));
            let bundle = compose(template, &spec, &image, false).unwrap();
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
    }

    #[test]
    fn database_bundle_retains_private_storage_and_uses_a_password_reference() {
        let spec: Spec =
            serde_json::from_value(json!({"recipe":"postgres", "version":"17", "engine":"podman"}))
                .unwrap();
        let recipe = validate(&spec).unwrap();
        let encoded = compose(recipe, &spec, "postgres:17", false).unwrap();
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
