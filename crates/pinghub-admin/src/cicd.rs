//! Pipeline routes. The webhook and the status badge are the only paths that
//! skip the session cookie, and both still check their own secret or carry none.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pinghub_cicd::{Source, RUNS_DISABLED};
use serde::Deserialize;
use serde_json::json;

use crate::Admin;

pub fn routes(router: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    router
        .route("/api/cicd", get(execution).put(set_execution))
        .route("/api/pipelines", get(list).post(create))
        .route("/api/pipelines/{name}", get(yaml).put(save).delete(remove))
        .route("/api/pipelines/{name}/run", post(run_pipeline))
        // Unauthenticated bodies must not inherit the dashboard upload limit.
        .route("/api/pipelines/{name}/webhook", post(webhook)
            .layer(axum::extract::DefaultBodyLimit::max(pinghub_cicd::MAX_WEBHOOK_BYTES)))
        .route("/api/pipelines/{name}/badge.svg", get(badge))
        .route("/api/runs", get(runs))
        .route("/api/runs/{id}", get(run))
        .route("/api/runs/{id}/cancel", post(cancel))
        .route("/api/runs/{id}/rerun", post(rerun))
        .route("/api/runs/{id}/jobs/{job}/log", get(log))
        .route("/api/runs/{id}/jobs/{job}/approve", post(approve))
        .route("/api/runs/{id}/artifacts/{job}/{*path}", get(artifact))
        .route("/api/contexts", get(contexts))
        .route("/api/contexts/{name}", axum::routing::put(save_context).delete(delete_context))
}

pub fn is_public(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/api/pipelines/") else { return false };
    let mut parts = rest.split('/');
    let name = parts.next().unwrap_or("");
    let tail = parts.next().unwrap_or("");
    parts.next().is_none() && !name.is_empty() && (tail == "webhook" || tail == "badge.svg")
}

async fn execution(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.cicd.execution_status())
}

async fn set_execution(State(state): State<Arc<Admin>>, Json(body): Json<ExecutionBody>) -> Response {
    let hub = state.cicd.clone();
    match tokio::task::spawn_blocking(move || hub.set_enabled(body.enabled)).await {
        Ok(Ok(status)) => Json(status).into_response(),
        Ok(Err(error)) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "message": error }))).into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "message": "The CI/CD change was interrupted." }))).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutionBody {
    enabled: bool,
}

async fn list(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.cicd.list())
}

async fn yaml(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    let definition = match state.cicd.pipeline_definition(&name) {
        Ok(definition) => definition,
        Err(error) => return fail(error),
    };
    match serde_yaml::to_string(&definition) {
        Ok(yaml) => Json(json!({ "yaml": yaml, "definition": definition })).into_response(),
        Err(error) => fail(error.to_string()),
    }
}

async fn save(State(state): State<Arc<Admin>>, Path(name): Path<String>, Json(body): Json<YamlBody>) -> Response {
    match state.cicd.save_pipeline_yaml(&name, &body.yaml) {
        Ok(()) => Json(state.cicd.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn remove(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.cicd.delete_pipeline(&name) {
        Ok(()) => Json(state.cicd.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn create(State(state): State<Arc<Admin>>, Json(body): Json<CreateBody>) -> Response {
    let source = match body.source.kind.as_str() {
        "path" => Source::Path { path: body.source.path },
        "git" => Source::Git {
            url: body.source.url,
            branch: if body.source.branch.is_empty() { "main".into() } else { body.source.branch },
        },
        _ => return fail("source kind is path or git".into()),
    };
    match state.cicd.create_starter(&body.name, &body.description, source, &body.project, &body.service) {
        Ok(()) => Json(state.cicd.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn run_pipeline(State(state): State<Arc<Admin>>, Path(name): Path<String>, headers: HeaderMap, Json(body): Json<RunBody>) -> Response {
    let workflow = none_if_empty(&body.workflow);
    let branch = none_if_empty(&body.branch);
    match state.cicd.enqueue_once(&name, workflow.as_deref(), branch.as_deref(), headers.get("idempotency-key").and_then(|h| h.to_str().ok())) {
        Ok(id) => Json(json!({ "id": id })).into_response(),
        Err(error) => fail(error),
    }
}

async fn webhook(State(state): State<Arc<Admin>>, Path(name): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let signature = headers.get("x-pinghub-signature").and_then(|value| value.to_str().ok()).unwrap_or("");
    match state.cicd.webhook(&name, &body, signature) {
        Ok(id) => Json(json!({ "id": id })).into_response(),
        Err(error) => fail(error),
    }
}

async fn badge(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.cicd.badge_svg(&name) {
        Ok(svg) => ([(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")], svg).into_response(),
        Err(error) => fail(error),
    }
}

async fn runs(State(state): State<Arc<Admin>>, Query(query): Query<RunQuery>) -> Response {
    match state.cicd.list_runs(&query.pipeline) {
        Ok(rows) => Json(rows).into_response(),
        Err(error) => fail(error),
    }
}

async fn run(State(state): State<Arc<Admin>>, Path(id): Path<String>) -> Response {
    match state.cicd.get_run(&id) {
        Ok(row) => Json(row).into_response(),
        Err(error) => fail(error),
    }
}

async fn log(State(state): State<Arc<Admin>>, Path((id, job)): Path<(String, String)>, Query(query): Query<TailQuery>) -> Response {
    match state.cicd.job_log(&id, &job, query.tail.unwrap_or(200)) {
        Ok(log) => Json(json!({ "log": log })).into_response(),
        Err(error) => fail(error),
    }
}

async fn cancel(State(state): State<Arc<Admin>>, Path(id): Path<String>) -> Response {
    match state.cicd.cancel(&id) {
        Ok(()) => match state.cicd.get_run(&id) {
            Ok(row) => Json(row).into_response(),
            Err(error) => fail(error),
        },
        Err(error) => fail(error),
    }
}

async fn rerun(State(state): State<Arc<Admin>>, Path(id): Path<String>, Json(body): Json<RerunBody>) -> Response {
    match state.cicd.rerun(&id, body.from_failed) {
        Ok(id) => Json(json!({ "id": id })).into_response(),
        Err(error) => fail(error),
    }
}

async fn approve(State(state): State<Arc<Admin>>, Path((id, job)): Path<(String, String)>) -> Response {
    match state.cicd.approve(&id, &job) {
        Ok(()) => match state.cicd.get_run(&id) {
            Ok(row) => Json(row).into_response(),
            Err(error) => fail(error),
        },
        Err(error) => fail(error),
    }
}

async fn artifact(State(state): State<Arc<Admin>>, Path((id, job, path)): Path<(String, String, String)>) -> Response {
    match state.cicd.artifact(&id, &job, &path) {
        Ok(bytes) => {
            let name = path.rsplit(['/', '\\']).next().unwrap_or("artifact");
            let disposition = format!("attachment; filename=\"{}\"", name.replace('"', ""));
            ([(header::CONTENT_TYPE, "application/octet-stream".to_string()), (header::CONTENT_DISPOSITION, disposition)], bytes).into_response()
        }
        Err(error) => fail(error),
    }
}

async fn contexts(State(state): State<Arc<Admin>>) -> Response {
    match state.cicd.contexts() {
        Ok(rows) => Json(rows).into_response(),
        Err(error) => fail(error),
    }
}

async fn save_context(State(state): State<Arc<Admin>>, Path(name): Path<String>, Json(body): Json<ContextBody>) -> Response {
    match state.cicd.save_context(&name, body.env) {
        Ok(()) => match state.cicd.contexts() {
            Ok(rows) => Json(rows).into_response(),
            Err(error) => fail(error),
        },
        Err(error) => fail(error),
    }
}

async fn delete_context(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.cicd.delete_context(&name) {
        Ok(()) => match state.cicd.contexts() {
            Ok(rows) => Json(rows).into_response(),
            Err(error) => fail(error),
        },
        Err(error) => fail(error),
    }
}

fn none_if_empty(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() { None } else { Some(value.to_string()) }
}

fn fail(error: String) -> Response {
    let status = if error.starts_with("CI storage unavailable") {
        StatusCode::SERVICE_UNAVAILABLE
    } else if error == RUNS_DISABLED {
        StatusCode::CONFLICT
    } else if error.contains("bad signature") {
        StatusCode::UNAUTHORIZED
    } else if error.contains("not found") {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (status, Json(json!({ "message": error }))).into_response()
}

#[derive(Deserialize)]
struct YamlBody {
    yaml: String,
}

#[derive(Deserialize)]
struct CreateBody {
    name: String,
    #[serde(default)]
    description: String,
    source: SourceBody,
    #[serde(default)]
    project: String,
    #[serde(default)]
    service: String,
}

#[derive(Deserialize)]
struct SourceBody {
    kind: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    branch: String,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RunBody {
    #[serde(default)]
    workflow: String,
    #[serde(default)]
    branch: String,
}

#[derive(Deserialize, Default)]
struct RunQuery {
    #[serde(default)]
    pipeline: String,
}

#[derive(Deserialize, Default)]
struct TailQuery {
    tail: Option<usize>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RerunBody {
    #[serde(default)]
    from_failed: bool,
}

#[derive(Deserialize)]
struct ContextBody {
    env: BTreeMap<String, String>,
}
