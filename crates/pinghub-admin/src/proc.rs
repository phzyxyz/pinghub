//! Project and process routes. Every path sits under `/api`, so the session
//! middleware already guards them.

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use pinghub_supervisor::ServiceSpec;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::StreamExt;

use crate::Admin;

pub fn routes(router: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    router
        .route("/api/projects", get(list).post(create_project))
        .route("/api/projects/{name}", axum::routing::delete(delete_project))
        .route("/api/projects/{name}/action", post(project_action))
        .route("/api/projects/{name}/services/{service}", axum::routing::put(put_service).delete(delete_service))
        .route("/api/projects/{name}/services/{service}/action", post(service_action))
        .route("/api/projects/{name}/services/{service}/logs", get(logs))
        .route("/api/projects/{name}/services/{service}/logs/stream", get(log_stream))
        .route("/api/projects/{name}/template", post(apply_template))
}

async fn list(State(state): State<Arc<Admin>>) -> impl IntoResponse {
    Json(state.supervisor.list())
}

async fn apply_template(State(state): State<Arc<Admin>>, Path(name): Path<String>, Json(body): Json<TemplateBody>) -> Response {
    let directory = std::path::PathBuf::from(body.directory.trim());
    let prepared = match pinghub_supervisor::prepare(&body.id, &directory) {
        Ok(prepared) => prepared,
        Err(error) => return fail(error),
    };
    let description = state.supervisor.list().into_iter().find(|project| project.name == name).map(|project| project.description).filter(|text| !text.is_empty()).unwrap_or(prepared.summary);
    if let Err(error) = state.supervisor.upsert_project(&name, &description) {
        return fail(error);
    }
    let mut saved = Vec::new();
    for (service, spec) in prepared.services {
        let script = spec.script.clone();
        let args = spec.args.clone();
        let cwd = spec.cwd.clone();
        if let Err(error) = state.supervisor.upsert_service(&name, &service, spec) {
            return fail(error);
        }
        saved.push(json!({ "name": service, "script": script, "args": args, "cwd": cwd }));
    }
    Json(json!({ "services": saved })).into_response()
}

async fn create_project(State(state): State<Arc<Admin>>, Json(body): Json<ProjectBody>) -> Response {
    match state.supervisor.upsert_project(&body.name, body.description.as_deref().unwrap_or("")) {
        Ok(()) => Json(state.supervisor.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_project(State(state): State<Arc<Admin>>, Path(name): Path<String>) -> Response {
    match state.supervisor.delete_project(&name) {
        Ok(()) => Json(state.supervisor.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn project_action(State(state): State<Arc<Admin>>, Path(name): Path<String>, Json(body): Json<ActionBody>) -> Response {
    act(&state, &name, None, body)
}

async fn put_service(
    State(state): State<Arc<Admin>>,
    Path((name, service)): Path<(String, String)>,
    Json(spec): Json<ServiceSpec>,
) -> Response {
    match state.supervisor.upsert_service(&name, &service, spec) {
        Ok(()) => Json(state.supervisor.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn delete_service(State(state): State<Arc<Admin>>, Path((name, service)): Path<(String, String)>) -> Response {
    match state.supervisor.delete_service(&name, &service) {
        Ok(()) => Json(state.supervisor.list()).into_response(),
        Err(error) => fail(error),
    }
}

async fn service_action(
    State(state): State<Arc<Admin>>,
    Path((name, service)): Path<(String, String)>,
    Json(body): Json<ActionBody>,
) -> Response {
    act(&state, &name, Some(service), body)
}

async fn logs(
    State(state): State<Arc<Admin>>,
    Path((name, service)): Path<(String, String)>,
    Query(query): Query<TailQuery>,
) -> impl IntoResponse {
    Json(json!({ "lines": state.supervisor.tail(&name, &service, query.tail.unwrap_or(200)) }))
}

async fn log_stream(
    State(state): State<Arc<Admin>>,
    Path((name, service)): Path<(String, String)>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let stream = BroadcastStream::new(state.supervisor.subscribe()).filter_map(move |item| match item {
        Ok(line) if line.project == name && line.service == service => {
            serde_json::to_string(&line).ok().map(|data| Ok(Event::default().data(data)))
        }
        Err(tokio_stream::wrappers::errors::BroadcastStreamRecvError::Lagged(_)) => {
            Some(Ok(Event::default().event("gap").data("backlog")))
        }
        _ => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

fn act(state: &Admin, project: &str, service: Option<String>, body: ActionBody) -> Response {
    match state.supervisor.act(project, service.as_deref(), &body.action, body.instances, body.env) {
        Ok(()) => Json(state.supervisor.list()).into_response(),
        Err(error) => fail(error),
    }
}

fn fail(error: String) -> Response {
    let status = if error.contains("not found") {
        axum::http::StatusCode::NOT_FOUND
    } else {
        axum::http::StatusCode::UNPROCESSABLE_ENTITY
    };
    (status, Json(json!({ "message": error }))).into_response()
}

#[derive(Deserialize)]
struct ProjectBody {
    name: String,
    #[serde(default)]
    description: Option<String>,
}

#[derive(Deserialize)]
struct TemplateBody {
    id: String,
    directory: String,
}

#[derive(Deserialize)]
struct ActionBody {
    action: String,
    #[serde(default)]
    instances: Option<Value>,
    #[serde(default)]
    env: Option<String>,
}

#[derive(Deserialize)]
struct TailQuery {
    tail: Option<usize>,
}
