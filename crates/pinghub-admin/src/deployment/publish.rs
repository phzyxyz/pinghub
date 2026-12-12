//! A publisher can only replace a site's archive or the digest of an
//! approved repository. It has no access to any session-authenticated API.
use super::*;
use axum::{extract::Request, http::HeaderMap};
use sha2::{Digest, Sha256};

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(super) async fn rotate(
    State(state): State<Arc<Admin>>,
    IdPath(target): IdPath<(String, String)>,
) -> Response {
    let mut bytes = [0u8; 32];
    if getrandom::getrandom(&mut bytes).is_err() {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "Entropy unavailable.");
    }
    set(state, target, hash(&bytes)).await
}

pub(super) async fn revoke(
    State(state): State<Arc<Admin>>,
    IdPath(target): IdPath<(String, String)>,
) -> Response {
    set(state, target, String::new()).await
}

async fn set(state: Arc<Admin>, (kind, name): (String, String), key: String) -> Response {
    let _gate = state.deployment.lock().await;
    let grant = if key.is_empty() {
        String::new()
    } else {
        hash(key.as_bytes())
    };
    let result = match kind.as_str() {
        "sites" => state.host.set_site_publisher(&name, grant),
        "apps" => {
            let path = root(&state);
            let Ok(mut r) = read_record(&path, &name) else {
                return problem(StatusCode::NOT_FOUND, "Unknown target.");
            };
            if r.active() || !key.is_empty() && !eligible(&r) {
                return problem(
                    StatusCode::CONFLICT,
                    "A running application image without pending edits is required.",
                );
            }
            r.publisher = grant;
            r.last_request = None;
            r.generation += 1;
            r.persist(&path)
        }
        _ => return problem(StatusCode::NOT_FOUND, "Unknown target."),
    };
    if let Err(e) = result {
        return problem(StatusCode::CONFLICT, e);
    }
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Json(json!({"token":key})),
    )
        .into_response()
}

fn eligible(r: &Record) -> bool {
    !r.retired
        && !r.stopped
        && !r.active()
        && r.phase() != "recoveryRequired"
        && r.current.as_ref().is_some_and(|c| {
            c.spec.existing.is_empty()
                && is_digest(&c.image)
                && c.spec == r.draft
                && recipe(&c.spec.recipe).is_ok_and(|t| !t.private)
        })
}

fn authorization(h: &HeaderMap, stored: &str) -> bool {
    !stored.is_empty()
        && h.get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .is_some_and(|key| crate::ct_eq(&hash(key.as_bytes()), stored))
}

fn status(record: &Record) -> Value {
    json!({"revision":record.generation.to_string(),"phase":record.phase(),"active":record.active(),
        "image":record.current.as_ref().map(|r|&r.image)})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    image: String,
}

pub(crate) async fn release(
    State(state): State<Arc<Admin>>,
    IdPath((kind, name)): IdPath<(String, String)>,
    req: Request,
) -> Response {
    let unauthorized = || problem(StatusCode::UNAUTHORIZED, "Invalid publisher.");
    let path = root(&state);
    let (grant, summary) = match kind.as_str() {
        "apps" => {
            let Ok(record) = read_record(&path, &name) else {
                return unauthorized();
            };
            (record.publisher.clone(), status(&record))
        }
        "sites" => {
            let Some((grant, revision)) = state.host.site_publisher(&name) else {
                return unauthorized();
            };
            (
                grant,
                json!({"revision":revision,"active":false,"phase":"published"}),
            )
        }
        _ => return unauthorized(),
    };
    if !authorization(req.headers(), &grant) {
        return unauthorized();
    }
    if req.method() != axum::http::Method::POST {
        return (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(summary),
        )
            .into_response();
    }
    let Some(version) = req
        .headers()
        .get("if-match")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix('"'))
        .and_then(|s| s.strip_suffix('"'))
        .map(str::to_owned)
    else {
        return problem(
            StatusCode::PRECONDITION_REQUIRED,
            "Read the release revision first and send quoted If-Match.",
        );
    };
    // Bound aggregate upload memory, including archives waiting to be staged.
    static UPLOADS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let Ok(permit) = UPLOADS.try_acquire() else {
        return problem(StatusCode::TOO_MANY_REQUESTS, "Publication slots are busy.");
    };
    let max = if kind == "sites" {
        64 * 1024 * 1024
    } else {
        4096
    };
    let body = match tokio::time::timeout(
        Duration::from_secs(90),
        axum::body::to_bytes(req.into_body(), max),
    )
    .await
    {
        Ok(Ok(body)) => body,
        _ => {
            return problem(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Invalid, late or oversized payload.",
            )
        }
    };
    let request = hash(format!("{}:{}", version, hash(&body)).as_bytes());
    if kind == "sites" {
        let host = state.host.clone();
        return match tokio::task::spawn_blocking(move || {
            let _permit = permit;
            host.publish_archive(&name, &body, Some((&grant, &version, &request)))?;
            Ok::<_, String>(host.site_publisher(&name).map(|(_, v)| v))
        })
        .await
        {
            Ok(Ok(revision)) => {
                Json(json!({"phase":"published","revision":revision})).into_response()
            }
            _ => problem(
                StatusCode::CONFLICT,
                "Publication rejected. Check credentials, expected revision, archive and quotas.",
            ),
        };
    }
    let Ok(image) = serde_json::from_slice::<Image>(&body) else {
        return problem(StatusCode::BAD_REQUEST, "Supply only an image digest.");
    };
    let _gate = state.deployment.lock().await;
    let Ok(mut record) = read_record(&path, &name) else {
        return unauthorized();
    };
    if !crate::ct_eq(&grant, &record.publisher) {
        return unauthorized();
    }
    if record.last_request.as_ref() == Some(&request) {
        return Json(status(&record)).into_response();
    }
    if record.generation.to_string() != version {
        return problem(StatusCode::PRECONDITION_FAILED, "Stale deployment.");
    }
    if !eligible(&record)
        || !is_digest(&image.image)
        || record
            .current
            .as_ref()
            .is_none_or(|r| repository(&r.image) != repository(&image.image))
    {
        return problem(
            StatusCode::CONFLICT,
            "Check repository, runtime and uncommitted edits.",
        );
    }
    if let Err(e) = can_start(&path, &record.draft) {
        return problem(StatusCode::CONFLICT, e);
    }
    record.draft.image = image.image;
    record.last_request = Some(request);
    let response = enqueue(&state, path, record, false, false);
    if response.status() != StatusCode::ACCEPTED {
        return response;
    }
    (
        StatusCode::ACCEPTED,
        Json(json!({"phase":"queued","active":true})),
    )
        .into_response()
}
