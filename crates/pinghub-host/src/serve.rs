//! Public host: sites, file shares, image renders, objects, and a small S3 API.

use std::borrow::Cow;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Bytes;
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::serve::{Listener, ListenerExt};
use axum::Router;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::s3::{self, canonical, payload_hash};
use crate::{content_type_of, Body, Host, FILE_CAP};

pub async fn serve(host: Host, shutdown: impl std::future::Future<Output = ()> + Send + 'static) {
    let addr = host.addr();
    let app = router(host).layer(axum::extract::DefaultBodyLimit::max(64 * 1024 * 1024));
    let listener = match tokio::net::TcpListener::bind(&addr).await {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%addr, %error, "host listener failed");
            return;
        }
    };
    let listener = hosting_listener(listener);
    tracing::info!(%addr, "hosting listener");
    if let Err(error) = axum::serve(listener, app).with_graceful_shutdown(shutdown).await {
        tracing::error!(%error, "host server stopped");
    }
}

fn hosting_listener(
    listener: tokio::net::TcpListener,
) -> impl Listener<Io = tokio::net::TcpStream, Addr = std::net::SocketAddr> {
    // A streamed file can send headers before its first chunk. Waiting for
    // the headers' ACK adds a delayed-ACK interval to small keep-alive reads.
    listener.tap_io(|stream| {
        if let Err(error) = stream.set_nodelay(true) {
            tracing::debug!(%error, "hosting socket could not enable TCP_NODELAY");
        }
    })
}

fn router(host: Host) -> Router {
    Router::new()
        .route("/s3", get(list_buckets))
        .route("/s3/{bucket}", put(create_bucket).get(list_keys).delete(delete_bucket))
        .route("/s3/{bucket}/{*key}", put(put_object).get(get_object).delete(delete_object).head(head_object))
        .route_layer(axum::middleware::map_response(|mut response: Response| async move {
            response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
            response
        }))
        .route("/s/{site}", get(site_root).head(site_root))
        .route("/s/{site}/{*path}", get(site_file).head(site_file))
        .route("/f/{share}", get(share_root))
        .route("/f/{share}/{*path}", get(share_file).head(share_file))
        .route("/img/{name}", get(image))
        .route("/cdn/i/{cdn}/{*path}", get(cdn_image).head(cdn_image))
        .route("/cdn/f/{cdn}", get(cdn_files))
        .route("/cdn/f/{cdn}/{*path}", get(cdn_file).head(cdn_file))
        .route("/o/{bucket}/{*key}", get(public_object).head(public_object))
        .fallback(by_host)
        .with_state(host)
}

async fn site_root(State(host): State<Host>, Path(site): Path<String>, method: Method, headers: HeaderMap) -> Response {
    let mut buf = [0u8; 512];
    let path = site_path(&mut buf, &site, "");
    read_site(&host, path.as_ref(), &headers, method == Method::HEAD).await
}

async fn site_file(State(host): State<Host>, Path((site, path)): Path<(String, String)>, method: Method, headers: HeaderMap) -> Response {
    let mut buf = [0u8; 512];
    let joined = site_path(&mut buf, &site, &path);
    read_site(&host, joined.as_ref(), &headers, method == Method::HEAD).await
}

fn site_path<'a>(buf: &'a mut [u8], site: &str, path: &str) -> Cow<'a, str> {
    let tail = if path.is_empty() { 1 } else { 1 + path.len() };
    let end = 3 + site.len() + tail;
    if end > buf.len() {
        return if path.is_empty() { Cow::Owned(format!("/s/{site}/")) } else { Cow::Owned(format!("/s/{site}/{path}")) };
    }
    buf[0] = b'/';
    buf[1] = b's';
    buf[2] = b'/';
    buf[3..3 + site.len()].copy_from_slice(site.as_bytes());
    let mut at = 3 + site.len();
    buf[at] = b'/';
    at += 1;
    if !path.is_empty() {
        buf[at..at + path.len()].copy_from_slice(path.as_bytes());
        at += path.len();
    }
    Cow::Borrowed(std::str::from_utf8(&buf[..at]).unwrap_or(""))
}

async fn read_site(host: &Host, path: &str, headers: &HeaderMap, head: bool) -> Response {
    match host.resolve_site("", path) {
        Ok(file) => file_response(file, if_none_match(headers), if_modified_since(headers), byte_ranges(headers), head, accept_encoding(headers), if_range(headers)).await,
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

async fn by_host(State(host): State<Host>, request: Request) -> Response {
    let name = request.headers().get(header::HOST).and_then(|value| value.to_str().ok()).unwrap_or("");
    let path = request.uri().path().trim_start_matches('/');
    let query = request.uri().query().unwrap_or("");
    let referrer = request.headers().get(header::REFERER).and_then(|value| value.to_str().ok()).unwrap_or("");
    let accept = request.headers().get(header::ACCEPT).and_then(|value| value.to_str().ok()).unwrap_or("");
    if let Some(cdn) = host.image_cdn_host(&name) {
        return image_delivery(
            &host,
            &cdn,
            &path,
            &query,
            &accept,
            &referrer,
            if_none_match(request.headers()),
            if_modified_since(request.headers()),
            byte_range(request.headers()),
            request.method() == Method::HEAD,
            if_range(request.headers()),
        );
    }
    if let Some(cdn) = host.file_cdn_host(&name) {
        let range = request.headers().get(header::RANGE).and_then(|value| value.to_str().ok()).and_then(crate::cdn::parse_range);
        return file_delivery(&host, &cdn, &path, &query, &referrer, range, if_none_match(request.headers()), request.method() == Method::HEAD, if_range(request.headers()));
    }
    match host.resolve_site(&name, request.uri().path()) {
        Ok(file) => file_response(file, if_none_match(request.headers()), if_modified_since(request.headers()), byte_ranges(request.headers()), request.method() == Method::HEAD, accept_encoding(request.headers()), if_range(request.headers())).await,
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn cdn_image(State(host): State<Host>, Path((cdn, path)): Path<(String, String)>, request: Request) -> Response {
    let query = request.uri().query().unwrap_or("");
    let referrer = request.headers().get(header::REFERER).and_then(|value| value.to_str().ok()).unwrap_or("");
    let accept = request.headers().get(header::ACCEPT).and_then(|value| value.to_str().ok()).unwrap_or("");
    image_delivery(
        &host,
        &cdn,
        &path,
        &query,
        &accept,
        &referrer,
        if_none_match(request.headers()),
        if_modified_since(request.headers()),
        byte_range(request.headers()),
        request.method() == Method::HEAD,
        if_range(request.headers()),
    )
}

async fn cdn_files(State(host): State<Host>, Path(cdn): Path<String>) -> Response {
    match host.file_listing(&cdn) {
        Ok(files) => {
            let items = files.iter().map(|file| {
                format!("<li><a href=\"/cdn/f/{cdn}/{}\">{}</a></li>", crate::cdn::url_path(file), xml_escape(file))
            }).collect::<String>();
            Html(format!("<!doctype html><meta charset=\"utf-8\"><title>{cdn}</title><h1>{cdn}</h1><ul>{items}</ul>")).into_response()
        }
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

async fn cdn_file(State(host): State<Host>, Path((cdn, path)): Path<(String, String)>, request: Request) -> Response {
    let query = request.uri().query().unwrap_or("");
    let referrer = request.headers().get(header::REFERER).and_then(|value| value.to_str().ok()).unwrap_or("");
    let range = request.headers().get(header::RANGE).and_then(|value| value.to_str().ok()).and_then(crate::cdn::parse_range);
    file_delivery(&host, &cdn, &path, &query, &referrer, range, if_none_match(request.headers()), request.method() == Method::HEAD, if_range(request.headers()))
}

fn image_delivery(
    host: &Host,
    cdn: &str,
    path: &str,
    query: &str,
    accept: &str,
    referrer: &str,
    if_none_match: Option<&str>,
    if_modified_since: Option<&str>,
    range: Option<(u64, u64)>,
    head: bool,
    if_range: Option<&str>,
) -> Response {
    let mut variant = crate::cdn::VariantQuery::default();
    for (key, value) in form_pairs(query) {
        match key.as_str() {
            "preset" => variant.preset = value,
            "w" => variant.width = value.parse().unwrap_or(0),
            "h" => variant.height = value.parse().unwrap_or(0),
            "fit" => variant.fit = value,
            "fmt" => variant.format = value,
            "q" => variant.quality = value.parse().unwrap_or(0),
            "grav" => variant.gravity = value,
            "blur" => variant.blur = value.parse().unwrap_or(0),
            "sharpen" => variant.sharpen = value == "1" || value == "true",
            "rot" => variant.rotate = value.parse().unwrap_or(0),
            "exp" => variant.exp = value.parse().unwrap_or(0),
            "sig" => variant.sig = value,
            _ => {}
        }
    }
    match host.open_image(cdn, path, &variant, accept, referrer, now_secs()) {
        Ok(crate::cdn::ImageOpen::File(open)) => stream_original(host, open, if_none_match, if_modified_since, range, head, if_range),
        Ok(crate::cdn::ImageOpen::Inline(body)) => cache_response(body),
        Err(error) => image_error(error),
    }
}

fn stream_original(
    host: &Host,
    open: crate::cdn::OriginalImage,
    if_none_match: Option<&str>,
    if_modified_since: Option<&str>,
    range: Option<(u64, u64)>,
    head: bool,
    if_range: Option<&str>,
) -> Response {
    let send = match host.send_original(open, if_none_match, if_modified_since, range, head, if_range) {
        Ok(send) => send,
        Err(error) => return image_error(error),
    };
    let status = StatusCode::from_u16(send.status).unwrap_or(StatusCode::OK);
    let body = if head || send.take == 0 || status == StatusCode::NOT_MODIFIED || status == StatusCode::RANGE_NOT_SATISFIABLE {
        axum::body::Body::empty()
    } else {
        match stream_bytes(send.path.clone(), send.start, send.take) {
            Some(body) => body,
            None => return file_busy(),
        }
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = send.content_type.parse() { headers.insert(header::CONTENT_TYPE, value); }
    insert_cache_control(headers, send.cache_seconds);
    if let Ok(value) = HeaderValue::from_str(send.etag.as_str()) { headers.insert(header::ETAG, value); }
    if let Ok(value) = HeaderValue::from_str(send.last_modified.as_str()) { headers.insert(header::LAST_MODIFIED, value); }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status != StatusCode::NOT_MODIFIED && status != StatusCode::RANGE_NOT_SATISFIABLE {
        insert_length(headers, send.take);
    }
    insert_range(headers, send.content_range.as_str());
    response
}

fn image_error(error: String) -> Response {
    if error.contains("signature") || error.contains("expired") || error.contains("referrer") {
        (StatusCode::FORBIDDEN, error).into_response()
    } else if error.contains("bandwidth") || error.contains("cap") {
        (StatusCode::TOO_MANY_REQUESTS, error).into_response()
    } else if error.contains("larger") {
        (StatusCode::PAYLOAD_TOO_LARGE, error).into_response()
    } else {
        (StatusCode::NOT_FOUND, error).into_response()
    }
}

fn file_delivery(host: &Host, cdn: &str, path: &str, query: &str, referrer: &str, range: Option<(u64, u64)>, if_none_match: Option<&str>, head: bool, if_range: Option<&str>) -> Response {
    let mut exp = 0u64;
    let mut sig = String::new();
    let mut version = None;
    for (key, value) in form_pairs(query) {
        match key.as_str() {
            "exp" => exp = value.parse().unwrap_or(0),
            "sig" => sig = value,
            "v" => version = value.parse().ok(),
            _ => {}
        }
    }
    match host.locate_file(cdn, path, version, range, referrer, exp, &sig, now_secs(), if_none_match, head, if_range) {
        Ok(open) => stream_download(open, head),
        Err(error) if error.contains("signature") || error.contains("expired") || error.contains("referrer") => (StatusCode::FORBIDDEN, error).into_response(),
        Err(error) if error.contains("larger") => (StatusCode::PAYLOAD_TOO_LARGE, error).into_response(),
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

fn stream_download(open: crate::cdn::FileOpen, head: bool) -> Response {
    let status = StatusCode::from_u16(open.status).unwrap_or(StatusCode::OK);
    let take = open.take;
    let body = if head || take == 0 || status == StatusCode::NOT_MODIFIED {
        axum::body::Body::empty()
    } else {
        match stream_bytes(open.path, open.start, take) {
            Some(body) => body,
            None => return file_busy(),
        }
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = open.content_type.parse() { headers.insert(header::CONTENT_TYPE, value); }
    if !open.etag.is_empty() {
        insert_quoted(headers, header::ETAG, &open.etag);
    }
    insert_cache_control(headers, open.cache_seconds);
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status != StatusCode::NOT_MODIFIED {
        insert_length(headers, take);
    }
    insert_range(headers, open.content_range.as_str());
    response
}

fn cache_response(body: crate::Delivery) -> Response {
    let status = StatusCode::from_u16(body.status).unwrap_or(StatusCode::OK);
    let mut response = (status, body.bytes).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = body.content_type.parse() { headers.insert(header::CONTENT_TYPE, value); }
    insert_quoted(headers, header::ETAG, &body.etag);
    insert_cache_control(headers, body.cache_seconds);
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    insert_range(headers, body.content_range.as_str());
    response
}

fn form_pairs(query: &str) -> Vec<(String, String)> {
    query.split('&').filter(|part| !part.is_empty()).map(|part| {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        (decode(key), decode(value))
    }).collect()
}

fn decode(value: &str) -> String {
    let mut out = Vec::new();
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok().and_then(|text| u8::from_str_radix(text, 16).ok());
            if let Some(byte) = hex { out.push(byte); index += 3; continue; }
        }
        out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

async fn share_root(State(host): State<Host>, Path(share): Path<String>) -> Response {
    match host.share_index(&share) {
        Ok(files) => {
            let items = files
                .iter()
                .map(|file| format!("<li><a href=\"/f/{share}/{file}\">{file}</a></li>"))
                .collect::<String>();
            Html(format!("<!doctype html><html><head><meta charset=\"utf-8\"><title>{share}</title></head><body><h1>{share}</h1><ul>{items}</ul></body></html>")).into_response()
        }
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

async fn share_file(State(host): State<Host>, Path((share, path)): Path<(String, String)>, method: Method, headers: HeaderMap) -> Response {
    match host.resolve_share(&share, &path) {
        Ok(file) => file_response(file, if_none_match(&headers), if_modified_since(&headers), byte_ranges(&headers), method == Method::HEAD, accept_encoding(&headers), if_range(&headers)).await,
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

#[derive(Deserialize)]
struct ImageQuery {
    #[serde(default)]
    w: u32,
    #[serde(default)]
    h: u32,
    #[serde(default)]
    fmt: String,
    #[serde(default = "default_quality")]
    q: u8,
}

fn default_quality() -> u8 {
    80
}

async fn image(State(host): State<Host>, Path(name): Path<String>, Query(query): Query<ImageQuery>) -> Response {
    match host.render_image(&name, query.w, query.h, &query.fmt, query.q) {
        Ok(body) => bytes_response(body),
        Err(error) if error.contains("bandwidth") => (StatusCode::TOO_MANY_REQUESTS, error).into_response(),
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

async fn public_object(State(host): State<Host>, Path((bucket, key)): Path<(String, String)>, request: Request) -> Response {
    match host.locate_object(&bucket, &key, true) {
        Ok(open) => send_object(&host, open, if_none_match(request.headers()), if_modified_since(request.headers()), byte_range(request.headers()), request.method() == Method::HEAD, if_range(request.headers())),
        Err(error) => object_error(error),
    }
}

async fn list_buckets(State(host): State<Host>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "GET", "/s3", "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListAllMyBucketsResult>");
    for bucket in host.list_buckets() {
        xml.push_str(&format!("<Bucket><Name>{}</Name></Bucket>", xml_escape(&bucket.name)));
    }
    xml.push_str("</ListAllMyBucketsResult>");
    ([(header::CONTENT_TYPE, "application/xml")], xml).into_response()
}

async fn create_bucket(State(host): State<Host>, Path(bucket): Path<String>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "PUT", &format!("/s3/{bucket}"), "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match host.upsert_bucket(&bucket, crate::Bucket { public: false, project: bucket.clone() }) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => (StatusCode::UNPROCESSABLE_ENTITY, error).into_response(),
    }
}

async fn delete_bucket(State(host): State<Host>, Path(bucket): Path<String>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "DELETE", &format!("/s3/{bucket}"), "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match host.delete_bucket(&bucket) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

async fn list_keys(State(host): State<Host>, Path(bucket): Path<String>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "GET", &format!("/s3/{bucket}"), "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !host.bucket_exists(&bucket) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name>", xml_escape(&bucket));
    let objects = host.object_keys(&bucket);
    xml.push_str(&format!("<KeyCount>{}</KeyCount>", objects.len()));
    for object in objects {
        xml.push_str(&format!("<Contents><Key>{}</Key><Size>{}</Size></Contents>", xml_escape(&object.key), object.bytes));
    }
    xml.push_str("</ListBucketResult>");
    ([(header::CONTENT_TYPE, "application/xml")], xml).into_response()
}

async fn put_object(State(host): State<Host>, Path((bucket, key)): Path<(String, String)>, headers: HeaderMap, body: axum::body::Body) -> Response {
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
        .is_some_and(|len| len > FILE_CAP)
    {
        return (StatusCode::PAYLOAD_TOO_LARGE, "object is larger than 32 MB").into_response();
    }
    // Reject missing or stale credentials before creating files. Recheck
    // after streaming to verify the body and pick up concurrent rotations.
    if storage_auth(&host, &headers).is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (dest, temp) = match host.stage_object(&bucket, &key) {
        Ok(paths) => paths,
        Err(error) if error.contains("not found") => return (StatusCode::NOT_FOUND, error).into_response(),
        Err(error) => return (StatusCode::UNPROCESSABLE_ENTITY, error).into_response(),
    };
    let _ = dest;
    let (len, hash) = match spool_body(body, &temp, FILE_CAP).await {
        Ok(spooled) => spooled,
        Err(error) if error == "larger" => return (StatusCode::PAYLOAD_TOO_LARGE, "object is larger than 32 MB").into_response(),
        Err(error) => return (StatusCode::UNPROCESSABLE_ENTITY, error).into_response(),
    };
    if !allowed(&host, &headers, "PUT", &format!("/s3/{bucket}/{key}"), &hash, &[]) {
        let _ = std::fs::remove_file(&temp);
        return StatusCode::FORBIDDEN.into_response();
    }
    let content_type = headers.get(header::CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("application/octet-stream");
    match host.commit_object_file(&bucket, &key, content_type, &temp, len) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) if error.contains("cap") => (StatusCode::INSUFFICIENT_STORAGE, error).into_response(),
        Err(error) if error.contains("larger") => (StatusCode::PAYLOAD_TOO_LARGE, error).into_response(),
        Err(error) => (StatusCode::UNPROCESSABLE_ENTITY, error).into_response(),
    }
}

async fn spool_body(body: axum::body::Body, temp: &std::path::Path, cap: u64) -> Result<(u64, String), String> {
    use http_body::Body as _;
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(temp).await.map_err(|error| error.to_string())?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut body = std::pin::pin!(body);
    let result = async {
        loop {
            let next = std::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await;
            let Some(frame) = next else { break };
            let frame = frame.map_err(|error| error.to_string())?;
            let Ok(data) = frame.into_data() else { continue };
            let next_total = total.saturating_add(data.len() as u64);
            if next_total > cap {
                return Err("larger".into());
            }
            hasher.update(&data);
            tokio::io::AsyncWriteExt::write_all(&mut file, &data).await.map_err(|error| error.to_string())?;
            total = next_total;
        }
        tokio::io::AsyncWriteExt::flush(&mut file).await.map_err(|error| error.to_string())?;
        Ok((total, s3::hex(hasher.finalize().as_slice())))
    }
    .await;
    if result.is_err() {
        drop(file);
        let _ = tokio::fs::remove_file(temp).await;
    }
    result
}

async fn get_object(State(host): State<Host>, Path((bucket, key)): Path<(String, String)>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "GET", &format!("/s3/{bucket}/{key}"), "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match host.locate_object(&bucket, &key, false) {
        Ok(open) => send_object(&host, open, if_none_match(&headers), if_modified_since(&headers), byte_range(&headers), false, if_range(&headers)),
        Err(error) => object_error(error),
    }
}

async fn head_object(State(host): State<Host>, Path((bucket, key)): Path<(String, String)>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "HEAD", &format!("/s3/{bucket}/{key}"), "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match host.locate_object(&bucket, &key, false) {
        Ok(open) => send_object(&host, open, if_none_match(&headers), if_modified_since(&headers), byte_range(&headers), true, if_range(&headers)),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn send_object(host: &Host, open: crate::ObjectOpen, if_none_match: Option<&str>, if_modified_since: Option<&str>, range: Option<(u64, u64)>, head: bool, if_range: Option<&str>) -> Response {
    let send = match host.send_object(open, if_none_match, if_modified_since, range, head, if_range) {
        Ok(send) => send,
        Err(error) if error.contains("bandwidth") || error.contains("cap") => return (StatusCode::TOO_MANY_REQUESTS, error).into_response(),
        Err(error) => return object_error(error),
    };
    let status = StatusCode::from_u16(send.status).unwrap_or(StatusCode::OK);
    let body = if head || send.take == 0 || status == StatusCode::NOT_MODIFIED || status == StatusCode::RANGE_NOT_SATISFIABLE {
        axum::body::Body::empty()
    } else {
        match stream_bytes(send.path.clone(), send.start, send.take) {
            Some(body) => body,
            None => return file_busy(),
        }
    };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = send.content_type.parse() { headers.insert(header::CONTENT_TYPE, value); }
    if let Ok(value) = HeaderValue::from_str(send.etag.as_str()) { headers.insert(header::ETAG, value); }
    if let Ok(value) = HeaderValue::from_str(send.last_modified.as_str()) { headers.insert(header::LAST_MODIFIED, value); }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if status != StatusCode::NOT_MODIFIED && status != StatusCode::RANGE_NOT_SATISFIABLE {
        insert_length(headers, send.take);
    }
    insert_range(headers, send.content_range.as_str());
    response
}

fn object_error(error: String) -> Response {
    if error.contains("larger") {
        (StatusCode::PAYLOAD_TOO_LARGE, error).into_response()
    } else {
        (StatusCode::NOT_FOUND, error).into_response()
    }
}

async fn delete_object(State(host): State<Host>, Path((bucket, key)): Path<(String, String)>, headers: HeaderMap) -> Response {
    if !allowed(&host, &headers, "DELETE", &format!("/s3/{bucket}/{key}"), "", &[]) {
        return StatusCode::FORBIDDEN.into_response();
    }
    match host.delete_object(&bucket, &key) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => (StatusCode::NOT_FOUND, error).into_response(),
    }
}

enum StorageAuth<'a> {
    Bearer,
    Signed { signature: &'a str, date: &'a str, authority: &'a str },
}

fn storage_auth<'a>(host: &Host, headers: &'a HeaderMap) -> Option<StorageAuth<'a>> {
    let one = |name: &'static str| {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?;
        (values.next().is_none() && !value.is_empty()).then_some(value)
    };
    let header = one("authorization")?;
    if host.authorized(Some(header)) {
        return Some(StorageAuth::Bearer);
    }
    let date = one("x-amz-date")?;
    let authority = one("host")?;
    let signature = s3::parse_signature(header, &host.access_key(), date, jiff::Timestamp::now().as_second())?;
    Some(StorageAuth::Signed { signature, date, authority })
}

fn allowed(host: &Host, headers: &HeaderMap, method: &str, uri: &str, payload: &str, body: &[u8]) -> bool {
    let (signature, date, authority) = match storage_auth(host, headers) {
        Some(StorageAuth::Bearer) => return true,
        Some(StorageAuth::Signed { signature, date, authority }) => (signature, date, authority),
        None => return false,
    };
    let pairs = [("host".into(), authority.into()), ("x-amz-date".into(), date.into())];
    let hash = if payload.is_empty() { payload_hash(body) } else { payload.to_string() };
    let canonical = canonical(method, uri, "", &pairs, &["host", "x-amz-date"], &hash);
    s3::signature_ok(signature, &host.secret(), date, &canonical)
}

fn if_none_match(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::IF_NONE_MATCH).and_then(|value| value.to_str().ok())
}

fn if_modified_since(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::IF_MODIFIED_SINCE).and_then(|value| value.to_str().ok())
}

fn not_modified_since(header: &str, modified_secs: u64) -> bool {
    let Ok(since) = httpdate::parse_http_date(header) else { return false };
    let Ok(age) = since.duration_since(std::time::UNIX_EPOCH) else { return false };
    modified_secs <= age.as_secs()
}

fn accept_encoding(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::ACCEPT_ENCODING).and_then(|value| value.to_str().ok())
}

fn if_range(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::IF_RANGE).and_then(|value| value.to_str().ok())
}

fn byte_range(headers: &HeaderMap) -> Option<(u64, u64)> {
    headers.get(header::RANGE).and_then(|value| value.to_str().ok()).and_then(crate::cdn::parse_range)
}

fn byte_ranges(headers: &HeaderMap) -> crate::cdn::RangeQuery {
    headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(crate::cdn::parse_range_query)
        .unwrap_or(crate::cdn::RangeQuery::Absent)
}

fn etag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|part| {
        let part = part.trim();
        let part = part.strip_prefix("W/").unwrap_or(part).trim();
        part == "*" || part == etag
    })
}

fn write_u64(buf: &mut [u8], value: u64) -> usize {
    push_u64(buf, 0, value).unwrap_or(0)
}

fn write_cache_control(buf: &mut [u8], seconds: u64) -> Option<usize> {
    const PREFIX: &[u8] = b"public, max-age=";
    if buf.len() < PREFIX.len() {
        return None;
    }
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    push_u64(buf, PREFIX.len(), seconds)
}

fn write_quoted(buf: &mut [u8], value: &str) -> Option<usize> {
    if buf.len() < value.len().saturating_add(2) {
        return None;
    }
    buf[0] = b'"';
    buf[1..1 + value.len()].copy_from_slice(value.as_bytes());
    buf[1 + value.len()] = b'"';
    Some(value.len() + 2)
}

fn header_from_buf(buf: &[u8]) -> Option<HeaderValue> {
    std::str::from_utf8(buf).ok().and_then(|text| HeaderValue::from_str(text).ok())
}

fn insert_range(headers: &mut HeaderMap, value: &str) {
    if value.is_empty() {
        return;
    }
    if let Ok(header) = HeaderValue::from_str(value) {
        headers.insert(header::CONTENT_RANGE, header);
    }
}

fn insert_length(headers: &mut HeaderMap, value: u64) {
    let mut buf = [0u8; 20];
    let len = write_u64(&mut buf, value);
    if let Some(header) = header_from_buf(&buf[..len]) {
        headers.insert(header::CONTENT_LENGTH, header);
    }
}

fn insert_cache_control(headers: &mut HeaderMap, seconds: u64) {
    if seconds == 0 {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
        return;
    }
    let mut buf = [0u8; 40];
    let Some(len) = write_cache_control(&mut buf, seconds) else { return };
    if let Some(header) = header_from_buf(&buf[..len]) {
        headers.insert(header::CACHE_CONTROL, header);
    }
}

fn insert_quoted(headers: &mut HeaderMap, name: axum::http::HeaderName, value: &str) {
    let mut buf = [0u8; 128];
    if let Some(len) = write_quoted(&mut buf, value) {
        if let Some(header) = header_from_buf(&buf[..len]) {
            headers.insert(name, header);
            return;
        }
    }
    if let Ok(header) = HeaderValue::from_str(&format!("\"{value}\"")) {
        headers.insert(name, header);
    }
}

fn push_u64(buf: &mut [u8], at: usize, mut value: u64) -> Option<usize> {
    let mut digits = [0u8; 20];
    let mut count = 0usize;
    if value == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while value > 0 {
            digits[count] = b'0' + (value % 10) as u8;
            value /= 10;
            count += 1;
        }
    }
    if at + count > buf.len() {
        return None;
    }
    for index in 0..count {
        buf[at + index] = digits[count - 1 - index];
    }
    Some(at + count)
}

fn write_file_etag(modified: u64, len: u64, encoding: Option<&str>, buf: &mut [u8]) -> Option<usize> {
    if buf.is_empty() {
        return None;
    }
    buf[0] = b'"';
    let mut at = push_u64(buf, 1, modified)?;
    if at >= buf.len() {
        return None;
    }
    buf[at] = b'-';
    at = push_u64(buf, at + 1, len)?;
    if let Some(encoding) = encoding {
        if at + 1 + encoding.len() >= buf.len() {
            return None;
        }
        buf[at] = b'-';
        at += 1;
        buf[at..at + encoding.len()].copy_from_slice(encoding.as_bytes());
        at += encoding.len();
    }
    if at >= buf.len() {
        return None;
    }
    buf[at] = b'"';
    Some(at + 1)
}

#[derive(Clone, Copy)]
struct CachedMeta {
    len: u64,
    modified_secs: u64,
    is_file: bool,
    dated: bool,
}

struct MetaEntry {
    facts: CachedMeta,
    until: std::time::Instant,
}

const META_SHARDS: usize = 16;
const META_PER_SHARD: usize = 64;
const META_TTL: std::time::Duration = std::time::Duration::from_secs(1);

fn meta_cache() -> &'static [std::sync::RwLock<std::collections::HashMap<std::path::PathBuf, MetaEntry>>; META_SHARDS] {
    static CACHE: std::sync::OnceLock<[std::sync::RwLock<std::collections::HashMap<std::path::PathBuf, MetaEntry>>; META_SHARDS]> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::array::from_fn(|_| std::sync::RwLock::new(std::collections::HashMap::new())))
}

fn meta_shard(path: &std::path::Path) -> usize {
    let mut hash = 0xcbf29ce484222325u64;
    for byte in path.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    (hash as usize) % META_SHARDS
}

fn fresh_file_meta(path: &std::path::Path) -> Option<CachedMeta> {
    let map = meta_cache()[meta_shard(path)].read().unwrap_or_else(|error| error.into_inner());
    let entry = map.get(path)?;
    (entry.until > std::time::Instant::now()).then_some(entry.facts)
}

fn remember_file_meta(path: &std::path::Path, facts: CachedMeta) {
    let mut map = meta_cache()[meta_shard(path)].write().unwrap_or_else(|error| error.into_inner());
    if map.len() >= META_PER_SHARD && !map.contains_key(path) {
        let now = std::time::Instant::now();
        map.retain(|_, entry| entry.until > now);
        if map.len() >= META_PER_SHARD {
            map.clear();
        }
    }
    map.insert(path.to_path_buf(), MetaEntry { facts, until: std::time::Instant::now() + META_TTL });
}

fn cached_file_meta(path: &std::path::Path) -> std::io::Result<CachedMeta> {
    if let Some(facts) = fresh_file_meta(path) {
        return Ok(facts);
    }
    let meta = std::fs::metadata(path)?;
    let modified = meta.modified().ok();
    let facts = CachedMeta {
        len: meta.len(),
        is_file: meta.is_file(),
        dated: modified.is_some(),
        modified_secs: modified
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|time| time.as_secs())
            .unwrap_or(0),
    };
    remember_file_meta(path, facts);
    Ok(facts)
}

#[cfg(test)]
fn forget_file_meta(path: &std::path::Path) {
    meta_cache()[meta_shard(path)].write().unwrap_or_else(|error| error.into_inner()).remove(path);
}

fn accepts_encoding(header: &str, token: &str) -> bool {
    let mut wildcard = false;
    let mut explicit = None;
    for part in header.split(',') {
        let mut pieces = part.split(';');
        let name = pieces.next().unwrap_or("").trim();
        if name.is_empty() {
            continue;
        }
        let mut refused = false;
        for param in pieces {
            let Some((key, value)) = param.trim().split_once('=') else { continue };
            if !key.trim().eq_ignore_ascii_case("q") {
                continue;
            }
            let value = value.trim();
            refused = value == "0" || (value.starts_with("0.") && value[2..].chars().all(|ch| ch == '0'));
        }
        let named = name.eq_ignore_ascii_case(token) || (token == "gzip" && name.eq_ignore_ascii_case("x-gzip"));
        if name == "*" {
            wildcard = !refused;
        } else if named {
            explicit = Some(!refused);
        }
    }
    explicit.unwrap_or(wildcard)
}

fn compressed_sibling(path: &std::path::Path, ext: &str) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".");
    name.push(ext);
    path.with_file_name(name)
}

fn precompressed(path: &std::path::Path, plain_secs: u64, accept: &str) -> Option<(std::path::PathBuf, CachedMeta, &'static str)> {
    for (token, ext, encoding) in [("br", "br", "br"), ("gzip", "gz", "gzip")] {
        if !accepts_encoding(accept, token) {
            continue;
        }
        let sibling = compressed_sibling(path, ext);
        let Ok(meta) = cached_file_meta(&sibling) else { continue };
        if !meta.is_file || meta.len == 0 || (meta.dated && meta.modified_secs < plain_secs) {
            continue;
        }
        return Some((sibling, meta, encoding));
    }
    None
}

async fn file_response(path: std::path::PathBuf, if_none_match: Option<&str>, if_modified_since: Option<&str>, range: impl Into<crate::cdn::RangeQuery>, head: bool, accept_encoding: Option<&str>, if_range: Option<&str>) -> Response {
    let mut range = range.into();
    let Ok(meta) = cached_file_meta(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !meta.is_file {
        return StatusCode::NOT_FOUND.into_response();
    }
    let plain_date = meta.dated.then(|| crate::cdn::ShortText::date(meta.modified_secs));
    let mut etag_buf = [0u8; 64];
    let plain_len = write_file_etag(meta.modified_secs, meta.len, None, &mut etag_buf).unwrap_or(0);
    let plain_etag = std::str::from_utf8(&etag_buf[..plain_len]).unwrap_or("\"0-0\"");
    if !crate::cdn::range_applies(if_range, plain_etag, plain_date.as_ref().map(|date| date.as_str())) {
        range = crate::cdn::RangeQuery::Absent;
    }
    let mut send_path = path.clone();
    let mut len = meta.len;
    let mut modified = meta.modified_secs;
    let mut dated = meta.dated;
    let mut encoding = None;
    if matches!(range, crate::cdn::RangeQuery::Absent) {
        if let Some(accept) = accept_encoding {
            if let Some((sibling, compressed, name)) = precompressed(&path, modified, accept) {
                send_path = sibling;
                len = compressed.len;
                modified = compressed.modified_secs;
                dated = compressed.dated;
                encoding = Some(name);
            }
        }
    }
    if len > FILE_STREAM_CAP {
        return (StatusCode::PAYLOAD_TOO_LARGE, "file is larger than 64 MB").into_response();
    }
    let last_modified = dated.then(|| crate::cdn::ShortText::date(modified));
    let etag_len = write_file_etag(modified, len, encoding, &mut etag_buf).unwrap_or(0);
    let etag = std::str::from_utf8(&etag_buf[..etag_len]).unwrap_or("\"0-0\"");
    if if_none_match.is_some_and(|header| etag_matches(header, &etag))
        || (if_none_match.is_none() && if_modified_since.is_some_and(|header| not_modified_since(header, modified)))
    {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        let headers = response.headers_mut();
        if let Ok(value) = etag.parse() {
            headers.insert(header::ETAG, value);
        }
        if let Some(value) = last_modified.as_ref().and_then(|date| HeaderValue::from_str(date.as_str()).ok()) {
            headers.insert(header::LAST_MODIFIED, value);
        }
        if encoding.is_some() {
            headers.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
        }
        return response;
    }
    let content_type = content_type_of(&path);
    let (status, start, take, content_range) = match crate::cdn::resolved_spans(range, len) {
        crate::cdn::ResolvedRanges::Many(spans, count) => {
            return multipart_file(send_path, &spans[..count as usize], content_type, len, etag, last_modified.as_ref(), head);
        }
        crate::cdn::ResolvedRanges::Invalid => {
            let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            let headers = response.headers_mut();
            let mut unsatisfied = [0u8; 80];
            if let Some(text) = write_unsatisfied(&mut unsatisfied, len) {
                insert_range(headers, text);
            }
            headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            return response;
        }
        crate::cdn::ResolvedRanges::Full => match crate::cdn::plan_range(len, None) {
            Ok(plan) => plan,
            Err(error) => return (StatusCode::PAYLOAD_TOO_LARGE, error).into_response(),
        },
        crate::cdn::ResolvedRanges::One(span) => match crate::cdn::plan_range(len, Some((span.start, span.end))) {
            Ok(plan) => plan,
            Err(error) => return (StatusCode::PAYLOAD_TOO_LARGE, error).into_response(),
        },
    };
    if status == 416 {
        let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
        let headers = response.headers_mut();
        insert_range(headers, content_range.as_str());
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        return response;
    }
    let body = if head || take == 0 {
        axum::body::Body::empty()
    } else {
        match stream_bytes(send_path, start, take) {
            Some(body) => body,
            None => return file_busy(),
        }
    };
    let code = if status == 206 { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
    let mut response = (code, body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    let mut length_buf = [0u8; 20];
    let length_len = write_u64(&mut length_buf, take);
    if let Some(value) = std::str::from_utf8(&length_buf[..length_len]).ok().and_then(|text| HeaderValue::from_str(text).ok()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    if let Ok(value) = HeaderValue::from_str(&etag) { headers.insert(header::ETAG, value); }
    if let Some(value) = last_modified.as_ref().and_then(|date| HeaderValue::from_str(date.as_str()).ok()) {
        headers.insert(header::LAST_MODIFIED, value);
    }
    if let Some(name) = encoding {
        headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(name));
        headers.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    insert_range(headers, content_range.as_str());
    response
}

const FILE_STREAM_CAP: u64 = 64 * 1024 * 1024;
const FILE_CHUNK: usize = 64 * 1024;
const FILE_READS: usize = 128;
static FILE_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(FILE_READS);

fn claim_file_read(gate: &tokio::sync::Semaphore) -> Option<tokio::sync::SemaphorePermit<'_>> {
    gate.try_acquire().ok()
}

fn file_busy() -> Response {
    (StatusCode::SERVICE_UNAVAILABLE, "too many file reads").into_response()
}

fn write_unsatisfied(buf: &mut [u8], len: u64) -> Option<&str> {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut *buf);
    write!(cursor, "bytes */{len}").ok()?;
    let end = cursor.position() as usize;
    std::str::from_utf8(&buf[..end]).ok()
}

fn multipart_file(
    path: std::path::PathBuf,
    spans: &[crate::cdn::Span],
    content_type: &'static str,
    file_len: u64,
    etag: &str,
    last_modified: Option<&crate::cdn::ShortText>,
    head: bool,
) -> Response {
    let Some(total) = crate::cdn::multipart_length(spans, content_type, file_len) else {
        return (StatusCode::RANGE_NOT_SATISFIABLE, "range list is too large").into_response();
    };
    let body = if head {
        axum::body::Body::empty()
    } else {
        match stream_spans(path, spans, content_type, file_len, total) {
            Some(body) => body,
            None => return file_busy(),
        }
    };
    let mut response = (StatusCode::PARTIAL_CONTENT, body).into_response();
    let headers = response.headers_mut();
    let mut mime = [0u8; 80];
    if let Some(text) = write_multipart_type(&mut mime) {
        if let Ok(value) = HeaderValue::from_str(text) {
            headers.insert(header::CONTENT_TYPE, value);
        }
    }
    let mut length_buf = [0u8; 20];
    let length_len = write_u64(&mut length_buf, total);
    if let Some(value) = std::str::from_utf8(&length_buf[..length_len]).ok().and_then(|text| HeaderValue::from_str(text).ok()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    if let Ok(value) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, value);
    }
    if let Some(value) = last_modified.and_then(|date| HeaderValue::from_str(date.as_str()).ok()) {
        headers.insert(header::LAST_MODIFIED, value);
    }
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    response
}

fn write_multipart_type(buf: &mut [u8]) -> Option<&str> {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut *buf);
    write!(cursor, "multipart/byteranges; boundary={}", crate::cdn::RANGE_BOUNDARY).ok()?;
    let end = cursor.position() as usize;
    std::str::from_utf8(&buf[..end]).ok()
}

fn stream_spans(path: std::path::PathBuf, spans: &[crate::cdn::Span], content_type: &'static str, file_len: u64, total: u64) -> Option<axum::body::Body> {
    let permit = claim_file_read(&FILE_GATE)?;
    let mut stored = [crate::cdn::Span { start: 0, end: 0 }; crate::cdn::RANGE_LIST_CAP];
    let count = spans.len().min(crate::cdn::RANGE_LIST_CAP);
    stored[..count].copy_from_slice(&spans[..count]);
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let _permit = permit;
        if let Err(error) = write_spans(path, stored, count, content_type, file_len, &tx).await {
            let _ = tx.send(Err(error)).await;
        }
    });
    Some(axum::body::Body::new(ChunkBody { rx, left: total, ended: false }))
}

async fn write_spans(
    path: std::path::PathBuf,
    spans: [crate::cdn::Span; crate::cdn::RANGE_LIST_CAP],
    count: usize,
    content_type: &str,
    file_len: u64,
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
) -> Result<(), std::io::Error> {
    let mut file = open_sequential(path).await?;
    let mut buf = bytes::BytesMut::with_capacity(FILE_CHUNK);
    for span in spans.iter().take(count) {
        let mut header = [0u8; 256];
        let len = crate::cdn::write_part_header(&mut header, content_type, *span, file_len)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "range header"))?;
        if tx.send(Ok(bytes::Bytes::copy_from_slice(&header[..len]))).await.is_err() {
            return Ok(());
        }
        tokio::io::AsyncSeekExt::seek(&mut file, std::io::SeekFrom::Start(span.start)).await?;
        let mut left = span.end - span.start + 1;
        while left > 0 {
            let want = FILE_CHUNK.min(left as usize);
            let read = read_chunk(&mut file, &mut buf, want).await?;
            if read == 0 {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "file ended early"));
            }
            left -= read as u64;
            let chunk = buf.split_to(read).freeze();
            if tx.send(Ok(chunk)).await.is_err() {
                return Ok(());
            }
        }
        if tx.send(Ok(bytes::Bytes::from_static(b"\r\n"))).await.is_err() {
            return Ok(());
        }
    }
    let _ = tx.send(Ok(bytes::Bytes::from_static(crate::cdn::RANGE_CLOSE))).await;
    Ok(())
}

fn stream_bytes(path: std::path::PathBuf, start: u64, take: u64) -> Option<axum::body::Body> {
    let permit = claim_file_read(&FILE_GATE)?;
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let _permit = permit;
        push_chunks(path, start, take, tx).await;
    });
    Some(axum::body::Body::new(ChunkBody { rx, left: take, ended: false }))
}

async fn push_chunks(path: std::path::PathBuf, start: u64, take: u64, tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>) {
    let result = read_into(path, start, take, &tx).await;
    if let Err(error) = result {
        let _ = tx.send(Err(error)).await;
    }
}

async fn read_into(path: std::path::PathBuf, start: u64, take: u64, tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>) -> Result<(), std::io::Error> {
    let mut file = open_sequential(path).await?;
    if start > 0 {
        tokio::io::AsyncSeekExt::seek(&mut file, std::io::SeekFrom::Start(start)).await?;
    }
    let mut left = take;
    let mut buf = bytes::BytesMut::with_capacity(FILE_CHUNK);
    while left > 0 {
        let want = FILE_CHUNK.min(left as usize);
        let read = read_chunk(&mut file, &mut buf, want).await?;
        if read == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "file ended early"));
        }
        left -= read as u64;
        let chunk = buf.split_to(read).freeze();
        if tx.send(Ok(chunk)).await.is_err() {
            return Ok(());
        }
    }
    Ok(())
}

async fn open_sequential(path: std::path::PathBuf) -> std::io::Result<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        // FILE_FLAG_SEQUENTIAL_SCAN: the kernel can read ahead while a download streams.
        options.custom_flags(0x0800_0000);
    }
    options.open(path).await
}

async fn read_chunk(file: &mut tokio::fs::File, buf: &mut bytes::BytesMut, want: usize) -> Result<usize, std::io::Error> {
    buf.reserve(want);
    let read = {
        let spare = &mut buf.spare_capacity_mut()[..want];
        let dst = unsafe { &mut *(spare as *mut [std::mem::MaybeUninit<u8>] as *mut [u8]) };
        tokio::io::AsyncReadExt::read(file, dst).await?
    };
    if read > 0 {
        unsafe { buf.set_len(buf.len() + read) };
    }
    Ok(read)
}

struct ChunkBody {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    left: u64,
    ended: bool,
}

impl http_body::Body for ChunkBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame, Self::Error>>> {
        let body = self.get_mut();
        if body.ended {
            return Poll::Ready(None);
        }
        match body.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                body.ended = true;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(chunk))) => {
                body.left = body.left.saturating_sub(chunk.len() as u64);
                Poll::Ready(Some(Ok(http_body::Frame::data(chunk))))
            }
            Poll::Ready(Some(Err(error))) => {
                body.ended = true;
                body.left = 0;
                Poll::Ready(Some(Err(error)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.ended
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.left)
    }
}

type Frame = http_body::Frame<Bytes>;

#[cfg(test)]
pub(crate) async fn read_file_chunks(path: &std::path::Path, start: u64, take: u64) -> Result<Vec<Bytes>, std::io::Error> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    let path = path.to_path_buf();
    tokio::spawn(async move {
        push_chunks(path, start, take, tx).await;
    });
    let mut out = Vec::new();
    while let Some(item) = rx.recv().await {
        out.push(item?);
    }
    Ok(out)
}

fn bytes_response(body: Body) -> Response {
    ([(header::CONTENT_TYPE, body.content_type)], body.bytes).into_response()
}

fn xml_escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn protected_downloads_are_scoped_and_not_publicly_cacheable() {
        let root = crate::test_directory("private-cdn");
        let host = Host::open(&root, "").unwrap();
        let mut files: crate::FileCdn = serde_json::from_str(r#"{"private":true,"listing":true}"#).unwrap();
        let images: crate::ImageCdn = serde_json::from_str(r#"{"sign":true}"#).unwrap();
        host.upsert_file_cdn("assets", files.clone()).unwrap();
        host.upsert_image_cdn("assets", images).unwrap();
        let path = "folder/a & b.txt";
        host.put_file_asset("assets", path, "text/plain", b"test").unwrap();
        assert!(host.file_listing("assets").is_err());
        let file = host.sign_file("assets", path, 60).unwrap();
        let image = host.sign_image("assets", path, 60).unwrap();
        let download = |url: &str| {
            let query = url.split_once('?').unwrap().1;
            file_delivery(&host, "assets", path, query, "", None, None, true, None)
        };
        assert_eq!(download(&image).status(), StatusCode::FORBIDDEN);
        let response = download(&file);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "private, no-store");
        assert!(file.starts_with("/cdn/f/assets/folder/a%20%26%20b.txt?"));
        files.private = false;
        host.upsert_file_cdn("assets", files).unwrap();
        assert_eq!(download("?").headers()[header::CACHE_CONTROL], "public, max-age=3600");
        let listing = cdn_files(State(host), Path("assets".into())).await;
        let html = axum::body::to_bytes(listing.into_body(), 4096).await.unwrap();
        let html = std::str::from_utf8(&html).unwrap();
        assert!(html.contains("/cdn/f/assets/folder/a%20%26%20b.txt"));
        assert!(html.contains("folder/a &amp; b.txt"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn hosting_disables_nagle_on_each_accepted_connection() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let mut listener = hosting_listener(socket);
        for _ in 0..2 {
            let _client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (stream, _) = listener.accept().await;
            assert!(stream.nodelay().unwrap());
        }
    }

    #[test]
    fn cached_file_facts_are_shared_across_readers() {
        let dir = crate::test_directory("meta");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("hello.txt");
        std::fs::write(&path, b"hello").unwrap();
        forget_file_meta(&path);
        assert_eq!(cached_file_meta(&path).unwrap().len, 5);
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let path = path.clone();
            tasks.push(std::thread::spawn(move || cached_file_meta(&path).unwrap().len));
        }
        for task in tasks {
            assert_eq!(task.join().unwrap(), 5);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_site_path_stays_in_the_stack_buffer() {
        let mut buf = [0u8; 64];
        let file = site_path(&mut buf, "docs", "a.txt");
        assert!(matches!(file, Cow::Borrowed(_)));
        assert_eq!(file.as_ref(), "/s/docs/a.txt");
        let root = site_path(&mut buf, "docs", "");
        assert!(matches!(root, Cow::Borrowed(_)));
        assert_eq!(root.as_ref(), "/s/docs/");
        let mut tiny = [0u8; 4];
        let long = site_path(&mut tiny, "docs", "a.txt");
        assert!(matches!(long, Cow::Owned(_)));
        assert_eq!(long.as_ref(), "/s/docs/a.txt");
    }

    #[test]
    fn a_file_etag_is_written_into_a_stack_buffer() {
        let mut buf = [0u8; 64];
        let n = write_file_etag(9, 5, None, &mut buf).unwrap();
        assert_eq!(std::str::from_utf8(&buf[..n]).unwrap(), "\"9-5\"");
        let n = write_file_etag(9, 5, Some("gzip"), &mut buf).unwrap();
        assert_eq!(std::str::from_utf8(&buf[..n]).unwrap(), "\"9-5-gzip\"");
        let mut length = [0u8; 20];
        let eleven = write_u64(&mut length, 11);
        assert_eq!(std::str::from_utf8(&length[..eleven]).unwrap(), "11");
        let zero = write_u64(&mut length, 0);
        assert_eq!(std::str::from_utf8(&length[..zero]).unwrap(), "0");
        let mut cache = [0u8; 40];
        let n = write_cache_control(&mut cache, 30).unwrap();
        assert_eq!(std::str::from_utf8(&cache[..n]).unwrap(), "public, max-age=30");
        let mut quoted = [0u8; 16];
        let n = write_quoted(&mut quoted, "abc").unwrap();
        assert_eq!(std::str::from_utf8(&quoted[..n]).unwrap(), "\"abc\"");
    }

    #[test]
    fn a_full_file_gate_refuses_another_read() {
        let gate = tokio::sync::Semaphore::new(1);
        let held = claim_file_read(&gate).expect("first");
        assert!(claim_file_read(&gate).is_none());
        drop(held);
        assert!(claim_file_read(&gate).is_some());
        assert_eq!(FILE_READS, 128);
    }

    #[tokio::test]
    async fn a_file_is_read_in_pieces() {
        let dir = std::env::temp_dir().join(format!("pinghub-stream-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("wide.bin");
        let data = vec![9u8; FILE_CHUNK * 3];
        std::fs::write(&path, &data).unwrap();
        let take = FILE_CHUNK as u64 + 50;
        let chunks = read_file_chunks(&path, 10, take).await.unwrap();
        assert!(chunks.len() > 1, "{}", chunks.len());
        assert!(chunks.iter().all(|chunk| chunk.len() <= FILE_CHUNK));
        let joined = chunks.concat();
        assert_eq!(joined.len(), take as usize);
        assert_eq!(joined, data[10..10 + take as usize]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_matching_etag_skips_the_file_body() {
        let dir = std::env::temp_dir().join(format!("pinghub-etag-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("note.txt");
        std::fs::write(&path, b"hello").unwrap();
        let first = file_response(path.clone(), None, None, None, false, None, None).await;
        assert_eq!(first.status(), StatusCode::OK);
        let etag = first.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert!(etag.ends_with("-5\""));
        let same = file_response(path.clone(), Some(&etag), None, None, false, None, None).await;
        assert_eq!(same.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(same.headers().get(header::ETAG).unwrap().to_str().unwrap(), etag);
        assert!(same.headers().get(header::CONTENT_LENGTH).is_none());
        let other = file_response(path, Some("\"0-1\""), None, None, false, None, None).await;
        assert_eq!(other.status(), StatusCode::OK);
        assert!(etag_matches("W/\"9-5\", \"0-1\"", "\"9-5\""));
        assert!(etag_matches("*", "\"9-5\""));
        assert!(!etag_matches("\"1-1\"", "\"9-5\""));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_fresh_precompressed_sibling_is_sent_instead_of_the_plain_file() {
        let dir = std::env::temp_dir().join(format!("pinghub-precompressed-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("note.txt");
        std::fs::write(&path, b"hello").unwrap();
        let gz = dir.join("note.txt.gz");
        let br = dir.join("note.txt.br");
        std::fs::write(&gz, b"gz-body").unwrap();
        std::fs::write(&br, b"br-body").unwrap();
        std::fs::File::options().write(true).open(&gz).unwrap().set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)).unwrap();
        forget_file_meta(&path);
        forget_file_meta(&gz);
        forget_file_meta(&br);
        let stale = file_response(path.clone(), None, None, None, false, Some("gzip"), None).await;
        let stale_body = axum::body::to_bytes(stale.into_body(), 64).await.unwrap();
        assert_eq!(&stale_body[..], b"hello");
        std::fs::File::options().write(true).open(&gz).unwrap().set_modified(std::time::SystemTime::now()).unwrap();
        std::fs::File::options().write(true).open(&br).unwrap().set_modified(std::time::SystemTime::now()).unwrap();
        forget_file_meta(&gz);
        forget_file_meta(&br);
        let encoded = file_response(path.clone(), None, None, None, false, Some("gzip"), None).await;
        assert_eq!(encoded.headers().get(header::CONTENT_ENCODING).unwrap().to_str().unwrap(), "gzip");
        assert_eq!(encoded.headers().get(header::VARY).unwrap().to_str().unwrap(), "accept-encoding");
        assert_eq!(encoded.headers().get(header::CONTENT_LENGTH).unwrap().to_str().unwrap(), "7");
        assert_eq!(encoded.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap(), "text/plain; charset=utf-8");
        let etag = encoded.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert!(etag.ends_with("-gzip\""), "{etag}");
        let encoded_body = axum::body::to_bytes(encoded.into_body(), 64).await.unwrap();
        assert_eq!(&encoded_body[..], b"gz-body");
        let matched = file_response(path.clone(), Some(&etag), None, None, false, Some("gzip"), None).await;
        assert_eq!(matched.status(), StatusCode::NOT_MODIFIED);
        let matched_body = axum::body::to_bytes(matched.into_body(), 64).await.unwrap();
        assert!(matched_body.is_empty());
        let ranged = file_response(path.clone(), None, None, Some((0, 1)), false, Some("gzip"), None).await;
        assert!(ranged.headers().get(header::CONTENT_ENCODING).is_none());
        let ranged_body = axum::body::to_bytes(ranged.into_body(), 64).await.unwrap();
        assert_eq!(&ranged_body[..], b"he");
        let preferred = file_response(path.clone(), None, None, None, false, Some("gzip, br"), None).await;
        assert_eq!(preferred.headers().get(header::CONTENT_ENCODING).unwrap().to_str().unwrap(), "br");
        let preferred_body = axum::body::to_bytes(preferred.into_body(), 64).await.unwrap();
        assert_eq!(&preferred_body[..], b"br-body");
        let refused = file_response(path.clone(), None, None, None, false, Some("br;q=0, gzip;q=0"), None).await;
        let refused_body = axum::body::to_bytes(refused.into_body(), 64).await.unwrap();
        assert_eq!(&refused_body[..], b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hot_file_reuses_its_metadata_until_it_is_forgotten() {
        let dir = crate::test_directory("meta");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("note.txt");
        std::fs::write(&path, b"hello").unwrap();
        forget_file_meta(&path);
        let first = cached_file_meta(&path).unwrap();
        assert_eq!(first.len, 5);
        assert!(first.is_file);
        std::fs::write(&path, b"hello!!").unwrap();
        let cached = cached_file_meta(&path).unwrap();
        assert_eq!(cached.len, 5);
        assert_eq!(cached.modified_secs, first.modified_secs);
        forget_file_meta(&path);
        let fresh = cached_file_meta(&path).unwrap();
        assert_eq!(fresh.len, 7);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_range_reads_only_the_requested_bytes() {
        let dir = std::env::temp_dir().join(format!("pinghub-range-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("note.txt");
        std::fs::write(&path, b"hello world").unwrap();
        let ranged = file_response(path.clone(), None, None, Some((0, 4)), false, None, None).await;
        let several = file_response(path.clone(), None, None, crate::cdn::parse_range_query("bytes=0-1,6-7").unwrap(), false, None, None).await;
        assert_eq!(several.status(), StatusCode::PARTIAL_CONTENT);
        let mime = several.headers().get(header::CONTENT_TYPE).unwrap().to_str().unwrap();
        assert!(mime.starts_with("multipart/byteranges"), "{mime}");
        let declared: usize = several.headers().get(header::CONTENT_LENGTH).unwrap().to_str().unwrap().parse().unwrap();
        let several_body = axum::body::to_bytes(several.into_body(), 4096).await.unwrap();
        assert_eq!(several_body.len(), declared);
        let several_text = String::from_utf8(several_body.to_vec()).unwrap();
        assert!(several_text.contains("Content-Range: bytes 0-1/11"), "{several_text}");
        assert!(several_text.contains("Content-Range: bytes 6-7/11"), "{several_text}");
        assert!(several_text.contains("he") && several_text.contains("wo"), "{several_text}");
        let wide = file_response(path.clone(), None, None, crate::cdn::RangeQuery::TooWide, false, None, None).await;
        assert_eq!(wide.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(ranged.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(ranged.headers().get(header::CONTENT_RANGE).unwrap().to_str().unwrap(), "bytes 0-4/11");
        assert_eq!(ranged.headers().get(header::CONTENT_LENGTH).unwrap().to_str().unwrap(), "5");
        assert_eq!(ranged.headers().get(header::ACCEPT_RANGES).unwrap().to_str().unwrap(), "bytes");
        let etag = ranged.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
        let body = axum::body::to_bytes(ranged.into_body(), 64).await.unwrap();
        assert_eq!(&body[..], b"hello");
        let kept = file_response(path.clone(), None, None, Some((0, 4)), false, None, Some(&etag)).await;
        assert_eq!(kept.status(), StatusCode::PARTIAL_CONTENT);
        let kept_body = axum::body::to_bytes(kept.into_body(), 64).await.unwrap();
        assert_eq!(&kept_body[..], b"hello");
        let replaced = file_response(path.clone(), None, None, Some((0, 4)), false, None, Some("\"0-11\"")).await;
        assert_eq!(replaced.status(), StatusCode::OK);
        let replaced_body = axum::body::to_bytes(replaced.into_body(), 64).await.unwrap();
        assert_eq!(&replaced_body[..], b"hello world");
        let weak = file_response(path.clone(), None, None, Some((0, 4)), false, None, Some(&format!("W/{etag}"))).await;
        assert_eq!(weak.status(), StatusCode::OK);
        let tail = file_response(path.clone(), None, None, crate::cdn::parse_range("bytes=-5"), false, None, None).await;
        assert_eq!(tail.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(tail.headers().get(header::CONTENT_RANGE).unwrap().to_str().unwrap(), "bytes 6-10/11");
        let tail_body = axum::body::to_bytes(tail.into_body(), 64).await.unwrap();
        assert_eq!(&tail_body[..], b"world");
        let missing = file_response(path.clone(), None, None, Some((50, 60)), false, None, None).await;
        assert_eq!(missing.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(missing.headers().get(header::CONTENT_RANGE).unwrap().to_str().unwrap(), "bytes */11");
        let head = file_response(path.clone(), None, None, None, true, None, None).await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(head.headers().get(header::CONTENT_LENGTH).unwrap().to_str().unwrap(), "11");
        let stamp = head.headers().get(header::LAST_MODIFIED).unwrap().to_str().unwrap().to_string();
        let head_body = axum::body::to_bytes(head.into_body(), 64).await.unwrap();
        assert!(head_body.is_empty());
        let stamped = file_response(path.clone(), None, Some(&stamp), None, false, None, None).await;
        assert_eq!(stamped.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(stamped.headers().get(header::LAST_MODIFIED).unwrap().to_str().unwrap(), stamp);
        let fresh = httpdate::fmt_http_date(std::time::SystemTime::now() + std::time::Duration::from_secs(5));
        let unchanged = file_response(path.clone(), None, Some(&fresh), None, false, None, None).await;
        assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);
        let changed = file_response(path, None, Some("Thu, 01 Jan 1970 00:00:00 GMT"), None, false, None, None).await;
        assert_eq!(changed.status(), StatusCode::OK);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_upload_is_written_in_pieces_and_stops_at_the_cap() {
        let dir = std::env::temp_dir().join(format!("pinghub-upload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let host = Host::open(&dir, "127.0.0.1:9").unwrap();
        host.upsert_bucket("box", crate::Bucket { public: true, project: String::new() }).unwrap();
        let (dest, temp) = host.stage_object("box", "wide.bin").unwrap();
        let body = axum::body::Body::new(TwoChunks(Some(Bytes::from_static(b"hello-")), Some(Bytes::from_static(b"chunks"))));
        let (len, hash) = spool_body(body, &temp, FILE_CAP).await.unwrap();
        assert_eq!(len, 12);
        assert_eq!(hash, payload_hash(b"hello-chunks"));
        host.commit_object_file("box", "wide.bin", "text/plain", &temp, len).unwrap();
        let stored = host.read_object("box", "wide.bin", false).unwrap();
        assert_eq!(stored.bytes, b"hello-chunks");
        assert!(!temp.exists());
        assert!(dest.exists());

        let (_, too_big) = host.stage_object("box", "big.bin").unwrap();
        let over = axum::body::Body::new(TwoChunks(Some(Bytes::from_static(b"abcdef")), Some(Bytes::from_static(b"gh"))));
        let err = spool_body(over, &too_big, 7).await.unwrap_err();
        assert_eq!(err, "larger");
        assert!(!too_big.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
struct TwoChunks(Option<Bytes>, Option<Bytes>);

#[cfg(test)]
impl http_body::Body for TwoChunks {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.0.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
        }
        if let Some(data) = self.1.take() {
            return Poll::Ready(Some(Ok(http_body::Frame::data(data))));
        }
        Poll::Ready(None)
    }
}

struct Html(String);

impl IntoResponse for Html {
    fn into_response(self) -> Response {
        ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], self.0).into_response()
    }
}
