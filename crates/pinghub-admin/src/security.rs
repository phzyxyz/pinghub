//! Local console identities. Password hashing and file updates run on a bounded
//! blocking worker. Proxy traffic never needs this store or these locks.
use super::*;
use axum::http::{Method, Uri};
use ring::hmac;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use webauthn_rs::prelude::Url;

mod accounts;
mod journal;
mod keys;
mod manage;
mod safeguards;
use accounts::{Account, Store};
use keys::Pending;

tokio::task_local! {pub(super) static ACTOR: String;}
const IDLE: Duration = Duration::from_secs(30 * 60);
const ABSOLUTE: Duration = Duration::from_secs(12 * 60 * 60);
const FRESH: Duration = Duration::from_secs(5 * 60);
type Failure = (StatusCode, Json<Message>);
type Outcome = Result<Response, Failure>;

fn bad(reason: &str) -> Failure {
    (StatusCode::BAD_REQUEST, Json(msg(reason)))
}
fn entropy_error() -> Failure {
    (StatusCode::SERVICE_UNAVAILABLE, Json(msg("Secure randomness unavailable. Try again later.")))
}

fn security_token() -> Result<String, Failure> {
    fresh_token().map_err(|_| entropy_error())
}

fn unavailable() -> Failure {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(msg(
            "Cannot save account security. Check storage and permissions.",
        )),
    )
}
fn expired() -> Failure {
    (StatusCode::UNAUTHORIZED, Json(msg("Sign in again.")))
}
fn denied() -> Failure {
    (
        StatusCode::FORBIDDEN,
        Json(msg("This action requires an administrator.")),
    )
}
fn invalid() -> Failure {
    (StatusCode::UNAUTHORIZED,Json(msg("Check your username, password and any authenticator or recovery code. Use a fresh code.")))
}
fn ok(value: Value) -> Outcome {
    Ok(Json(value).into_response())
}
fn unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Default)]
pub(super) struct Settings {
    admin_factor: Option<String>,
    viewer_factor: Option<String>,
    viewer: Option<String>,
    secure: bool,
    local_metrics: bool,
    bootstrap: Option<String>,
    dir: PathBuf,
    store: ArcSwap<Store>,
    origin: Option<Url>,
    work: Mutex<Pending>,
    recovery: bool,
    journal: journal::Journal,
}

fn secret(name: &str) -> Result<Option<String>, String> {
    let Some(path) = std::env::var_os(name) else {
        return Ok(None);
    };
    let value = std::fs::read_to_string(path).map_err(|_| format!("Cannot read {name}"))?;
    let value = value.trim_end_matches(['\r', '\n']);
    if value.trim().is_empty() || value.len() > 4096 || value.contains(['\r', '\n']) {
        return Err(format!("Invalid secret in {name}"));
    }
    Ok(Some(value.to_owned()))
}

fn factor_file(name: &str) -> Result<Option<String>, String> {
    let Some(value) = secret(name)? else {
        return Ok(None);
    };
    let key = value.trim_end_matches('=').to_ascii_uppercase();
    if data_encoding::BASE32_NOPAD
        .decode(key.as_bytes())
        .map_err(|_| format!("{name} must contain a Base32 key"))?
        .len()
        < 20
    {
        return Err(format!("{name} needs at least 160 bits"));
    }
    Ok(Some(key))
}

fn verify_otp(secret: &str, code: &str, last: Option<u64>, now: u64) -> Option<u64> {
    if code.len() != 6 {
        return None;
    }
    let bytes = data_encoding::BASE32_NOPAD.decode(secret.as_bytes()).ok()?;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &bytes);
    let step = now / 30;
    for i in step.saturating_sub(1)..=step + 1 {
        let tag = hmac::sign(&key, &i.to_be_bytes());
        let bytes = tag.as_ref();
        let j = (bytes[19] & 15) as usize;
        let digits = u32::from_be_bytes(bytes[j..j + 4].try_into().unwrap()) & 0x7fff_ffff;
        if ct_eq(code, &format!("{:06}", digits % 1_000_000)) && last.is_none_or(|v| v < i) {
            return Some(i);
        }
    }
    None
}

fn host_factor<'a>(state: &'a Admin, name: &str) -> Option<&'a str> {
    if name == state.user {
        state.security.admin_factor.as_deref()
    } else if name == "viewer" {
        state.security.viewer_factor.as_deref()
    } else {
        None
    }
}

#[derive(Clone)]
pub(super) struct Session {
    id: String,
    user: String,
    ip: IpAddr,
    agent: String,
    method: String,
    viewer: bool,
    started: Instant,
    verified: Instant,
    active: Instant,
}

impl Session {
    fn needs_confirmation(&self, now: Instant) -> bool {
        now.duration_since(self.verified) >= FRESH
    }
    fn live(&self, now: Instant) -> bool {
        now.duration_since(self.started) < ABSOLUTE && now.duration_since(self.active) < IDLE
    }
}

fn lookup(state: &Admin, token: &str, activity: bool) -> Option<Session> {
    let mut sessions = state.sessions.lock().expect("sessions");
    let session = sessions.get_mut(token)?;
    let now = Instant::now();
    if !session.live(now) {
        sessions.remove(token);
        return None;
    }
    if activity {
        session.active = now;
    }
    Some(session.clone())
}

fn current(state: &Admin, headers: &HeaderMap) -> Option<Session> {
    lookup(state, &cookie(headers, "pinghub_session")?, false)
}

pub(super) fn routes(app: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    let auth = post(dispatch).layer(DefaultBodyLimit::max(64 * 1024));
    app.route("/api/login", auth.clone())
        .route("/api/reauth", auth.clone())
        .route("/api/setup", auth.clone())
        .route("/api/passkey", auth.clone())
        .route("/api/logout/all", auth.clone())
        .route("/api/security/activity", get(journal::read))
        .route("/api/security", auth.get(manage::summary))
        .route("/api/session", get(session))
        .route("/api/logout", post(logout))
}
fn same_origin(headers: &HeaderMap) -> bool {
    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v != "same-origin" && v != "none")
    {
        return false;
    }
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(uri) = origin.to_str().unwrap_or_default().parse::<Uri>() else {
        return false;
    };
    matches!(uri.scheme_str(), Some("http" | "https"))
        && uri
            .authority()
            .zip(headers.get(header::HOST))
            .is_some_and(|(a, h)| {
                a.as_str()
                    .eq_ignore_ascii_case(h.to_str().unwrap_or_default())
            })
}

pub(super) async fn require_session(
    State(state): State<Arc<Admin>>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    // Dedicated automation endpoints have their own authentication.
    if cicd::is_public(path) {
        return next.run(request).await;
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|p| p.0.ip().to_canonical());
    if peer.map_or_else(
        || state.security.recovery || state.security.store.load().policy.restrict,
        |p| !safeguards::allowed(&state, p),
    ) {
        return (
            StatusCode::FORBIDDEN,
            Json(msg("Dashboard access is restricted to approved networks.")),
        )
            .into_response();
    }
    // Older images ignore this query and return their ordinary session view.
    // Check the actual peer after the dashboard network policy. Never expose
    // addresses, sign-in state or backend details to the readiness probe.
    if path == "/api/session" && request.uri().query() == Some("ready=1")
        && matches!(*request.method(), Method::GET | Method::HEAD)
    {
        let status = if !peer.is_some_and(|ip| ip.is_loopback()) {
            StatusCode::FORBIDDEN
        } else if state.listeners_ready.as_ref().is_some_and(|ready| ready(&state.snapshot.load())) {
            StatusCode::NO_CONTENT
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return (status, [(header::CACHE_CONTROL, "no-store")]).into_response();
    }
    // A reverse proxy on this machine also connects from loopback. Never
    // infer permission to scrape from the configured bind address alone.
    if path == "/metrics"
        && state.security.local_metrics
        && peer.is_some_and(|ip| ip.is_loopback())
        && !state.security.recovery
    {
        return next.run(request).await;
    }
    if !path.starts_with("/api") && path != "/metrics" {
        return next.run(request).await;
    }
    let method = request.method().clone();
    let audit = !matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        && !matches!(
            path,
            "/api/login" | "/api/reauth" | "/api/passkey" | "/api/setup"
        );
    let limit = state.security.store.load().policy.audit_limit;
    let session = if audit || matches!(path, "/api/session" | "/api/overview" | "/api/security") {
        current(&state, request.headers())
    } else {
        None
    };
    let route = if audit {
        request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .map(|p| format!("{} {}", method, p.as_str()))
    } else {
        None
    };
    let mut response = protected(State(state.clone()), request, next).await;
    if let Some(s) = session {
        if let (Some(ip), Some(route)) = (peer, route) {
            let action = response
                .extensions_mut()
                .remove::<journal::Action>()
                .map(|v| v.0)
                .unwrap_or(route);
            if limit != 0 || state.security.store.load().policy.audit_limit != 0 {
                journal::record(
                    state.clone(),
                    s.user.clone(),
                    ip,
                    action,
                    response.status().as_u16(),
                    limit,
                )
                .await;
            }
        }
        let db = state.security.store.load();
        let count = db.unread(&s.user);
        response
            .headers_mut()
            .insert("x-pinghub-alerts", count.to_string().parse().unwrap());
    }
    response
}

async fn protected(
    State(state): State<Arc<Admin>>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    let write = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if write && !same_origin(request.headers()) {
        return (
            StatusCode::FORBIDDEN,
            Json(msg("Use the console's own origin.")),
        )
            .into_response();
    }
    let token = cookie(request.headers(), "pinghub_session").unwrap_or_default();
    let mut actor = String::new();
    if !matches!(
        path.as_str(),
        "/api/login" | "/api/session" | "/api/logout" | "/api/setup" | "/api/passkey"
    ) {
        let activity = request
            .headers()
            .get("x-pinghub-activity")
            .is_some_and(|v| v == "1");
        let Some(s) = lookup(&state, &token, activity) else {
            return (StatusCode::UNAUTHORIZED, Json(msg("Sign in again."))).into_response();
        };
        let restricted = state
            .security
            .store
            .load()
            .accounts
            .get(&s.user)
            .is_none_or(|a| a.temporary);
        if restricted
            && !matches!(
                path.as_str(),
                "/api/security" | "/api/reauth" | "/api/logout/all"
            )
        {
            return (
                StatusCode::FORBIDDEN,
                Json(msg("Choose a personal password to continue.")),
            )
                .into_response();
        }
        if s.viewer
            && !matches!(
                path.as_str(),
                "/api/reauth" | "/api/security" | "/api/logout/all"
            )
            && (request.method() != Method::GET || path != "/api/overview")
        {
            return (
                StatusCode::FORBIDDEN,
                Json(msg("This account can only monitor System.")),
            )
                .into_response();
        }
        if (write || path == "/api/storage/keys")
            && !matches!(path.as_str(), "/api/reauth" | "/api/logout/all")
            && s.needs_confirmation(Instant::now())
        {
            return (StatusCode::PRECONDITION_REQUIRED, Json(serde_json::json!({"reauth":true, "message":"Confirm your identity before continuing."}))).into_response();
        }
        actor = s.user;
        request.extensions_mut().insert(Observer(s.viewer));
    }
    let operation = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .cloned();
    let mut response = ACTOR.scope(actor, next.run(request)).await;
    if write {
        // Only the static route pattern and outcome, never a URL, header or body.
        tracing::info!(
            operation = operation.as_ref().map_or("admin", |path| path.as_str()),
            status = response.status().as_u16(),
            "console request"
        );
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    if response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/event-stream"))
    {
        let (parts, body) = response.into_parts();
        let stream = body
            .into_data_stream()
            .take_while(move |_| lookup(&state, &token, false).is_some());
        return Response::from_parts(parts, axum::body::Body::from_stream(stream));
    }
    response
}

#[derive(Clone, Copy)]
pub(super) struct Observer(pub bool);

#[derive(Deserialize)]
struct Credentials {
    user: String,
    password: String,
    #[serde(default)]
    code: String,
}

// Existing CLI clients send the complete proof in one request. Only an
// explicit browser password step can return a pending challenge.
#[derive(Deserialize)]
#[serde(tag = "step", rename_all = "lowercase", deny_unknown_fields)]
enum LoginStep {
    Password {
        user: String,
        password: String,
    },
    Verify {
        user: String,
        challenge: String,
        code: String,
    },
    Cancel {
        user: String,
        challenge: String,
    },
}

fn code_method(code: &str) -> &'static str {
    if code.len() > 6 {
        "Recovery code"
    } else {
        "Authenticator"
    }
}

fn challenge_expired() -> Failure {
    (
        StatusCode::GONE,
        Json(msg("Verification ended. Enter your password again.")),
    )
}

fn view(state: &Admin, session: Option<&Session>) -> Value {
    let db = state.security.store.load();
    let user = session.map(|s| s.user.as_str()).unwrap_or_default();
    let viewer = session.is_some_and(|s| s.viewer);
    let mfa = |name: &str| {
        host_factor(state, name).is_some()
            || db.accounts.get(name).is_some_and(|a| a.totp.is_some())
    };
    json!({
        "changePassword":db.accounts.get(user).is_some_and(|a|a.temporary),
        "authenticated":session.is_some(),"user":user,"viewer":viewer,"setup":db.owner.is_empty(),
        "cicdEnabled":session.is_some() && !viewer && state.cicd.is_enabled(),
        "secureCookie":state.security.secure,"mfa":session.is_some() && mfa(user),
        "passkeys":db.accounts.values().any(|a|!a.keys.is_empty()),
        "hasPasskey":db.accounts.get(user).is_some_and(|a|!a.keys.is_empty()),
        "alerts":db.unread(user),
    })
}

fn set_cookie(state: &Admin, token: &str) -> String {
    let secure = if state.security.secure {
        "; Secure"
    } else {
        ""
    };
    let expires = if token.is_empty() { "; Max-Age=0" } else { "" };
    format!("pinghub_session={token}; HttpOnly; SameSite=Strict; Path=/{secure}{expires}")
}

struct Request<'a> {
    state: &'a Admin,
    ip: IpAddr,
    headers: &'a HeaderMap,
}

impl Request<'_> {
    fn throttle(&self, valid: Option<bool>) -> Option<Response> {
        let policy = self
            .state
            .snapshot
            .load()
            .config
            .traffic_protection
            .login_lockout
            .unwrap_or_default();
        let mut lock = self.state.lockouts.lock().expect("lockouts");
        let now = Instant::now();
        if valid.is_none()
            && (!policy.enabled
                || lock.policy != policy
                || !lock.clients.get(&self.ip).is_some_and(|a| {
                    a.failures >= policy.failed_attempts.get()
                        && now.duration_since(a.last_failure)
                            < Duration::from_secs(policy.lock_seconds.get())
                }))
        {
            return None;
        }
        let wait = lock
            .check(policy, self.ip, valid.unwrap_or(false), now)
            .err()?;
        self.state
            .metrics
            .record_protection(pinghub_observe::ProtectionEvent::LoginLockout);
        Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, wait.to_string())],
                Json(msg(format!(
                    "Sign-in limited. Try again in {wait} seconds."
                ))),
            )
                .into_response(),
        )
    }

    fn failed(&self, mut db: Store, user: &str, method: &str) -> Outcome {
        let limit = self.throttle(Some(false));
        if !db.owner.is_empty() {
            db.risk(user, self.ip, method, false);
            db.event(user, self.ip, method, "Failed");
            db.commit(self.state)?;
        }
        if let Some(reply) = limit {
            return Ok(reply);
        }
        Err(invalid())
    }

    fn issue(
        &self,
        mut db: Store,
        user: &str,
        method: &str,
        renew: bool,
        codes: Option<Vec<String>>,
    ) -> Outcome {
        if let Some(reply) = self.throttle(Some(true)) {
            return Ok(reply);
        }
        let state = self.state;
        let viewer = db.accounts.get(user).ok_or_else(expired)?.viewer;
        // Obtain both values before committing account changes or evicting sessions.
        let token = security_token()?;
        let id = security_token()?;
        db.risk(user, self.ip, method, true);
        let marker = if renew {
            None
        } else {
            db.browser(self, user, method == "Setup")?
        };
        db.event(
            user,
            self.ip,
            method,
            if renew { "Confirmed" } else { "Signed in" },
        );
        db.commit(state)?;
        let now = Instant::now();
        let mut sessions = state.sessions.lock().expect("sessions");
        sessions.retain(|_, s| s.live(now));
        let old = cookie(self.headers, "pinghub_session").and_then(|id| sessions.remove(&id));
        if renew && old.as_ref().is_none_or(|s| s.user != user) {
            return Err(expired());
        }
        if sessions.len() >= 128 {
            let oldest = sessions
                .iter()
                .min_by_key(|(_, s)| s.active)
                .unwrap()
                .0
                .clone();
            sessions.remove(&oldest);
        }
        let s = Session {
            id,
            user: user.to_owned(),
            ip: self.ip,
            viewer,
            method: method.into(),
            agent: self
                .headers
                .get(header::USER_AGENT)
                .and_then(|a| a.to_str().ok())
                .unwrap_or("Unknown client")
                .chars()
                .take(180)
                .collect(),
            started: if renew { old.unwrap().started } else { now },
            verified: now,
            active: now,
        };
        let mut response = view(state, Some(&s));
        if let Some(codes) = codes {
            response["codes"] = json!(codes);
        }
        sessions.insert(token.clone(), s);
        let mut res = (
            [(header::SET_COOKIE, set_cookie(state, &token))],
            Json(response),
        )
            .into_response();
        if let Some(value) = marker {
            res.headers_mut()
                .append(header::SET_COOKIE, value.parse().unwrap());
        }
        Ok(res)
    }

    fn login(&self, mut db: Store, body: Value, renew: bool, pending: &mut Pending) -> Outcome {
        let malformed = |_| {
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(msg("Provide valid sign-in JSON.")),
            )
        };
        let session = if renew {
            current(self.state, self.headers).ok_or_else(expired)?.id
        } else {
            String::new()
        };
        let (user, password, code) = if body.get("step").is_some() {
            let step: LoginStep = serde_json::from_value(body).map_err(malformed)?;
            match step {
                LoginStep::Password { user, password } => (user, password, None),
                LoginStep::Verify {
                    user,
                    challenge,
                    code,
                } => return self.finish_login(db, pending, user, &session, challenge, Some(code)),
                LoginStep::Cancel { user, challenge } => {
                    return self.finish_login(db, pending, user, &session, challenge, None)
                }
            }
        } else {
            let Credentials {
                user,
                password,
                code,
            } = serde_json::from_value(body).map_err(malformed)?;
            (user, password, Some(code))
        };
        if renew && current(self.state, self.headers).is_none_or(|s| s.user != user) {
            return self.failed(db, &user, "Confirmation");
        }
        let Some(account) = db
            .accounts
            .get_mut(&user)
            .filter(|a| !db.owner.is_empty() && a.verify_password(self.state, &password))
        else {
            return self.failed(db, &user, "Password");
        };
        let Some(secret) = host_factor(self.state, &user)
            .map(String::from)
            .or_else(|| account.totp.clone())
        else {
            if db.policy.require_mfa && !account.viewer {
                return self.failed(db, &user, "Password");
            }
            return self.issue(db, &user, "Password", renew, None);
        };
        if let Some(code) = code {
            let Some(method) = account.verify_code(&secret, &code) else {
                return self.failed(db, &user, code_method(&code));
            };
            return self.issue(db, &user, method, renew, None);
        }
        let id = pending.put(
            &user,
            &session,
            keys::Ceremony::Password {
                peer: self.ip,
                attempts: 3,
            },
        )?;
        Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "authenticated": false, "challenge": id, "recovery": !account.recovery.is_empty()
            })),
        )
            .into_response())
    }

    fn finish_login(
        &self,
        mut db: Store,
        pending: &mut Pending,
        user: String,
        session: &str,
        challenge: String,
        code: Option<String>,
    ) -> Outcome {
        let left = pending
            .password_attempt(&challenge, &user, session, self.ip)
            .ok_or_else(challenge_expired)?;
        let Some(code) = code else {
            pending.discard(&challenge);
            return ok(json!({"authenticated":false}));
        };
        let account = db.accounts.get_mut(&user).ok_or_else(challenge_expired)?;
        let secret = host_factor(self.state, &user)
            .map(String::from)
            .or_else(|| account.totp.clone())
            .ok_or_else(challenge_expired)?;
        let method = account.verify_code(&secret, &code);
        if method.is_some() || left == 0 {
            pending.discard(&challenge);
        }
        match method {
            Some(method) => self.issue(db, &user, method, !session.is_empty(), None),
            None => self
                .failed(db, &user, code_method(&code))
                .map_err(|failure| {
                    if left == 0 && failure.0 == StatusCode::UNAUTHORIZED {
                        challenge_expired()
                    } else {
                        failure
                    }
                }),
        }
    }
}

async fn dispatch(
    State(state): State<Arc<Admin>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    headers: HeaderMap,
    body: Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> Outcome {
    let Json(body) = body.map_err(|e| {
        let status = e.status();
        let reason = if status == StatusCode::PAYLOAD_TOO_LARGE {
            "Sign-in details exceed the 64 KiB limit."
        } else {
            "Provide valid JSON."
        };
        (status, Json(msg(reason)))
    })?;
    let slot = state
        .access_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(msg("Account service is busy. Retry shortly.")),
            )
        })?;
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut work = state.security.work.lock().map_err(|_| unavailable())?;
        work.expire();
        let req = Request {
            state: &state,
            ip: peer.ip().to_canonical(),
            headers: &headers,
        };
        let path = uri.path();
        if !safeguards::allowed(&state, req.ip) {
            return Err(denied());
        }
        if !matches!(path, "/api/security" | "/api/logout/all") {
            if let Some(response) = req.throttle(None) {
                return Ok(response);
            }
        }
        let db = (**state.security.store.load()).clone();
        match path {
            "/api/login" | "/api/reauth" => req.login(db, body, path == "/api/reauth", &mut work),
            "/api/setup" => req.setup(db, body, &mut work),
            "/api/passkey" => req.passkey(db, body, &mut work),
            "/api/security" => req.change(db, body, &mut work),
            "/api/logout/all" => {
                let s = current(&state, &headers).ok_or_else(expired)?;
                work.clear(&s.user);
                state
                    .sessions
                    .lock()
                    .expect("sessions")
                    .retain(|_, v| v.user != s.user);
                Ok((
                    [(header::SET_COOKIE, set_cookie(&state, ""))],
                    Json(msg("Signed out everywhere")),
                )
                    .into_response())
            }
            _ => Err(denied()),
        }
    })
    .await
    .map_err(|_| unavailable())?
}

async fn logout(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, "pinghub_session") {
        state.sessions.lock().expect("sessions").remove(&token);
    }
    (
        [(header::SET_COOKIE, set_cookie(&state, ""))],
        Json(msg("Signed out")),
    )
        .into_response()
}

async fn session(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    let activity = headers.get("x-pinghub-activity").is_some_and(|v| v == "1");
    let signed_in =
        cookie(&headers, "pinghub_session").and_then(|id| lookup(&state, &id, activity));
    Json(view(&state, signed_in.as_ref())).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticator_vectors_and_replay() {
        let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
        let step = verify_otp(&secret, "287082", None, 59);
        assert_eq!(step, Some(1));
        assert_eq!(verify_otp(&secret, "287082", step, 61), None);
        assert_eq!(
            verify_otp(&secret, "081804", step, 1111111109),
            Some(37037036)
        );
    }
    #[test]
    fn sessions_expire_even_when_active() {
        let now = Instant::now();
        let mut session = Session {
            id: String::new(),
            user: String::new(),
            ip: "127.0.0.1".parse().unwrap(),
            agent: String::new(),
            method: String::new(),
            viewer: false,
            started: now,
            verified: now,
            active: now,
        };
        assert!(!session.needs_confirmation(now));
        assert!(session.needs_confirmation(now + FRESH));
        assert!(session.live(now + FRESH));
        assert!(!session.live(now + IDLE));
        session.active = now + ABSOLUTE;
        assert!(!session.live(now + ABSOLUTE));
    }
}
