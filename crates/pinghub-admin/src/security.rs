//! Authentication belongs to the admin listener only. No proxy worker reads these locks.
use super::*;
use axum::http::{Method, Uri};
use ring::hmac;

const IDLE: Duration = Duration::from_secs(30 * 60);
const ABSOLUTE: Duration = Duration::from_secs(12 * 60 * 60);
const FRESH: Duration = Duration::from_secs(5 * 60);

#[derive(Default)]
pub(super) struct Settings {
    admin_factor: Option<Factor>,
    viewer_factor: Option<Factor>,
    viewer: Option<String>,
    secure: bool,
}

struct Factor {
    key: hmac::Key,
    last: Mutex<Option<u64>>,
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

impl Factor {
    fn load(name: &str) -> Result<Option<Self>, String> {
        let Some(value) = secret(name)? else {
            return Ok(None);
        };
        let bytes = data_encoding::BASE32_NOPAD
            .decode(value.trim_end_matches('=').to_ascii_uppercase().as_bytes())
            .map_err(|_| format!("{name} must contain a Base32 key"))?;
        if bytes.len() < 20 {
            return Err(format!("{name} needs at least 160 bits"));
        }
        Ok(Some(Self::new(&bytes)))
    }

    fn new(bytes: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, bytes),
            last: Mutex::new(None),
        }
    }

    fn code(&self, step: u64) -> String {
        let tag = hmac::sign(&self.key, &step.to_be_bytes());
        let bytes = tag.as_ref();
        let i = (bytes[19] & 15) as usize;
        let value = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) & 0x7fff_ffff;
        format!("{:06}", value % 1_000_000)
    }

    fn accept(&self, code: &str, now: u64) -> bool {
        let step = now / 30;
        let mut last = self.last.lock().expect("factor");
        for i in step.saturating_sub(1)..=step + 1 {
            if ct_eq(code, &self.code(i)) && last.is_none_or(|prev| prev < i) {
                *last = Some(i);
                return true;
            }
        }
        false
    }
}

impl Admin {
    pub fn configure_security(&mut self) -> Result<(), String> {
        let viewer = secret("PINGHUB_VIEWER_PASSWORD_FILE")?;
        let viewer_factor = Factor::load("PINGHUB_VIEWER_TOTP_FILE")?;
        if self.user.trim().is_empty() || self.password.trim().is_empty() {
            return Err("Set a nonempty admin user and password".into());
        }
        if viewer
            .as_ref()
            .is_some_and(|pw| self.user == "viewer" || pw.len() < 12 || pw == &self.password)
        {
            return Err(
                "Use distinct admin and viewer accounts and a viewer password of at least 12 bytes"
                    .into(),
            );
        }
        if viewer_factor.is_some() && viewer.is_none() {
            return Err("Set PINGHUB_VIEWER_PASSWORD_FILE for viewer MFA".into());
        }
        let secure = match std::env::var_os("PINGHUB_ADMIN_SECURE_COOKIE")
            .as_deref()
            .and_then(|s| s.to_str())
        {
            None | Some("0") => false,
            Some("1") => true,
            _ => return Err("PINGHUB_ADMIN_SECURE_COOKIE must be 0 or 1".into()),
        };
        self.security = Settings {
            viewer,
            viewer_factor,
            admin_factor: Factor::load("PINGHUB_ADMIN_TOTP_FILE")?,
            secure,
        };
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(super) struct Session {
    viewer: bool,
    started: Instant,
    verified: Instant,
    active: Instant,
}

impl Session {
    fn needs_confirmation(self, now: Instant) -> bool {
        now.duration_since(self.verified) >= FRESH
    }

    fn live(self, now: Instant) -> bool {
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
    Some(*session)
}

fn current(state: &Admin, headers: &HeaderMap) -> Option<Session> {
    lookup(state, &cookie(headers, "pinghub_session")?, false)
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
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    if cicd::is_public(&path)
        || (!path.starts_with("/api") && path != "/metrics")
        || (path == "/metrics" && is_loopback(&state))
    {
        return next.run(request).await;
    }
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
    if !matches!(path.as_str(), "/api/login" | "/api/session" | "/api/logout") {
        let activity = request
            .headers()
            .get("x-pinghub-activity")
            .is_some_and(|v| v == "1");
        let Some(s) = lookup(&state, &token, activity) else {
            return (StatusCode::UNAUTHORIZED, Json(msg("Sign in again."))).into_response();
        };
        if s.viewer && (request.method() != Method::GET || path != "/api/overview") {
            return (
                StatusCode::FORBIDDEN,
                Json(msg("This account can only monitor System.")),
            )
                .into_response();
        }
        if write && path != "/api/reauth" && s.needs_confirmation(Instant::now()) {
            return (StatusCode::PRECONDITION_REQUIRED, Json(serde_json::json!({"reauth":true, "message":"Confirm your identity before continuing."}))).into_response();
        }
        request.extensions_mut().insert(Observer(s.viewer));
    }
    let operation = request
        .extensions()
        .get::<axum::extract::MatchedPath>()
        .cloned();
    let mut response = next.run(request).await;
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
pub(super) struct LoginBody {
    user: String,
    password: String,
    #[serde(default)]
    code: String,
}

fn view(state: &Admin, session: Option<Session>) -> serde_json::Value {
    let viewer = session.is_some_and(|s| s.viewer);
    let user = if session.is_none() {
        ""
    } else if viewer {
        "viewer"
    } else {
        &state.user
    };
    serde_json::json!({
        "authenticated": session.is_some(), "user":user, "viewer":viewer,
        "cicdEnabled": session.is_some() && !viewer && state.cicd.is_enabled(),
        "secureCookie": state.security.secure,
        "mfa": if viewer { state.security.viewer_factor.is_some() } else { state.security.admin_factor.is_some() },
        "codeAvailable": state.security.admin_factor.is_some() || state.security.viewer_factor.is_some()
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

pub(super) async fn login(
    State(state): State<Arc<Admin>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
    headers: HeaderMap,
    credentials: Result<Json<LoginBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let body = match credentials {
        Ok(Json(body)) => body,
        Err(error) => {
            let status = error.status();
            let message = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "Sign-in details exceed the 64 KiB limit."
            } else {
                "Provide sign-in details as JSON with a username and password."
            };
            return (status, Json(msg(message))).into_response();
        }
    };
    let renew = uri.path() == "/api/reauth";
    let old = current(&state, &headers);
    let security = &state.security;
    let viewer = body.user == "viewer" && security.viewer.is_some();
    let (password, factor) = if viewer {
        (security.viewer.as_ref().unwrap(), &security.viewer_factor)
    } else {
        (&state.password, &security.admin_factor)
    };
    let policy = state
        .snapshot
        .load()
        .config
        .traffic_protection
        .login_lockout
        .unwrap_or_default();
    let result = {
        let mut attempts = state.lockouts.lock().expect("lockouts");
        let valid = (!renew || old.is_some_and(|s| s.viewer == viewer))
            && (viewer || ct_eq(&body.user, &state.user))
            && ct_eq(&body.password, password)
            && factor.as_ref().is_none_or(|f| {
                f.accept(
                    &body.code,
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                )
            });
        attempts.check(policy, peer.ip(), valid, Instant::now())
    };
    match result {
        Ok(true) => {}
        Ok(false) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(msg(
                    "Check your username, password and any authenticator code. Use a fresh code.",
                )),
            )
                .into_response()
        }
        Err(wait) => {
            state
                .metrics
                .record_protection(pinghub_observe::ProtectionEvent::LoginLockout);
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(header::RETRY_AFTER, wait.to_string())],
                Json(msg(format!(
                    "Sign-in limited. Try again in {wait} seconds."
                ))),
            )
                .into_response();
        }
    }
    let mut sessions = state.sessions.lock().expect("sessions");
    let now = Instant::now();
    sessions.retain(|_, s| s.live(now));
    let removed = cookie(&headers, "pinghub_session").and_then(|id| sessions.remove(&id));
    if renew && removed.is_none() {
        return (StatusCode::UNAUTHORIZED, Json(msg("Session ended."))).into_response();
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
    let token = fresh_token();
    let started = if renew { removed.unwrap().started } else { now };
    let session = Session {
        viewer,
        started,
        verified: now,
        active: now,
    };
    sessions.insert(token.clone(), session);
    drop(sessions);
    (
        [(header::SET_COOKIE, set_cookie(&state, &token))],
        Json(view(&state, Some(session))),
    )
        .into_response()
}

pub(super) async fn logout(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie(&headers, "pinghub_session") {
        state.sessions.lock().expect("sessions").remove(&token);
    }
    (
        [(header::SET_COOKIE, set_cookie(&state, ""))],
        Json(msg("Signed out")),
    )
        .into_response()
}

pub(super) async fn session(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Response {
    let activity = headers.get("x-pinghub-activity").is_some_and(|v| v == "1");
    let signed_in =
        cookie(&headers, "pinghub_session").and_then(|id| lookup(&state, &id, activity));
    Json(view(&state, signed_in)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticator_vectors_and_replay() {
        let key = Factor::new(b"12345678901234567890");
        assert!(key.accept("287082", 59));
        assert!(!key.accept("287082", 61));
        assert!(key.accept("081804", 1111111109));
        assert!(!key.accept("287082", 1111111109));
    }

    #[test]
    fn sessions_expire_even_when_active() {
        let now = Instant::now();
        let mut session = Session {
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
