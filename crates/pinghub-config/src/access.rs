//! Route access policy and its bounded, in-process verification state.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::HeaderMap;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{Config, Middleware, Router, ValidationError};

const MAX_KEYS: usize = 32;
const MAX_CALLERS: usize = 1024;
const MAX_TOKEN: usize = 8192;
pub const JWKS_REFRESH: Duration = Duration::from_secs(60);
const JWKS_MAX_AGE: Duration = Duration::from_secs(900);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtPolicy>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub api_keys: BTreeMap<String, ApiCredential>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_limit: Option<CallerLimit>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwtPolicy {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: String,
    #[serde(default = "access_token_type")]
    pub token_type: String,
}

fn access_token_type() -> String {
    "at+jwt".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApiCredential {
    /// Base64url-encoded SHA-256 of the caller's random key.
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallerLimit {
    pub requests_per_second: u32,
    pub burst: u32,
}

impl AccessPolicy {
    pub(crate) fn validate(&self) -> Vec<(&'static str, &'static str)> {
        let mut errors = Vec::new();
        if let Some(jwt) = &self.jwt {
            if !https_url(&jwt.issuer) {
                errors.push((
                    "jwt.issuer",
                    "enter an HTTPS issuer without credentials, a query, or a fragment",
                ));
            }
            if !https_url(&jwt.jwks_url) {
                errors.push((
                    "jwt.jwksUrl",
                    "enter an HTTPS JWKS URL without credentials, a query, or a fragment",
                ));
            }
            if !visible(&jwt.audience, 256) {
                errors.push((
                    "jwt.audience",
                    "enter the expected audience (up to 256 visible ASCII characters)",
                ));
            }
            if !visible(&jwt.token_type, 64) {
                errors.push((
                    "jwt.tokenType",
                    "enter the expected JWT type, such as at+jwt",
                ));
            }
        }
        if !valid_scopes(&self.required_scopes) {
            errors.push((
                "requiredScopes",
                "enter up to 16 distinct scope tokens of up to 64 characters",
            ));
        }
        if self.api_keys.len() > MAX_KEYS {
            errors.push(("apiKeys", "configure at most 32 API keys per route"));
        }
        let mut digests = HashSet::new();
        for (name, key) in &self.api_keys {
            if !visible(name, 64)
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                errors.push((
                    "apiKeys",
                    "key names may contain letters, digits, dots, underscores, and hyphens",
                ));
            }
            if !parse_digest(&key.sha256).is_some_and(|digest| digests.insert(digest)) {
                errors.push((
                    "apiKeys",
                    "each key needs a unique base64url SHA-256 digest",
                ));
            }
            if !valid_scopes(&key.scopes) {
                errors.push((
                    "apiKeys",
                    "each key may have up to 16 distinct scope tokens of up to 64 characters",
                ));
            }
        }
        if let Some(limit) = &self.caller_limit {
            if !(1..=100_000).contains(&limit.requests_per_second)
                || !(1..=100_000).contains(&limit.burst)
            {
                errors.push((
                    "callerLimit",
                    "set both the rate and burst from 1 to 100,000",
                ));
            }
        }
        errors
    }
}

pub(crate) fn validate_route(
    config: &Config,
    router: &Router,
    path: &str,
    errors: &mut Vec<ValidationError>,
) {
    let invalid_listener = config.entry_points.iter().any(|(name, entry)| {
        (router.entry_points.is_empty() || router.entry_points.contains(name))
            && entry.tcp.is_none()
            && entry.http.tls.is_none()
            && !crate::parse_listen(&entry.address)
                .is_some_and(|address| address.ip().is_loopback())
            && !entry
                .http
                .redirections
                .as_ref()
                .and_then(|redirections| redirections.entry_point.as_ref())
                .is_some_and(|redirect| {
                    redirect.scheme == "https"
                        && config
                            .entry_points
                            .get(&redirect.to)
                            .is_some_and(|target| target.http.tls.is_some())
                })
    });
    if invalid_listener {
        errors.push(ValidationError {
            path: format!("{path}.entryPoints"),
            message:
                "access policies require TLS, a redirect to a TLS listener, or a loopback listener"
                    .into(),
        });
    }
    let mut stack: Vec<&str> = router.middlewares.iter().map(String::as_str).collect();
    let mut visited = HashSet::new();
    while let Some(name) = stack.pop() {
        if !visited.insert(name) {
            continue;
        }
        match config.http.middlewares.get(name) {
            Some(Middleware::Chain { chain }) => {
                stack.extend(chain.middlewares.iter().map(String::as_str))
            }
            Some(
                Middleware::ResponseCache { .. }
                | Middleware::Mirror { .. }
                | Middleware::BasicAuth { .. }
                | Middleware::ApiKey { .. },
            ) => {
                errors.push(ValidationError { path: format!("{path}.middlewares"),
                    message: "access policies cannot share a route with response cache, mirror, Basic Auth, or legacy API key middleware".into() });
                break;
            }
            _ => {}
        }
    }
}

fn visible(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && value.bytes().all(|b| b.is_ascii_graphic())
}

fn valid_scopes(scopes: &[String]) -> bool {
    scopes.len() <= 16
        && scopes
            .iter()
            .all(|scope| visible(scope, 64) && !scope.contains(['"', '\\']))
        && scopes.iter().collect::<HashSet<_>>().len() == scopes.len()
}

fn https_url(value: &str) -> bool {
    visible(value, 1024)
        && !value.contains(['#', '@', '\\', '?'])
        && value
            .parse::<http::Uri>()
            .is_ok_and(|uri| uri.scheme_str() == Some("https") && uri.host().is_some())
}

fn parse_digest(value: &str) -> Option<[u8; 32]> {
    if value.len() != 43 {
        return None;
    }
    let mut bytes = [0; 32];
    let written = URL_SAFE_NO_PAD.decode_slice(value, &mut bytes).ok()?;
    (written == bytes.len()).then_some(bytes)
}

#[derive(Debug, Clone)]
pub struct CompiledAccessPolicy {
    pub jwt: Option<Arc<JwtVerifier>>,
    api_keys: Vec<CompiledCredential>,
    required_scopes: Vec<String>,
    caller_limit: Option<CallerLimit>,
    callers: Option<Arc<Mutex<CallerBuckets>>>,
}

#[derive(Debug, Clone)]
struct CompiledCredential {
    digest: [u8; 32],
    caller: [u8; 32],
    scopes: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    Unauthorized,
    Forbidden,
    KeysUnavailable,
    RateLimited(u32),
}

impl CompiledAccessPolicy {
    pub(crate) fn new(policy: &AccessPolicy, previous: Option<&Self>) -> Self {
        let jwt = policy.jwt.as_ref().map(|settings| {
            if let Some(existing) = previous
                .and_then(|old| old.jwt.as_ref())
                .filter(|old| old.settings == *settings)
            {
                return existing.clone();
            }
            Arc::new(JwtVerifier::new(settings.clone()))
        });
        let callers = policy.caller_limit.as_ref().map(|limit| {
            previous
                .filter(|old| old.caller_limit.as_ref() == Some(limit))
                .and_then(|old| old.callers.clone())
                .unwrap_or_else(|| Arc::new(Mutex::new(CallerBuckets::default())))
        });
        let api_keys = policy
            .api_keys
            .iter()
            .filter_map(|(name, key)| {
                Some(CompiledCredential {
                    digest: parse_digest(&key.sha256)?,
                    caller: caller_id(b"key:", "", name),
                    scopes: key.scopes.clone(),
                })
            })
            .collect();
        Self {
            jwt,
            api_keys,
            required_scopes: policy.required_scopes.clone(),
            caller_limit: policy.caller_limit.clone(),
            callers,
        }
    }

    pub fn authorize(&self, headers: &HeaderMap) -> Result<(), Rejection> {
        let bearer = single_header(headers, "authorization")?;
        let api_key = single_header(headers, "x-api-key")?;
        let caller = match (bearer, api_key) {
            (Some(value), None) => {
                let jwt = self.jwt.as_ref().ok_or(Rejection::Unauthorized)?;
                let (scheme, token) = value.split_once(' ').ok_or(Rejection::Unauthorized)?;
                if !scheme.eq_ignore_ascii_case("bearer") || !visible(token, MAX_TOKEN) {
                    return Err(Rejection::Unauthorized);
                }
                let claims = jwt.verify(token)?;
                require_scopes(&self.required_scopes, claims.scope.split_ascii_whitespace())?;
                caller_id(b"jwt:", &jwt.settings.issuer, &claims.sub)
            }
            (None, Some(value)) if value.strip_prefix("phk_").and_then(parse_digest).is_some() => {
                // Fingerprint the canonical wire token (phk_ plus 256 random bits).
                // This protocol never accepts human passwords or arbitrary text.
                let digest: [u8; 32] = Sha256::digest(value.as_bytes()).into();
                let mut matched = None;
                for credential in &self.api_keys {
                    if bool::from(credential.digest.ct_eq(&digest)) {
                        matched = Some(credential);
                    }
                }
                let credential = matched.ok_or(Rejection::Unauthorized)?;
                require_scopes(
                    &self.required_scopes,
                    credential.scopes.iter().map(String::as_str),
                )?;
                credential.caller
            }
            _ => return Err(Rejection::Unauthorized),
        };
        if let (Some(limit), Some(callers)) = (&self.caller_limit, &self.callers) {
            callers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .admit(caller, limit, Instant::now())?;
        }
        Ok(())
    }
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Rejection> {
    let values = headers.get_all(name);
    let mut iter = values.iter();
    let value = iter
        .next()
        .map(|value| value.to_str().map_err(|_| Rejection::Unauthorized))
        .transpose()?;
    if iter.next().is_some() {
        return Err(Rejection::Unauthorized);
    }
    Ok(value)
}

fn require_scopes<'a>(
    required: &[String],
    scopes: impl Iterator<Item = &'a str> + Clone,
) -> Result<(), Rejection> {
    if required
        .iter()
        .all(|expected| scopes.clone().any(|actual| actual == expected))
    {
        Ok(())
    } else {
        Err(Rejection::Forbidden)
    }
}

fn caller_id(prefix: &[u8], issuer: &str, subject: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(prefix);
    hash.update(issuer.as_bytes());
    hash.update(b"\0");
    hash.update(subject.as_bytes());
    hash.finalize().into()
}

#[derive(Debug)]
pub struct JwtVerifier {
    pub settings: JwtPolicy,
    validation: Validation,
    keys: ArcSwapOption<SigningKeys>,
}

#[derive(Debug)]
struct SigningKeys {
    fetched_at: Instant,
    by_id: HashMap<String, DecodingKey>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    #[serde(default)]
    scope: String,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    key_ops: Option<Vec<String>>,
    n: Option<String>,
    e: Option<String>,
}

impl JwtVerifier {
    fn new(settings: JwtPolicy) -> Self {
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&settings.issuer]);
        validation.set_audience(&[&settings.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.validate_nbf = true;
        validation.leeway = 5;
        Self {
            settings,
            validation,
            keys: ArcSwapOption::empty(),
        }
    }

    pub fn ready(&self) -> bool {
        self.keys
            .load()
            .as_ref()
            .is_some_and(|keys| keys.fetched_at.elapsed() < JWKS_MAX_AGE)
    }

    pub fn refresh_due(&self) -> bool {
        self.keys
            .load()
            .as_ref()
            .is_none_or(|keys| keys.fetched_at.elapsed() >= JWKS_REFRESH)
    }

    pub fn replace_keys(&self, body: &[u8]) -> Result<(), &'static str> {
        let Jwks { keys } = serde_json::from_slice(body).map_err(|_| "invalid JWKS JSON")?;
        if keys.len() > MAX_KEYS {
            return Err("JWKS has more than 32 keys");
        }
        let mut by_id = HashMap::new();
        for key in keys {
            if key.kty != "RSA"
                || key.alg.as_deref().is_some_and(|alg| alg != "RS256")
                || key.usage.as_deref().is_some_and(|usage| usage != "sig")
                || key
                    .key_ops
                    .as_ref()
                    .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
            {
                continue;
            }
            let (Some(id), Some(n), Some(e)) = (key.kid, key.n, key.e) else {
                continue;
            };
            if !visible(&id, 128) || !(342..=683).contains(&n.len()) || !(1..=6).contains(&e.len())
            {
                return Err("JWKS contains an unsupported RSA verification key");
            }
            let modulus = URL_SAFE_NO_PAD
                .decode(&n)
                .map_err(|_| "invalid RSA modulus")?;
            if !(256..=512).contains(&modulus.len())
                || modulus[0] == 0
                || (modulus.len() == 256 && modulus[0] < 128)
            {
                return Err("RSA modulus must have 2048 to 4096 bits");
            }
            let exponent = URL_SAFE_NO_PAD
                .decode(&e)
                .map_err(|_| "invalid RSA exponent")?;
            let exponent = exponent
                .iter()
                .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
            if !(3..=u32::MAX.into()).contains(&exponent) || exponent % 2 == 0 {
                return Err("invalid RSA exponent");
            }
            let key = DecodingKey::from_rsa_components(&n, &e)
                .map_err(|_| "invalid RSA verification key")?;
            if by_id.insert(id, key).is_some() {
                return Err("JWKS contains duplicate key IDs");
            }
        }
        if by_id.is_empty() {
            self.keys.store(None);
            return Err("JWKS has no usable RS256 signing keys");
        }
        self.keys.store(Some(Arc::new(SigningKeys {
            fetched_at: Instant::now(),
            by_id,
        })));
        Ok(())
    }

    fn verify(&self, token: &str) -> Result<Claims, Rejection> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| Rejection::Unauthorized)?;
        if header.alg != Algorithm::RS256
            || !header
                .typ
                .as_deref()
                .is_some_and(|kind| kind.eq_ignore_ascii_case(&self.settings.token_type))
            || header.crit.is_some()
            || header.jku.is_some()
            || header.jwk.is_some()
            || header.x5u.is_some()
            || header.enc.is_some()
            || header.zip.is_some()
            || header.extras.inner().contains_key("b64")
        {
            return Err(Rejection::Unauthorized);
        }
        let id = header
            .kid
            .filter(|id| visible(id, 128))
            .ok_or(Rejection::Unauthorized)?;
        let keys = self.keys.load();
        let keys = keys
            .as_ref()
            .filter(|keys| keys.fetched_at.elapsed() < JWKS_MAX_AGE)
            .ok_or(Rejection::KeysUnavailable)?;
        let key = keys.by_id.get(&id).ok_or(Rejection::Unauthorized)?;
        let claims = jsonwebtoken::decode::<Claims>(token, key, &self.validation)
            .map_err(|_| Rejection::Unauthorized)?
            .claims;
        if claims.sub.is_empty()
            || claims.sub.len() > 256
            || claims.sub.chars().any(char::is_control)
        {
            return Err(Rejection::Unauthorized);
        }
        Ok(claims)
    }
}

#[derive(Debug, Default)]
struct CallerBuckets {
    entries: HashMap<[u8; 32], Bucket>,
    last_prune: Option<Instant>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    touched: Instant,
}

impl CallerBuckets {
    fn admit(&mut self, id: [u8; 32], limit: &CallerLimit, now: Instant) -> Result<(), Rejection> {
        if self.entries.len() >= MAX_CALLERS && !self.entries.contains_key(&id) {
            if self
                .last_prune
                .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(5))
            {
                let refill =
                    Duration::from_secs_f64(limit.burst as f64 / limit.requests_per_second as f64);
                self.entries.retain(|_, bucket| {
                    now.duration_since(bucket.touched) < refill.max(Duration::from_secs(60))
                });
                self.last_prune = Some(now);
            }
            if self.entries.len() >= MAX_CALLERS {
                return Err(Rejection::RateLimited(5));
            }
        }
        let bucket = self.entries.entry(id).or_insert(Bucket {
            tokens: limit.burst as f64,
            touched: now,
        });
        let rate = limit.requests_per_second as f64;
        bucket.tokens = (bucket.tokens + rate * now.duration_since(bucket.touched).as_secs_f64())
            .min(limit.burst as f64);
        bucket.touched = now;
        if bucket.tokens < 1.0 {
            return Err(Rejection::RateLimited(
                ((1.0 - bucket.tokens) / rate).ceil() as u32,
            ));
        }
        bucket.tokens -= 1.0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn digests_require_canonical_unpadded_base64url() {
        let encoded = URL_SAFE_NO_PAD.encode([0_u8; 32]);
        assert_eq!(parse_digest(&encoded), Some([0; 32]));
        for invalid in [&encoded[..42], &format!("{encoded}="), &format!("{}B", &encoded[..42])] {
            assert!(parse_digest(invalid).is_none());
        }
    }

    fn credential(fill: u8, scopes: &[&str]) -> (String, ApiCredential) {
        let value = format!("phk_{}", URL_SAFE_NO_PAD.encode([fill; 32]));
        let key = ApiCredential {
            sha256: URL_SAFE_NO_PAD.encode(Sha256::digest(value.as_bytes())),
            scopes: scopes.iter().map(|scope| (*scope).into()).collect(),
        };
        (value, key)
    }

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn callers_have_independent_budgets_and_revoked_keys_fail_after_apply() {
        let (one, first) = credential(1, &["read"]);
        let (two, second) = credential(2, &["read"]);
        let (no_scope, third) = credential(3, &["write"]);
        let mut policy = AccessPolicy {
            api_keys: BTreeMap::from([
                ("one".into(), first),
                ("two".into(), second),
                ("third".into(), third),
            ]),
            required_scopes: vec!["read".into()],
            caller_limit: Some(CallerLimit {
                requests_per_second: 1,
                burst: 1,
            }),
            ..Default::default()
        };
        let active = CompiledAccessPolicy::new(&policy, None);
        assert_eq!(active.authorize(&headers(&one)), Ok(()));
        assert_eq!(active.authorize(&headers(&two)), Ok(()));
        assert!(matches!(
            active.authorize(&headers(&one)),
            Err(Rejection::RateLimited(_))
        ));
        assert_eq!(
            active.authorize(&headers(&no_scope)),
            Err(Rejection::Forbidden)
        );
        let mut duplicate = headers(&one);
        duplicate.append("x-api-key", HeaderValue::from_str(&two).unwrap());
        assert_eq!(active.authorize(&duplicate), Err(Rejection::Unauthorized));

        policy.api_keys.remove("one");
        let next = CompiledAccessPolicy::new(&policy, Some(&active));
        assert_eq!(next.authorize(&headers(&one)), Err(Rejection::Unauthorized));
        assert!(matches!(
            next.authorize(&headers(&two)),
            Err(Rejection::RateLimited(_))
        ));

        policy.api_keys.clear();
        assert!(policy.validate().is_empty());
        let locked = CompiledAccessPolicy::new(&policy, Some(&next));
        assert_eq!(
            locked.authorize(&headers(&two)),
            Err(Rejection::Unauthorized)
        );
    }

    #[test]
    fn caller_budget_table_stays_bounded_and_reclaims_idle_entries() {
        let limit = CallerLimit {
            requests_per_second: 1,
            burst: 1,
        };
        let mut buckets = CallerBuckets::default();
        let now = Instant::now();
        for i in 0..MAX_CALLERS {
            let id = Sha256::digest(i.to_le_bytes()).into();
            assert_eq!(buckets.admit(id, &limit, now), Ok(()));
        }
        assert_eq!(
            buckets.admit([0; 32], &limit, now),
            Err(Rejection::RateLimited(5))
        );
        assert_eq!(
            buckets.admit([0; 32], &limit, now + Duration::from_secs(61)),
            Ok(())
        );
        assert_eq!(buckets.entries.len(), 1);
    }

    #[test]
    fn signing_key_cache_retains_the_last_valid_fetch_and_honors_key_withdrawal() {
        let verifier = JwtVerifier::new(JwtPolicy {
            issuer: "https://identity.test".into(),
            audience: "notes-api".into(),
            jwks_url: "https://identity.test/keys".into(),
            token_type: access_token_type(),
        });
        let modulus = URL_SAFE_NO_PAD.encode([0x81; 256]);
        let keys = serde_json::json!({
            "keys": [{"kty": "RSA", "kid": "one", "alg": "RS256", "n": modulus, "e": "AQAB"}]
        });
        assert!(verifier.refresh_due());
        verifier
            .replace_keys(&serde_json::to_vec(&keys).unwrap())
            .unwrap();
        assert!(verifier.ready());
        assert!(!verifier.refresh_due());
        assert!(verifier.replace_keys(b"bad response").is_err());
        assert!(verifier.ready());
        assert!(verifier.replace_keys(br#"{"keys":[]}"#).is_err());
        assert!(!verifier.ready());
    }

    #[test]
    fn config_round_trips_with_an_access_policy_in_the_nginx_view() {
        let (_, key) = credential(7, &["read"]);
        let mut config = crate::load_yaml(
            r#"
entryPoints:
  web:
    address: 127.0.0.1:8080
http:
  routers:
    notes:
      rule: "Host(`notes.test`)"
      entryPoints: [web]
      service: notes
  services:
    notes:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:8082
"#,
        )
        .unwrap();
        config.http.routers.get_mut("notes").unwrap().access_policy = Some(AccessPolicy {
            api_keys: BTreeMap::from([("reader".into(), key)]),
            required_scopes: vec!["read".into()],
            ..Default::default()
        });
        let encoded = crate::to_nginx(&config);
        let roundtrip = crate::from_nginx(&encoded).unwrap();
        assert_eq!(
            roundtrip.http.routers["notes"].access_policy,
            config.http.routers["notes"].access_policy
        );
        assert!(crate::validate(&config).is_empty());
        config.entry_points.get_mut("web").unwrap().address = "0.0.0.0:8080".into();
        assert!(crate::validate(&config)
            .iter()
            .any(|error| error.path == "http.routers.notes.entryPoints"));
    }
}
