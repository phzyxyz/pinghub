//! WebAuthn state lives only in the daemon. Credentials are persisted as
//! webauthn-rs passkeys. Only the browser can access the private key.
use super::*;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration, Webauthn, WebauthnBuilder};

const LIFE: Duration = Duration::from_secs(120);

pub(super) enum Ceremony {
    Password { peer: IpAddr, attempts: u8 },
    Otp(String),
    Policy(safeguards::Policy, u64, IpAddr),
    Register(PasskeyRegistration, String),
    Authenticate(PasskeyAuthentication),
}

pub(super) struct Challenge {
    pub user: String,
    pub session: String,
    pub kind: Ceremony,
    pub until: Instant,
}

#[derive(Default)]
pub(super) struct Pending(HashMap<String, Challenge>);
impl Pending {
    pub fn expire(&mut self) {
        self.0.retain(|_, c| c.until > Instant::now());
    }
    pub fn clear_all(&mut self) {
        self.0.clear();
    }
    pub fn clear(&mut self, name: &str) {
        self.0.retain(|_, c| c.user != name);
    }
    pub fn put(&mut self, user: &str, session: &str, kind: Ceremony) -> Result<String, Failure> {
        let id = security_token()?;
        if self.0.len() >= 64 {
            let oldest = self
                .0
                .iter()
                .min_by_key(|(_, c)| c.until)
                .unwrap()
                .0
                .clone();
            self.0.remove(&oldest);
        }
        let ttl = if matches!(kind, Ceremony::Otp(_)) {
            FRESH
        } else {
            LIFE
        };
        self.0.insert(
            id.clone(),
            Challenge {
                user: user.into(),
                session: session.into(),
                kind,
                until: Instant::now() + ttl,
            },
        );
        Ok(id)
    }
    pub fn take(&mut self, id: &str, user: &str, session: &str) -> Result<Ceremony, Failure> {
        self.0
            .remove(id)
            .filter(|c| c.user == user && c.session == session && c.until > Instant::now())
            .map(|c| c.kind)
            .ok_or_else(|| bad("This request expired. Start again."))
    }
    // Only charged after matching the account, peer and original session.
    // A retry must never extend the original two-minute deadline.
    pub fn password_attempt(
        &mut self,
        id: &str,
        user: &str,
        session: &str,
        ip: IpAddr,
    ) -> Option<u8> {
        let c = self.0.get_mut(id)?;
        let Ceremony::Password { peer, attempts } = &mut c.kind else {
            return None;
        };
        if c.user != user || c.session != session || *peer != ip || c.until <= Instant::now() {
            return None;
        }
        *attempts = attempts.checked_sub(1)?;
        Some(*attempts)
    }

    pub fn discard(&mut self, id: &str) {
        self.0.remove(id);
    }

    pub fn otp(
        &mut self,
        id: &str,
        user: &str,
        session: &str,
        code: &str,
    ) -> Result<(String, u64), Failure> {
        let c = self
            .0
            .get(id)
            .filter(|c| c.user == user && c.session == session && c.until > Instant::now())
            .ok_or_else(|| bad("Setup expired. Start again."))?;
        let Ceremony::Otp(secret) = &c.kind else {
            return Err(bad("Start authenticator setup again."));
        };
        let step = verify_otp(secret, code, None, unix())
            .ok_or_else(|| bad("Check the six-digit code and your device clock."))?;
        let secret = secret.clone();
        self.0.remove(id);
        Ok((secret, step))
    }
}

pub(super) fn configured_origin() -> Result<Option<Url>, String> {
    let Some(value) = std::env::var_os("PINGHUB_ADMIN_ORIGIN") else {
        return Ok(None);
    };
    let error="PINGHUB_ADMIN_ORIGIN must be an HTTPS origin with a DNS name or http://localhost with an optional port";
    let o = Url::parse(value.to_str().ok_or(error)?).map_err(|_| error)?;
    if o.domain().is_none()
        || !(o.scheme() == "https" || (o.scheme() == "http" && o.domain() == Some("localhost")))
        || !o.username().is_empty()
        || o.password().is_some()
        || o.path() != "/"
        || o.query().is_some()
        || o.fragment().is_some()
    {
        return Err(error.into());
    }
    Ok(Some(o))
}

fn origin(state: &Admin, headers: &HeaderMap) -> Option<Url> {
    let host = headers.get(header::HOST)?.to_str().ok()?;
    let url = if let Some(o) = &state.security.origin {
        o.clone()
    } else {
        let o = Url::parse(&format!("http://{host}")).ok()?;
        if o.domain() != Some("localhost") {
            return None;
        }
        o
    };
    let expected = url.origin().ascii_serialization();
    let (_, authority) = expected.split_once("://")?;
    authority.eq_ignore_ascii_case(host).then_some(url)
}

pub(super) fn available(state: &Admin, headers: &HeaderMap) -> bool {
    origin(state, headers).is_some()
}

fn client(req: &Request<'_>) -> Result<(Webauthn, String), Failure> {
    let o = origin(req.state, req.headers)
        .ok_or_else(|| bad("Use localhost or the configured HTTPS console origin for passkeys."))?;
    let expected = o.origin().ascii_serialization();
    if req
        .headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
        return Err(denied());
    }
    let w = WebauthnBuilder::new(o.domain().unwrap(), &o)
        .and_then(|b| b.rp_name("Pinghub").timeout(LIFE).build())
        .map_err(|_| bad("Check the console origin."))?;
    Ok((w, expected))
}

pub(super) fn begin_registration(
    req: &Request<'_>,
    db: &Store,
    session: &Session,
    label: String,
    pending: &mut Pending,
) -> Outcome {
    let (webauthn, origin) = client(req)?;
    let a = db.accounts.get(&session.user).ok_or_else(expired)?;
    if a.keys.len() >= 8 || label.trim().is_empty() || label.len() > 60 {
        return Err(bad(
            "Use a short device name. Up to eight passkeys per account.",
        ));
    }
    let exclude = a
        .keys
        .iter()
        .map(|k| k.credential.cred_id().clone())
        .collect();
    let (options, state) = webauthn
        .start_passkey_registration(a.id, &session.user, &session.user, Some(exclude))
        .map_err(|_| bad("Could not begin passkey registration."))?;
    let id = pending.put(
        &session.user,
        &session.id,
        Ceremony::Register(state, label.trim().to_string()),
    )?;
    ok(json!({"id":id,"options":options,"origin":origin}))
}

pub(super) fn finish_registration(
    req: &Request<'_>,
    db: &mut Store,
    s: &Session,
    id: &str,
    credential: Value,
    pending: &mut Pending,
) -> Result<(), Failure> {
    let (webauthn, origin) = client(req)?;
    let Ceremony::Register(state, label) = pending.take(id, &s.user, &s.id)? else {
        return Err(bad("Restart passkey registration."));
    };
    let result = webauthn
        .finish_passkey_registration(
            &serde_json::from_value(credential).map_err(|_| bad("Invalid passkey response."))?,
            &state,
        )
        .map_err(|_| bad("Could not verify this passkey."))?;
    if db
        .accounts
        .values()
        .flat_map(|a| a.keys.iter())
        .any(|key| key.credential.cred_id() == result.cred_id())
    {
        return Err(bad("This passkey is already registered."));
    }
    let account = db.accounts.get_mut(&s.user).ok_or_else(expired)?;
    if account.keys.len() >= 8 {
        return Err(bad("Passkey limit reached."));
    }
    account.keys.push(accounts::Key {
        id: security_token()?,
        label,
        created: unix(),
        origin,
        credential: result,
    });
    Ok(())
}

#[derive(Deserialize)]
struct PasskeyRequest {
    user: String,
    #[serde(default)]
    renew: bool,
    #[serde(default)]
    id: String,
    #[serde(default)]
    credential: Value,
}

impl Request<'_> {
    pub(super) fn passkey(&self, mut db: Store, body: Value, pending: &mut Pending) -> Outcome {
        let p: PasskeyRequest =
            serde_json::from_value(body).map_err(|_| bad("Enter your username."))?;
        let (webauthn, origin) = client(self)?;
        let session = if p.renew {
            current(self.state, self.headers)
                .filter(|s| s.user == p.user)
                .ok_or_else(expired)?
                .id
        } else {
            String::new()
        };
        let Some(a) = db.accounts.get_mut(&p.user) else {
            return self.failed(db, &p.user, "Passkey");
        };
        if p.id.is_empty() {
            let creds: Vec<_> = a
                .keys
                .iter()
                .filter(|k| k.origin == origin)
                .map(|k| k.credential.clone())
                .collect();
            if creds.is_empty() {
                return self.failed(db, &p.user, "Passkey");
            }
            let (options, state) = webauthn
                .start_passkey_authentication(&creds)
                .map_err(|_| bad("Could not begin passkey sign-in."))?;
            let id = pending.put(&p.user, &session, Ceremony::Authenticate(state))?;
            return ok(json!({"id":id,"options":options}));
        }
        let verified = (|| {
            let Ceremony::Authenticate(state) = pending.take(&p.id, &p.user, &session).ok()? else {
                return None;
            };
            let answer = serde_json::from_value(p.credential).ok()?;
            let result = webauthn
                .finish_passkey_authentication(&answer, &state)
                .ok()?;
            if !result.user_verified() {
                return None;
            }
            let key = a
                .keys
                .iter_mut()
                .find(|k| k.origin == origin && k.credential.cred_id() == result.cred_id())?;
            key.credential.update_credential(&result)?;
            Some(())
        })();
        if verified.is_none() {
            return self.failed(db, &p.user, "Passkey");
        }
        // Drop other challenges for this account after updating the stored counter.
        pending.clear(&p.user);
        self.issue(db, &p.user, "Passkey", p.renew, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_challenges_bind_context_and_expire_without_refresh() {
        let mut pending = Pending::default();
        let peer = IpAddr::from([127, 0, 0, 1]);
        let ticket = || Ceremony::Password { peer, attempts: 3 };
        let id = pending.put("owner", "session", ticket()).ok().unwrap();
        let until = pending.0[&id].until;
        assert_eq!(
            pending.password_attempt(&id, "other", "session", peer),
            None
        );
        assert_eq!(pending.password_attempt(&id, "owner", "", peer), None);
        assert_eq!(
            pending.password_attempt(&id, "owner", "session", IpAddr::from([127, 0, 0, 2])),
            None
        );
        assert_eq!(
            pending.password_attempt(&id, "owner", "session", peer),
            Some(2)
        );
        assert_eq!(pending.0[&id].until, until);
        pending.0.get_mut(&id).unwrap().until = Instant::now();
        assert_eq!(
            pending.password_attempt(&id, "owner", "session", peer),
            None
        );
        pending.expire();
        assert!(pending.0.is_empty());
        for _ in 0..70 {
            pending.put("owner", "", ticket()).ok().unwrap();
        }
        assert_eq!(pending.0.len(), 64);
        pending.clear("owner");
        assert!(pending.0.is_empty());
    }
}
