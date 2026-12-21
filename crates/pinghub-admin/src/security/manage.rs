use super::*;
use qrcodegen::{QrCode, QrCodeEcc};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Setup {
    token: String,
    user: String,
    #[serde(default)]
    enroll: bool,
    #[serde(default)]
    password: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    code: String,
}

fn enroll(pending: &mut Pending, user: &str, session: &str) -> Outcome {
    let mut bytes = [0u8; 20];
    getrandom::getrandom(&mut bytes).map_err(|_| entropy_error())?;
    let secret = data_encoding::BASE32_NOPAD.encode(&bytes);
    let label: String = url_label(user);
    let uri =
        format!("otpauth://totp/Pinghub:{label}?secret={secret}&issuer=Pinghub&digits=6&period=30");
    let qr = QrCode::encode_text(&uri, QrCodeEcc::Medium)
        .map_err(|_| bad("Use a shorter account name."))?;
    // Only module geometry is rendered. No remote QR service or HTML injection.
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                use std::fmt::Write;
                let _ = write!(path, "M{} {}h1v1h-1z", x + 4, y + 4);
            }
        }
    }
    let id = pending.put(user, session, keys::Ceremony::Otp(secret.clone()))?;
    ok(json!({"id":id,"size":qr.size()+8,"path":path,"secret":secret}))
}

fn url_label(user: &str) -> String {
    user.bytes()
        .take(96)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

pub(super) async fn summary(
    State(state): State<Arc<Admin>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Outcome {
    let s = current(&state, &headers).ok_or_else(expired)?;
    let db = state.security.store.load();
    let a = db.accounts.get(&s.user).ok_or_else(expired)?;
    if a.temporary {
        return Err(denied());
    }
    let now = Instant::now();
    let time = unix();
    let mut sessions: Vec<_> = state
        .sessions
        .lock()
        .expect("sessions")
        .values()
        .filter(|row| row.live(now) && (!s.viewer || row.user == s.user))
        .map(|row| {
            json!({"id":row.id,"user":row.user,"current":row.id==s.id,
            "ip":row.ip,"device":row.agent,"method":row.method,
            "started":time.saturating_sub(now.duration_since(row.started).as_secs()),
            "active":time.saturating_sub(now.duration_since(row.active).as_secs())})
        })
        .collect();
    sessions.sort_by_key(|v| std::cmp::Reverse((v["current"].as_bool(), v["active"].as_u64())));
    let accounts:Vec<_>=db.accounts.iter().filter(|_|!s.viewer)
        .map(|(name,account)|json!({"name":name,"owner":name==&db.owner,"viewer":account.viewer,
            "external":account.hash.is_none(),"temporary":account.temporary,"created":account.created,
            "mfa":account.totp.is_some() || host_factor(&state,name).is_some(),"keyCount":account.keys.len()})).collect();
    let history: Vec<_> = db
        .history
        .iter()
        .filter(|ev| !s.viewer || ev.account == Some(a.id))
        .collect();
    let passkeys: Vec<_> = a
        .keys
        .iter()
        .map(|k| json!({"id":k.id,"label":k.label,"created":k.created,"origin":k.origin}))
        .collect();
    ok(
        json!({"user":s.user,"viewer":s.viewer,"owner":s.user==db.owner,"external":a.hash.is_none(),
        "fileFactor":host_factor(&state,&s.user).is_some(),"mfa":a.totp.is_some() || host_factor(&state,&s.user).is_some(),
        "policy":(db.owner==s.user).then_some(&db.policy),
        "confirmLogout":db.policy.confirm_logout,"required":db.policy.require_mfa,
        "recoveryMode":state.security.recovery,"peer":peer.ip().to_canonical(),
        "alerts":db.notices(&s.user).collect::<Vec<_>>(),"seen":a.seen,
        "auditIssue":!s.viewer && state.security.journal.unhealthy(),
        "remaining":a.recovery.len(),"accounts":accounts,"history":history,"sessions":sessions,
        "passkeys":passkeys,"canRegister":keys::available(&state,&headers),
        "origin":state.security.origin.as_ref().map(|o|o.origin().ascii_serialization())}),
    )
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "camelCase")]
enum Change {
    Password {
        password: String,
    },
    Enroll,
    Confirm {
        id: String,
        code: String,
    },
    Disable,
    Regenerate,
    Register {
        label: String,
    },
    Finish {
        id: String,
        credential: Value,
    },
    RemoveKey {
        id: String,
    },
    Revoke {
        id: String,
    },
    EndOthers,
    Acknowledge {
        through: u64,
    },
    PreviewPolicy {
        policy: safeguards::Policy,
    },
    ApplyPolicy {
        id: String,
        #[serde(default)]
        backup: bool,
    },
    Create {
        user: String,
        viewer: bool,
    },
    Role {
        user: String,
        viewer: bool,
    },
    Reset {
        user: String,
    },
    Delete {
        user: String,
    },
}

impl Request<'_> {
    pub(super) fn setup(&self, mut db: Store, body: Value, pending: &mut Pending) -> Outcome {
        if !db.owner.is_empty() {
            return Err((
                StatusCode::CONFLICT,
                Json(msg("Setup is complete. Sign in instead.")),
            ));
        }
        let p: Setup = serde_json::from_value(body)
            .map_err(|_| bad("Enter the setup code and account name."))?;
        if !self
            .state
            .security
            .bootstrap
            .as_ref()
            .is_some_and(|s| ct_eq(s, p.token.trim()))
        {
            if let Some(reply) = self.throttle(Some(false)) {
                return Ok(reply);
            }
            return Err(bad(
                "Check the setup code in the current Pinghub startup output.",
            ));
        }
        if !accounts::valid_name(&p.user) {
            return Err(bad("Start with a letter or number. Use up to 48 letters, numbers, dots, underscores, @ or hyphens."));
        }
        if p.enroll {
            return enroll(pending, &p.user, "setup");
        }
        let mut a = Account::new(false, Some(accounts::hash_password(&p.password)?));
        let mut codes = None;
        if !p.id.is_empty() {
            let (secret, step) = pending.otp(&p.id, &p.user, "setup", &p.code)?;
            a.totp = Some(secret);
            a.last_step = Some(step);
            codes = Some(a.issue_codes()?);
        }
        db.owner = p.user.clone();
        db.accounts.insert(p.user.clone(), a);
        pending.clear(&p.user);
        self.issue(db, &p.user, "Setup", false, codes)
    }

    pub(super) fn change(&self, db: Store, body: Value, pending: &mut Pending) -> Outcome {
        let cmd: Change =
            serde_json::from_value(body).map_err(|_| bad("Check the account settings."))?;
        let label = match &cmd {
            Change::PreviewPolicy { .. } => "Review console policy",
            Change::ApplyPolicy { .. } => "Apply console policy",
            Change::Password { .. } => "Change password",
            Change::Enroll => "Start authenticator enrollment",
            Change::Confirm { .. } => "Confirm authenticator",
            Change::Disable => "Disable authenticator",
            Change::Regenerate => "Replace recovery codes",
            Change::Register { .. } => "Start passkey registration",
            Change::Finish { .. } => "Add passkey",
            Change::RemoveKey { .. } => "Remove passkey",
            Change::Revoke { .. } => "Revoke session",
            Change::EndOthers => "End other sessions",
            Change::Create { viewer: true, .. } => "Create viewer",
            Change::Create { .. } => "Create administrator",
            Change::Role { viewer: true, .. } => "Assign viewer",
            Change::Role { .. } => "Assign administrator",
            Change::Reset { .. } => "Reset account access",
            Change::Delete { .. } => "Delete account",
            Change::Acknowledge { .. } => "Acknowledge security alerts",
        };
        let target = match &cmd {
            Change::Role { user, .. } | Change::Reset { user } | Change::Delete { user }
                if db.accounts.contains_key(user) =>
            {
                Some(user.clone())
            }
            Change::Create { user, .. } if accounts::valid_name(user) => Some(user.clone()),
            _ => None,
        };
        let mut res = self.perform(db, cmd, pending).into_response();
        let text = match target {
            Some(name) if res.status().is_success() => format!("{label} · {name}"),
            _ => label.into(),
        };
        res.extensions_mut().insert(journal::Action(text));
        Ok(res)
    }
    fn perform(&self, mut db: Store, cmd: Change, pending: &mut Pending) -> Outcome {
        let s = current(self.state, self.headers).ok_or_else(expired)?;
        let name = &s.user;
        let a = db.accounts.get(name).ok_or_else(expired)?;
        if (a.temporary && !matches!(cmd, Change::Password { .. })) || a.viewer != s.viewer {
            return Err(denied());
        }
        let external = host_factor(self.state, name).is_some();
        let mut result = json!({});
        let mut revoke = Some(name.clone());
        match cmd {
            Change::PreviewPolicy { policy } => return self.preview(&db, &s, policy, pending),
            Change::ApplyPolicy { id, backup } => {
                return self.apply_policy(db, &s, &id, backup, pending)
            }
            Change::Acknowledge { through } => {
                if !db.notices(name).any(|v| v.id == through) {
                    return Err(bad("Refresh alerts and try again."));
                }
                let seen = a.seen.max(through);
                db.accounts.get_mut(name).unwrap().seen = seen;
                revoke = None;
            }
            Change::Revoke { id } => {
                let mut sessions = self.state.sessions.lock().expect("sessions");
                let before = sessions.len();
                sessions.retain(|_, item| {
                    item.id != id || item.id == s.id || (s.viewer && item.user != *name)
                });
                if sessions.len() == before {
                    return Err(bad("Session unavailable. Use Sign out for this browser."));
                }
                return ok(result);
            }
            Change::EndOthers => {
                self.state
                    .sessions
                    .lock()
                    .expect("sessions")
                    .retain(|_, item| item.user != *name || item.id == s.id);
                return ok(result);
            }
            Change::Password { password } => {
                if a.hash.is_none() {
                    return Err(bad("This password is managed on the host."));
                }
                if a.verify_password(self.state, &password) {
                    return Err(bad("Choose a different password."));
                }
                let hash = accounts::hash_password(&password)?;
                let account = db.accounts.get_mut(name).unwrap();
                account.hash = Some(hash);
                account.temporary = false;
            }
            Change::Enroll | Change::Confirm { .. } | Change::Regenerate | Change::Disable => {
                if db.policy.require_mfa && !s.viewer && matches!(cmd, Change::Disable) {
                    return Err(bad(
                        "Administrator MFA is required. Replace the authenticator instead.",
                    ));
                }
                if external {
                    return Err(bad("This authenticator is managed on the host."));
                }
                let account = db.accounts.get_mut(name).unwrap();
                match cmd {
                    Change::Enroll => return enroll(pending, name, &s.id),
                    Change::Confirm { id, code } => {
                        let (key, step) = pending.otp(&id, name, &s.id, &code)?;
                        account.totp = Some(key);
                        account.last_step = Some(step);
                        result["codes"] = json!(account.issue_codes()?);
                    }
                    Change::Regenerate if account.totp.is_some() => {
                        result["codes"] = json!(account.issue_codes()?)
                    }
                    Change::Disable if account.totp.is_some() => {
                        account.totp = None;
                        account.last_step = None;
                        account.recovery.clear();
                    }
                    _ => return Err(bad("Set up an authenticator first.")),
                }
            }
            Change::Register { label } => {
                return keys::begin_registration(self, &db, &s, label, pending)
            }
            Change::Finish { id, credential } => {
                keys::finish_registration(self, &mut db, &s, &id, credential, pending)?
            }
            Change::RemoveKey { id } => {
                let account = db.accounts.get_mut(name).unwrap();
                let before = account.keys.len();
                account.keys.retain(|k| k.id != id);
                if account.keys.len() == before {
                    return Err(bad("Passkey unavailable."));
                }
            }
            Change::Create { user, viewer } => {
                if s.viewer {
                    return Err(denied());
                }
                if !viewer && db.policy.require_mfa {
                    return Err(bad(
                        "Create a viewer first. Promote them after authenticator enrollment.",
                    ));
                }
                if !accounts::valid_name(&user)
                    || db.accounts.keys().any(|n| n.eq_ignore_ascii_case(&user))
                {
                    return Err(bad("Choose a unique account name with up to 48 letters, numbers, dots, underscores, @ or hyphens."));
                }
                if db.accounts.len() >= accounts::MAX_ACCOUNTS {
                    return Err(bad("The 64 account limit has been reached."));
                }
                let password = security_token()?[..32].to_string();
                let mut account = Account::new(viewer, Some(accounts::hash_password(&password)?));
                account.temporary = true;
                db.accounts.insert(user, account);
                result["temporary"] = json!(password);
                revoke = None;
            }
            Change::Delete { ref user }
            | Change::Reset { ref user }
            | Change::Role { ref user, .. } => {
                if s.viewer || user == name || *user == db.owner {
                    return Err(denied());
                }
                let target = db
                    .accounts
                    .get_mut(user)
                    .ok_or_else(|| bad("Account unavailable."))?;
                if target.hash.is_none() {
                    return Err(bad("This identity is managed on the host."));
                }
                if db.policy.require_mfa {
                    if matches!(cmd, Change::Role { viewer: false, .. })
                        && (target.totp.is_none() || target.temporary)
                    {
                        return Err(bad("This user must enroll an authenticator before becoming an administrator."));
                    }
                    if matches!(cmd, Change::Reset { .. }) && !target.viewer {
                        return Err(bad(
                            "Change the account to viewer before resetting its access.",
                        ));
                    }
                }
                revoke = Some(user.clone());
                match cmd {
                    Change::Role { viewer, .. } => target.viewer = viewer,
                    Change::Reset { .. } => {
                        let password = security_token()?[..32].to_string();
                        let mut replacement =
                            Account::new(target.viewer, Some(accounts::hash_password(&password)?));
                        replacement.temporary = true;
                        replacement.id = target.id;
                        replacement.created = target.created;
                        *target = replacement;
                        result["temporary"] = json!(password);
                    }
                    Change::Delete { .. } => {
                        db.accounts.remove(user);
                    }
                    _ => unreachable!(),
                }
            }
        }
        db.commit(self.state)?;
        if let Some(user) = revoke {
            pending.clear(&user);
            self.state
                .sessions
                .lock()
                .expect("sessions")
                .retain(|_, row| row.user != user || row.id == s.id);
        }
        ok(result)
    }
}
