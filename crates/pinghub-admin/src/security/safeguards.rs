//! Operator policy, account notices and browser recognition live only on the console.
use super::*;
use ipnet::IpNet;
use webauthn_rs::prelude::Uuid;

pub(super) const ALERT_LIMIT: usize = 128;
pub(super) const DEVICE_LIMIT: usize = 12;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Policy {
    pub require_mfa: bool,
    pub restrict: bool,
    pub networks: Vec<String>,
    pub new_device: bool,
    pub suspicious: bool,
    pub failures: u8,
    pub minutes: u16,
    pub host_events: bool,
    pub confirm_logout: bool,
    pub audit_limit: usize,
    #[serde(skip)]
    ranges: Vec<IpNet>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            require_mfa: false,
            restrict: false,
            networks: vec![],
            ranges: vec![],
            new_device: true,
            suspicious: true,
            failures: 3,
            minutes: 10,
            host_events: false,
            confirm_logout: true,
            audit_limit: 256,
        }
    }
}
impl Policy {
    pub fn validate(&mut self) -> Result<(), Failure> {
        if !(2..=20).contains(&self.failures) || !(1..=60).contains(&self.minutes) {
            return Err(bad("Choose 2 to 20 failures over 1 to 60 minutes."));
        }
        if self.audit_limit != 0 && !(32..=1024).contains(&self.audit_limit) {
            return Err(bad(
                "Keep 32 to 1,024 activity records, or use 0 to pause recording.",
            ));
        }
        if self.networks.len() > 64 {
            return Err(bad("Use at most 64 console addresses or networks."));
        }
        self.ranges.clear();
        for raw in &self.networks {
            let v = raw.trim();
            let net = if let Ok(ip) = v.parse::<IpAddr>() {
                IpNet::from(ip.to_canonical())
            } else {
                v.parse::<IpNet>()
                    .map_err(|_| bad("Enter one IPv4 or IPv6 address or CIDR network per line."))?
            };
            if net.addr() != net.network()
                || net.addr() != net.addr().to_canonical()
                || net.prefix_len() == 0
            {
                return Err(bad("Use a network boundary and a nonzero prefix. Enter mapped IPv4 addresses as IPv4."));
            }
            if !self.ranges.contains(&net) {
                self.ranges.push(net);
            }
        }
        if self.restrict && self.ranges.is_empty() {
            return Err(bad(
                "Allow at least your current address before restricting the console.",
            ));
        }
        self.networks = self.ranges.iter().map(ToString::to_string).collect();
        Ok(())
    }
    pub fn permits(&self, peer: IpAddr) -> bool {
        !self.restrict || self.ranges.iter().any(|n| n.contains(&peer.to_canonical()))
    }
    fn check(&self, req: &Request<'_>, db: &Store) -> Result<(), Failure> {
        if !self.permits(req.ip) {
            return Err(bad(
                "This list excludes your current address. Add it before saving.",
            ));
        }
        if self.require_mfa {
            let missing = db
                .accounts
                .iter()
                .filter(|(name, a)| {
                    !a.viewer && a.totp.is_none() && host_factor(req.state, name).is_none()
                })
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                return Err(bad(&format!(
                    "Set up an authenticator first for {}.",
                    missing.join(", ")
                )));
            }
            let owner = &db.accounts[&db.owner];
            if host_factor(req.state, &db.owner).is_none() && owner.recovery.is_empty() {
                return Err(bad(
                    "Replace and save your recovery codes before requiring MFA.",
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn allowed(state: &Admin, peer: IpAddr) -> bool {
    if state.security.recovery {
        peer.to_canonical().is_loopback()
    } else {
        state.security.store.load().policy.permits(peer)
    }
}

fn affected(p: &Policy, old: &Policy, s: &Session, row: &Session) -> bool {
    row.id != s.id && (!p.permits(row.ip) || (p.require_mfa && !old.require_mfa && !row.viewer))
}

impl Request<'_> {
    pub(super) fn preview(
        &self,
        db: &Store,
        s: &Session,
        mut policy: Policy,
        pending: &mut Pending,
    ) -> Outcome {
        if s.user != db.owner {
            return Err(denied());
        }
        policy.validate()?;
        policy.check(self, db)?;
        let count = self
            .state
            .sessions
            .lock()
            .expect("sessions")
            .values()
            .filter(|r| r.live(Instant::now()) && affected(&policy, &db.policy, s, r))
            .count();
        let id = pending.put(
            &s.user,
            &s.id,
            keys::Ceremony::Policy(policy.clone(), db.generation, self.ip),
        );
        ok(
            json!({"id":id,"policy":policy,"peer":self.ip.to_canonical(),"ending":count,
            "backup":policy.require_mfa && !db.policy.require_mfa}),
        )
    }
    pub(super) fn apply_policy(
        &self,
        mut db: Store,
        s: &Session,
        id: &str,
        backup: bool,
        pending: &mut Pending,
    ) -> Outcome {
        if s.user != db.owner {
            return Err(denied());
        }
        let keys::Ceremony::Policy(policy, generation, ip) = pending.take(id, &s.user, &s.id)?
        else {
            return Err(bad("Review the policy again."));
        };
        if ip != self.ip || generation != db.generation {
            return Err(bad("Your address or the policy changed. Review it again."));
        }
        policy.check(self, &db)?;
        if policy.require_mfa && !db.policy.require_mfa && !backup {
            return Err(bad("Confirm your recovery method before requiring MFA."));
        }
        let old = std::mem::replace(&mut db.policy, policy.clone());
        db.generation += 1;
        db.commit(self.state)?;
        pending.clear_all();
        self.state
            .sessions
            .lock()
            .expect("sessions")
            .retain(|_, row| !affected(&policy, &old, s, row));
        ok(json!({}))
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Alert {
    pub id: u64,
    at: u64,
    account: Option<Uuid>,
    user: String,
    ip: IpAddr,
    kind: String,
}

fn marker(value: &str) -> String {
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(value.as_bytes()))
}
impl Store {
    pub fn notices(&self, user: &str) -> impl Iterator<Item = &Alert> {
        let id = self.accounts.get(user).map(|a| a.id);
        let all = user == self.owner;
        self.alerts
            .iter()
            .filter(move |x| all || (id.is_some() && x.account == id))
    }
    pub fn unread(&self, user: &str) -> usize {
        let Some(a) = self.accounts.get(user) else {
            return 0;
        };
        self.notices(user).take_while(|v| v.id > a.seen).count()
    }
    fn alert(&mut self, name: &str, ip: IpAddr, kind: &str) {
        let account = self.accounts.get(name).map(|a| a.id);
        let at = unix();
        if kind == "Repeated sign-in failures"
            && self.alerts.iter().any(|a| {
                a.account == account && a.ip == ip && a.kind == kind && at.saturating_sub(a.at) < 60
            })
        {
            return;
        }
        let user = if account.is_some() { name } else { "Unknown" };
        let id = self.alerts.front().map_or(1, |a| a.id + 1);
        self.alerts.truncate(ALERT_LIMIT - 1);
        self.alerts.push_front(Alert {
            id,
            at,
            account,
            user: user.into(),
            ip,
            kind: kind.into(),
        });
    }
    // Use recorded outcomes only. Do not retain supplied names for unknown accounts.
    pub fn risk(&mut self, name: &str, ip: IpAddr, method: &str, success: bool) {
        if !self.policy.suspicious {
            return;
        }
        let uid = self.accounts.get(name).map(|a| a.id);
        let since = unix().saturating_sub(self.policy.minutes as u64 * 60);
        let recent = self
            .history
            .iter()
            .take_while(|e| e.at >= since)
            .filter(|e| e.account == uid && (uid.is_some() || e.ip == ip))
            .take_while(|e| e.result == "Failed")
            .count();
        if recent + usize::from(!success) >= self.policy.failures as usize {
            self.alert(
                name,
                ip,
                if success {
                    "Sign-in after repeated failures"
                } else {
                    "Repeated sign-in failures"
                },
            );
        }
        if success && method == "Recovery code" {
            self.alert(name, ip, "Recovery code used");
        }
    }
    pub fn browser(&mut self, req: &Request<'_>, user: &str, setup: bool) -> Option<String> {
        if !self.policy.new_device || !req.headers.contains_key("sec-fetch-site") {
            return None;
        }
        let a = self.accounts.get_mut(user)?;
        let known = cookie(req.headers, "pinghub_device")
            .filter(|v| v.len() == 64)
            .map(|v| marker(&v))
            .and_then(|hash| a.devices.iter().position(|h| *h == hash));
        if let Some(i) = known {
            let item = a.devices.remove(i)?;
            a.devices.push_front(item);
            return None;
        }
        let token = cookie(req.headers, "pinghub_device")
            .filter(|v| v.len() == 64 && v.bytes().all(|c| c.is_ascii_hexdigit()))
            .unwrap_or_else(fresh_token);
        a.devices.truncate(DEVICE_LIMIT - 1);
        a.devices.push_front(marker(&token));
        if !setup {
            self.alert(user, req.ip, "New browser sign-in");
        }
        let secure = if req.state.security.secure {
            "; Secure"
        } else {
            ""
        };
        Some(format!(
            "pinghub_device={token}; Path=/api; Max-Age=7776000; HttpOnly; SameSite=Strict{secure}"
        ))
    }
    pub fn report_alerts(&self, state: &Admin) {
        if self.policy.host_events {
            let last = state
                .security
                .store
                .load()
                .alerts
                .front()
                .map_or(0, |a| a.id);
            for a in self.alerts.iter().take_while(|x| x.id > last) {
                tracing::warn!(event=%a.kind,account=%a.user,source=%a.ip,"console security alert");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn networks_use_exact_peer_and_family() {
        let mut p = Policy {
            restrict: true,
            networks: vec!["192.0.2.0/24".into(), "2001:db8::/32".into(), "::1".into()],
            ..Default::default()
        };
        assert!(p.validate().is_ok());
        for peer in ["192.0.2.9", "::ffff:192.0.2.9", "2001:db8::4", "::1"] {
            assert!(p.permits(peer.parse().unwrap()));
        }
        for peer in ["192.0.3.1", "2001:db9::1", "127.0.0.1"] {
            assert!(!p.permits(peer.parse().unwrap()));
        }
        p.restrict = false;
        assert!(p.permits("127.0.0.1".parse().unwrap()));
    }
    #[test]
    fn bounded_alerts_and_private_acknowledgement() {
        let mut db = Store::default();
        db.owner = "owner".into();
        db.accounts
            .insert("owner".into(), Account::new(false, None));
        db.accounts.insert("v".into(), Account::new(true, None));
        for _ in 0..200 {
            db.alert("owner", "::1".parse().unwrap(), "Recovery code used");
        }
        assert_eq!(db.unread("owner"), ALERT_LIMIT);
        assert_eq!(db.unread("v"), 0);
        db.alert("v", "::1".parse().unwrap(), "Recovery code used");
        assert_eq!(db.unread("v"), 1);
        db.accounts.get_mut("v").unwrap().seen = db.alerts[0].id;
        assert_eq!(db.unread("v"), 0);
        assert_eq!(db.unread("owner"), ALERT_LIMIT);
    }
}
