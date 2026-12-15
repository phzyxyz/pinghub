use super::*;
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::Write,
    path::PathBuf,
};
use webauthn_rs::prelude::{Passkey, Uuid};

pub(super) const MAX_ACCOUNTS: usize = 64;
const HISTORY: usize = 256;
const MAX_FILE: u64 = 4 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Key {
    pub id: String,
    pub label: String,
    pub origin: String,
    pub created: u64,
    pub credential: Passkey,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Account {
    pub id: Uuid,
    pub viewer: bool,
    // None means the operator supplies this password on startup.
    pub hash: Option<String>,
    pub temporary: bool,
    pub totp: Option<String>,
    pub last_step: Option<u64>,
    pub recovery: Vec<String>,
    pub keys: Vec<Key>,
    pub created: u64,
    #[serde(default)]
    pub devices: VecDeque<String>,
    #[serde(default)]
    pub seen: u64,
}

impl Account {
    pub fn new(viewer: bool, hash: Option<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            viewer,
            hash,
            temporary: false,
            totp: None,
            last_step: None,
            recovery: Vec::new(),
            keys: Vec::new(),
            created: unix(),
            devices: VecDeque::new(),
            seen: 0,
        }
    }

    pub fn verify_password(&self, state: &Admin, password: &str) -> bool {
        if let Some(hash) = &self.hash {
            return PasswordHash::new(hash).is_ok_and(|parsed| {
                Argon2::default()
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            });
        }
        if self.viewer {
            state
                .security
                .viewer
                .as_ref()
                .is_some_and(|pw| ct_eq(pw, password))
        } else {
            !state.password.is_empty() && ct_eq(&state.password, password)
        }
    }

    pub fn issue_codes(&mut self) -> Vec<String> {
        let codes: Vec<_> = (0..10)
            .map(|_| {
                let raw = fresh_token();
                raw[..32]
                    .as_bytes()
                    .chunks(8)
                    .map(|x| std::str::from_utf8(x).unwrap())
                    .collect::<Vec<_>>()
                    .join("-")
            })
            .collect();
        self.recovery = codes.iter().map(|c| code_hash(c)).collect();
        codes
    }

    pub fn verify_code(&mut self, secret: &str, code: &str) -> Option<&'static str> {
        if let Some(step) = verify_otp(secret, code, self.last_step, unix()) {
            self.last_step = Some(step);
            return Some("Authenticator");
        }
        let hash = code_hash(code);
        let index = self.recovery.iter().position(|saved| ct_eq(saved, &hash))?;
        self.recovery.remove(index);
        Some("Recovery code")
    }
}

fn code_hash(value: &str) -> String {
    data_encoding::HEXLOWER.encode(&sha2::Sha256::digest(
        value.trim().to_ascii_lowercase().as_bytes(),
    ))
}

pub(super) fn valid_name(name: &str) -> bool {
    (1..=48).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.@".contains(&c))
}

pub(super) fn hash_password(password: &str) -> Result<String, Failure> {
    if password.trim().chars().count() < 15 || password.len() > 1024 {
        return Err(bad("Use at least 15 characters and at most 1,024 bytes."));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|p| p.to_string())
        .map_err(|_| unavailable())
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Event {
    pub at: u64,
    pub user: String,
    pub ip: IpAddr,
    pub method: String,
    pub result: String,
    pub account: Option<Uuid>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Store {
    version: u8,
    pub owner: String,
    pub accounts: BTreeMap<String, Account>,
    pub history: VecDeque<Event>,
    #[serde(default)]
    pub policy: safeguards::Policy,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub alerts: VecDeque<safeguards::Alert>,
}

impl Store {
    pub fn event(&mut self, name: &str, ip: IpAddr, method: &str, result: &str) {
        let account = self.accounts.get(name).map(|a| a.id);
        self.history.truncate(HISTORY - 1);
        self.history.push_front(Event {
            at: unix(),
            user: if account.is_some() {
                name.to_string()
            } else {
                "Unknown".into()
            },
            account,
            ip,
            method: method.to_string(),
            result: result.to_string(),
        });
    }

    fn load(dir: &std::path::Path) -> Result<Self, String> {
        let file = dir.join("accounts.json");
        match fs::symlink_metadata(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    version: 1,
                    ..Self::default()
                })
            }
            Ok(meta) if meta.is_file() && meta.len() <= MAX_FILE => (),
            _ => return Err("Cannot open the console account store".into()),
        }
        let s: Self =
            serde_json::from_slice(&fs::read(file).map_err(|_| "Cannot read console accounts")?)
                .map_err(|_| "Cannot parse console accounts. Restore a known good backup.")?;
        if s.version != 1
            || s.accounts.len() > MAX_ACCOUNTS
            || s.history.len() > HISTORY
            || !s.accounts.get(&s.owner).is_some_and(|a| !a.viewer)
        {
            return Err("Invalid console account store. Restore a known good backup.".into());
        }
        Ok(s)
    }

    pub fn commit(self, state: &Admin) -> Result<(), Failure> {
        write_private(&state.security.dir, "accounts.json", &self)?;
        self.report_alerts(state);
        state.security.store.store(Arc::new(self));
        Ok(())
    }
}

pub(super) fn write_private(
    dir: &std::path::Path,
    name: &str,
    value: &impl Serialize,
) -> Result<(), Failure> {
    let path = dir.join(name);
    let temp = dir.join(format!("{}.tmp", fresh_token()));
    let data = serde_json::to_vec(value).map_err(|_| unavailable())?;
    if data.len() as u64 > MAX_FILE {
        return Err(bad("Account store size limit reached."));
    }
    let mut opt = fs::OpenOptions::new();
    opt.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opt.mode(0o600);
    }
    let write = || -> std::io::Result<()> {
        let mut file = opt.open(&temp)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &path)?;
        #[cfg(unix)]
        if let Ok(folder) = fs::File::open(dir) {
            let _ = folder.sync_all();
        }
        Ok(())
    };
    if write().is_err() {
        let _ = fs::remove_file(&temp);
        return Err(unavailable());
    }
    Ok(())
}

impl Admin {
    pub fn setup_code(&self) -> Option<&str> {
        self.security.bootstrap.as_deref()
    }

    pub fn configure_security(&mut self) -> Result<(), String> {
        let viewer = secret("PINGHUB_VIEWER_PASSWORD_FILE")?;
        let viewer_factor = factor_file("PINGHUB_VIEWER_TOTP_FILE")?;
        let admin_factor = factor_file("PINGHUB_ADMIN_TOTP_FILE")?;
        if self.user.trim().is_empty()
            || (!self.password.is_empty() && self.password.trim().is_empty())
        {
            return Err("Set a nonempty admin user and password".into());
        }
        if viewer
            .as_ref()
            .is_some_and(|p| p.len() < 12 || p == &self.password || self.user == "viewer")
        {
            return Err(
                "Use distinct admin and viewer accounts and a viewer password of at least 12 bytes"
                    .into(),
            );
        }
        if viewer_factor.is_some() && viewer.is_none() {
            return Err("Set PINGHUB_VIEWER_PASSWORD_FILE for viewer MFA".into());
        }
        let origin = keys::configured_origin()?;
        let secure = match std::env::var("PINGHUB_ADMIN_SECURE_COOKIE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("0") => false,
            Ok("1") => true,
            _ => return Err("PINGHUB_ADMIN_SECURE_COOKIE must be 0 or 1".into()),
        } || origin.as_ref().is_some_and(|o| o.scheme() == "https");

        let local_metrics = match std::env::var("PINGHUB_LOCAL_METRICS").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("0") => false,
            Ok("1") if is_loopback(self) && !secure && origin.is_none() => true,
            Ok("1") => return Err(
                "PINGHUB_LOCAL_METRICS requires a private loopback console without an external origin or secure cookie mode".into(),
            ),
            _ => return Err("PINGHUB_LOCAL_METRICS must be 0 or 1".into()),
        };
        let dir: PathBuf = self.history.root().join(".console");
        if dir.is_symlink() {
            return Err("Use a private directory for console accounts".into());
        }
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if let Err(e) = builder.create(&dir) {
            if e.kind() != std::io::ErrorKind::AlreadyExists || !dir.is_dir() {
                return Err("Cannot prepare the console account directory".into());
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| "Cannot restrict console account directory")?;
        }
        let mut db = Store::load(&dir)?;
        if !db.owner.is_empty() {
            let managed = db.accounts[&db.owner].hash.is_some();
            if managed && !self.password.is_empty() {
                return Err("This installation has a local owner. Unset the external admin password to continue.".into());
            }
            if !managed && (self.password.is_empty() || self.user != db.owner) {
                return Err(
                    "Restore the configured owner name and external password before starting."
                        .into(),
                );
            }
            self.user = db.owner.clone();
        } else if !self.password.is_empty() {
            db.owner = self.user.clone();
            db.accounts
                .insert(self.user.clone(), Account::new(false, None));
        }
        if db
            .accounts
            .get("viewer")
            .is_some_and(|a| a.viewer && a.hash.is_none())
            && viewer.is_none()
        {
            db.accounts.remove("viewer");
        }
        if viewer.is_some() {
            if self.user == "viewer"
                || db
                    .accounts
                    .get("viewer")
                    .is_some_and(|a| a.hash.is_some() || !a.viewer)
            {
                return Err("The reserved viewer name is already in use".into());
            }
            if db.accounts.len() >= MAX_ACCOUNTS && !db.accounts.contains_key("viewer") {
                return Err("Console account limit reached".into());
            }
            db.accounts
                .entry("viewer".to_owned())
                .or_insert_with(|| Account::new(true, None));
        }
        if db.owner.is_empty() && (viewer.is_some() || admin_factor.is_some()) {
            return Err("Set an external admin password before configuring file-managed factors or viewers.".into());
        }
        for (name, external) in [
            (db.owner.as_str(), admin_factor.is_some()),
            ("viewer", viewer_factor.is_some()),
        ] {
            if external && db.accounts.get(name).is_some_and(|a| a.totp.is_some()) {
                return Err(
                    "Remove the local authenticator before configuring a file-managed one.".into(),
                );
            }
        }
        db.policy
            .validate()
            .map_err(|_| "Invalid saved console policy. Restore the last good account store.")?;
        if db.alerts.len() > safeguards::ALERT_LIMIT
            || db
                .accounts
                .values()
                .any(|a| a.devices.len() > safeguards::DEVICE_LIMIT)
        {
            return Err("Invalid console notification state".into());
        }
        let recovery = match std::env::var("PINGHUB_CONSOLE_RECOVERY").as_deref() {
            Ok("loopback") => true,
            Err(std::env::VarError::NotPresent) => false,
            _ => return Err("PINGHUB_CONSOLE_RECOVERY supports only loopback".into()),
        };
        if recovery {
            tracing::warn!(
                "Console recovery enabled. Only loopback peers can access the dashboard."
            );
        }
        self.security = Settings {
            recovery,
            journal: journal::Journal::load(&dir),
            admin_factor,
            viewer_factor,
            viewer,
            secure,
            local_metrics,
            origin,
            dir,
            bootstrap: db.owner.is_empty().then(fresh_token),
            store: ArcSwap::from_pointee(db),
            ..Settings::default()
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes_are_single_use_and_regeneration_retires_the_whole_set() {
        let mut a = Account::new(false, None);
        let first = a.issue_codes();
        let codes = a.issue_codes();
        assert_eq!(codes.len(), 10);
        assert!(a.verify_code("invalid", &first[0]).is_none());
        assert_eq!(a.verify_code("invalid", &codes[0]), Some("Recovery code"));
        assert!(a.verify_code("invalid", &codes[0]).is_none());
    }
    #[test]
    fn history_is_bounded_and_does_not_store_unknown_input() {
        let mut db = Store::default();
        for _ in 0..500 {
            db.event(
                "unknown input",
                "127.0.0.1".parse().unwrap(),
                "Password",
                "Failed",
            );
        }
        assert_eq!(db.history.len(), HISTORY);
        assert!(db.history.iter().all(|row| row.user == "Unknown"));
    }
}
