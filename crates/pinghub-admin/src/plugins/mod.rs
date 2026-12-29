//! Optional control-plane monitors. Proxy workers never call a plugin.
mod hostinger;
mod policy;
mod runner;
mod samples;
mod stage;

use crate::{msg, Admin};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, Notify, RwLock, Semaphore};

type Result<T> = std::result::Result<T, String>;
const MAX_PLUGINS: usize = 8;
const MAX_STATE: usize = 4 * 1024 * 1024;
fn now() -> u64 {
    pinghub_acme::now_unix_public().max(0) as u64
}
pub(crate) fn routes(router: Router<Arc<Admin>>) -> Router<Arc<Admin>> {
    router
        .route(
            "/api/plugins",
            get(index)
                .post(change)
                .layer(DefaultBodyLimit::max(740_000)),
        )
        .route(
            "/api/plugins/inspect",
            post(inspect).layer(DefaultBodyLimit::max(740_000)),
        )
        .route(
            "/api/plugins/tools/catalog",
            get(|| async { Json(policy::catalog()) }),
        )
        .route("/api/plugins/tools/doctor", get(doctor))
        .route("/api/plugins/{id}", get(detail))
}
pub(super) async fn limited_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    Ok(input(path, limit, false, false).await?.0)
}
async fn input(
    path: &Path,
    limit: usize,
    secret: bool,
    feed: bool,
) -> Result<(Vec<u8>, std::fs::Metadata)> {
    let file = path.to_owned();
    tokio::task::spawn_blocking(move || pinghub_private::bounded_input(&file, limit, secret, feed))
        .await
        .map_err(|_| "Read interrupted")?
        .map_err(|_| "Check input file, ownership, permissions and size".into())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Revision {
    package: String,
    info: Value,
    binding: Option<Value>,
    interval: u64,
    retention: u64,
    alerts: bool,
    latest: Value,
    history: Vec<Value>,
}
impl Revision {
    fn source(&self) -> &str {
        self.info["manifest"]["source"].as_str().unwrap_or("")
    }
    fn digest(&self) -> &str {
        self.info["digest"].as_str().unwrap_or("")
    }
    fn id(&self) -> &str {
        self.info["manifest"]["id"].as_str().unwrap_or("")
    }
    fn blank(package: String, info: Value) -> Self {
        Self {
            package,
            interval: info["defaults"]["intervalSeconds"].as_u64().unwrap_or(300),
            retention: info["defaults"]["retentionDays"].as_u64().unwrap_or(1),
            info,
            binding: None,
            alerts: false,
            latest: Value::Null,
            history: vec![],
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    active: Revision,
    previous: Option<Revision>,
    enabled: bool,
    generation: u64,
    due: u64,
    errors: u8,
    error: Option<String>,
    audit: Vec<Value>,
}
impl Entry {
    fn note(&mut self, action: &str) {
        self.audit.push(json!({"at":now(),"action":action,"version":self.active.info["manifest"]["version"],"digest":self.active.digest()}));
        if self.audit.len() > 32 {
            self.audit.remove(0);
        }
    }
    fn status(&self, details: bool) -> Value {
        let a = &self.active;
        let mut v = json!({"info":a.info,"binding":a.binding,"interval":a.interval,"retention":a.retention,"alerts":a.alerts,
            "previous":self.previous.as_ref().map(|r|&r.info),"enabled":self.enabled,"generation":self.generation,
            "next":self.due,"error":self.error,"failures":self.errors,"summary":self.summary()});
        if details {
            v["effectiveSeconds"] = json!((a.retention * 86400).min(a.interval * 2016));
            v["pointLimitReached"] = json!(a.history.len() >= 2016);
            v["latest"] = a.latest.clone();
            v["history"] = json!(a.history);
            v["audit"] = json!(self.audit);
        }
        v
    }
    fn summary(&self) -> Value {
        let a = &self.active;
        let l = &a.latest;
        let provider = a.source() == "hostinger";
        let stale = self.error.is_some() || !samples::fresh(a);
        let state = if !self.enabled && self.errors >= 8 {
            "paused"
        } else if !self.enabled {
            "disabled"
        } else if self.error.is_some() {
            "unavailable"
        } else if l.is_null() {
            "waiting"
        } else if stale {
            "stale"
        } else if !provider && l["alert"] == true {
            "incident"
        } else if !provider {
            if l["values"]
                .as_array()
                .is_some_and(|a| a.iter().any(Value::is_null))
            {
                "incomplete"
            } else {
                "current"
            }
        } else if l["throttled"].as_f64().is_some_and(|n| n > 0.0) {
            "throttled"
        } else if l["limit"].as_f64().is_some_and(|n| n > 0.0 && n < 100.0) {
            "limited"
        } else if l["throttled"].is_null()
            || l["limit"].as_f64().is_none_or(|n| n == 0.0)
            || l["cpu"].is_null()
        {
            "incomplete"
        } else {
            "noThrottling"
        };
        json!({"id":a.id(),"name":a.info["manifest"]["name"],"source":a.source(),"state":state,"timestamp":l["timestamp"],
            "alert":a.alerts&&matches!(state,"incident"|"throttled"|"limited"|"unavailable"|"stale"|"paused"),
            "cpu":l["cpu"],"limit":l["limit"],"throttled":l["throttled"],"first":l["values"][0],"label":a.info["panels"][0]["label"],"unit":a.info["panels"][0]["unit"]})
    }
}
type Entries = BTreeMap<String, Arc<Entry>>;
pub(super) struct Manager {
    root: PathBuf,
    entries: RwLock<Entries>,
    pub(super) change: Mutex<()>,
    retired: std::sync::atomic::AtomicBool,
    schedule: [Notify; 2],
    damaged: Vec<String>,
    pending: std::sync::Mutex<BTreeMap<String, Arc<Notify>>>,
    staged: Mutex<Option<stage::Review>>,
    review_changed: Notify,
    broker: hostinger::Broker,
    failure: Option<String>,
    slots: Semaphore,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.split('.').all(|s| {
            !s.is_empty()
                && s.as_bytes()[0].is_ascii_lowercase()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
fn check_root(root: &Path) -> Result<()> {
    let meta = root
        .symlink_metadata()
        .map_err(|_| "Cannot inspect monitor directory")?;
    if !meta.is_dir() {
        return Err("Unsafe plugin directory".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o022 != 0 || !pinghub_private::owned(&meta) {
            return Err("Check plugin directory ownership and write permissions".into());
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("Plugin storage cannot be a reparse point".into());
        }
    }
    Ok(())
}
fn open(root: &Path) -> Result<(Entries, Vec<String>)> {
    let mut damaged = vec![];
    if root.symlink_metadata().is_ok() {
        check_root(root)?
    }
    let mut map = Entries::new();
    let files = match std::fs::read_dir(root) {
        Ok(files) => files,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((map, damaged)),
        Err(_) => return Err("Cannot read plugin storage".into()),
    };
    for file in files {
        let path = file.map_err(|_| "Cannot open plugin entry")?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let id = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if map.len() + damaged.len() >= MAX_PLUGINS {
            return Err("Too many monitor files. Inspect plugin storage.".into());
        }
        let load = || -> Result<Entry> {
            if !valid_id(id)
                || !path
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.len() <= MAX_STATE as u64)
            {
                return Err("Invalid plugin storage entry".into());
            }
            let text = pinghub_private::read_private(&path)
                .map_err(|_| "Cannot read saved plugin")?
                .ok_or("Missing saved plugin")?;
            let mut entry: Entry = serde_json::from_str(&text).map_err(|_| {
                "Damaged plugin state. Repair the saved file before enabling collection."
            })?;
            if entry.active.id() != id
                || !(30..=86400).contains(&entry.active.interval)
                || !(1..=7).contains(&entry.active.retention)
            {
                return Err("Invalid saved plugin settings".into());
            }
            if entry.generation >= 9_007_199_254_740_991
                || entry.previous.as_ref().is_some_and(|r| {
                    r.id() != id
                        || !(1..=7).contains(&r.retention)
                        || !(30..=86400).contains(&r.interval)
                })
            {
                return Err("Invalid saved plugin revision".into());
            }
            samples::trim(&mut entry.active);
            if let Some(old) = entry.previous.as_mut() {
                samples::trim(old)
            }
            if entry.audit.len() > 32
                || entry.errors > 8
                || entry.due > now() + 172800
                || entry.generation == 0
                || entry
                    .previous
                    .iter()
                    .chain(std::iter::once(&entry.active))
                    .any(|r| {
                        !r.latest.is_null() && !r.latest["values"].is_array()
                            || !r.info["panels"].is_array()
                            || !r.info["manifest"]["permissions"].is_array()
                            || !r.info["publisher"].is_string()
                            || r.digest().len() != 64
                            || !data_encoding::BASE64
                                .decode(r.package.as_bytes())
                                .is_ok_and(|bytes| {
                                    use sha2::{Digest, Sha256};
                                    bytes.len() <= 524288
                                        && format!("{:x}", Sha256::digest(bytes)) == r.digest()
                                })
                    })
            {
                return Err("Invalid saved monitor".into());
            }
            Ok(entry)
        };
        match load() {
            Ok(e) => {
                map.insert(id.to_string(), Arc::new(e));
            }
            Err(_) => damaged.push(if valid_id(id) {
                id.to_string()
            } else {
                "(invalid filename)".into()
            }),
        }
    }
    Ok((map, damaged))
}

impl Manager {
    pub(super) fn new(path: &Path) -> Self {
        let root = path.join("plugins");
        let ((entries, damaged), failure) = match open(&root) {
            Ok(m) => (m, None),
            Err(e) => ((Entries::new(), vec![]), Some(e)),
        };
        Self {
            root,
            entries: RwLock::new(entries),
            change: Mutex::new(()),
            retired: Default::default(),
            schedule: [Notify::new(), Notify::new()],
            damaged,
            pending: Default::default(),
            staged: Default::default(),
            review_changed: Notify::new(),
            broker: Default::default(),
            failure,
            slots: Semaphore::new(2),
        }
    }
    pub(super) fn retire(&self) {
        self.retired.store(true, std::sync::atomic::Ordering::Release);
    }
    fn writable(&self) -> Result<()> {
        if self.retired.load(std::sync::atomic::Ordering::Acquire) {
            return Err("Listener handoff completed. Use the replacement console.".into());
        }
        Ok(())
    }
    pub(super) fn busy(&self) -> bool {
        self.writable().is_err()
            || self.staged.try_lock().map(|s| s.is_some()).unwrap_or(true)
            || self.failure.is_some()
            || !self.damaged.is_empty()
            || !self.pending.lock().unwrap().is_empty()
            || self
                .entries
                .try_read()
                .map(|m| m.values().any(|e| e.enabled))
                .unwrap_or(true)
    }
    pub(super) fn summaries(&self) -> Vec<Value> {
        self.entries
            .try_read()
            .map(|m| {
                m.values()
                    .filter(|e| e.enabled || (e.active.alerts && e.errors >= 8))
                    .map(|e| e.summary())
                    .collect()
            })
            .unwrap_or_default()
    }
    async fn save(&self, entry: Entry) -> Result<()> {
        let id = entry.active.id().to_string();
        if !valid_id(&id) {
            return Err("Invalid package ID".into());
        }
        let path = self.root.clone();
        let item = Arc::new(entry);
        let copy = item.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let bytes = serde_json::to_vec(&*copy).map_err(|_| "Cannot serialize plugin state")?;
            if bytes.len() > MAX_STATE {
                return Err("Plugin state exceeds storage budget".into());
            }
            let mut dir = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                dir.mode(0o700);
            }
            dir.recursive(true)
                .create(&path)
                .map_err(|_| "Cannot create plugin directory")?;
            check_root(&path)?;
            pinghub_private::write_atomic(&path.join(format!("{}.json", copy.active.id())), &bytes)
                .map_err(|_| "Cannot persist plugin state. Prior revision retained.")?;
            Ok(())
        })
        .await
        .map_err(|_| "Plugin storage interrupted")??;
        self.entries.write().await.insert(id, item);
        self.wake();
        Ok(())
    }
    fn wake(&self) {
        for n in &self.schedule {
            n.notify_one()
        }
    }
    async fn lookup(&self, id: &str) -> Result<Arc<Entry>> {
        self.entries
            .read()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| "Plugin not found".into())
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Action {
    action: String,
    id: String,
    generation: u64,
    package: Option<String>,
    digest: Option<String>,
    interval: Option<u64>,
    retention: Option<u64>,
    alerts: Option<bool>,
    machine: Option<Value>,
    grants: Option<Vec<String>>,
    builtin: Option<String>,
    ticket: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    package: Option<String>,
    builtin: Option<String>,
}

fn response(res: Result<Value>) -> Response {
    match res {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(msg(e))).into_response(),
    }
}
async fn inspect(State(s): State<Arc<Admin>>, Json(upload): Json<Upload>) -> Response {
    let Ok(_slot) = s.plugins.slots.try_acquire() else {
        return response(Err("Plugin worker busy".into()));
    };
    response(match source(upload.package, upload.builtin) {
        Ok(package) => policy::inspect(&package).await,
        Err(e) => Err(e),
    })
}
fn source(package: Option<String>, builtin: Option<String>) -> Result<String> {
    match (package, builtin) {
        (Some(p), None) => Ok(p),
        (None, Some(id)) => policy::bundled(&id),
        _ => Err("Select one package".into()),
    }
}
async fn doctor(State(s): State<Arc<Admin>>) -> Response {
    let m = &s.plugins;
    let Ok(_slot) = m.slots.try_acquire() else {
        return response(Err("Plugin worker busy".into()));
    };
    let mut v = policy::doctor().await;
    v["handoffBlocked"] = json!(m.busy());
    v["damaged"] = json!(m.damaged);
    v["storageError"] = json!(m.failure);
    v["enabled"] = json!(m
        .entries
        .read()
        .await
        .values()
        .filter(|e| e.enabled)
        .map(|e| e.active.id())
        .collect::<Vec<_>>());
    response(Ok(v))
}
async fn index(State(s): State<Arc<Admin>>) -> Json<Value> {
    let m = &s.plugins;
    let entries = m.entries.read().await;
    Json(
        json!({"plugins":entries.values().map(|p|p.status(false)).collect::<Vec<_>>(),"error":m.failure,"damaged":m.damaged,
        "trustConfigured":std::env::var_os("PINGHUB_PLUGIN_KEYS").is_some(),
        "tokenConfigured":std::env::var_os("PINGHUB_HOSTINGER_TOKEN_FILE").is_some()}),
    )
}
#[derive(Deserialize)]
struct Cursor {
    after: Option<String>,
}
async fn detail(
    State(s): State<Arc<Admin>>,
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::extract::Query(cursor): axum::extract::Query<Cursor>,
) -> Response {
    response(s.plugins.lookup(&id).await.map(|p| {
        let key = format!(
            "{}-{}-{}-{}",
            p.active.digest(),
            p.generation,
            p.due,
            p.errors
        );
        if cursor.after.as_deref() == Some(&key) {
            return json!({"unchanged":true,"summary":p.summary()});
        }
        let mut detail = p.status(true);
        detail["cursor"] = json!(key);
        detail
    }))
}
async fn change(State(s): State<Arc<Admin>>, Json(body): Json<Action>) -> Response {
    // A closed browser must not leave the catalog on disk ahead of memory.
    response(
        s.clone().spawn_transaction(async move { perform(&s, body).await })
            .await
            .unwrap_or_else(|_| Err("Plugin operation interrupted".into())),
    )
}

async fn verify(r: &Revision) -> Result<()> {
    let info = runner::inspect(&r.package).await?;
    policy::check(r).await?;
    if r.interval
        < info["manifest"]["minimumIntervalSeconds"]
            .as_u64()
            .ok_or("Missing minimum interval")?
    {
        return Err("Stored interval is shorter than the signed minimum".into());
    }
    if info != r.info {
        return Err("Saved metadata does not match the signed package".into());
    }
    Ok(())
}
fn approve(body: &Action, r: &Revision) -> Result<()> {
    if body.digest.as_deref() != Some(r.digest())
        || json!(body.grants) != r.info["manifest"]["permissions"]
    {
        return Err("Review the package digest and all requested permissions first".into());
    }
    Ok(())
}
async fn perform(s: &Arc<Admin>, mut b: Action) -> Result<Value> {
    let m = &s.plugins;
    let gate = m
        .change
        .try_lock()
        .map_err(|_| "Another monitor change is committing")?;
    m.writable()?;
    if let Some(e) = &m.failure {
        return Err(e.clone());
    }
    if !valid_id(&b.id) {
        return Err("Invalid package ID".into());
    }
    if m.root.symlink_metadata().is_ok() {
        check_root(&m.root)?;
    }
    if m.damaged.contains(&b.id) {
        return Err("Repair damaged state before changing this monitor".into());
    }
    let control = matches!(b.action.as_str(), "disable" | "disconnect" | "uninstall");
    let _permit = if control {
        None
    } else {
        Some(m.slots.try_acquire().map_err(|_| "Plugin worker busy")?)
    };
    let reservation = if control {
        None
    } else {
        Some(m.reserve(&b.id)?)
    };
    let previous = m.lookup(&b.id).await.ok();
    let generation = previous.as_ref().map_or(0, |e| e.generation);
    if b.generation != generation {
        return Err("Plugin changed. Refresh and review the current version.".into());
    }
    if control {
        if let Some(c) = m.pending.lock().unwrap().get(&b.id) {
            c.notify_one()
        }
    }
    drop(gate);
    let work = async {
        let mut candidate = if matches!(b.action.as_str(), "activate" | "cancel" | "update") {
            let r = m.take(&b).await?;
            if b.action == "cancel" {
                return Ok(json!({"cancelled":true}));
            }
            if b.action == "update" && previous.is_none() {
                return Err("No installed monitor".into());
            }
            verify(&r).await?;
            Some(r)
        } else if matches!(b.action.as_str(), "install" | "try" | "machines")
            && (b.package.is_some() || b.builtin.is_some())
        {
            let package = source(b.package.take(), b.builtin.take())?;
            let info = runner::inspect(&package).await?;
            let mut r = Revision::blank(package, info);
            policy::check(&r).await?;
            if r.id() != b.id {
                return Err("Package ID mismatch".into());
            }
            approve(&b, &r)?;
            if let Some(old) = &previous {
                if b.action == "install" && old.enabled {
                    return Err("Check readings before updating an enabled monitor".into());
                }
                stage::compatible_settings(&mut r, &old.active)?;
            }
            Some(r)
        } else {
            None
        };
        if b.action == "install" && candidate.is_none() {
            return Err("Select a package".into());
        }
        let mut e = if let Some(r) = candidate.take() {
            if let Some(old) = &previous {
                let changed = old.active.digest() != r.digest();
                let mut rev = r;
                if changed {
                    stage::compatible_settings(&mut rev, &old.active)?;
                }
                Entry {
                    active: rev,
                    previous: if b.action == "try" || b.action == "machines" {
                        None
                    } else if changed {
                        Some(old.active.clone())
                    } else {
                        old.previous.clone()
                    },
                    generation,
                    enabled: old.enabled,
                    errors: 0,
                    error: None,
                    due: 0,
                    audit: old.audit.clone(),
                }
            } else {
                Entry {
                    active: r,
                    previous: None,
                    generation: 0,
                    enabled: false,
                    errors: 0,
                    error: None,
                    due: 0,
                    audit: vec![],
                }
            }
        } else {
            (**previous.as_ref().ok_or("Plugin not found")?).clone()
        };
        let hostinger = e.active.source() == "hostinger";
        match b.action.as_str() {
            "install" => {}
            "machines" if hostinger => {
                verify(&e.active).await?;
                let pending = reservation.as_ref().unwrap();
                return tokio::select! {
                    result = m.broker.machines() => {
                        let data = result?;
                        policy::check(&e.active).await?;
                        Ok(data)
                    }
                    _ = pending.cancel.notified() => Err("Collection cancelled".into()),
                };
            }
            "inventory" if hostinger && e.enabled => {
                if b.grants.as_deref() != Some(&["provider.inventory.read".into()]) {
                    return Err("Approve this inventory read".into());
                }
                verify(&e.active).await?;
                let binding = e.active.binding.as_ref().ok_or("No VM selected")?;
                let pending = reservation.as_ref().unwrap();
                return tokio::select! {
                    result = m.broker.inventory(binding) => {
                        let data = result?;
                        policy::check(&e.active).await?;
                        let _gate = m.change.lock().await;
                        m.unchanged(&b, &previous).await?;
                        Ok(data)
                    }
                    _ = pending.cancel.notified() => Err("Collection cancelled".into()),
                };
            }
            "enable" | "try" => {
                if e.enabled
                    && (b.action == "enable"
                        || previous
                            .as_ref()
                            .is_some_and(|v| v.active.digest() == e.active.digest()))
                {
                    return Err("Already enabled".into());
                }
                approve(&b, &e.active)?;
                tokio::select! {res=stage::read_once(s,&mut e.active,b.machine.as_ref())=>res?,_=reservation.as_ref().unwrap().cancel.notified()=>return Err("Collection cancelled".into())}
                if b.action == "try" {
                    return m.stage(&b, e.active, &previous).await;
                }
                e.enabled = true;
                e.due = now() + e.active.interval;
            }
            "activate" | "update" => {
                if !samples::fresh(&e.active) {
                    return Err("The observation is stale. Check readings again.".into());
                }
                if hostinger {
                    let vm = e.active.binding.as_ref().ok_or("Confirm VPS")?;
                    let actual = m
                        .broker
                        .details(vm["id"].as_u64().ok_or("Invalid VM")?)
                        .await?;
                    if !samples::matches_vm(vm, &actual)
                        || ["hostname", "plan", "ips"]
                            .iter()
                            .any(|k| vm[*k] != actual[*k])
                    {
                        return Err("VPS changed. Review again.".into());
                    }
                }
                let collected = e.active.latest["collectedAt"]
                    .as_u64()
                    .ok_or("Missing reading")?;
                if collected + e.active.interval.min(120) <= now() {
                    return Err("Stale reading. Review again.".into());
                }
                e.enabled = true;
                e.due = collected + e.active.interval;
            }
            "disable" => {
                e.enabled = false;
                e.due = 0;
            }
            "disconnect" if hostinger => {
                e.enabled = false;
                e.active.binding = None;
                e.due = 0;
                e.active.latest = Value::Null;
                e.active.history.clear();
                if let Some(old) = e.previous.as_mut() {
                    old.binding = None;
                    old.history.clear();
                    old.latest = Value::Null;
                }
            }
            "configure" => {
                let interval = b.interval.ok_or("Choose an interval")?;
                let retention = b.retention.ok_or("Choose retention")?;
                let min = e.active.info["manifest"]["minimumIntervalSeconds"]
                    .as_u64()
                    .ok_or("Missing minimum interval")?;
                if !(min..=86400).contains(&interval) || !(1..=7).contains(&retention) {
                    return Err("Check the interval and retention limits".into());
                }
                e.active.interval = interval;
                e.active.retention = retention;
                e.active.alerts = b.alerts.unwrap_or_default();
                samples::trim(&mut e.active);
                if e.enabled {
                    e.due = now() + interval;
                }
            }
            "rollback" => {
                let prior = e.previous.as_mut().ok_or("No previous revision")?;
                approve(&b, prior)?;
                if prior.info["publisher"] != e.active.info["publisher"] {
                    return Err("Rollback publisher does not match the installed monitor".into());
                }
                verify(prior).await?;
                std::mem::swap(&mut e.active, prior);
                samples::trim(&mut e.active);
                if e.enabled {
                    tokio::select! {res=stage::read_once(s,&mut e.active,b.machine.as_ref())=>res?,_=reservation.as_ref().unwrap().cancel.notified()=>return Err("Collection cancelled".into())}
                    e.due = now() + e.active.interval;
                }
            }
            "uninstall" if !e.enabled => {
                if b.digest.as_deref() != Some(e.active.digest()) {
                    return Err(
                        "Confirm the installed digest to remove the plugin and its history".into(),
                    );
                }
                let _gate = m.change.lock().await;
                m.unchanged(&b, &previous).await?;
                check_root(&m.root)?;
                tokio::fs::remove_file(m.root.join(format!("{}.json", b.id)))
                    .await
                    .map_err(|_| "Could not remove saved plugin")?;
                m.entries.write().await.remove(&b.id);
                m.clear(&b.id).await;
                m.wake();
                return Ok(json!({"removed":true}));
            }
            _ => return Err("Invalid action for this plugin or state".into()),
        }
        let _gate = m.change.lock().await;
        m.unchanged(&b, &previous).await?;
        if !control && b.action != "configure" {
            policy::check(&e.active).await?;
        }
        if e.enabled
            && e.active.source() == "hostinger"
            && m.entries
                .read()
                .await
                .values()
                .any(|p| p.active.id() != b.id && p.enabled && p.active.source() == "hostinger")
        {
            return Err("This host already has a Hostinger monitor".into());
        }
        if b.action != "configure" {
            e.error = None;
            e.errors = 0;
        }
        e.generation = generation + 1;
        e.note(&b.action);
        let result = e.status(false);
        m.save(e).await?;
        m.clear(&b.id).await;
        Ok(result)
    };
    work.await
}

pub(super) async fn monitor(s: Arc<Admin>) {
    tokio::join!(
        lane(s.clone(), false),
        lane(s.clone(), true),
        s.plugins.expire_reviews()
    );
}
async fn lane(s: Arc<Admin>, provider: bool) {
    let schedule = &s.plugins.schedule[provider as usize];
    let m = &s.plugins;
    loop {
        let pending = m
            .entries
            .read()
            .await
            .values()
            .filter(|e| e.enabled && (e.active.source() == "hostinger") == provider)
            .min_by_key(|e| e.due)
            .cloned();
        let Some(current) = pending else {
            schedule.notified().await;
            continue;
        };
        let delay = current.due.saturating_sub(now()).min(86400);
        if delay > 0 {
            tokio::select! {_=tokio::time::sleep(Duration::from_secs(delay))=>{},_=schedule.notified()=>{}}
            continue;
        }
        let Ok(reservation) = m.reserve(current.active.id()) else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        if !m
            .lookup(current.active.id())
            .await
            .is_ok_and(|e| Arc::ptr_eq(&e, &current))
        {
            continue;
        }
        let mut next = (*current).clone();
        let future = async {
            let _slot = m.slots.acquire().await.map_err(|_| "Worker closed")?;
            verify(&next.active).await?;
            samples::collect(&s, &mut next.active, false).await
        };
        let result = tokio::select! {v=future=>v,_=reservation.cancel.notified()=>continue};
        let _change = m.change.lock().await;
        if !m
            .lookup(current.active.id())
            .await
            .is_ok_and(|p| Arc::ptr_eq(&current, &p))
        {
            continue;
        }
        match result {
            Ok(()) => {
                if next.error.is_some() {
                    next.note("resumed")
                }
                next.error = None;
                next.errors = 0;
            }
            Err(message) => {
                let revoked = message.starts_with("Authorization paused.");
                next.errors = if revoked {
                    8
                } else {
                    next.errors.saturating_add(1)
                };
                next.error = Some(message);
                if next.errors == 1 {
                    next.note("collection failed")
                }
                if next.errors >= 8 {
                    next.enabled = false;
                    next.generation += 1;
                    next.note(if revoked {
                        "authorization paused"
                    } else {
                        "paused after eight failures"
                    });
                }
            }
        }
        if next.error.is_some() {
            samples::trim(&mut next.active);
        }
        if let Some(prior) = next.previous.as_mut() {
            samples::trim(prior);
        }
        next.due = now()
            + next
                .active
                .interval
                .saturating_mul(1 << next.errors.min(5))
                .min(86400);
        if m.save(next).await.is_err() {
            tracing::warn!("Cannot save plugin sample. Backing off.");
            drop(_change);
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn machine_identity_and_redaction() {
        let raw = json!({"id":9,"hostname":"test","created_at":"2026","ipv4":[{"address":"192.0.2.2"},{"address":"bad"}],"subscription_id":"sensitive","root_password":"never"});
        let mut vm = hostinger::machine(&raw).unwrap();
        assert_eq!(vm["ips"], json!(["192.0.2.2"]));
        assert!(vm.get("subscription_id").is_none() && vm.get("root_password").is_none());
        let old = vm.clone();
        assert!(samples::matches_vm(&vm, &old));
        vm["created"] = json!("2027");
        assert!(!samples::matches_vm(&vm, &old));
        assert!(hostinger::machine(&json!({"id":0})).is_err());
    }
    fn example() -> Entry {
        let rev = Revision::blank(
            "test".into(),
            json!({"manifest":{"source":"hostinger","id":"local.test"}}),
        );
        Entry {
            active: rev,
            previous: None,
            enabled: true,
            generation: 1,
            due: 0,
            errors: 0,
            error: None,
            audit: vec![],
        }
    }
    #[test]
    fn provider_samples_preserve_gaps_and_unknowns() {
        let mut v = json!({"period":"daily","resolution":"5m","points":[
            {"timestamp":9800,"cpu_limit":50,"cpu_usage":{"avg":63},"cpu_usage_throttled":{"avg":2.5}},
            {"timestamp":9900,"cpu_usage":{"avg":101},"cpu_usage_throttled":{"avg":null}},
            {"timestamp":9920,"cpu_usage":{"avg":41}},{"timestamp":9750},{"timestamp":null}]});
        let data = hostinger::metrics(&v, 9900).unwrap();
        assert_eq!(data["point"]["timestamp"], 9900);
        assert_eq!(data["series"][1], json!([9800, 63.0, 2.5, 50.0]));
        assert_eq!(data["series"][2], json!([9900, null, null, null]));
        assert!(hostinger::metrics(&v, 100000).is_err());
        v["resolution"] = json!("1h");
        assert!(hostinger::metrics(&v, 9900).is_err());
    }
    #[test]
    fn distinguishes_throttle_limit_missing_and_stale() {
        let mut e = example();
        e.active.alerts = true;
        e.active.latest = json!({"timestamp":now(),"cpu":75,"limit":100,"throttled":0});
        assert_eq!(e.summary()["state"], "noThrottling");
        e.active.latest["limit"] = Value::Null;
        assert_eq!(e.summary()["state"], "incomplete");
        e.active.latest["limit"] = json!(50);
        assert_eq!(e.summary()["state"], "limited");
        e.active.latest["throttled"] = json!(1);
        assert_eq!(e.summary()["state"], "throttled");
        assert_eq!(e.summary()["alert"], true);
        e.active.latest["timestamp"] = json!(now() - 1800);
        assert_eq!(e.summary()["state"], "stale");
        e.error = Some("offline".into());
        assert_eq!(e.summary()["state"], "unavailable");
        e.enabled = false;
        assert_eq!(e.summary()["alert"], false);
    }
    #[test]
    fn bounded_retention() {
        let mut e = example();
        let n = now();
        e.active.history = (0..3010).map(|i| json!([n - i, i])).collect();
        e.active
            .history
            .extend([json!([n - 90000, 1]), json!([n, 77])]);
        samples::trim(&mut e.active);
        assert_eq!(e.active.history.len(), 2016);
        assert_eq!(e.active.history.last().unwrap()[1], 77);
        for _ in 0..90 {
            e.note("test");
        }
        assert_eq!(e.audit.len(), 32);
    }
}
