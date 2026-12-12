//! Optional control-plane monitors. Proxy workers never call a plugin.
mod hostinger;
mod runner;
mod samples;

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
use tokio::{
    io::AsyncReadExt,
    sync::{Mutex, Notify, RwLock, Semaphore},
};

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
        .route("/api/plugins/{id}", get(detail))
}
pub(super) async fn limited_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    if !path.is_absolute()
        || !tokio::fs::metadata(path)
            .await
            .is_ok_and(|m| m.is_file() && m.len() <= limit as u64)
    {
        return Err("Expected an absolute path to a bounded regular file".into());
    }
    let f = tokio::fs::File::open(path)
        .await
        .map_err(|_| "File unavailable")?;
    if !f
        .metadata()
        .await
        .is_ok_and(|m| m.is_file() && m.len() <= limit as u64)
    {
        return Err("Invalid file or size".into());
    }
    f.take(limit as u64 + 1)
        .read_to_end(&mut buf)
        .await
        .map_err(|_| "Cannot read file")?;
    if buf.len() > limit {
        return Err("File too large".into());
    }
    Ok(buf)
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
        let age = now().saturating_sub(l["timestamp"].as_u64().unwrap_or(0));
        let stale = self.error.is_some()
            || age
                > if provider {
                    (a.interval + 600).max(900)
                } else {
                    a.interval * 2 + 10
                };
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
            "alert":a.alerts&&matches!(state,"throttled"|"limited"|"unavailable"|"stale"|"paused"),
            "cpu":l["cpu"],"limit":l["limit"],"throttled":l["throttled"],"first":l["values"][0],"label":a.info["panels"][0]["label"],"unit":a.info["panels"][0]["unit"]})
    }
}
type Entries = BTreeMap<String, Arc<Entry>>;
pub(super) struct Manager {
    root: PathBuf,
    entries: RwLock<Entries>,
    pub(super) change: Mutex<()>,
    schedule: Notify,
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
fn open(root: &Path) -> Result<Entries> {
    let mut map = Entries::new();
    let files = match std::fs::read_dir(root) {
        Ok(files) => files,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(map),
        Err(_) => return Err("Cannot read plugin storage".into()),
    };
    for file in files {
        let path = file.map_err(|_| "Cannot open plugin entry")?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Invalid plugin entry name")?;
        if !valid_id(id)
            || map.len() >= MAX_PLUGINS
            || !path
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_STATE as u64)
        {
            return Err("Invalid plugin storage entry".into());
        }
        let bytes = std::fs::read(&path).map_err(|_| "Cannot read saved plugin")?;
        let mut entry: Entry = serde_json::from_slice(&bytes).map_err(|_| {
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
        map.insert(id.to_string(), Arc::new(entry));
    }
    Ok(map)
}

impl Manager {
    pub(super) fn new(path: &Path) -> Self {
        let root = path.join("plugins");
        let (entries, failure) = match open(&root) {
            Ok(m) => (m, None),
            Err(e) => (Entries::new(), Some(e)),
        };
        Self {
            root,
            entries: RwLock::new(entries),
            change: Mutex::new(()),
            schedule: Notify::new(),
            broker: Default::default(),
            failure,
            slots: Semaphore::new(2),
        }
    }
    pub(super) fn busy(&self) -> bool {
        self.failure.is_some()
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
            use std::io::Write;
            let bytes = serde_json::to_vec(&*copy).map_err(|_| "Cannot serialize plugin state")?;
            if bytes.len() > MAX_STATE {
                return Err("Plugin state exceeds storage budget".into());
            }
            std::fs::create_dir_all(&path).map_err(|_| "Cannot create plugin directory")?;
            let tmp = path.join(format!(".{}.tmp", crate::fresh_token()));
            let write = || -> std::io::Result<()> {
                let mut f = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&tmp)?;
                f.write_all(&bytes)?;
                f.sync_all()?;
                drop(f);
                std::fs::rename(&tmp, path.join(format!("{}.json", copy.active.id())))
            };
            if write().is_err() {
                let _ = std::fs::remove_file(&tmp);
                return Err("Cannot persist plugin state. Prior revision retained.".into());
            }
            Ok(())
        })
        .await
        .map_err(|_| "Plugin storage interrupted")??;
        self.entries.write().await.insert(id, item);
        self.schedule.notify_one();
        Ok(())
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
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    package: String,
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
    response(runner::invoke(&upload.package, Value::Null).await)
}
async fn index(State(s): State<Arc<Admin>>) -> Json<Value> {
    let m = &s.plugins;
    let entries = m.entries.read().await;
    Json(
        json!({"plugins":entries.values().map(|p|p.status(false)).collect::<Vec<_>>(),"error":m.failure,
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
        tokio::spawn(async move { perform(&s, body).await })
            .await
            .unwrap_or_else(|_| Err("Plugin operation interrupted".into())),
    )
}

async fn verify(r: &Revision) -> Result<()> {
    let info = runner::invoke(&r.package, Value::Null).await?;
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
    let _change = m
        .change
        .try_lock()
        .map_err(|_| "Another plugin operation is in progress")?;
    if let Some(e) = &m.failure {
        return Err(e.clone());
    }
    if !valid_id(&b.id) {
        return Err("Invalid package ID".into());
    }
    let previous = m.lookup(&b.id).await.ok();
    let generation = previous.as_ref().map_or(0, |e| e.generation);
    if b.generation != generation {
        return Err("Plugin changed. Refresh and review the current version.".into());
    }
    let _permit = m.slots.try_acquire().map_err(|_| "Plugin worker busy")?;
    let mut e = if b.action == "install" {
        let package = b.package.take().ok_or("Select a package")?;
        let info = runner::invoke(&package, Value::Null).await?;
        let rev = Revision::blank(package, info);
        if rev.id() != b.id {
            return Err("Package ID mismatch".into());
        }
        approve(&b, &rev)?;
        if let Some(old) = previous {
            if old.enabled {
                return Err("Disable the plugin before upgrading".into());
            }
            if old.active.info["publisher"] != rev.info["publisher"] {
                return Err("Publisher changed".into());
            }
            let version = |r: &Revision| {
                semver::Version::parse(r.info["manifest"]["version"].as_str().unwrap_or(""))
                    .map_err(|_| "Invalid version")
            };
            if version(&rev)? <= version(&old.active)? {
                return Err("Install a newer version or choose rollback".into());
            }
            let mut next = (*old).clone();
            next.previous = Some(next.active);
            next.active = rev;
            next
        } else {
            if m.entries.read().await.len() >= MAX_PLUGINS {
                return Err("Maximum of eight plugins".into());
            }
            Entry {
                active: rev,
                previous: None,
                enabled: false,
                generation: 0,
                due: 0,
                errors: 0,
                error: None,
                audit: vec![],
            }
        }
    } else {
        (*previous.ok_or("Plugin not found")?).clone()
    };
    let hostinger = e.active.source() == "hostinger";
    match b.action.as_str() {
        "install" => {}
        "machines" if hostinger => {
            verify(&e.active).await?;
            return m.broker.machines().await;
        }
        "inventory" if hostinger && e.enabled => {
            if b.grants.as_deref() != Some(&["provider.inventory.read".into()]) {
                return Err("Approve this inventory read".into());
            }
            verify(&e.active).await?;
            let id = e
                .active
                .binding
                .as_ref()
                .and_then(|v| v["id"].as_u64())
                .ok_or("No VM selected")?;
            return m.broker.inventory(id).await;
        }
        "enable" => {
            if e.enabled {
                return Err("Already enabled".into());
            }
            approve(&b, &e.active)?;
            verify(&e.active).await?;
            if hostinger {
                let requested = b.machine.as_ref().ok_or("Confirm the Hostinger VPS")?;
                let id = requested["id"].as_u64().ok_or("Invalid VM")?;
                let vm = m.broker.details(id).await?;
                if !samples::matches_vm(requested, &vm)
                    || vm["hostname"] != requested["hostname"]
                    || vm["plan"] != requested["plan"]
                    || vm["ips"] != requested["ips"]
                {
                    return Err("VPS details changed. Review the VPS again.".into());
                }
                if m.entries
                    .read()
                    .await
                    .values()
                    .any(|p| p.enabled && p.active.source() == "hostinger")
                {
                    return Err("This host already has a Hostinger monitor".into());
                }
                if !e
                    .active
                    .binding
                    .as_ref()
                    .is_some_and(|old| samples::matches_vm(old, &vm))
                {
                    e.active.latest = Value::Null;
                    e.active.history.clear();
                    e.due = 0;
                }
                e.active.binding = Some(vm);
            }
            samples::collect(s, &mut e.active, true).await?;
            e.enabled = true;
            e.due = now() + e.active.interval;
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
        "rollback" if !e.enabled => {
            let prior = e.previous.as_mut().ok_or("No previous revision")?;
            approve(&b, prior)?;
            verify(prior).await?;
            std::mem::swap(&mut e.active, prior);
            samples::trim(&mut e.active);
        }
        "uninstall" if !e.enabled => {
            if b.digest.as_deref() != Some(e.active.digest()) {
                return Err(
                    "Confirm the installed digest to remove the plugin and its history".into(),
                );
            }
            tokio::fs::remove_file(m.root.join(format!("{}.json", b.id)))
                .await
                .map_err(|_| "Could not remove saved plugin")?;
            m.entries.write().await.remove(&b.id);
            m.schedule.notify_one();
            return Ok(json!({"removed":true}));
        }
        _ => return Err("Invalid action for this plugin or state".into()),
    }
    if b.action != "configure" {
        e.error = None;
        e.errors = 0;
    }
    e.generation = generation + 1;
    e.note(&b.action);
    let result = e.status(false);
    m.save(e).await?;
    Ok(result)
}

pub(super) async fn monitor(s: Arc<Admin>) {
    let m = &s.plugins;
    loop {
        let pending = m
            .entries
            .read()
            .await
            .values()
            .filter(|e| e.enabled)
            .min_by_key(|e| e.due)
            .cloned();
        let Some(current) = pending else {
            m.schedule.notified().await;
            continue;
        };
        let delay = current.due.saturating_sub(now()).min(86400);
        if delay > 0 {
            tokio::select! {_=tokio::time::sleep(Duration::from_secs(delay))=>{},_=m.schedule.notified()=>{}}
            continue;
        }
        let mut next = (*current).clone();
        let future = async {
            let _slot = m.slots.acquire().await.map_err(|_| "Worker closed")?;
            verify(&next.active).await?;
            samples::collect(&s, &mut next.active, false).await
        };
        let result = tokio::select! {v=future=>v,_=m.schedule.notified()=>continue};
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
                next.errors = next.errors.saturating_add(1);
                next.error = Some(message);
                if next.errors == 1 {
                    next.note("collection failed")
                }
                if next.errors >= 8 {
                    next.enabled = false;
                    next.generation += 1;
                    next.note("paused after eight failures");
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
