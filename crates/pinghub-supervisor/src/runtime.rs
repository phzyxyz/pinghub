//! Owns the catalog and the child processes. The request path of the proxy
//! never waits on this. Callers mutate the catalog; `run` converges to it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::ZonedDateTime;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tokio::sync::{broadcast, mpsc, oneshot, Notify};

/// Resource gate shared with hosting. `try_acquire` reserves one process.
/// `over_hard` is true when a hard cap has been crossed and the process should stop.
pub trait Budget: Send + Sync {
    fn try_acquire(&self, project: &str) -> bool;
    fn release(&self, project: &str);
    fn over_hard(&self, project: &str, instance: u32, rss: u64, cpu: f32) -> bool;
}

use crate::cron::{minute_key, Cron};
use crate::kill;
use crate::log_files::{self, ServiceLogFiles};
use crate::model::{validate_name, Catalog, Desired, Kind, ServiceSpec};
use crate::policy::{on_exit, ExitInput, Intent};
use crate::stats;

const RING: usize = 400;
const LOG_LINE_BYTES: usize = 8000;
const MAX_INSTANCES: u32 = 32;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogLine {
    pub id: u64,
    pub at_unix_ms: u64,
    pub project: String,
    pub service: String,
    pub instance: u32,
    pub stream: String,
    pub text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceView {
    pub pm_id: u64,
    pub instance: u32,
    pub pid: u32,
    pub status: String,
    pub cpu: f32,
    pub memory: u64,
    pub uptime_ms: u64,
    pub restarts: u32,
    pub ready: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceView {
    pub name: String,
    #[serde(flatten)]
    pub spec: ServiceSpec,
    pub status: String,
    pub restarts: u32,
    pub unstable: u32,
    pub last_exit: Option<i32>,
    pub next_run_unix_ms: Option<u64>,
    pub next_restart_unix_ms: Option<u64>,
    pub running: Vec<InstanceView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectView {
    pub name: String,
    pub description: String,
    pub services: Vec<ServiceView>,
}

#[derive(Clone)]
pub struct Supervisor {
    inner: Arc<Inner>,
}

struct Inner {
    root: PathBuf,
    state: Mutex<State>,
    logs: Mutex<Logs>,
    notify: Notify,
    shutting_down: AtomicBool,
    armed: AtomicBool,
}

struct State {
    catalog: Catalog,
    slots: HashMap<InstanceId, Slot>,
    meta: HashMap<String, Meta>,
    /// Instances that exited and must not be spawned again until the user
    /// starts, restarts, reloads, or scales them.
    idle: HashSet<InstanceId>,
    restart_after: HashMap<InstanceId, Instant>,
    next_pm_id: u64,
    last_sample: Instant,
    events: Option<mpsc::Sender<Event>>,
    budget: Option<Arc<dyn Budget>>,
}

struct Slot {
    pm_id: u64,
    pid: u32,
    status: &'static str,
    started: Instant,
    cpu: f32,
    memory: u64,
    prev: Option<stats::Sample>,
    intent: Intent,
    fresh: bool,
    ready: bool,
    ready_deadline: Option<Instant>,
    kill: Option<oneshot::Sender<()>>,
    strikes: u32,
}

struct Meta {
    state: String,
    restarts: u32,
    unstable: u32,
    last_exit: Option<i32>,
    reload: Vec<u32>,
    run_now: bool,
    watch_sig: u64,
    watch_ready: bool,
    cron_mark: String,
    restart_mark: String,
    held: bool,
}

impl Default for Meta {
    fn default() -> Self {
        Self {
            state: String::new(),
            restarts: 0,
            unstable: 0,
            last_exit: None,
            reload: Vec::new(),
            run_now: false,
            watch_sig: 0,
            watch_ready: false,
            cron_mark: String::new(),
            restart_mark: String::new(),
            held: false,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct InstanceId {
    project: String,
    service: String,
    instance: u32,
}

enum Event {
    Spawned { id: InstanceId, pid: u32 },
    Log { id: InstanceId, stream: String, text: String },
    Ready { id: InstanceId },
    Exited { id: InstanceId, code: Option<i32>, uptime_ms: u64 },
}

struct Logs {
    next_id: u64,
    rings: HashMap<String, VecDeque<LogLine>>,
    tx: broadcast::Sender<LogLine>,
}

impl Supervisor {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|error| error.to_string())?;
        let catalog = load_catalog(&root)?;
        for (name, project) in &catalog.projects {
            validate_name(name)?;
            for (service, spec) in &project.services {
                validate_name(service)?;
                spec.validate()?;
            }
        }
        let (tx, _) = broadcast::channel(1024);
        Ok(Self {
            inner: Arc::new(Inner {
                root,
                state: Mutex::new(State {
                    catalog,
                    slots: HashMap::new(),
                    meta: HashMap::new(),
                    idle: HashSet::new(),
                    restart_after: HashMap::new(),
                    next_pm_id: 1,
                    last_sample: Instant::now(),
                    events: None,
                    budget: None,
                }),
                logs: Mutex::new(Logs {
                    next_id: 1,
                    rings: HashMap::new(),
                    tx,
                }),
                notify: Notify::new(),
                shutting_down: AtomicBool::new(false),
                armed: AtomicBool::new(false),
            }),
        })
    }

    pub fn set_budget(&self, budget: Arc<dyn Budget>) {
        self.lock().budget = Some(budget);
    }

    /// The deployment inventory never needs process environment or logs.
    pub fn process_projects(&self, grouped: &HashMap<String, HashSet<String>>) -> Vec<(String, usize)> {
        self.lock().catalog.projects.iter().filter_map(|(name, project)| {
            let managed = grouped.get(name);
            let count = project.services.keys().filter(|id| !managed.is_some_and(|set| set.contains(*id))).count();
            (count > 0).then(|| (name.clone(), count))
        }).collect()
    }

    pub fn list(&self) -> Vec<ProjectView> {
        let state = self.lock();
        let mut projects = Vec::new();
        for (name, project) in &state.catalog.projects {
            let mut services: Vec<ServiceView> = project
                .services
                .iter()
                .map(|(service, spec)| service_view(&state, name, service, spec))
                .collect();
            services.sort_by(|left, right| kind_rank(&left.spec.kind).cmp(&kind_rank(&right.spec.kind)).then(left.name.cmp(&right.name)));
            projects.push(ProjectView {
                name: name.clone(),
                description: project.description.clone(),
                services,
            });
        }
        projects.sort_by(|left, right| left.name.cmp(&right.name));
        projects
    }

    pub fn tail(&self, project: &str, service: &str, limit: usize) -> Vec<LogLine> {
        let logs = self.lock_logs();
        let Some(ring) = logs.rings.get(&svc_key(project, service)) else {
            return Vec::new();
        };
        let skip = ring.len().saturating_sub(limit.max(1));
        ring.iter().skip(skip).cloned().collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogLine> {
        self.lock_logs().tx.subscribe()
    }

    pub fn has_service(&self, project: &str, service: &str) -> bool {
        self.lock().catalog.projects.get(project).is_some_and(|item| item.services.contains_key(service))
    }

    pub fn log_files(&self, project: &str, service: &str, selected: Option<&str>) -> Option<ServiceLogFiles> {
        let state = self.lock();
        let services = &state.catalog.projects.get(project)?.services;
        let spec = services.get(service)?;
        let streams = [("out", &spec.out_log), ("err", &spec.error_log)];
        let mut result = ServiceLogFiles {
            root: log_files::managed_root(&self.inner.root).join(project),
            files: Vec::new(),
            recent_streams: Vec::new(),
            custom_paths: false,
            shared_names: false,
        };
        for (stream, custom) in streams {
            if selected.is_some_and(|selected| selected != stream) {
                continue;
            }
            if !custom.trim().is_empty() {
                result.custom_paths = true;
                result.recent_streams.push(stream);
                continue;
            }
            if !spec.time_prefix {
                result.recent_streams.push(stream);
            }
            let instances = if spec.merge_logs { 1 } else { MAX_INSTANCES };
            for instance in 0..instances {
                // Older split and merged names can coincide for services ending in a number.
                let shared = if spec.merge_logs {
                    service.rsplit_once('-').is_some_and(|(prefix, suffix)| {
                        services.get(prefix).is_some_and(|other| !other.merge_logs)
                            && suffix.parse::<u32>().is_ok_and(|index| index < MAX_INSTANCES && suffix == index.to_string())
                    })
                } else {
                    services.get(&format!("{service}-{instance}")).is_some_and(|other| other.merge_logs)
                };
                if shared {
                    result.shared_names = true;
                    if !result.recent_streams.contains(&stream) {
                        result.recent_streams.push(stream);
                    }
                    continue;
                }
                let path = log_files::log_path(&self.inner.root, spec, project, service, instance, stream);
                for archive in 1..=spec.log_retention.backups {
                    result.files.push((log_files::numbered(&path, archive), stream));
                }
                result.files.push((path, stream));
            }
        }
        Some(result)
    }

    /// A template may add services, but cannot take over existing names.
    pub fn register_template(&self, name: &str, prepared: crate::Prepared) -> Result<(), String> {
        validate_name(name)?;
        let mut state = self.lock();
        let mut next = state.catalog.clone();
        let project = next.projects.entry(name.to_string()).or_default();
        if project.description.is_empty() { project.description = prepared.summary; }
        for (service, spec) in prepared.services {
            validate_name(&service)?;
            spec.validate()?;
            if spec.desired != Desired::Stopped || project.services.insert(service.clone(), spec).is_some() {
                return Err(format!("Cannot register {service}. Choose a new project or edit the existing process."));
            }
        }
        save_catalog(&self.inner.root, &next)?;
        state.catalog = next;
        self.inner.notify.notify_one();
        Ok(())
    }

    pub fn upsert_project(&self, name: &str, description: &str) -> Result<(), String> {
        validate_name(name)?;
        let mut state = self.lock();
        let project = state.catalog.projects.entry(name.to_string()).or_default();
        project.description = description.to_string();
        save_catalog(&self.inner.root, &state.catalog)?;
        self.inner.notify.notify_one();
        Ok(())
    }

    pub fn delete_project(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock();
        if state.catalog.projects.remove(name).is_none() {
            return Err("project not found".into());
        }
        let ids: Vec<_> = state.slots.keys().filter(|id| id.project == name).cloned().collect();
        for id in ids {
            if let Some(slot) = state.slots.get_mut(&id) {
                request_kill(slot, Intent::UserStop);
            }
        }
        let prefix = format!("{name}\u{1}");
        state.meta.retain(|key, _| !key.starts_with(&prefix));
        save_catalog(&self.inner.root, &state.catalog)?;
        self.inner.notify.notify_one();
        Ok(())
    }

    pub fn upsert_service(&self, project: &str, service: &str, spec: ServiceSpec) -> Result<(), String> {
        validate_name(project)?;
        validate_name(service)?;
        spec.validate()?;
        let mut state = self.lock();
        let Some(found) = state.catalog.projects.get_mut(project) else {
            return Err("project not found".into());
        };
        found.services.insert(service.to_string(), spec);
        save_catalog(&self.inner.root, &state.catalog)?;
        self.inner.notify.notify_one();
        Ok(())
    }

    pub fn delete_service(&self, project: &str, service: &str) -> Result<(), String> {
        let mut state = self.lock();
        let Some(found) = state.catalog.projects.get_mut(project) else {
            return Err("project not found".into());
        };
        if found.services.remove(service).is_none() {
            return Err("service not found".into());
        }
        let ids: Vec<_> = state
            .slots
            .keys()
            .filter(|id| id.project == project && id.service == service)
            .cloned()
            .collect();
        for id in ids {
            if let Some(slot) = state.slots.get_mut(&id) {
                request_kill(slot, Intent::UserStop);
            }
        }
        state.meta.remove(&svc_key(project, service));
        save_catalog(&self.inner.root, &state.catalog)?;
        self.inner.notify.notify_one();
        Ok(())
    }

    pub fn act(
        &self,
        project: &str,
        service: Option<&str>,
        action: &str,
        instances: Option<serde_json::Value>,
        env_name: Option<String>,
    ) -> Result<(), String> {
        let action = action.to_ascii_lowercase();
        if !matches!(action.as_str(), "start" | "stop" | "restart" | "reload" | "scale") {
            return Err("action must be start, stop, restart, reload, or scale".into());
        }
        if action == "scale" && service.is_none() {
            return Err("scale one service".into());
        }
        let scaled = match instances {
            Some(value) => Some(serde_json::from_value(value).map_err(|error| error.to_string())?),
            None if action == "scale" => return Err("scale needs an instance count".into()),
            None => None,
        };
        let mut state = self.lock();
        if !state.catalog.projects.contains_key(project) {
            return Err("project not found".into());
        }
        let names: Vec<String> = match service {
            Some(name) => {
                if !state.catalog.projects[project].services.contains_key(name) {
                    return Err("service not found".into());
                }
                vec![name.to_string()]
            }
            None => state.catalog.projects[project].services.keys().cloned().collect(),
        };
        for name in names {
            apply_action(&mut state, project, &name, &action, scaled, env_name.clone())?;
        }
        save_catalog(&self.inner.root, &state.catalog)?;
        self.inner.notify.notify_one();
        Ok(())
    }

    pub async fn run(&self, shutdown: impl std::future::Future<Output = ()> + Send) {
        let (tx, mut rx) = mpsc::channel(2048);
        {
            let mut state = self.lock();
            state.events = Some(tx);
        }
        self.arm();
        self.tick();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                event = rx.recv() => {
                    match event {
                        Some(event) => self.on_event(event),
                        None => break,
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(400)) => self.tick(),
                _ = self.inner.notify.notified() => self.tick(),
            }
        }
        self.shutdown_children(&mut rx).await;
    }

    fn arm(&self) {
        if self.inner.armed.swap(true, Ordering::SeqCst) {
            return;
        }
        let mut state = self.lock();
        let now = ZonedDateTime::now().datetime();
        let mark = minute_key(now);
        let services: Vec<(String, String, ServiceSpec)> = state
            .catalog
            .projects
            .iter()
            .flat_map(|(project, body)| {
                body.services.iter().map(move |(service, spec)| (project.clone(), service.clone(), spec.clone()))
            })
            .collect();
        for (project, service, spec) in services {
            let meta = state.meta.entry(svc_key(&project, &service)).or_default();
            meta.held = !spec.autostart;
            if spec.kind == Kind::Cron {
                meta.state = if spec.desired == Desired::Online && !meta.held {
                    "scheduled".into()
                } else {
                    "stopped".into()
                };
            }
            if let Ok(cron) = Cron::parse(&spec.schedule) {
                if cron.matches(now) {
                    meta.cron_mark = mark.clone();
                }
            }
            if let Ok(cron) = Cron::parse(&spec.cron_restart) {
                if cron.matches(now) {
                    meta.restart_mark = mark.clone();
                }
            }
        }
    }

    fn tick(&self) {
        if self.inner.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let root = self.inner.root.clone();
        let mut state = self.lock();
        let now = Instant::now();
        let sample = now.duration_since(state.last_sample) >= Duration::from_secs(2);
        if sample {
            state.last_sample = now;
        }
        let services: Vec<(String, String)> = state
            .catalog
            .projects
            .iter()
            .flat_map(|(project, body)| body.services.keys().map(move |service| (project.clone(), service.clone())))
            .collect();
        let mut alive = HashSet::new();
        for (project, service) in &services {
            alive.insert(svc_key(project, service));
        }
        let orphans: Vec<InstanceId> = state
            .slots
            .keys()
            .filter(|id| !alive.contains(&svc_key(&id.project, &id.service)))
            .cloned()
            .collect();
        for id in orphans {
            if let Some(slot) = state.slots.get_mut(&id) {
                request_kill(slot, Intent::UserStop);
            }
        }
        for (project, service) in services {
            let Some(spec) = state.catalog.projects.get(&project).and_then(|item| item.services.get(&service)).cloned() else {
                continue;
            };
            promote_ready(&mut state, &project, &service, now);
            if sample {
                sample_slots(&mut state, &project, &service, &spec);
            }
            if spec.kind == Kind::Cron {
                reconcile_cron(&mut state, &root, &project, &service, &spec);
            } else {
                reconcile_service(&mut state, &root, &project, &service, &spec);
            }
        }
    }

    fn on_event(&self, event: Event) {
        match event {
            Event::Spawned { id, pid } => {
                let mut state = self.lock();
                let wait = state.slots.get(&id).and_then(|slot| slot.ready_deadline).is_some();
                if let Some(slot) = state.slots.get_mut(&id) {
                    slot.pid = pid;
                    if !wait {
                        slot.status = "online";
                    }
                }
                drop(state);
                write_pid(&self.inner.root, &id, pid);
                tracing::info!(project = %id.project, service = %id.service, instance = id.instance, pid, "process online");
            }
            Event::Ready { id } => {
                let mut state = self.lock();
                if let Some(slot) = state.slots.get_mut(&id) {
                    slot.ready = true;
                    slot.status = "online";
                }
            }
            Event::Log { id, stream, text } => self.record_log(id, stream, text),
            Event::Exited { id, code, uptime_ms } => self.on_exit(id, code, uptime_ms),
        }
    }

    fn record_log(&self, id: InstanceId, stream: String, text: String) {
        let spec = {
            let state = self.lock();
            state
                .catalog
                .projects
                .get(&id.project)
                .and_then(|project| project.services.get(&id.service))
                .cloned()
        };
        let at_unix_ms = now_ms();
        let mut logs = self.lock_logs();
        let line = LogLine {
            id: logs.next_id,
            at_unix_ms,
            project: id.project.clone(),
            service: id.service.clone(),
            instance: id.instance,
            stream: stream.clone(),
            text: text.clone(),
        };
        logs.next_id = logs.next_id.saturating_add(1);
        let ring = logs.rings.entry(svc_key(&id.project, &id.service)).or_default();
        ring.push_back(line.clone());
        while ring.len() > RING {
            ring.pop_front();
        }
        let _ = logs.tx.send(line);
        drop(logs);
        if let Some(spec) = spec {
            let path = log_files::log_path(&self.inner.root, &spec, &id.project, &id.service, id.instance, &stream);
            log_files::append(&path, spec.log_retention, at_unix_ms, spec.time_prefix, id.instance, &text);
        }
    }

    fn on_exit(&self, id: InstanceId, code: Option<i32>, uptime_ms: u64) {
        clear_pid(&self.inner.root, &id);
        if self.inner.shutting_down.load(Ordering::SeqCst) {
            let mut state = self.lock();
            if let Some(budget) = state.budget.clone() {
                budget.release(&id.project);
            }
            state.slots.remove(&id);
            return;
        }
        let root = self.inner.root.clone();
        let mut state = self.lock();
        let Some(slot) = state.slots.remove(&id) else {
            return;
        };
        if let Some(budget) = state.budget.clone() {
            budget.release(&id.project);
        }
        let spec = state
            .catalog
            .projects
            .get(&id.project)
            .and_then(|project| project.services.get(&id.service))
            .cloned();
        let Some(spec) = spec else {
            return;
        };
        let key = svc_key(&id.project, &id.service);
        let within_target = id.instance < spec.instance_count();
        let (desired_online, unstable_before) = {
            let meta = state.meta.entry(key.clone()).or_default();
            let desired_online = spec.desired == Desired::Online && !meta.held;
            if !matches!(slot.intent, Intent::UserStop) {
                meta.restarts = meta.restarts.saturating_add(1);
            }
            meta.last_exit = code;
            (desired_online, meta.unstable)
        };
        let action = on_exit(&ExitInput {
            kind_cron: spec.kind == Kind::Cron,
            desired_online,
            within_target,
            autorestart: spec.autorestart,
            min_uptime_ms: spec.min_uptime_ms,
            max_restarts: spec.max_restarts,
            restart_delay_ms: spec.restart_delay_ms,
            exp_backoff: spec.exp_backoff,
            uptime_ms,
            unstable: unstable_before,
            code,
            intent: slot.intent,
        });
        tracing::info!(project = %id.project, service = %id.service, instance = id.instance, ?code, uptime_ms, "process exited");
        match action {
            crate::policy::ExitAction::Spawn { delay_ms, unstable } => {
                {
                    let meta = state.meta.entry(key).or_default();
                    meta.unstable = unstable;
                    meta.state = if delay_ms == 0 { "launching".into() } else { "backoff".into() };
                }
                state.idle.remove(&id);
                if delay_ms == 0 {
                    spawn_instance(&mut state, &root, &id.project, &id.service, &spec, id.instance);
                } else {
                    state.restart_after.insert(id, Instant::now() + Duration::from_millis(delay_ms));
                }
            }
            crate::policy::ExitAction::Down { status, unstable, await_reload } => {
                {
                    let meta = state.meta.entry(key).or_default();
                    meta.unstable = unstable;
                    meta.state = status.into();
                }
                if await_reload {
                    let project = id.project.clone();
                    let service = id.service.clone();
                    advance_reload(&mut state, &root, &project, &service, &spec);
                } else {
                    state.idle.insert(id);
                }
            }
        }
    }

    async fn shutdown_children(&self, rx: &mut mpsc::Receiver<Event>) {
        self.inner.shutting_down.store(true, Ordering::SeqCst);
        {
            let mut state = self.lock();
            let ids: Vec<_> = state.slots.keys().cloned().collect();
            for id in ids {
                if let Some(slot) = state.slots.get_mut(&id) {
                    request_kill(slot, Intent::UserStop);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !self.lock().slots.is_empty() {
            tokio::select! {
                event = rx.recv() => {
                    if let Some(event) = event {
                        self.on_event(event);
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(40)) => {}
            }
        }
        let pids: Vec<u32> = self.lock().slots.values().map(|slot| slot.pid).filter(|pid| *pid != 0).collect();
        for pid in pids {
            kill::force(pid);
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.inner.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn lock_logs(&self) -> MutexGuard<'_, Logs> {
        self.inner.logs.lock().unwrap_or_else(|error| error.into_inner())
    }
}

fn apply_action(
    state: &mut State,
    project: &str,
    service: &str,
    action: &str,
    instances: Option<crate::model::Instances>,
    env_name: Option<String>,
) -> Result<(), String> {
    let kind_cron;
    let count;
    {
        let spec = state
            .catalog
            .projects
            .get_mut(project)
            .and_then(|item| item.services.get_mut(service))
            .ok_or_else(|| "service not found".to_string())?;
        if let Some(profile) = &env_name {
            if !profile.is_empty() && !spec.envs.contains_key(profile) {
                return Err(format!("unknown env profile `{profile}`"));
            }
            spec.env_name = profile.clone();
        }
        if action == "scale" {
            spec.instances = instances.ok_or_else(|| "scale needs an instance count".to_string())?;
            spec.validate()?;
        }
        if matches!(action, "start" | "restart" | "reload" | "scale") {
            spec.desired = Desired::Online;
        }
        if action == "stop" {
            spec.desired = Desired::Stopped;
        }
        kind_cron = spec.kind == Kind::Cron;
        count = spec.instance_count();
    }
    {
        let meta = state.meta.entry(svc_key(project, service)).or_default();
        if matches!(action, "start" | "restart" | "reload" | "scale") {
            meta.held = false;
            meta.unstable = 0;
        }
        if action == "stop" {
            meta.reload.clear();
            meta.state = "stopping".into();
            meta.run_now = false;
        }
        if action == "start" && kind_cron {
            meta.run_now = true;
            meta.state = "launching".into();
            meta.reload.clear();
        }
    }
    if matches!(action, "start" | "restart" | "reload" | "scale") {
        state.idle.retain(|id| id.project != project || id.service != service);
    }
    if action == "reload" && !kind_cron {
        let indexes: Vec<u32> = (0..count).filter(|index| slot_of(state, project, service, *index).is_some()).collect();
        if indexes.is_empty() {
            state.meta.get_mut(&svc_key(project, service)).expect("meta").state = "launching".into();
        } else {
            queue_reload(state, project, service, indexes);
        }
        return Ok(());
    }
    if action == "restart" {
        if let Some(meta) = state.meta.get_mut(&svc_key(project, service)) {
            meta.reload.clear();
            meta.state = "launching".into();
        }
        let ids: Vec<InstanceId> = state
            .slots
            .keys()
            .filter(|id| id.project == project && id.service == service)
            .cloned()
            .collect();
        for id in &ids {
            state.restart_after.remove(id);
        }
        for id in ids {
            if let Some(slot) = state.slots.get_mut(&id) {
                request_kill(slot, Intent::Restart);
            }
        }
        return Ok(());
    }
    if action == "stop" {
        let ids: Vec<_> = state
            .slots
            .keys()
            .filter(|id| id.project == project && id.service == service)
            .cloned()
            .collect();
        if ids.is_empty() {
            if let Some(meta) = state.meta.get_mut(&svc_key(project, service)) {
                meta.state = "stopped".into();
            }
        }
        for id in ids {
            state.restart_after.remove(&id);
            if let Some(slot) = state.slots.get_mut(&id) {
                request_kill(slot, Intent::UserStop);
            }
        }
    }
    if action == "start" && kind_cron {
        state.restart_after.remove(&InstanceId {
            project: project.to_string(),
            service: service.to_string(),
            instance: 0,
        });
    }
    Ok(())
}

fn reconcile_service(state: &mut State, root: &Path, project: &str, service: &str, spec: &ServiceSpec) {
    let key = svc_key(project, service);
    let held = state.meta.get(&key).is_some_and(|meta| meta.held);
    if held || spec.desired == Desired::Stopped {
        stop_service(state, project, service, "stopped");
        return;
    }
    if state.meta.get(&key).is_some_and(|meta| !meta.reload.is_empty()) {
        advance_reload(state, root, project, service, spec);
        return;
    }
    let now = ZonedDateTime::now().datetime();
    let mark = minute_key(now);
    if !spec.cron_restart.trim().is_empty() {
        if let Ok(cron) = Cron::parse(&spec.cron_restart) {
            let seen = state.meta.get(&key).map(|meta| meta.restart_mark.clone()).unwrap_or_default();
            if cron.matches(now) && seen != mark && service_has_slot(state, project, service) {
                if let Some(meta) = state.meta.get_mut(&key) {
                    meta.restart_mark = mark;
                }
                let count = spec.instance_count();
                queue_reload(state, project, service, (0..count).collect());
                advance_reload(state, root, project, service, spec);
                return;
            }
        }
    }
    let count = spec.instance_count();
    let extra: Vec<InstanceId> = state
        .slots
        .keys()
        .filter(|id| id.project == project && id.service == service && id.instance >= count)
        .cloned()
        .collect();
    for id in extra {
        if let Some(slot) = state.slots.get_mut(&id) {
            request_kill(slot, Intent::UserStop);
        }
    }
    for instance in 0..count {
        let id = InstanceId {
            project: project.to_string(),
            service: service.to_string(),
            instance,
        };
        if state.slots.contains_key(&id) || state.idle.contains(&id) {
            continue;
        }
        if let Some(when) = state.restart_after.get(&id) {
            if Instant::now() < *when {
                if let Some(meta) = state.meta.get_mut(&key) {
                    meta.state = "backoff".into();
                }
                continue;
            }
        }
        state.restart_after.remove(&id);
        spawn_instance(state, root, project, service, spec, instance);
    }
}

fn reconcile_cron(state: &mut State, root: &Path, project: &str, service: &str, spec: &ServiceSpec) {
    let key = svc_key(project, service);
    let held = state.meta.get(&key).is_some_and(|meta| meta.held);
    if held || spec.desired == Desired::Stopped {
        stop_service(state, project, service, "stopped");
        return;
    }
    if service_has_slot(state, project, service) {
        if let Some(meta) = state.meta.get_mut(&key) {
            if meta.state != "stopping" {
                meta.state = "online".into();
            }
        }
        return;
    }
    let id = InstanceId {
        project: project.to_string(),
        service: service.to_string(),
        instance: 0,
    };
    if let Some(when) = state.restart_after.get(&id) {
        if Instant::now() < *when {
            if let Some(meta) = state.meta.get_mut(&key) {
                meta.state = "backoff".into();
            }
            return;
        }
        state.restart_after.remove(&id);
    }
    let now = ZonedDateTime::now().datetime();
    let mark = minute_key(now);
    let due = Cron::parse(&spec.schedule).ok().is_some_and(|cron| cron.matches(now));
    let (seen, run_now) = state
        .meta
        .get(&key)
        .map(|meta| (meta.cron_mark.clone(), meta.run_now))
        .unwrap_or_default();
    if run_now || (due && seen != mark) {
        if let Some(meta) = state.meta.get_mut(&key) {
            meta.cron_mark = mark;
            meta.run_now = false;
            meta.state = "launching".into();
        }
        spawn_instance(state, root, project, service, spec, 0);
        return;
    }
    if let Some(meta) = state.meta.get_mut(&key) {
        if meta.state != "errored" && meta.state != "backoff" {
            meta.state = "scheduled".into();
        }
    }
}

fn stop_service(state: &mut State, project: &str, service: &str, idle: &str) {
    let ids: Vec<_> = state
        .slots
        .keys()
        .filter(|id| id.project == project && id.service == service)
        .cloned()
        .collect();
    if ids.is_empty() {
        if let Some(meta) = state.meta.get_mut(&svc_key(project, service)) {
            if meta.state != "errored" {
                meta.state = idle.into();
            }
        }
    }
    for id in ids {
        if let Some(slot) = state.slots.get_mut(&id) {
            request_kill(slot, Intent::UserStop);
        }
    }
}

fn advance_reload(state: &mut State, root: &Path, project: &str, service: &str, spec: &ServiceSpec) {
    let key = svc_key(project, service);
    let Some(index) = state.meta.get(&key).and_then(|meta| meta.reload.first().copied()) else {
        return;
    };
    let id = InstanceId {
        project: project.to_string(),
        service: service.to_string(),
        instance: index,
    };
    let view = state.slots.get(&id).map(|slot| (slot.status, slot.fresh));
    match view {
        Some(("launching" | "stopping", _)) => {}
        Some(("online", true)) => {
            if let Some(meta) = state.meta.get_mut(&key) {
                if meta.reload.first() == Some(&index) {
                    meta.reload.remove(0);
                }
            }
        }
        Some(_) => {
            if let Some(slot) = state.slots.get_mut(&id) {
                request_kill(slot, Intent::Reload);
            }
        }
        None => spawn_instance(state, root, project, service, spec, index),
    }
}

fn queue_reload(state: &mut State, project: &str, service: &str, indexes: Vec<u32>) {
    if indexes.is_empty() {
        return;
    }
    let key = svc_key(project, service);
    if state.meta.get(&key).is_some_and(|meta| !meta.reload.is_empty()) {
        return;
    }
    for index in &indexes {
        let id = InstanceId {
            project: project.to_string(),
            service: service.to_string(),
            instance: *index,
        };
        if let Some(slot) = state.slots.get_mut(&id) {
            slot.fresh = false;
        }
    }
    state.meta.entry(key).or_default().reload = indexes;
}

fn promote_ready(state: &mut State, project: &str, service: &str, now: Instant) {
    let ids: Vec<InstanceId> = state
        .slots
        .keys()
        .filter(|id| id.project == project && id.service == service)
        .cloned()
        .collect();
    for id in ids {
        let Some(slot) = state.slots.get_mut(&id) else { continue };
        if slot.status == "launching" {
            let forced = slot.ready_deadline.is_some_and(|deadline| now >= deadline);
            if slot.ready || forced {
                slot.status = "online";
            }
        }
    }
}

fn sample_slots(state: &mut State, project: &str, service: &str, spec: &ServiceSpec) {
    let key = svc_key(project, service);
    if spec.watch {
        let sig = watch_signature(spec);
        let reload_now = {
            let meta = state.meta.entry(key.clone()).or_default();
            if !meta.watch_ready {
                meta.watch_sig = sig;
                meta.watch_ready = true;
                false
            } else if sig != 0 && sig != meta.watch_sig && meta.reload.is_empty() && spec.desired == Desired::Online && !meta.held {
                meta.watch_sig = sig;
                true
            } else {
                false
            }
        };
        if reload_now {
            queue_reload(state, project, service, (0..spec.instance_count()).collect());
        }
    }
    let limit = spec.memory_limit();
    let ids: Vec<InstanceId> = state
        .slots
        .keys()
        .filter(|id| id.project == project && id.service == service)
        .cloned()
        .collect();
    let mut over = None;
    let mut quota_stop: Option<InstanceId> = None;
    for id in ids {
        let Some(slot) = state.slots.get_mut(&id) else { continue };
        if slot.pid == 0 {
            continue;
        }
        let Some(sample) = stats::sample(slot.pid) else {
            slot.cpu = 0.0;
            continue;
        };
        if let Some(prev) = &slot.prev {
            slot.cpu = stats::percent(prev, &sample);
        }
        slot.memory = sample.rss;
        slot.prev = Some(sample);
        if state.budget.as_ref().is_some_and(|budget| budget.over_hard(project, id.instance, slot.memory, slot.cpu)) {
            quota_stop = Some(id.clone());
            break;
        }
        if let Some(limit) = limit {
            if slot.memory > limit && slot.status == "online" {
                slot.strikes = slot.strikes.saturating_add(1);
                if slot.strikes >= 2 {
                    slot.strikes = 0;
                    over = Some(id.instance);
                }
            } else {
                slot.strikes = 0;
            }
        }
    }
    if let Some(instance) = over {
        queue_reload(state, project, service, vec![instance]);
    }
    if let Some(id) = quota_stop {
        state.idle.insert(id.clone());
        if let Some(slot) = state.slots.get_mut(&id) {
            request_kill(slot, Intent::UserStop);
        }
        if let Some(meta) = state.meta.get_mut(&key) {
            meta.state = "errored".into();
        }
        tracing::warn!(project, service, instance = id.instance, "hard resource cap stopped a process");
    }
}

fn spawn_instance(state: &mut State, root: &Path, project: &str, service: &str, spec: &ServiceSpec, instance: u32) {
    let id = InstanceId {
        project: project.to_string(),
        service: service.to_string(),
        instance,
    };
    state.idle.remove(&id);
    if state.slots.contains_key(&id) {
        return;
    }
    if state.budget.as_ref().is_some_and(|budget| !budget.try_acquire(project)) {
        state.idle.insert(id);
        if let Some(meta) = state.meta.get_mut(&svc_key(project, service)) {
            meta.state = "errored".into();
        }
        tracing::warn!(project, service, instance, "resource cap refused a new process");
        return;
    }
    let Some(tx) = state.events.clone() else {
        if let Some(budget) = state.budget.clone() {
            budget.release(project);
        }
        return;
    };
    let (kill_tx, kill_rx) = oneshot::channel();
    let pm_id = state.next_pm_id;
    state.next_pm_id = state.next_pm_id.saturating_add(1);
    let wait_ready = spec.wait_ready;
    state.slots.insert(
        id.clone(),
        Slot {
            pm_id,
            pid: 0,
            status: "launching",
            started: Instant::now(),
            cpu: 0.0,
            memory: 0,
            prev: None,
            intent: Intent::Natural,
            fresh: true,
            ready: false,
            ready_deadline: wait_ready.then(|| Instant::now() + Duration::from_millis(spec.listen_timeout_ms.max(200))),
            kill: Some(kill_tx),
            strikes: 0,
        },
    );
    if let Some(meta) = state.meta.get_mut(&svc_key(project, service)) {
        if meta.state == "stopped" || meta.state == "scheduled" || meta.state.is_empty() {
            meta.state = "launching".into();
        }
    }
    let spec = spec.clone();
    let root = root.to_path_buf();
    let kill_timeout = Duration::from_millis(spec.kill_timeout_ms.max(200));
    tokio::spawn(async move {
        match launch(&spec, &root, &id, pm_id).await {
            Ok(mut child) => {
                let pid = child.id().unwrap_or(0);
                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                let _ = tx.send(Event::Spawned { id: id.clone(), pid }).await;
                if let Some(out) = stdout {
                    let tx = tx.clone();
                    let id = id.clone();
                    tokio::spawn(pump(out, "out", id, tx, spec.wait_ready));
                }
                if let Some(err) = stderr {
                    let tx = tx.clone();
                    let id = id.clone();
                    tokio::spawn(pump(err, "err", id, tx, false));
                }
                let started = Instant::now();
                let status = wait_child(&mut child, kill_rx, pid, kill_timeout).await;
                let code = status.and_then(|status| status.code());
                let _ = tx
                    .send(Event::Exited {
                        id,
                        code,
                        uptime_ms: started.elapsed().as_millis() as u64,
                    })
                    .await;
            }
            Err(error) => {
                let _ = tx
                    .send(Event::Log {
                        id: id.clone(),
                        stream: "err".into(),
                        text: error,
                    })
                    .await;
                let _ = tx
                    .send(Event::Exited {
                        id,
                        code: None,
                        uptime_ms: 0,
                    })
                    .await;
            }
        }
    });
}

async fn wait_child(
    child: &mut tokio::process::Child,
    mut kill_rx: oneshot::Receiver<()>,
    pid: u32,
    kill_timeout: Duration,
) -> Option<std::process::ExitStatus> {
    tokio::select! {
        status = child.wait() => status.ok(),
        _ = &mut kill_rx => {
            if pid != 0 {
                kill::gentle(pid);
            }
            match tokio::time::timeout(kill_timeout, child.wait()).await {
                Ok(Ok(status)) => Some(status),
                _ => {
                    if pid != 0 {
                        kill::force(pid);
                    }
                    let _ = child.kill().await;
                    match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                        Ok(Ok(status)) => Some(status),
                        _ => None,
                    }
                }
            }
        }
    }
}

async fn launch(spec: &ServiceSpec, _root: &Path, id: &InstanceId, pm_id: u64) -> Result<tokio::process::Child, String> {
    let (program, args) = command_line(spec);
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    apply_group(&mut cmd);
    if !spec.cwd.trim().is_empty() {
        cmd.current_dir(&spec.cwd);
    }
    // Deployment secrets belong to the approved target, never to every
    // process launched by the daemon.
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("PINGHUB_SECRET_") || upper.starts_with("PH_SECRET_")
            || upper.starts_with("PINGHUB_DEPLOYMENT_")
            || upper.starts_with("PINGHUB_PLUGIN_") || upper.starts_with("PINGHUB_HOSTINGER_")
            || upper.starts_with("PINGHUB_ADMIN_") || upper.starts_with("PINGHUB_VIEWER_") || upper == "PINGHUB_PUBLISH_TOKEN" {
            cmd.env_remove(key);
        }
    }
    for key in &spec.filter_env {
        cmd.env_remove(key);
    }
    for (key, value) in &spec.env {
        cmd.env(key, value);
    }
    if !spec.env_name.is_empty() {
        if let Some(profile) = spec.envs.get(&spec.env_name) {
            for (key, value) in profile {
                cmd.env(key, value);
            }
        }
    }
    cmd.env("PINGHUB_PROJECT", &id.project);
    cmd.env("PINGHUB_SERVICE", &id.service);
    cmd.env("PINGHUB_INSTANCE", id.instance.to_string());
    cmd.env("NODE_APP_INSTANCE", id.instance.to_string());
    cmd.env("PINGHUB_PM_ID", pm_id.to_string());
    if !spec.increment_var.trim().is_empty() {
        cmd.env(&spec.increment_var, id.instance.to_string());
    }
    cmd.spawn().map_err(|error| format!("spawn {program}: {error}"))
}

pub(crate) fn command_line(spec: &ServiceSpec) -> (String, Vec<String>) {
    let (program, args) = if spec.interpreter.trim().is_empty() {
        (spec.script.clone(), spec.args.clone())
    } else {
        let mut args = spec.interpreter_args.clone();
        args.push(spec.script.clone());
        args.extend(spec.args.iter().cloned());
        (spec.interpreter.clone(), args)
    };
    let program = resolve_program(&program, spec.cwd.trim());
    #[cfg(windows)]
    if needs_windows_shell(&program) {
        let mut line = quote_win(&program);
        for arg in &args {
            line.push(' ');
            line.push_str(&quote_win(arg));
        }
        return ("cmd.exe".into(), vec!["/D".into(), "/C".into(), line]);
    }
    (program, args)
}

/// A bare name such as `app` is not searched in the working directory by the OS.
/// A release binary, and on Windows its `.exe`, has to be chosen before spawn.
fn resolve_program(program: &str, cwd: &str) -> String {
    let path = Path::new(program);
    if path.is_absolute() {
        return existing_program(path).unwrap_or_else(|| program.to_string());
    }
    let rooted = !cwd.is_empty();
    let base = if rooted { Path::new(cwd) } else { Path::new(".") };
    let relative = program.starts_with('.') || program.contains('/') || program.contains('\\');
    if relative {
        return existing_program(&base.join(program)).unwrap_or_else(|| base.join(program).to_string_lossy().into_owned());
    }
    if rooted && !is_interpreter(program) {
        if let Some(found) = existing_program(&base.join(program)) {
            return found;
        }
    }
    program.to_string()
}

fn existing_program(path: &Path) -> Option<String> {
    if path.is_file() {
        return Some(path.to_string_lossy().into_owned());
    }
    for ext in ["exe", "cmd", "bat"] {
        let with = path.with_extension(ext);
        if with.is_file() {
            return Some(with.to_string_lossy().into_owned());
        }
    }
    None
}

fn is_interpreter(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "node" | "npm" | "npx" | "yarn" | "pnpm" | "pnpx" | "deno" | "bun"
            | "python" | "python3" | "java" | "php" | "php-fpm" | "dotnet" | "bundle"
            | "perl" | "rscript" | "julia" | "openresty" | "nginx"
    )
}

#[cfg(windows)]
fn needs_windows_shell(program: &str) -> bool {
    let lower = program.to_ascii_lowercase();
    // A same-named batch shim earlier on PATH must not change argv for an
    // explicitly selected executable (for example, Python with pyenv-win).
    if lower.ends_with(".exe") {
        return false;
    }
    if lower.ends_with(".cmd") || lower.ends_with(".bat") {
        return true;
    }
    let name = Path::new(program)
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if matches!(name.as_str(), "npm" | "npx" | "yarn" | "pnpm" | "pnpx" | "bundle" | "composer") {
        return true;
    }
    // Ruby and Composer install `bundle` and friends as `.bat` shims. CreateProcess will not run those.
    let Ok(path) = std::env::var("PATH") else { return false };
    for dir in std::env::split_paths(&path) {
        if dir.join(format!("{name}.exe")).is_file() {
            return false;
        }
        if dir.join(format!("{name}.cmd")).is_file() || dir.join(format!("{name}.bat")).is_file() {
            return true;
        }
    }
    false
}

#[cfg(windows)]
fn quote_win(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".into();
    }
    if arg.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

fn apply_group(cmd: &mut Command) {
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0000_0200);
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    let _ = cmd;
}

async fn pump<R: AsyncRead + Unpin>(reader: R, stream: &str, id: InstanceId, tx: mpsc::Sender<Event>, wait_ready: bool) {
    let mut reader = BufReader::new(reader);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        if !read_log_line(&mut reader, &mut buf).await.unwrap_or(false) {
            break;
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        let text = String::from_utf8_lossy(&buf);
        let text = text[..text.floor_char_boundary(LOG_LINE_BYTES)].to_owned();
        if wait_ready && text.to_ascii_lowercase().contains("ready") {
            let _ = tx.try_send(Event::Ready { id: id.clone() });
        }
        if tx
            .try_send(Event::Log {
                id: id.clone(),
                stream: stream.to_string(),
                text,
            })
            .is_err()
            && tx.is_closed()
        {
            break;
        }
    }
}

async fn read_log_line(reader: &mut (impl tokio::io::AsyncBufRead + Unpin), line: &mut Vec<u8>) -> std::io::Result<bool> {
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(!line.is_empty());
        }
        let end = chunk.iter().position(|&byte| byte == b'\n');
        let length = end.unwrap_or(chunk.len());
        let copy = length.min(LOG_LINE_BYTES.saturating_sub(line.len()));
        line.extend_from_slice(&chunk[..copy]);
        reader.consume(length + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(true);
        }
    }
}

fn request_kill(slot: &mut Slot, intent: Intent) {
    slot.intent = intent;
    slot.status = "stopping";
    if let Some(tx) = slot.kill.take() {
        let _ = tx.send(());
    }
}

fn service_has_slot(state: &State, project: &str, service: &str) -> bool {
    state.slots.keys().any(|id| id.project == project && id.service == service)
}

fn slot_of<'a>(state: &'a State, project: &str, service: &str, instance: u32) -> Option<&'a Slot> {
    state.slots.get(&InstanceId {
        project: project.to_string(),
        service: service.to_string(),
        instance,
    })
}

fn service_view(state: &State, project: &str, service: &str, spec: &ServiceSpec) -> ServiceView {
    let key = svc_key(project, service);
    let meta = state.meta.get(&key);
    let mut running = Vec::new();
    for instance in 0..spec.instance_count() {
        let id = InstanceId {
            project: project.to_string(),
            service: service.to_string(),
            instance,
        };
        let Some(slot) = state.slots.get(&id) else { continue };
        running.push(InstanceView {
            pm_id: slot.pm_id,
            instance,
            pid: slot.pid,
            status: slot.status.to_string(),
            cpu: slot.cpu,
            memory: slot.memory,
            uptime_ms: slot.started.elapsed().as_millis() as u64,
            restarts: meta.map(|item| item.restarts).unwrap_or(0),
            ready: slot.ready,
        });
    }
    let status = aggregate(spec, meta, &running);
    if running.is_empty() {
        running.push(InstanceView {
            pm_id: 0,
            instance: 0,
            pid: 0,
            status: status.clone(),
            cpu: 0.0,
            memory: 0,
            uptime_ms: 0,
            restarts: meta.map(|item| item.restarts).unwrap_or(0),
            ready: false,
        });
    }
    ServiceView {
        name: service.to_string(),
        spec: spec.clone(),
        status,
        restarts: meta.map(|item| item.restarts).unwrap_or(0),
        unstable: meta.map(|item| item.unstable).unwrap_or(0),
        last_exit: meta.and_then(|item| item.last_exit),
        next_run_unix_ms: next_fire(&spec.schedule),
        next_restart_unix_ms: next_fire(&spec.cron_restart),
        running,
    }
}

fn aggregate(spec: &ServiceSpec, meta: Option<&Meta>, running: &[InstanceView]) -> String {
    let live: Vec<&InstanceView> = running.iter().filter(|item| item.pid != 0 || item.status == "launching" || item.status == "stopping" || item.status == "online").collect();
    if live.iter().any(|item| item.status == "online") && live.iter().all(|item| item.status == "online") {
        return "online".into();
    }
    if live.iter().any(|item| item.status == "online") {
        return "degraded".into();
    }
    if live.iter().any(|item| item.status == "launching") {
        return "launching".into();
    }
    if live.iter().any(|item| item.status == "stopping") {
        return "stopping".into();
    }
    if let Some(meta) = meta {
        if !meta.state.is_empty() {
            return meta.state.clone();
        }
    }
    if spec.kind == Kind::Cron && spec.desired == Desired::Online {
        "scheduled".into()
    } else if spec.desired == Desired::Stopped {
        "stopped".into()
    } else {
        "stopped".into()
    }
}

fn next_fire(expr: &str) -> Option<u64> {
    let expr = expr.trim();
    if expr.is_empty() {
        return None;
    }
    let cron = Cron::parse(expr).ok()?;
    let next = cron.next_after(ZonedDateTime::now())?;
    Some(next.as_millisecond().max(0) as u64)
}

fn kind_rank(kind: &Kind) -> u8 {
    match kind {
        Kind::Frontend => 0,
        Kind::Backend => 1,
        Kind::Database => 2,
        Kind::Worker => 3,
        Kind::Cron => 4,
    }
}

fn svc_key(project: &str, service: &str) -> String {
    format!("{project}\u{1}{service}")
}

fn load_catalog(root: &Path) -> Result<Catalog, String> {
    let path = root.join("projects.yaml");
    if !path.exists() {
        return Ok(Catalog::default());
    }
    let text = std::fs::read_to_string(&path).map_err(|error| error.to_string())?;
    if text.trim().is_empty() {
        return Ok(Catalog::default());
    }
    serde_yaml::from_str(&text).map_err(|error| format!("projects.yaml: {error}"))
}

fn save_catalog(root: &Path, catalog: &Catalog) -> Result<(), String> {
    let yaml = serde_yaml::to_string(catalog).map_err(|error| error.to_string())?;
    let tmp = root.join("projects.yaml.tmp");
    std::fs::write(&tmp, yaml).map_err(|error| error.to_string())?;
    std::fs::rename(&tmp, root.join("projects.yaml")).map_err(|error| error.to_string())?;
    Ok(())
}

fn write_pid(root: &Path, id: &InstanceId, pid: u32) {
    let dir = root.join("pids");
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::write(dir.join(format!("{}-{}-{}.pid", id.project, id.service, id.instance)), pid.to_string());
}

fn clear_pid(root: &Path, id: &InstanceId) {
    let _ = std::fs::remove_file(root.join("pids").join(format!("{}-{}-{}.pid", id.project, id.service, id.instance)));
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|duration| duration.as_millis() as u64).unwrap_or(0)
}

fn watch_signature(spec: &ServiceSpec) -> u64 {
    let mut roots = spec.watch_paths.clone();
    if roots.is_empty() && !spec.cwd.trim().is_empty() {
        roots.push(spec.cwd.clone());
    }
    let mut acc = 0u64;
    let mut seen = 0u32;
    for root in roots {
        walk(Path::new(&root), spec, 0, &mut acc, &mut seen);
    }
    acc
}

fn walk(path: &Path, spec: &ServiceSpec, depth: u32, acc: &mut u64, seen: &mut u32) {
    if *seen > 4000 || depth > 8 {
        return;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || ignored(path, spec) {
        return;
    }
    if meta.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else { return };
        for entry in entries.flatten() {
            walk(&entry.path(), spec, depth + 1, acc, seen);
        }
        return;
    }
    *seen += 1;
    mix(acc, path.to_string_lossy().as_bytes());
    mix(acc, &meta.len().to_le_bytes());
    if let Ok(modified) = meta.modified() {
        if let Ok(duration) = modified.duration_since(UNIX_EPOCH) {
            mix(acc, &duration.as_secs().to_le_bytes());
        }
    }
}

fn ignored(path: &Path, spec: &ServiceSpec) -> bool {
    path.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        matches!(name.as_ref(), "node_modules" | ".git" | "target" | "dist" | "proc-logs" | ".pinghub")
            || spec.ignore_watch.iter().any(|pattern| name_match(&name, pattern))
            || name.ends_with(".log")
    })
}

fn name_match(name: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        name.ends_with(suffix)
    } else {
        name == pattern
    }
}

fn mix(acc: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *acc = acc.wrapping_mul(16777619) ^ u64::from(*byte);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn explicit_executables_keep_their_arguments_even_for_shim_names() {
        let mut spec = ServiceSpec::default();
        spec.script = r"C:\Program Files\tools\npm.EXE".into();
        spec.args = vec!["run".into(), "two words".into(), r#"a"b"#.into()];
        assert_eq!(command_line(&spec), (spec.script.clone(), spec.args.clone()));
        assert!(needs_windows_shell("npm"));
        assert!(needs_windows_shell("launch.cmd"));
        assert!(needs_windows_shell("python.bat"));
    }

    fn echo() -> ServiceSpec {
        let mut spec = ServiceSpec::default();
        spec.kind = Kind::Worker;
        spec.autorestart = false;
        spec.desired = Desired::Online;
        if cfg!(windows) {
            spec.script = "cmd.exe".into();
            spec.args = vec!["/D".into(), "/C".into(), "echo pinghub-proc-ok".into()];
        } else {
            spec.script = "echo".into();
            spec.args = vec!["pinghub-proc-ok".into()];
        }
        spec
    }

    fn sleeper() -> ServiceSpec {
        let mut spec = ServiceSpec::default();
        spec.kind = Kind::Worker;
        spec.autorestart = false;
        spec.desired = Desired::Online;
        if cfg!(windows) {
            spec.script = "ping".into();
            spec.args = vec!["-n".into(), "30".into(), "127.0.0.1".into()];
        } else {
            spec.script = "sleep".into();
            spec.args = vec!["30".into()];
        }
        spec.kill_timeout_ms = 1_500;
        spec
    }

    #[tokio::test]
    async fn runs_a_command_and_stops_another() {
        let root = std::env::temp_dir().join(format!("pinghub-sup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let supervisor = Supervisor::open(&root).unwrap();
        supervisor.upsert_project("shop", "grouped").unwrap();
        supervisor.upsert_service("shop", "once", echo()).unwrap();
        supervisor.upsert_service("shop", "stay", sleeper()).unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let running = supervisor.clone();
        let task = tokio::spawn(async move {
            running.run(async move { let _ = rx.await; }).await;
        });
        let mut saw = false;
        let mut stopped = false;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if supervisor.tail("shop", "once", 20).iter().any(|line| line.text.contains("pinghub-proc-ok")) {
                saw = true;
            }
            let stay_online = supervisor.list().into_iter().find(|project| project.name == "shop").and_then(|project| {
                project.services.into_iter().find(|service| service.name == "stay")
            });
            if let Some(service) = &stay_online {
                if service.running.iter().any(|item| item.pid != 0) {
                    supervisor.act("shop", Some("stay"), "stop", None, None).unwrap();
                }
                if service.status == "stopped" || service.running.iter().all(|item| item.pid == 0 && item.status == "stopped") {
                    stopped = true;
                }
            }
            if saw && stopped {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        let once = supervisor.list().into_iter().find(|project| project.name == "shop").and_then(|project| {
            project.services.into_iter().find(|service| service.name == "once")
        });
        let once = once.expect("once");
        assert_eq!(once.status, "stopped", "a clean exit with autorestart off stays down");
        assert!(once.restarts <= 1, "autorestart off spawned again, restarts={}", once.restarts);
        let _ = tx.send(());
        task.await.unwrap();
        assert!(saw, "stdout was captured");
        assert!(stopped, "stop ended the long process");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn stop_finishes_inside_the_shutdown_window() {
        let root = std::env::temp_dir().join(format!("pinghub-sup-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let supervisor = Supervisor::open(&root).unwrap();
        supervisor.upsert_project("shop", "").unwrap();
        let mut spec = sleeper();
        spec.kill_timeout_ms = 2_500;
        supervisor.upsert_service("shop", "stay", spec).unwrap();
        let (tx, rx) = oneshot::channel::<()>();
        let running = supervisor.clone();
        let task = tokio::spawn(async move {
            running.run(async move { let _ = rx.await; }).await;
        });
        let started = std::time::Instant::now();
        let mut stopped = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let service = supervisor.list().into_iter().find(|project| project.name == "shop").and_then(|project| {
                project.services.into_iter().find(|service| service.name == "stay")
            });
            if let Some(service) = service {
                if service.running.iter().any(|item| item.pid != 0) {
                    supervisor.act("shop", Some("stay"), "stop", None, None).unwrap();
                }
                if service.status == "stopped" {
                    stopped = true;
                    break;
                }
            }
        }
        let elapsed = started.elapsed();
        let _ = tx.send(());
        task.await.unwrap();
        assert!(stopped, "stop did not finish");
        assert!(elapsed < Duration::from_secs(8), "stop waited longer than the window: {elapsed:?}");
        assert_eq!(ServiceSpec::default().kill_timeout_ms, 10_000);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_binary_in_the_working_directory_is_the_program() {
        let root = std::env::temp_dir().join(format!("pinghub-sup-bin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = if cfg!(windows) { root.join("app.exe") } else { root.join("app") };
        std::fs::write(&file, b"x").unwrap();
        let resolved = resolve_program("app", &root.to_string_lossy());
        assert_eq!(Path::new(&resolved), file.as_path());
        let _ = std::fs::remove_dir_all(&root);
    }
}
