//! In-process workflow runner. The proxy never waits on it.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::{civil::DateTime, ZonedDateTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinSet;

use crate::cron::{self, Cron};
use crate::exec::{self, End, StepMark};
use crate::junit::Counts;
use crate::model::{
    default_timeout, merge_env, merge_pipeline, redact_context, redact_pipeline, starter, validate_name, valid_branch, Catalog, Context, Job, JobKind, Pipeline, Source, Step, Trigger,
};

pub(crate) struct Launch {
    pub approval: bool,
    pub reviewed_inputs: Vec<String>,
    pub state_dir: PathBuf,
    pub run_id: String,
    pub job: String,
    pub pipeline: String,
    pub steps: Vec<Step>,
    pub workspace: PathBuf,
    pub handoff: PathBuf,
    pub log_path: PathBuf,
    pub artifact_root: PathBuf,
    pub cache_root: PathBuf,
    pub env: BTreeMap<String, String>,
    pub timeout: Duration,
    pub source: Source,
    pub branch: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Running,
    Success,
    Failed,
    Canceled,
    Interrupted,
    Holding,
    Blocked,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRun {
    #[serde(default)]
    pub definition: String,
    #[serde(default)]
    pub source_label: String,
    #[serde(default)]
    pub context_name: String,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    request_key: String,
    #[serde(default)]
    scheduled_minute: Option<String>,
    pub id: String,
    pub pipeline: String,
    pub workflow: String,
    pub status: Status,
    pub branch: String,
    pub created_unix: u64,
    pub jobs: Vec<StoredJob>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promotion: Option<StoredPromotion>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredJob {
    #[serde(default)]
    pub reviewed_source: String,
    pub name: String,
    pub status: Status,
    #[serde(default)]
    pub requires: Vec<String>,
    pub kind: JobKind,
    pub timeout_secs: u64,
    pub steps: Vec<StoredStep>,
    #[serde(default)]
    pub tests: Counts,
    #[serde(default)]
    pub artifacts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredStep {
    pub step: Step,
    pub status: Status,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredPromotion {
    pub project: String,
    pub service: String,
    pub applied: bool,
    #[serde(default)]
    pub attempting: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PipelineSummary {
    pub name: String,
    pub description: String,
    pub source: String,
    pub detail: String,
    pub latest: Option<RunSummary>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunSummary {
    pub id: String,
    pub pipeline: String,
    pub workflow: String,
    pub status: Status,
    pub branch: String,
    pub created_unix: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextView {
    pub name: String,
    pub env: BTreeMap<String, String>,
}

type Promoter = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;

const MAX_ACTIVE_JOBS: usize = 4;
const MAX_PENDING_RUNS: usize = 128;

fn definition(catalog: &Catalog, name: &str) -> Option<String> {
    let pipeline = catalog.pipelines.get(name)?;
    let context = catalog.contexts.get(&pipeline.context);
    let bytes = serde_json::to_vec(&(pipeline, context)).ok()?;
    Some(format!("{:x}", Sha256::digest(bytes)))
}

fn active(run: &StoredRun) -> bool {
    matches!(run.status, Status::Running | Status::Queued)
}

fn busy(state: &State, name: &str) -> bool {
    state.runs.iter().any(|run| active(run) && run.pipeline == name)
}

struct State {
    enabled: bool,
    catalog: Catalog,
    runs: Vec<StoredRun>,
    next_id: u64,
    schedule_mark: BTreeMap<String, String>,
}

struct Inner {
    available: bool,
    root: PathBuf,
    state: Mutex<State>,
    notify: Notify,
    pids: Mutex<HashMap<(String, String), u32>>,
    promoter: Mutex<Option<Promoter>>,
}

#[derive(Clone)]
pub struct Hub {
    inner: Arc<Inner>,
}

pub const RUNS_DISABLED: &str = "CI/CD is off. Enable it to start new runs.";

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionStatus {
    pub available: bool,
    pub enabled: bool,
    pub active_runs: usize,
    pub queued_runs: usize,
}

impl ExecutionStatus {
    fn from_state(available: bool, state: &State) -> Self {
        let mut result = Self { available, enabled: state.enabled, active_runs: 0, queued_runs: 0 };
        for run in &state.runs {
            match run.status {
                Status::Running => result.active_runs += 1,
                Status::Queued => result.queued_runs += 1,
                _ => {}
            }
        }
        result
    }
}

impl Hub {
    pub fn inactive() -> Self {
        Self::from_parts(PathBuf::new(), false, State {
            enabled: false, catalog: Catalog::default(), runs: Vec::new(), next_id: 1, schedule_mark: BTreeMap::new(),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.lock().is_ok_and(|state| state.enabled)
    }

    pub fn execution_status(&self) -> ExecutionStatus {
        let state = self.inner.state.lock().unwrap_or_else(|error| error.into_inner());
        ExecutionStatus::from_state(self.inner.available, &state)
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<ExecutionStatus, String> {
        let mut state = self.lock()?;
        if state.enabled != enabled {
            atomic_write(&self.inner.root.join("cicd/enabled"), if enabled { b"true\n" } else { b"false\n" })
                .map_err(|error| format!("Could not save the CI/CD setting. {error}"))?;
            state.enabled = enabled;
            self.inner.notify.notify_one();
        }
        Ok(ExecutionStatus::from_state(true, &state))
    }

    pub fn configure(root: impl Into<PathBuf>, startup_default: bool) -> Result<Self, String> {
        let root = root.into();
        let enabled = match fs::read_to_string(root.join("cicd/enabled")) {
            Ok(value) if value.trim() == "true" => true,
            Ok(value) if value.trim() == "false" => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => startup_default,
            _ => {
                tracing::warn!("The saved CI/CD setting could not be read. Execution is off.");
                false
            }
        };
        Self::load(root, enabled)
    }

    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        Self::load(root.into(), true)
    }

    fn load(root: PathBuf, enabled: bool) -> Result<Self, String> {
        let catalog = load_catalog(&root)?;
        let mut runs = load_runs(&root);
        for run in &mut runs {
            let lost_worker = run.jobs.iter().any(|j| j.status == Status::Running);
            let uncertain = run.promotion.as_ref().is_some_and(|p| p.attempting && !p.applied);
            let changed = active(run) && definition(&catalog, &run.pipeline).as_ref() != Some(&run.definition);
            if lost_worker || uncertain || changed {
                run.status = Status::Interrupted;
                if let Some(promotion) = run.promotion.as_mut().filter(|p| p.attempting) {
                    promotion.attempting = false;
                    promotion.error = "Promotion was interrupted. Verify the deployment before rerunning.".into();
                }
                settle(run);
                save_run(&root, run)?;
            }
        }
        let next_id = runs.iter().filter_map(|run| run.id.strip_prefix('r')?.parse::<u64>().ok()).max().unwrap_or(0) + 1;
        let next_id = fs::read_to_string(root.join("cicd/next-run-id")).ok()
            .and_then(|value| value.trim().parse::<u64>().ok()).unwrap_or(1).max(next_id);
        if enabled {
            atomic_write(&root.join("cicd/next-run-id"), next_id.to_string().as_bytes())?;
            prune_disk(&root, &mut runs);
        }
        let mut schedule_mark = load_schedule(&root);
        for run in &runs {
            if let Some(mark) = &run.scheduled_minute {
                schedule_mark.insert(run.pipeline.clone(), mark.clone());
            }
        }
        Ok(Self::from_parts(root, true, State { enabled, catalog, runs, next_id, schedule_mark }))
    }

    fn from_parts(root: PathBuf, available: bool, state: State) -> Self {
        Self {
            inner: Arc::new(Inner {
                available,
                root,
                state: Mutex::new(state),
                notify: Notify::new(),
                pids: Mutex::new(HashMap::new()),
                promoter: Mutex::new(None),
            }),
        }
    }

    pub fn set_promoter(&self, promoter: Promoter) {
        *self.inner.promoter.lock().expect("cicd promoter") = Some(promoter);
    }

    /// Coordinate the pipeline worker without reserving a runner thread while idle.
    pub async fn serve(&self, shutdown: impl std::future::Future<Output = ()> + Send) {
        if !self.inner.available {
            return;
        }
        tokio::pin!(shutdown);
        loop {
            if !self.needs_worker() {
                tokio::select! {
                    _ = &mut shutdown => return,
                    _ = self.inner.notify.notified() => continue,
                }
            }
            let (stop, signal) = oneshot::channel();
            let hub = self.clone();
            let mut worker = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(hub.work(signal));
                Ok(())
            });
            tokio::select! {
                _ = &mut shutdown => {
                    let _ = stop.send(());
                    let _ = worker.await;
                    return;
                }
                result = &mut worker => {
                    if !matches!(result, Ok(Ok(()))) {
                        tracing::error!(?result, "Pipeline worker failed");
                        tokio::select! {
                            _ = &mut shutdown => return,
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        }
                    }
                }
            }
        }
    }

    async fn work(&self, mut shutdown: oneshot::Receiver<()>) {
        let mut jobs = JoinSet::new();
        let mut prune_at = std::time::Instant::now();
        loop {
            if !matches!(shutdown.try_recv(), Err(oneshot::error::TryRecvError::Empty)) {
                self.interrupt();
                return;
            }
            if self.is_enabled() && std::time::Instant::now() >= prune_at {
                if let Ok(mut state) = self.lock() { prune_disk(&self.inner.root, &mut state.runs); }
                prune_at = std::time::Instant::now() + Duration::from_secs(3600);
            }
            for launch in self.prepare(ZonedDateTime::now().datetime()) {
                let hub = self.clone();
                jobs.spawn(async move { exec::execute(&hub, launch).await });
            }
            let enabled = self.is_enabled();
            if jobs.is_empty() && !self.needs_worker() {
                return;
            }
            tokio::select! {
                _ = &mut shutdown => {
                    self.interrupt();
                    return;
                }
                _ = self.inner.notify.notified() => {}
                Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                    if let Err(error) = result {
                        tracing::error!(%error, "A pipeline job stopped unexpectedly");
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(1)), if enabled => {}
            }
        }
    }

    fn needs_worker(&self) -> bool {
        self.lock().is_ok_and(|state| state.enabled || state.runs.iter().any(|run| run.status == Status::Running))
    }

    pub async fn drive(&self) {
        for _ in 0..40 {
            let launches = self.prepare(ZonedDateTime::now().datetime());
            if launches.is_empty() && !self.has_running() {
                return;
            }
            let mut tasks = Vec::new();
            for launch in launches {
                let hub = self.clone();
                tasks.push(tokio::spawn(async move { exec::execute(&hub, launch).await }));
            }
            if tasks.is_empty() {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            for task in tasks {
                let _ = task.await;
            }
        }
    }

    pub fn schedule_at(&self, when: DateTime) -> usize {
        let Ok(mut state) = self.lock() else { return 0 };
        if !state.enabled {
            return 0;
        }
        schedule_locked(&self.inner.root, &mut state, when)
    }

    pub fn list(&self) -> Vec<PipelineSummary> {
        let Ok(state) = self.lock() else { return Vec::new() };
        state
            .catalog
            .pipelines
            .iter()
            .map(|(name, pipeline)| PipelineSummary {
                name: name.clone(),
                description: pipeline.description.clone(),
                source: match &pipeline.source {
                    Source::Git { .. } => "git".into(),
                    Source::Path { .. } => "path".into(),
                },
                detail: match &pipeline.source {
                    Source::Git { url, branch } => format!("{url} {branch}"),
                    Source::Path { path } => path.clone(),
                },
                latest: state.runs.iter().rev().find(|run| &run.pipeline == name).map(summary_of),
            })
            .collect()
    }

    pub fn pipeline_definition(&self, name: &str) -> Result<Pipeline, String> {
        let state = self.lock()?;
        let pipeline = state.catalog.pipelines.get(name).ok_or_else(|| "pipeline not found".to_string())?;
        Ok(redact_pipeline(pipeline))
    }

    pub fn pipeline_yaml(&self, name: &str) -> Result<String, String> {
        serde_yaml::to_string(&self.pipeline_definition(name)?).map_err(|error| error.to_string())
    }

    pub fn save_pipeline_yaml(&self, name: &str, yaml: &str) -> Result<(), String> {
        validate_name(name)?;
        let incoming: Pipeline = serde_yaml::from_str(yaml).map_err(|error| error.to_string())?;
        let mut state = self.lock()?;
        if busy(&state, name) { return Err("Finish or cancel active and queued runs before editing the pipeline.".into()); }
        let previous = state.catalog.pipelines.get(name).cloned();
        let pipeline = merge_pipeline(previous.as_ref(), incoming)?;
        if !pipeline.context.is_empty() && !state.catalog.contexts.contains_key(&pipeline.context) {
            return Err(format!("context `{}` is missing", pipeline.context));
        }
        let mut catalog = state.catalog.clone();
        catalog.pipelines.insert(name.to_string(), pipeline);
        save_catalog(&self.inner.root, &catalog)?;
        state.catalog = catalog;
        Ok(())
    }

    pub fn delete_pipeline(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock()?;
        if busy(&state, name) { return Err("Finish or cancel active and queued runs before deletion.".into()); }
        let mut catalog = state.catalog.clone();
        if catalog.pipelines.remove(name).is_none() {
            return Err("pipeline not found".into());
        }
        save_catalog(&self.inner.root, &catalog)?;
        state.catalog = catalog;
        Ok(())
    }

    pub fn create_starter(&self, name: &str, description: &str, source: Source, project: &str, service: &str) -> Result<(), String> {
        validate_name(name)?;
        let pipeline = starter(description, source, project, service)?;
        let mut state = self.lock()?;
        if state.catalog.pipelines.contains_key(name) {
            return Err("pipeline already exists".into());
        }
        let mut catalog = state.catalog.clone();
        catalog.pipelines.insert(name.to_string(), pipeline);
        save_catalog(&self.inner.root, &catalog)?;
        state.catalog = catalog;
        Ok(())
    }

    pub fn enqueue(&self, name: &str, workflow: Option<&str>, branch: Option<&str>) -> Result<String, String> {
        self.enqueue_once(name, workflow, branch, None)
    }

    pub fn enqueue_once(&self, name: &str, workflow: Option<&str>, branch: Option<&str>, key: Option<&str>) -> Result<String, String> {
        let mut state = self.lock()?;
        if !state.enabled { return Err(RUNS_DISABLED.into()); }
        let request_key = if let Some(key) = key {
            if key.is_empty() || key.len() > 128 { return Err("Invalid idempotency key".into()); }
            let digest = format!("{:x}", Sha256::digest(key.as_bytes()));
            if let Some(run) = state.runs.iter().find(|r| r.pipeline == name && r.request_key == digest) {
                if workflow.is_some_and(|v| v != run.workflow) || branch.is_some_and(|v| v != run.branch) {
                    return Err("The idempotency key was used for another request.".into());
                }
                return Ok(run.id.clone());
            }
            digest
        } else { String::new() };
        let id = enqueue_locked(&self.inner.root, &mut state, name, workflow, branch, None, request_key, None)?;
        drop(state);
        self.inner.notify.notify_one();
        Ok(id)
    }

    pub fn rerun(&self, id: &str, from_failed: bool) -> Result<String, String> {
        let mut state = self.lock()?;
        let (pipeline, workflow, branch) = {
            let run = state.runs.iter().find(|run| run.id == id).ok_or("run not found")?;
            if matches!(run.status, Status::Queued | Status::Running) { return Err("the run is still active".into()); }
            (run.pipeline.clone(), run.workflow.clone(), run.branch.clone())
        };
        let from = if from_failed { Some(id) } else { None };
        let branch = if branch.is_empty() { None } else { Some(branch.as_str()) };
        let new_id = enqueue_locked(&self.inner.root, &mut state, &pipeline, Some(&workflow), branch, from, String::new(), None)?;
        drop(state);
        self.inner.notify.notify_one();
        Ok(new_id)
    }

    pub fn webhook(&self, name: &str, body: &[u8], signature: &str) -> Result<String, String> {
        if body.len() > crate::MAX_WEBHOOK_BYTES {
            return Err("webhook body too large".into());
        }
        let mut state = self.lock()?;
        let pipeline = state.catalog.pipelines.get(name).cloned().ok_or("pipeline not found")?;
        let secret = pipeline
            .triggers
            .iter()
            .find_map(|trigger| match trigger {
                Trigger::Webhook { secret } => Some(secret.clone()),
                _ => None,
            })
            .ok_or("this pipeline has no webhook")?;
        let mac = hmac_sha256(secret.as_bytes(), body);
        let provided = decode_sig(signature).unwrap_or([0u8; 32]);
        if !bool::from(mac.ct_eq(&provided)) {
            return Err("bad signature".into());
        }
        let branch = hook_branch(body)?;
        let id = enqueue_locked(&self.inner.root, &mut state, name, None, branch.as_deref(), None, String::new(), None)?;
        drop(state);
        self.inner.notify.notify_one();
        Ok(id)
    }

    pub fn list_runs(&self, pipeline: &str) -> Result<Vec<RunSummary>, String> {
        let state = self.lock()?;
        Ok(state.runs.iter().rev().filter(|run| pipeline.is_empty() || run.pipeline == pipeline).map(summary_of).collect())
    }

    pub fn get_run(&self, id: &str) -> Result<StoredRun, String> {
        let state = self.lock()?;
        state.runs.iter().find(|run| run.id == id).cloned().ok_or_else(|| "run not found".into())
    }

    pub fn job_log(&self, id: &str, job: &str, tail: usize) -> Result<String, String> {
        let state = self.lock()?;
        let run = state.runs.iter().find(|run| run.id == id).ok_or("run not found")?;
        if !run.jobs.iter().any(|item| item.name == job) {
            return Err("job not found".into());
        }
        let path = self.inner.root.join("cicd/logs").join(id).join(format!("{job}.log"));
        drop(state);
        Ok(tail_file(&path, tail))
    }

    pub fn cancel(&self, id: &str) -> Result<(), String> {
        self.stop(id, Status::Canceled)
    }

    pub(crate) fn hold(&self, launch: &Launch, source: String) -> Result<(), String> {
        let mut state = self.lock()?;
        let run = state.runs.iter_mut().find(|r| r.id == launch.run_id && r.status == Status::Running)
            .ok_or("The run has stopped.")?;
        let mut next = run.clone();
        let job = next.jobs.iter_mut().find(|j| j.name == launch.job && j.status == Status::Running)
            .ok_or("The job has stopped.")?;
        job.reviewed_source = source;
        job.status = Status::Holding;
        save_run(&self.inner.root, &next)?;
        *run = next;
        Ok(())
    }

    pub fn approve(&self, id: &str, job: &str) -> Result<(), String> {
        let mut state = self.lock()?;
        let run = state.runs.iter_mut().find(|run| run.id == id).ok_or("run not found")?;
        if matches!(run.status, Status::Canceled | Status::Interrupted | Status::Success | Status::Failed) {
            return Err("run has stopped".into());
        }
        let found = run.jobs.iter_mut().find(|item| item.name == job).ok_or("job not found")?;
        if found.reviewed_source.is_empty() {
            return Err("This approval has no verified source. Cancel and rerun it.".into());
        }
        if found.kind != JobKind::Approval || found.status != Status::Holding {
            return Err("that job is not waiting for approval".into());
        }
        let mut candidate = run.clone();
        candidate.jobs.iter_mut().find(|item| item.name == job).unwrap().status = Status::Success;
        settle(&mut candidate);
        save_run(&self.inner.root, &candidate)?;
        *run = candidate;
        drop(state);
        self.inner.notify.notify_one();
        Ok(())
    }

    pub fn contexts(&self) -> Result<Vec<ContextView>, String> {
        let state = self.lock()?;
        Ok(state
            .catalog
            .contexts
            .iter()
            .map(|(name, context)| ContextView { name: name.clone(), env: redact_context(context).env })
            .collect())
    }

    pub fn save_context(&self, name: &str, env: BTreeMap<String, String>) -> Result<(), String> {
        validate_name(name)?;
        let mut state = self.lock()?;
        if state.catalog.pipelines.iter().any(|(id, pipeline)| pipeline.context == name && busy(&state, id)) {
            return Err("Finish or cancel the runs using this context before editing it.".into());
        }
        let previous = state.catalog.contexts.get(name).cloned().unwrap_or_default();
        let merged = merge_env(&previous.env, env)?;
        let mut catalog = state.catalog.clone();
        catalog.contexts.insert(name.to_string(), Context { env: merged });
        save_catalog(&self.inner.root, &catalog)?;
        state.catalog = catalog;
        Ok(())
    }

    pub fn delete_context(&self, name: &str) -> Result<(), String> {
        let mut state = self.lock()?;
        if state.catalog.pipelines.values().any(|pipeline| pipeline.context == name) {
            return Err("a pipeline still uses this context".into());
        }
        let mut catalog = state.catalog.clone();
        if catalog.contexts.remove(name).is_none() {
            return Err("context not found".into());
        }
        save_catalog(&self.inner.root, &catalog)?;
        state.catalog = catalog;
        Ok(())
    }

    pub fn artifact(&self, id: &str, job: &str, path: &str) -> Result<Vec<u8>, String> {
        let state = self.lock()?;
        let run = state.runs.iter().find(|run| run.id == id).ok_or("run not found")?;
        let job_state = run.jobs.iter().find(|item| item.name == job).ok_or("job not found")?;
        let wanted = path.replace('\\', "/");
        if !job_state.artifacts.iter().any(|name| name == &wanted) {
            return Err("artifact not found".into());
        }
        let file = crate::exec::joined(&self.inner.root.join("cicd/artifacts").join(id).join(job), &wanted)?;
        let bytes = fs::read(&file).map_err(|_| "artifact not found".to_string())?;
        if bytes.len() > 32 * 1024 * 1024 {
            return Err("artifact is over the 32 MiB cap".into());
        }
        Ok(bytes)
    }

    pub fn badge_svg(&self, name: &str) -> Result<String, String> {
        let state = self.lock()?;
        if !state.catalog.pipelines.contains_key(name) {
            return Err("pipeline not found".into());
        }
        let status = state.runs.iter().rev().find(|run| run.pipeline == name).map(|run| run.status);
        Ok(render_badge(status))
    }

    pub(crate) fn job_should_stop(&self, run_id: &str) -> bool {
        self.lock().ok().and_then(|state| state.runs.iter().find(|run| run.id == run_id).map(|run| matches!(run.status, Status::Canceled | Status::Interrupted))).unwrap_or(true)
    }

    pub(crate) fn note_pid(&self, run_id: &str, job: &str, pid: u32) -> bool {
        let Ok(state) = self.lock() else { return false };
        if !state.runs.iter().any(|run| run.id == run_id && run.status == Status::Running) {
            return false;
        }
        self.inner.pids.lock().expect("cicd pids").insert((run_id.into(), job.into()), pid);
        true
    }

    pub(crate) fn clear_pid(&self, run_id: &str, job: &str) {
        self.inner.pids.lock().expect("cicd pids").remove(&(run_id.into(), job.into()));
    }

    pub(crate) fn mark_step(&self, run_id: &str, job: &str, index: usize, mark: StepMark, detail: &str) -> Result<(), String> {
        let mut state = self.lock()?;
        let run = state.runs.iter_mut().find(|run| run.id == run_id && run.status == Status::Running)
            .ok_or("Run has stopped.")?;
        let mut next = run.clone();
        let step = next.jobs.iter_mut().find(|item| item.name == job)
            .and_then(|j| j.steps.get_mut(index)).ok_or("Missing job step.")?;
        step.status = match mark {
            StepMark::Running => Status::Running,
            StepMark::Success => Status::Success,
            StepMark::Failed => Status::Failed,
        };
        step.detail = detail.chars().take(400).collect();
        save_run(&self.inner.root, &next)?;
        *run = next;
        Ok(())
    }

    pub(crate) fn note_tests(&self, run_id: &str, job: &str, counts: Counts) {
        let Ok(mut state) = self.lock() else { return };
        if let Some(job) = state.runs.iter_mut().find(|run| run.id == run_id).and_then(|run| run.jobs.iter_mut().find(|item| item.name == job)) {
            job.tests = counts;
        }
    }

    pub(crate) fn note_artifacts(&self, run_id: &str, job: &str, names: Vec<String>) {
        let Ok(mut state) = self.lock() else { return };
        if let Some(job) = state.runs.iter_mut().find(|run| run.id == run_id).and_then(|run| run.jobs.iter_mut().find(|item| item.name == job)) {
            job.artifacts = names;
        }
    }

    pub(crate) fn note_promotion(&self, run_id: &str, project: &str, service: &str) -> Result<(), String> {
        let mut state = self.lock()?;
        let run = state.runs.iter_mut().find(|run| run.id == run_id && run.status == Status::Running)
            .ok_or("Run has stopped.")?;
        let mut next = run.clone();
        if next.promotion.is_some() { return Err("Only one promotion per workflow is supported.".into()); }
        next.promotion = Some(StoredPromotion { project: project.into(), service: service.into(), applied: false, attempting: false, error: String::new() });
        save_run(&self.inner.root, &next)?;
        *run = next;
        Ok(())
    }

    pub(crate) fn finish_job(&self, launch: &Launch, end: End) {
        let mut promotion = None;
        {
            let Ok(mut state) = self.lock() else { return };
            let Some(run) = state.runs.iter_mut().find(|run| run.id == launch.run_id) else { return };
            let stopping = matches!(run.status, Status::Canceled | Status::Interrupted);
            if let Some(job) = run.jobs.iter_mut().find(|job| job.name == launch.job) {
                job.status = if stopping {
                    run.status
                } else {
                    match end {
                        End::Success => Status::Success,
                        End::Failed => Status::Failed,
                        End::Stopped => Status::Canceled,
                    }
                };
            }
            settle(run);
            if run.status == Status::Success {
                if let Some(promo) = run.promotion.as_mut() {
                    if !promo.applied && !promo.attempting && promo.error.is_empty() {
                        promo.attempting = true;
                        run.status = Status::Running;
                        promotion = Some((promo.project.clone(), promo.service.clone()));
                    }
                }
            }
            let snapshot = run.clone();
            if let Err(error) = save_run(&self.inner.root, &snapshot) {
                run.status = Status::Interrupted;
                settle(run);
                tracing::error!(%error, "pipeline outcome could not be saved, execution interrupted");
                return;
            }
        }
        self.inner.notify.notify_one();
        if let Some((project, service)) = promotion {
            self.apply_promotion(&launch.run_id, &project, &service);
        }
    }

    fn apply_promotion(&self, run_id: &str, project: &str, service: &str) {
        if !self.lock().is_ok_and(|state| state.runs.iter().any(|run| {
            run.id == run_id && run.status == Status::Running && run.promotion.as_ref().is_some_and(|item| item.attempting)
        })) {
            return;
        }
        let promoter = self.inner.promoter.lock().expect("cicd promoter").clone();
        let result = promoter.ok_or_else(|| "promotion is unavailable".to_string())
            .and_then(|promote| promote(project, service));
        let Ok(mut state) = self.lock() else { return };
        let Some(run) = state.runs.iter_mut().find(|run| run.id == run_id) else { return };
        let Some(promo) = run.promotion.as_mut() else { return };
        promo.attempting = false;
        promo.applied = result.is_ok();
        if let Err(error) = result {
            promo.error = error.chars().take(400).collect();
        }
        settle(run);
        if let Err(error) = save_run(&self.inner.root, run) {
            tracing::error!(%error, "promotion outcome could not be saved");
        }
        self.inner.notify.notify_one();
    }

    fn prepare(&self, now: DateTime) -> Vec<Launch> {
        let Ok(mut state) = self.lock() else { return Vec::new() };
        if !state.enabled && !state.runs.iter().any(|run| run.status == Status::Running) {
            return Vec::new();
        }
        if state.enabled { schedule_locked(&self.inner.root, &mut state, now); }
        let before: Vec<_> = state.runs.iter().enumerate().filter(|(_, run)| active(run))
            .map(|(index, run)| (index, run.clone())).collect();
        if before.is_empty() { return Vec::new(); }
        if state.enabled { start_queued(&mut state); }
        let mut free = MAX_ACTIVE_JOBS.saturating_sub(before.iter().map(|(_, run)|
            run.jobs.iter().filter(|job| job.status == Status::Running).count()).sum());
        let mut plans = Vec::new();
        for run in &mut state.runs {
            if run.status != Status::Running {
                continue;
            }
            block_dependents(run);
            let running_jobs = run.jobs.iter().filter(|job| job.status == Status::Running).count();
            let mut slots = 2usize.saturating_sub(running_jobs);
            let ready: Vec<String> = run
                .jobs
                .iter()
                .filter(|job| job.status == Status::Queued && deps_met(job, &run.jobs))
                .map(|job| job.name.clone())
                .collect();
            for name in ready {
                if slots == 0 || free == 0 {
                    break;
                }
                let Some(job) = run.jobs.iter_mut().find(|job| job.name == name) else { continue };
                job.status = Status::Running;
                slots -= 1;
                free -= 1;
                plans.push((run.id.clone(), name));
            }
        }
        let mut launches = Vec::new();
        for (run_id, job_name) in plans {
            match build_launch(&state, &self.inner.root, &run_id, &job_name) {
                Some(launch) => launches.push(launch),
                None => {
                    if let Some(job) = state.runs.iter_mut().find(|run| run.id == run_id).and_then(|run| run.jobs.iter_mut().find(|job| job.name == job_name)) {
                        job.status = Status::Failed;
                        if let Some(step) = job.steps.first_mut() {
                            step.status = Status::Failed;
                            step.detail = "context is missing".into();
                        }
                    }
                }
            }
        }
        for run in &mut state.runs {
            if run.status == Status::Running {
                settle(run);
            }
        }
        for (index, old) in before {
            let run = &mut state.runs[index];
            if old.status == run.status && old.jobs.iter().map(|job| job.status).eq(run.jobs.iter().map(|job| job.status)) {
                continue;
            }
            if let Err(error) = save_run(&self.inner.root, run) {
                launches.retain(|launch| launch.run_id != old.id);
                *run = old;
                tracing::error!(%error, "could not persist job claim, no work launched for this run");
            }
        }
        launches
    }

    fn stop(&self, id: &str, status: Status) -> Result<(), String> {
        let mut state = self.lock()?;
        let run = state.runs.iter_mut().find(|run| run.id == id).ok_or("run not found")?;
        if matches!(run.status, Status::Success | Status::Failed | Status::Canceled | Status::Interrupted) {
            return Err("run has stopped".into());
        }
        if run.promotion.as_ref().is_some_and(|promotion| promotion.attempting) {
            return Err("deployment promotion is in progress; verify its outcome from the run".into());
        }
        let mut candidate = run.clone();
        candidate.status = status;
        settle(&mut candidate);
        save_run(&self.inner.root, &candidate)?;
        *run = candidate;
        drop(state);
        self.kill_run(id);
        self.inner.notify.notify_one();
        Ok(())
    }

    fn interrupt(&self) {
        let Ok(mut state) = self.lock() else { return };
        let mut ids = Vec::new();
        let enabled = state.enabled;
        for run in &mut state.runs {
            if run.status == Status::Running || (enabled && run.status == Status::Queued) {
                run.status = Status::Interrupted;
                settle(run);
                ids.push(run.id.clone());
                let _ = save_run(&self.inner.root, run);
            }
        }
        drop(state);
        for id in ids {
            self.kill_run(&id);
        }
    }

    fn kill_run(&self, id: &str) {
        let pids: Vec<u32> = self
            .inner
            .pids
            .lock()
            .expect("cicd pids")
            .iter()
            .filter(|((run, _), _)| run == id)
            .map(|(_, pid)| *pid)
            .collect();
        for pid in pids {
            exec::kill_tree(pid);
        }
    }

    fn has_running(&self) -> bool {
        self.lock().ok().is_some_and(|state| state.runs.iter().any(|run| run.jobs.iter().any(|job| job.status == Status::Running)))
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>, String> {
        if !self.inner.available {
            return Err("pipelines are not available".into());
        }
        Ok(self.inner.state.lock().unwrap_or_else(|error| error.into_inner()))
    }
}

fn start_queued(state: &mut State) {
    let mut running_count: BTreeMap<String, u32> = BTreeMap::new();
    for run in &state.runs {
        if run.status == Status::Running {
            *running_count.entry(run.pipeline.clone()).or_default() += 1;
        }
    }
    for run in state.runs.iter_mut().filter(|run| run.status == Status::Queued) {
        let cap = state.catalog.pipelines.get(&run.pipeline).map_or(1, |pipeline| pipeline.concurrency);
        let used = running_count.entry(run.pipeline.clone()).or_default();
        if *used < cap {
            run.status = Status::Running;
            *used += 1;
        }
    }
}

fn schedule_locked(root: &Path, state: &mut State, now: DateTime) -> usize {
    let key = cron::minute_key(now);
    let names: Vec<String> = state.catalog.pipelines.keys().cloned().collect();
    let mut added = 0;
    for name in names {
        let Some(pipeline) = state.catalog.pipelines.get(&name).cloned() else { continue };
        let due = pipeline.triggers.iter().any(|trigger| match trigger {
            Trigger::Schedule { cron } => Cron::parse(cron).is_ok_and(|cron| cron.matches(now)),
            _ => false,
        });
        if !due || state.schedule_mark.get(&name) == Some(&key) {
            continue;
        }
        match enqueue_locked(root, state, &name, None, None, None, String::new(), Some(key.clone())) {
            Ok(_) => {
                state.schedule_mark.insert(name.clone(), key.clone());
                added += 1;
            }
            Err(error) => tracing::error!(%error, "scheduled admission failed"),
        }
    }
    added
}

fn enqueue_locked(root: &Path, state: &mut State, name: &str, workflow: Option<&str>, branch: Option<&str>,
    from_run: Option<&str>, request_key: String, scheduled_minute: Option<String>) -> Result<String, String> {
    if !state.enabled {
        return Err(RUNS_DISABLED.into());
    }
    let pipeline = state.catalog.pipelines.get(name).cloned().ok_or("pipeline not found")?;
    if !pipeline.context.is_empty() && !state.catalog.contexts.contains_key(&pipeline.context) {
        return Err(format!("context `{}` is missing", pipeline.context));
    }
    let chosen = match workflow {
        Some(wanted) => pipeline.workflows.iter().find(|item| item.name == wanted).cloned().ok_or("workflow not found")?,
        None => pipeline.workflows.first().cloned().ok_or("a pipeline needs a workflow")?,
    };
    let branch = match branch {
        Some(value) => {
            if !valid_branch(value) {
                return Err("branch is not allowed".into());
            }
            value.to_string()
        }
        None => match &pipeline.source {
            Source::Git { branch, .. } => branch.clone(),
            Source::Path { .. } => String::new(),
        },
    };
    if state.runs.iter().filter(|r| active(r)).count() >= MAX_PENDING_RUNS {
        return Err("The CI/CD queue is full.".into());
    }
    let definition = definition(&state.catalog, name).ok_or("Cannot bind the pipeline definition")?;
    let previous = from_run.and_then(|id| state.runs.iter().find(|run| run.id == id && run.definition == definition).cloned());
    let id = format!("r{}", state.next_id);
    let next_id = state.next_id.checked_add(1).ok_or("Run counter exhausted")?;
    let public_id = id.clone();
    let mut jobs = Vec::new();
    for job in &chosen.jobs {
        let work_is_reusable = matches!(pipeline.source, Source::Path { .. })
            && chosen.jobs.iter().flat_map(|job| &job.steps).all(|step| !matches!(
                step, Step::AttachWorkspace | Step::PersistToWorkspace { .. } | Step::StoreArtifacts { .. } | Step::Promote { .. }
            ));
        // A rerun has its own approval and must not inherit a prior decision.
        let skipped = work_is_reusable && !chosen.jobs.iter().any(|j| j.kind == JobKind::Approval) && previous.as_ref().is_some_and(|earlier| {
            earlier.jobs.iter().any(|item| item.name == job.name && item.status == Status::Success
                && item.steps.iter().map(|stored| &stored.step).eq(job.steps.iter()))
                && !ancestor_failed(&job.name, &chosen.jobs, &earlier.jobs)
        });
        let status = if skipped { Status::Skipped } else { Status::Queued };
        jobs.push(stored_job(job, status));
    }
    let run = StoredRun {
        id, definition, request_key, scheduled_minute,
        context_name: pipeline.context.clone(),
        targets: chosen.jobs.iter().flat_map(|j| &j.steps).filter_map(|step| match step {
            Step::Promote { project, service } => Some(format!("{project}/{service}")),
            _ => None,
        }).collect(),
        source_label: match &pipeline.source {
            Source::Path { path } => format!("Local workspace · {path}"),
            Source::Git { .. } => format!("Git · {branch}"),
        },
        pipeline: name.into(),
        workflow: chosen.name,
        status: Status::Queued,
        branch,
        created_unix: now_unix(),
        jobs,
        promotion: None,
    };
    // The run file is the commit point. A skipped counter is harmless.
    atomic_write(&root.join("cicd/next-run-id"), next_id.to_string().as_bytes())?;
    save_run(root, &run)?;
    state.next_id = next_id;
    state.runs.push(run);
    Ok(public_id)
}

fn stored_job(job: &Job, status: Status) -> StoredJob {
    let step_status = if status == Status::Skipped { Status::Skipped } else { Status::Queued };
    StoredJob {
        reviewed_source: String::new(),
        name: job.name.clone(),
        status,
        requires: job.requires.clone(),
        kind: job.kind,
        timeout_secs: if job.timeout_secs == 0 { default_timeout() } else { job.timeout_secs },
        steps: job.steps.iter().cloned().map(|step| StoredStep { step, status: step_status, detail: String::new() }).collect(),
        tests: Counts::default(),
        artifacts: Vec::new(),
    }
}

fn ancestor_failed(name: &str, jobs: &[Job], previous: &[StoredJob]) -> bool {
    let mut stack = vec![name.to_string()];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(current) = stack.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        let Some(job) = jobs.iter().find(|job| job.name == current) else { return true };
        for need in &job.requires {
            let status = previous.iter().find(|item| item.name == *need).map(|item| item.status);
            if !matches!(status, Some(Status::Success) | Some(Status::Skipped)) {
                return true;
            }
            stack.push(need.clone());
        }
    }
    false
}

fn build_launch(state: &State, root: &Path, run_id: &str, job_name: &str) -> Option<Launch> {
    let run = state.runs.iter().find(|run| run.id == run_id)?;
    let pipeline = state.catalog.pipelines.get(&run.pipeline)?;
    let job = run.jobs.iter().find(|job| job.name == job_name)?;
    let env = if pipeline.context.is_empty() {
        BTreeMap::new()
    } else {
        state.catalog.contexts.get(&pipeline.context)?.env.clone()
    };
    let workspace = match &pipeline.source {
        Source::Path { path } => PathBuf::from(path),
        Source::Git { .. } => root.join("cicd/workspaces").join(run_id).join("src"),
    };
    Some(Launch {
        approval: job.kind == JobKind::Approval,
        state_dir: root.join("cicd"),
        reviewed_inputs: run.jobs.iter()
            .filter(|gate| gate.kind == JobKind::Approval && job.requires.contains(&gate.name))
            .map(|gate| gate.reviewed_source.clone()).collect(),
        run_id: run.id.clone(),
        job: job.name.clone(),
        pipeline: run.pipeline.clone(),
        steps: job.steps.iter().map(|step| step.step.clone()).collect(),
        workspace,
        handoff: root.join("cicd/workspaces").join(run_id).join("handoff"),
        log_path: root.join("cicd/logs").join(run_id).join(format!("{job_name}.log")),
        artifact_root: root.join("cicd/artifacts").join(run_id).join(job_name),
        cache_root: root.join("cicd/caches"),
        env,
        timeout: Duration::from_secs(job.timeout_secs.max(1)),
        source: pipeline.source.clone(),
        branch: run.branch.clone(),
    })
}

fn deps_met(job: &StoredJob, jobs: &[StoredJob]) -> bool {
    job.requires.iter().all(|need| jobs.iter().any(|other| &other.name == need && matches!(other.status, Status::Success | Status::Skipped)))
}

fn block_dependents(run: &mut StoredRun) {
    loop {
        let snapshot: Vec<(String, Status)> = run.jobs.iter().map(|job| (job.name.clone(), job.status)).collect();
        let mut changed = false;
        for job in &mut run.jobs {
            if job.status != Status::Queued {
                continue;
            }
            let blocked = job.requires.iter().any(|need| {
                snapshot.iter().any(|(name, status)| name == need && matches!(status, Status::Failed | Status::Canceled | Status::Blocked | Status::Interrupted))
            });
            if blocked {
                job.status = Status::Blocked;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn settle(run: &mut StoredRun) {
    if matches!(run.status, Status::Canceled | Status::Interrupted) {
        for job in &mut run.jobs {
            if matches!(job.status, Status::Queued | Status::Holding | Status::Running) {
                job.status = run.status;
            }
        }
        return;
    }
    block_dependents(run);
    let busy = run.jobs.iter().any(|job| matches!(job.status, Status::Queued | Status::Running | Status::Holding));
    if busy {
        if run.status == Status::Queued {
            run.status = Status::Running;
        }
        return;
    }
    if run.promotion.as_ref().is_some_and(|p| p.attempting) {
        run.status = Status::Running;
        return;
    }
    run.status = if run.promotion.as_ref().is_some_and(|p| !p.error.is_empty())
        || run.jobs.iter().any(|job| matches!(job.status, Status::Failed | Status::Blocked | Status::Canceled)) {
        Status::Failed
    } else {
        Status::Success
    };
}

fn prune_disk(root: &Path, runs: &mut Vec<StoredRun>) {
    let Some(days) = std::env::var("PINGHUB_CICD_RETENTION_DAYS").ok().and_then(|value| value.parse::<u64>().ok()).filter(|days| *days > 0) else { return };
    let cutoff = now_unix().saturating_sub(days.saturating_mul(86_400));
    runs.retain(|run| {
        if run.created_unix >= cutoff || matches!(run.status, Status::Queued | Status::Running) {
            return true;
        }
        if !run.id.strip_prefix('r').is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit())) {
            return true;
        }
        for directory in ["cicd/logs", "cicd/artifacts", "cicd/workspaces"] {
            if let Err(error) = fs::remove_dir_all(root.join(directory).join(&run.id)) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::warn!(%error, run = %run.id, "pipeline retention could not remove files");
                    return true;
                }
            }
        }
        match fs::remove_file(root.join("cicd/runs").join(format!("{}.json", run.id))) {
            Ok(()) => false,
            Err(error) => error.kind() != std::io::ErrorKind::NotFound,
        }
    });
}

fn summary_of(run: &StoredRun) -> RunSummary {
    RunSummary {
        id: run.id.clone(),
        pipeline: run.pipeline.clone(),
        workflow: run.workflow.clone(),
        status: run.status,
        branch: run.branch.clone(),
        created_unix: run.created_unix,
    }
}

fn load_catalog(root: &Path) -> Result<Catalog, String> {
    let Some(text) = pinghub_private::read_private(&root.join("pipelines.yaml"))
        .map_err(|error| format!("Cannot read pipelines.yaml: {error}"))?
    else {
        return Ok(Catalog::default());
    };
    serde_yaml::from_str(&text).map_err(|_| "Cannot parse pipelines.yaml.".into())
}

fn save_catalog(root: &Path, catalog: &Catalog) -> Result<(), String> {
    let text = serde_yaml::to_string(catalog).map_err(|error| error.to_string())?;
    atomic_write(&root.join("pipelines.yaml"), text.as_bytes())
}

fn load_runs(root: &Path) -> Vec<StoredRun> {
    let mut runs = Vec::new();
    let Ok(entries) = fs::read_dir(root.join("cicd/runs")) else { return runs };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with('r') || !name.ends_with(".json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(entry.path()) else { continue };
        match serde_json::from_str::<StoredRun>(&text) {
            Ok(run) => runs.push(run),
            Err(error) => tracing::warn!(%error, "skipping a pipeline run record"),
        }
    }
    runs.sort_by_key(|run| run.created_unix);
    runs
}

fn save_run(root: &Path, run: &StoredRun) -> Result<(), String> {
    if !run.id.starts_with('r') || !run.id[1..].chars().all(|c| c.is_ascii_digit()) {
        return Err("run id is not usable".into());
    }
    let text = serde_json::to_vec_pretty(run).map_err(|error| error.to_string())?;
    atomic_write(&root.join("cicd/runs").join(format!("{}.json", run.id)), &text)
}

fn load_schedule(root: &Path) -> BTreeMap<String, String> {
    let path = root.join("cicd/schedule.json");
    let Ok(text) = fs::read_to_string(path) else { return BTreeMap::new() };
    serde_json::from_str(&text).unwrap_or_default()
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    pinghub_private::write_atomic(path, bytes)
        .map_err(|error| format!("CI storage unavailable: {error}"))
}

fn tail_file(path: &Path, lines: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let Ok(mut file) = fs::File::open(path) else { return String::new() };
    let offset = file.metadata().map_or(0, |m| m.len().saturating_sub(65536));
    if file.seek(SeekFrom::Start(offset)).is_err() { return String::new(); }
    let mut data = Vec::new();
    if file.take(65536).read_to_end(&mut data).is_err() { return String::new(); }
    let text = String::from_utf8_lossy(&data);
    let all: Vec<&str> = text.lines().collect();
    let skip = all.len().saturating_sub(lines.max(1));
    all[skip..].join("\n")
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|value| value.as_secs()).unwrap_or(0)
}

fn hook_branch(body: &[u8]) -> Result<Option<String>, String> {
    use serde::de::{self, IgnoredAny, MapAccess, Visitor};
    use serde::Deserializer;

    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    // Read only the two scalar routing fields. Skip provider metadata without
    // materializing a JSON tree. A positional array must never stand in for a map.
    #[derive(Deserialize)]
    #[serde(field_identifier, rename_all = "lowercase")]
    enum Field {
        Branch,
        Ref,
        #[serde(other)]
        Other,
    }
    struct Fields;
    impl<'de> Visitor<'de> for Fields {
        type Value = (String, String);

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a webhook object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let (mut branch, mut git_ref) = (None, None);
            while let Some(field) = map.next_key::<Field>()? {
                let (slot, key) = match field {
                    Field::Branch => (&mut branch, "branch"),
                    Field::Ref => (&mut git_ref, "ref"),
                    Field::Other => {
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                };
                if slot.is_some() {
                    return Err(de::Error::duplicate_field(key));
                }
                *slot = Some(map.next_value::<String>()?);
            }
            Ok((branch.unwrap_or_default(), git_ref.unwrap_or_default()))
        }
    }

    let mut json = serde_json::Deserializer::from_slice(body);
    let (branch, git_ref) = json.deserialize_map(Fields)
        .and_then(|fields| json.end().map(|()| fields))
        .map_err(|_| "webhook body must be a json object")?;
    let branch = if !branch.is_empty() {
        branch
    } else if let Some(rest) = git_ref.strip_prefix("refs/heads/") {
        rest.to_string()
    } else if git_ref.is_empty() {
        return Ok(None);
    } else {
        return Err("branch is not allowed".into());
    };
    if !valid_branch(&branch) {
        return Err("branch is not allowed".into());
    }
    Ok(Some(branch))
}

#[test]
fn signed_webhook_input_is_an_object_or_empty() {
    assert_eq!(hook_branch(b" ").unwrap(), None);
    assert_eq!(hook_branch(br#" {"ref":"refs/heads/main","other":1}"#).unwrap().as_deref(), Some("main"));
    assert!(hook_branch(br#"["main",""]"#).is_err());
    assert!(hook_branch(br#"{"branch":"main","branch":"other"}"#).is_err());
}

#[test]
fn webhook_accepts_only_one_map_and_skips_nested_metadata() {
    let payload = br#"{"metadata":{"branch":"ignored","a":[1,null]},"branch":"fix/a","ref":"refs/heads/b"}"#;
    assert_eq!(hook_branch(payload).unwrap().as_deref(), Some("fix/a"));
    assert_eq!(hook_branch(br#"{"ref":"refs/heads/fix\u002fa"} "#).unwrap().as_deref(), Some("fix/a"));
    for bad in [
        r#"{} {}"#, r#"{"ref":null}"#, r#"{"branch":1}"#, r#"{"branch":{}}"#,
        r#"{"ref":"","r\u0065f":""}"#, r#"{"ref":"refs/tags/v1"}"#,
        r#"{"branch":"../main"}"#, r#"{"extra":[1,]}"#, r#"{"branch":"-x"}"#,
    ] {
        assert!(hook_branch(bad.as_bytes()).is_err(), "{bad}");
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for index in 0..64 {
        ipad[index] ^= block[index];
        opad[index] ^= block[index];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner);
    let outer = outer.finalize();
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&outer);
    mac
}

fn decode_sig(signature: &str) -> Option<[u8; 32]> {
    let hex = signature.trim().strip_prefix("sha256=")?;
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn render_badge(status: Option<Status>) -> String {
    let word = match status {
        None => "none",
        Some(Status::Success | Status::Skipped) => "success",
        Some(Status::Failed | Status::Blocked) => "failed",
        Some(Status::Canceled) => "canceled",
        Some(Status::Interrupted) => "interrupted",
        Some(Status::Running | Status::Holding) => "running",
        Some(Status::Queued) => "queued",
    };
    let color = match word {
        "success" => "#0d8572",
        "failed" | "canceled" | "interrupted" => "#c23d56",
        "running" | "queued" => "#3a57c4",
        _ => "#465472",
    };
    format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="118" height="20" role="img" aria-label="pipeline {word}"><rect width="58" height="20" fill="#243049"/><rect x="58" width="60" height="20" fill="{color}"/><text x="29" y="14" text-anchor="middle" fill="#e8eef8" font-family="sans-serif" font-size="11">pipeline</text><text x="88" y="14" text-anchor="middle" fill="#f6f8ff" font-family="sans-serif" font-size="11">{word}</text></svg>"##
    )
}
