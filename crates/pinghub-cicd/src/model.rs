//! Pipeline catalog. One file, `pipelines.yaml`, independent of the proxy
//! document and of `projects.yaml`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::cron::Cron;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Catalog {
    #[serde(default)]
    pub pipelines: BTreeMap<String, Pipeline>,
    #[serde(default)]
    pub contexts: BTreeMap<String, Context>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pipeline {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    pub source: Source,
    pub triggers: Vec<Trigger>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context: String,
    #[serde(default = "one", skip_serializing_if = "is_one")]
    pub concurrency: u32,
    pub workflows: Vec<Workflow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Source {
    Git {
        url: String,
        #[serde(default = "main_branch")]
        branch: String,
    },
    Path {
        path: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    Manual,
    Schedule { cron: String },
    Webhook { secret: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Context {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Workflow {
    pub name: String,
    pub jobs: Vec<Job>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Job {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    #[serde(default, skip_serializing_if = "is_run")]
    pub kind: JobKind,
    #[serde(default = "default_timeout", skip_serializing_if = "is_default_timeout")]
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub enum JobKind {
    #[default]
    Run,
    Approval,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Checkout,
    Run { name: String, command: String, cwd: String },
    RestoreCache { key: String, paths: Vec<String> },
    SaveCache { key: String, paths: Vec<String> },
    StoreArtifacts { path: String },
    StoreTestResults { path: String },
    PersistToWorkspace { paths: Vec<String> },
    AttachWorkspace,
    Promote { project: String, service: String },
}

fn one() -> u32 {
    1
}
fn is_one(value: &u32) -> bool {
    *value == 1
}
fn main_branch() -> String {
    "main".into()
}
fn is_run(kind: &JobKind) -> bool {
    *kind == JobKind::Run
}
pub fn default_timeout() -> u64 {
    600
}
fn is_default_timeout(value: &u64) -> bool {
    *value == 600
}

pub fn validate_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!("`{name}` must start with a letter and use letters, numbers, dashes, or underscores"))
    }
}

pub fn validate_pipeline(pipeline: &Pipeline) -> Result<(), String> {
    if pipeline.concurrency == 0 || pipeline.concurrency > 8 {
        return Err("concurrency must be from 1 to 8".into());
    }
    if matches!(pipeline.source, Source::Path { .. }) && pipeline.concurrency != 1 {
        return Err("a path source runs one at a time".into());
    }
    if !pipeline.project.is_empty() {
        validate_name(&pipeline.project).map_err(|error| format!("project: {error}"))?;
    }
    if !pipeline.context.is_empty() {
        validate_name(&pipeline.context).map_err(|error| format!("context: {error}"))?;
    }
    match &pipeline.source {
        Source::Git { url, branch } => {
            if url.trim().is_empty() || url.starts_with('-') || url.chars().any(|c| c.is_whitespace()) {
                return Err("git url must be a non-empty address without spaces".into());
            }
            if !valid_branch(branch) {
                return Err("git branch has characters a webhook is not allowed to set".into());
            }
        }
        Source::Path { path } => {
            if path.trim().is_empty() {
                return Err("source path is empty".into());
            }
        }
    }
    if pipeline.triggers.is_empty() {
        return Err("add a manual, schedule, or webhook trigger".into());
    }
    for trigger in &pipeline.triggers {
        match trigger {
            Trigger::Manual => {}
            Trigger::Schedule { cron } => {
                Cron::parse(cron)?;
            }
            Trigger::Webhook { secret } => {
                if secret.trim().is_empty() || secret == "***" {
                    return Err("webhook secret is missing".into());
                }
                if secret.chars().any(|c| c.is_whitespace()) {
                    return Err("webhook secret cannot contain whitespace".into());
                }
            }
        }
    }
    if pipeline.workflows.is_empty() {
        return Err("a pipeline needs a workflow".into());
    }
    let mut seen_workflows = BTreeSet::new();
    for workflow in &pipeline.workflows {
        validate_name(&workflow.name)?;
        if !seen_workflows.insert(workflow.name.clone()) {
            return Err(format!("workflow `{}` is listed twice", workflow.name));
        }
        validate_workflow(workflow)?;
    }
    Ok(())
}

fn validate_workflow(workflow: &Workflow) -> Result<(), String> {
    if workflow.jobs.is_empty() {
        return Err(format!("workflow `{}` has no jobs", workflow.name));
    }
    let mut names = BTreeSet::new();
    for job in &workflow.jobs {
        validate_name(&job.name)?;
        if !names.insert(job.name.clone()) {
            return Err(format!("job `{}` is listed twice", job.name));
        }
        if job.timeout_secs == 0 || job.timeout_secs > 24 * 60 * 60 {
            return Err(format!("job `{}` timeout must be from 1 second to 24 hours", job.name));
        }
        match job.kind {
            JobKind::Approval if !job.steps.is_empty() => {
                return Err(format!("approval `{}` does not run steps", job.name));
            }
            JobKind::Run if job.steps.is_empty() => {
                return Err(format!("job `{}` needs a step", job.name));
            }
            _ => {}
        }
        for step in &job.steps {
            validate_step(&job.name, step)?;
        }
    }
    for job in &workflow.jobs {
        for need in &job.requires {
            if !names.contains(need) {
                return Err(format!("job `{}` requires `{}`, which is not in this workflow", job.name, need));
            }
            if need == &job.name {
                return Err(format!("job `{}` cannot require itself", job.name));
            }
        }
    }
    if has_cycle(workflow) {
        return Err(format!("workflow `{}` has a cycle", workflow.name));
    }
    Ok(())
}

fn validate_step(job: &str, step: &Step) -> Result<(), String> {
    match step {
        Step::Checkout | Step::AttachWorkspace => Ok(()),
        Step::Run { command, cwd, .. } => {
            if command.trim().is_empty() {
                return Err(format!("job `{job}` has an empty command"));
            }
            if !cwd.is_empty() {
                relative_path(cwd)?;
            }
            Ok(())
        }
        Step::RestoreCache { key, paths } | Step::SaveCache { key, paths } => {
            if key.trim().is_empty() {
                return Err(format!("job `{job}` has an empty cache key"));
            }
            if paths.is_empty() {
                return Err(format!("job `{job}` cache lists no paths"));
            }
            for path in paths {
                relative_path(path)?;
            }
            Ok(())
        }
        Step::StoreArtifacts { path } | Step::StoreTestResults { path } => relative_path(path),
        Step::PersistToWorkspace { paths } => {
            if paths.is_empty() {
                return Err(format!("job `{job}` persists no paths"));
            }
            for path in paths {
                relative_path(path)?;
            }
            Ok(())
        }
        Step::Promote { project, service } => {
            validate_name(project).map_err(|error| format!("promote project: {error}"))?;
            validate_name(service).map_err(|error| format!("promote service: {error}"))?;
            Ok(())
        }
    }
}

pub fn relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || (path.len() >= 3 && path.as_bytes()[1] == b':') {
        return Err(format!("`{path}` must stay inside the workspace"));
    }
    if path.split(['/', '\\']).any(|part| part == ".." || part.is_empty()) {
        return Err(format!("`{path}` must stay inside the workspace"));
    }
    Ok(())
}

pub fn valid_branch(branch: &str) -> bool {
    let bytes = branch.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 200
        && !branch.starts_with('-')
        && !branch.contains("..")
        && bytes.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'/' | b'-'))
}

fn has_cycle(workflow: &Workflow) -> bool {
    let index: BTreeMap<&str, &Job> = workflow.jobs.iter().map(|job| (job.name.as_str(), job)).collect();
    let mut visiting = BTreeSet::new();
    let mut done = BTreeSet::new();
    fn walk(name: &str, index: &BTreeMap<&str, &Job>, visiting: &mut BTreeSet<String>, done: &mut BTreeSet<String>) -> bool {
        if done.contains(name) {
            return false;
        }
        if !visiting.insert(name.to_string()) {
            return true;
        }
        if let Some(job) = index.get(name) {
            for need in &job.requires {
                if walk(need, index, visiting, done) {
                    return true;
                }
            }
        }
        visiting.remove(name);
        done.insert(name.to_string());
        false
    }
    for job in &workflow.jobs {
        if walk(&job.name, &index, &mut visiting, &mut done) {
            return true;
        }
    }
    false
}

pub fn validate_env_key(key: &str) -> Result<(), String> {
    let ok = !key.is_empty()
        && key.len() <= 128
        && key.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!("`{key}` is not a usable environment name"))
    }
}

/// A first workflow: test, build, an approval, and promote when both names are set.
pub fn starter(description: &str, source: Source, project: &str, service: &str) -> Result<Pipeline, String> {
    if project.is_empty() != service.is_empty() {
        return Err("promote needs both a project and a service".into());
    }
    let mut jobs = vec![
        Job {
            name: "test".into(),
            requires: Vec::new(),
            kind: JobKind::Run,
            timeout_secs: default_timeout(),
            steps: vec![
                Step::Checkout,
                Step::Run { name: "test".into(), command: "echo test".into(), cwd: String::new() },
            ],
        },
        Job {
            name: "build".into(),
            requires: vec!["test".into()],
            kind: JobKind::Run,
            timeout_secs: default_timeout(),
            steps: vec![
                Step::AttachWorkspace,
                Step::Run { name: "build".into(), command: "echo build".into(), cwd: String::new() },
            ],
        },
        Job {
            name: "hold".into(),
            requires: vec!["build".into()],
            kind: JobKind::Approval,
            timeout_secs: default_timeout(),
            steps: Vec::new(),
        },
    ];
    if !project.is_empty() {
        jobs.push(Job {
            name: "ship".into(),
            requires: vec!["hold".into()],
            kind: JobKind::Run,
            timeout_secs: default_timeout(),
            steps: vec![Step::Promote { project: project.into(), service: service.into() }],
        });
    }
    let pipeline = Pipeline {
        description: description.into(),
        project: project.into(),
        source,
        triggers: vec![Trigger::Manual],
        context: String::new(),
        concurrency: 1,
        workflows: vec![Workflow { name: "build-test-ship".into(), jobs }],
    };
    validate_pipeline(&pipeline)?;
    Ok(pipeline)
}

pub fn redact_pipeline(pipeline: &Pipeline) -> Pipeline {
    let mut copy = pipeline.clone();
    for trigger in &mut copy.triggers {
        if let Trigger::Webhook { secret } = trigger {
            *secret = "***".into();
        }
    }
    copy
}

pub fn redact_context(context: &Context) -> Context {
    Context {
        env: context.env.keys().map(|key| (key.clone(), "***".into())).collect(),
    }
}

/// `***` on a webhook secret keeps the stored secret.
pub fn merge_pipeline(previous: Option<&Pipeline>, mut incoming: Pipeline) -> Result<Pipeline, String> {
    for trigger in &mut incoming.triggers {
        if let Trigger::Webhook { secret } = trigger {
            if secret == "***" {
                let stored = previous.and_then(|pipeline| {
                    pipeline.triggers.iter().find_map(|item| match item {
                        Trigger::Webhook { secret } if secret != "***" => Some(secret.clone()),
                        _ => None,
                    })
                });
                match stored {
                    Some(value) => *secret = value,
                    None => return Err("webhook secret is missing".into()),
                }
            }
        }
    }
    validate_pipeline(&incoming)?;
    Ok(incoming)
}

impl Serialize for Trigger {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Trigger::Manual => serializer.serialize_str("manual"),
            Trigger::Schedule { cron } => one_key("schedule", &[("cron", serde_yaml::Value::String(cron.clone()))]).serialize(serializer),
            Trigger::Webhook { secret } => one_key("webhook", &[("secret", serde_yaml::Value::String(secret.clone()))]).serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Trigger {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_yaml::Value::deserialize(deserializer)?;
        trigger_from_value(value).map_err(serde::de::Error::custom)
    }
}

impl Serialize for Step {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = match self {
            Step::Checkout => serde_yaml::Value::String("checkout".into()),
            Step::AttachWorkspace => serde_yaml::Value::String("attachWorkspace".into()),
            Step::Run { name, command, cwd } => {
                let mut fields = vec![("command", serde_yaml::Value::String(command.clone()))];
                if !name.is_empty() {
                    fields.push(("name", serde_yaml::Value::String(name.clone())));
                }
                if !cwd.is_empty() {
                    fields.push(("cwd", serde_yaml::Value::String(cwd.clone())));
                }
                one_key("run", &fields)
            }
            Step::RestoreCache { key, paths } => cache_value("restoreCache", key, paths),
            Step::SaveCache { key, paths } => cache_value("saveCache", key, paths),
            Step::StoreArtifacts { path } => one_key("storeArtifacts", &[("path", serde_yaml::Value::String(path.clone()))]),
            Step::StoreTestResults { path } => one_key("storeTestResults", &[("path", serde_yaml::Value::String(path.clone()))]),
            Step::PersistToWorkspace { paths } => one_key("persistToWorkspace", &[("paths", string_seq(paths))]),
            Step::Promote { project, service } => one_key(
                "promote",
                &[("project", serde_yaml::Value::String(project.clone())), ("service", serde_yaml::Value::String(service.clone()))],
            ),
        };
        value.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Step {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_yaml::Value::deserialize(deserializer)?;
        step_from_value(value).map_err(serde::de::Error::custom)
    }
}

fn one_key(key: &str, fields: &[(&str, serde_yaml::Value)]) -> serde_yaml::Value {
    let mut body = serde_yaml::Mapping::new();
    for (name, value) in fields {
        body.insert(serde_yaml::Value::String((*name).into()), value.clone());
    }
    let mut map = serde_yaml::Mapping::new();
    map.insert(serde_yaml::Value::String(key.into()), serde_yaml::Value::Mapping(body));
    serde_yaml::Value::Mapping(map)
}

fn cache_value(key: &str, cache_key: &str, paths: &[String]) -> serde_yaml::Value {
    one_key(key, &[("key", serde_yaml::Value::String(cache_key.into())), ("paths", string_seq(paths))])
}

fn string_seq(paths: &[String]) -> serde_yaml::Value {
    serde_yaml::Value::Sequence(paths.iter().cloned().map(serde_yaml::Value::String).collect())
}

fn trigger_from_value(value: serde_yaml::Value) -> Result<Trigger, String> {
    match value {
        serde_yaml::Value::String(name) if name == "manual" => Ok(Trigger::Manual),
        serde_yaml::Value::Mapping(map) => {
            let (key, body) = only_key(map)?;
            match key.as_str() {
                "manual" => Ok(Trigger::Manual),
                "schedule" => Ok(Trigger::Schedule { cron: required_string(&mapping(body)?, "cron")? }),
                "webhook" => Ok(Trigger::Webhook { secret: required_string(&mapping(body)?, "secret")? }),
                other => Err(format!("unknown trigger `{other}`")),
            }
        }
        _ => Err("a trigger is manual, schedule, or webhook".into()),
    }
}

fn step_from_value(value: serde_yaml::Value) -> Result<Step, String> {
    match value {
        serde_yaml::Value::String(name) => match name.as_str() {
            "checkout" => Ok(Step::Checkout),
            "attachWorkspace" => Ok(Step::AttachWorkspace),
            other => Err(format!("unknown step `{other}`")),
        },
        serde_yaml::Value::Mapping(map) => {
            let (key, body) = only_key(map)?;
            let fields = mapping(body)?;
            match key.as_str() {
                "run" => {
                    known(&fields, &["name", "command", "cwd"])?;
                    Ok(Step::Run {
                        name: optional_string(&fields, "name"),
                        command: required_string(&fields, "command")?,
                        cwd: optional_string(&fields, "cwd"),
                    })
                }
                "restoreCache" => cache_step(fields, true),
                "saveCache" => cache_step(fields, false),
                "storeArtifacts" => Ok(Step::StoreArtifacts { path: required_string(&fields, "path")? }),
                "storeTestResults" => Ok(Step::StoreTestResults { path: required_string(&fields, "path")? }),
                "persistToWorkspace" => Ok(Step::PersistToWorkspace { paths: required_strings(&fields, "paths")? }),
                "promote" => {
                    known(&fields, &["project", "service"])?;
                    Ok(Step::Promote { project: required_string(&fields, "project")?, service: required_string(&fields, "service")? })
                }
                "checkout" => Ok(Step::Checkout),
                "attachWorkspace" => Ok(Step::AttachWorkspace),
                other => Err(format!("unknown step `{other}`")),
            }
        }
        _ => Err("a step is a name or a one-key map".into()),
    }
}

fn cache_step(fields: serde_yaml::Mapping, restore: bool) -> Result<Step, String> {
    known(&fields, &["key", "paths"])?;
    let key = required_string(&fields, "key")?;
    let paths = required_strings(&fields, "paths")?;
    if restore {
        Ok(Step::RestoreCache { key, paths })
    } else {
        Ok(Step::SaveCache { key, paths })
    }
}

fn only_key(map: serde_yaml::Mapping) -> Result<(String, serde_yaml::Value), String> {
    if map.len() != 1 {
        return Err("expected one key".into());
    }
    let (key, value) = map.into_iter().next().unwrap();
    let key = match key {
        serde_yaml::Value::String(text) => text,
        _ => return Err("step name must be a string".into()),
    };
    Ok((key, value))
}

fn mapping(value: serde_yaml::Value) -> Result<serde_yaml::Mapping, String> {
    match value {
        serde_yaml::Value::Mapping(map) => Ok(map),
        serde_yaml::Value::Null => Ok(serde_yaml::Mapping::new()),
        _ => Err("expected a map".into()),
    }
}

fn known(map: &serde_yaml::Mapping, allowed: &[&str]) -> Result<(), String> {
    for key in map.keys() {
        let name = key.as_str().unwrap_or("");
        if !allowed.contains(&name) {
            return Err(format!("unknown field `{name}`"));
        }
    }
    Ok(())
}

fn required_string(map: &serde_yaml::Mapping, key: &str) -> Result<String, String> {
    match map.get(serde_yaml::Value::String(key.into())) {
        Some(serde_yaml::Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        Some(_) => Err(format!("`{key}` must be a string")),
        None => Err(format!("`{key}` is missing")),
    }
}

fn optional_string(map: &serde_yaml::Mapping, key: &str) -> String {
    map.get(serde_yaml::Value::String(key.into())).and_then(|value| value.as_str()).unwrap_or("").to_string()
}

fn required_strings(map: &serde_yaml::Mapping, key: &str) -> Result<Vec<String>, String> {
    match map.get(serde_yaml::Value::String(key.into())) {
        Some(serde_yaml::Value::Sequence(items)) => items
            .iter()
            .map(|item| item.as_str().map(|text| text.to_string()).ok_or_else(|| format!("`{key}` entries must be strings")))
            .collect(),
        _ => Err(format!("`{key}` must be a list")),
    }
}

pub fn merge_env(previous: &BTreeMap<String, String>, incoming: BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    let mut merged = BTreeMap::new();
    for (key, value) in incoming {
        validate_env_key(&key)?;
        if value.contains('\0') || value.contains('\n') || value.contains('\r') {
            return Err(format!("`{key}` cannot contain a newline"));
        }
        if value == "***" {
            match previous.get(&key) {
                Some(stored) => {
                    merged.insert(key, stored.clone());
                }
                None => return Err(format!("value for `{key}` is missing")),
            }
        } else {
            merged.insert(key, value);
        }
    }
    Ok(merged)
}
