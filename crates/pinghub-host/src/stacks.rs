//! A stack is a small deployment: native processes, Docker Compose, or Kubernetes.
//! Plan shows the diff. Apply converges. Rollback reapplies the previous revision.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::{validate_name, Host};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    Native,
    Docker,
    Kubernetes,
}

impl Default for Runtime {
    fn default() -> Self {
        Self::Native
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Workload {
    pub name: String,
    #[serde(default)]
    pub image: String,
    #[serde(default)]
    pub script: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default = "one")]
    pub replicas: u32,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub memory_mb: u64,
    #[serde(default)]
    pub cpu_percent: u32,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Stack {
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub runtime: Runtime,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub workloads: Vec<Workload>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct StackRecord {
    #[serde(flatten)]
    pub stack: Stack,
    #[serde(default)]
    pub applied: Vec<String>,
    #[serde(default)]
    pub revisions: Vec<Stack>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Stack>,
}

impl Default for Stack {
    fn default() -> Self {
        Self {
            project: String::new(),
            runtime: Runtime::Native,
            description: String::new(),
            workloads: Vec::new(),
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StackView {
    pub name: String,
    #[serde(flatten)]
    pub stack: Stack,
    pub applied: Vec<String>,
    pub revisions: usize,
    pub recovery_required: bool,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeWorkload {
    pub project: String,
    pub name: String,
    pub script: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub replicas: u32,
    pub port: u16,
    pub host: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub runtime: String,
    pub lines: Vec<String>,
    pub native: Vec<NativeWorkload>,
    pub remove_native: Vec<String>,
    pub routes: Vec<RouteBind>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteBind {
    pub name: String,
    pub host: String,
    pub upstream: String,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    pub native: bool,
    pub docker: bool,
    pub kubernetes: bool,
}

impl Host {
    pub fn runtimes(&self) -> RuntimeInfo {
        RuntimeInfo { native: true, docker: std::env::var("PINGHUB_DEPLOYMENT_ENGINE").as_deref()==Ok("docker") && command_ok("docker", &["version"]) && command_ok("docker", &["compose", "version"]),
            kubernetes: std::env::var("PINGHUB_LEGACY_KUBERNETES").as_deref()==Ok("true") && command_ok("kubectl", &["cluster-info", "--request-timeout=3s"]) }
    }

    pub fn stack_inventory(&self) -> Vec<(String, usize)> {
        self.lock().stacks.iter().map(|(name, r)| (name.clone(), r.stack.workloads.len())).collect()
    }

    pub fn list_stacks(&self) -> Vec<StackView> {
        self.lock()
            .stacks
            .iter()
            .map(|(name, record)| StackView {
                name: name.clone(),
                stack: record.stack.clone(),
                applied: record.applied.clone(),
                revisions: record.revisions.len(),
                recovery_required: record.pending.is_some(),
            })
            .collect()
    }

    pub fn upsert_stack(&self, name: &str, stack: Stack) -> Result<(), String> {
        validate_name(name)?;
        if !stack.project.is_empty() { validate_name(&stack.project)?; }
        let mut names = std::collections::HashSet::new();
        for workload in &stack.workloads {
            if !names.insert(&workload.name) { return Err("Duplicate workload name".into()); }
            if !workload.host.is_empty() && workload.port == 0 { return Err("A routed workload needs a port.".into()); }
            if stack.runtime == Runtime::Kubernetes && !workload.host.is_empty() {
                return Err("A ClusterIP needs a reachable endpoint. Configure the route separately after deployment.".into());
            }
            if stack.runtime == Runtime::Docker && workload.replicas > 1 && workload.port != 0 {
                return Err("A fixed host port can only serve one Compose replica.".into());
            }
            validate_name(&workload.name)?;
            if stack.runtime == Runtime::Native && workload.script.trim().is_empty() {
                return Err(format!("{} needs a command", workload.name));
            }
            if stack.runtime != Runtime::Native && workload.image.trim().is_empty() {
                return Err(format!("{} needs an image", workload.name));
            }
            if workload.replicas == 0 || workload.replicas > 32 {
                return Err("replicas must be 1..=32".into());
            }
        }
        let mut state = self.lock();
        let revisions = state.stacks.get(name).map(|record| record.revisions.clone()).unwrap_or_default();
        let applied = state.stacks.get(name).map(|record| record.applied.clone()).unwrap_or_default();
        if state.stacks.get(name).is_some_and(|r| r.pending.is_some()) {
            return Err("Roll back the interrupted stack before editing.".into());
        }
        if revisions.last().is_some_and(|old| old.runtime != stack.runtime || old.project != stack.project) {
            return Err("Use a separate stack for a different project or runtime.".into());
        }
        let previous = state.stacks.insert(name.to_string(), StackRecord { stack, applied, revisions, pending: None });
        if let Err(error) = self.save(&state) {
            if let Some(item) = previous { state.stacks.insert(name.into(), item); } else { state.stacks.remove(name); }
            return Err(error);
        }
        Ok(())
    }

    pub fn delete_stack(&self, name: &str) -> Result<Vec<String>, String> {
        let mut state = self.lock();
        let Some(record) = state.stacks.remove(name) else { return Err("stack not found".into()) };
        if let Err(error) = self.save(&state) {
            state.stacks.insert(name.into(), record);
            return Err(error);
        }
        Ok(record.applied)
    }

    pub fn plan_stack(&self, name: &str) -> Result<Vec<String>, String> {
        let state = self.lock();
        let Some(record) = state.stacks.get(name) else { return Err("stack not found".into()) };
        Ok(plan_lines(name, record))
    }

    pub fn stack_active(&self, name: &str) -> Result<Option<Stack>, String> {
        let state = self.lock();
        let record = state.stacks.get(name).ok_or("stack not found")?;
        Ok(record.revisions.last().cloned())
    }

    // A pending record survives a disconnected client or an interrupted daemon.
    pub fn stage_stack(&self, name: &str, rollback: bool) -> Result<(Stack, Option<Stack>, bool), String> {
        let mut state = self.lock();
        let record = state.stacks.get_mut(name).ok_or("stack not found")?;
        if let Some(interrupted) = record.pending.clone() {
            if !rollback { return Err("Recovery required. Roll back the pending revision first.".into()); }
            let active = record.revisions.last().cloned().unwrap_or_else(|| Stack {
                runtime: interrupted.runtime, project: interrupted.project.clone(), ..Stack::default()
            });
            return Ok((active, Some(interrupted), true));
        }
        let previous = record.revisions.last().cloned();
        let target = if rollback {
            record.revisions.iter().rev().nth(1).cloned().ok_or("No earlier healthy revision.")?
        } else { record.stack.clone() };
        record.pending = Some(target.clone());
        if let Err(error) = self.save(&state) {
            state.stacks.get_mut(name).unwrap().pending = None;
            return Err(error);
        }
        Ok((target, previous, false))
    }

    pub fn finish_stack(&self, name: &str, rollback: bool, promote: bool) -> Result<(), String> {
        let mut state = self.lock();
        let record = state.stacks.get_mut(name).ok_or("stack not found")?;
        let old = record.clone();
        let target = record.pending.take().ok_or("No pending stack revision.")?;
        if promote {
            if rollback { record.revisions.pop(); }
            if record.revisions.last() != Some(&target) { record.revisions.push(target.clone()); }
            if record.revisions.len() > 10 { record.revisions.remove(0); }
            record.applied = target.workloads.iter().map(|w| w.name.clone()).collect();
            record.stack = target;
        }
        if let Err(error) = self.save(&state) {
            state.stacks.insert(name.into(), old);
            return Err(error);
        }
        Ok(())
    }

    pub fn converge_stack(&self, name: &str, stack: Stack, previous: Option<Stack>) -> Result<ApplyReport, String> {
        validate_name(name)?;
        let applied = previous.as_ref().map(|old| old.workloads.iter().map(|w| w.name.clone()).collect()).unwrap_or_default();
        let record = StackRecord { stack, applied, ..Default::default() };
        if record.stack.workloads.is_empty() {
            if let Some(old) = previous {
                if old.runtime != Runtime::Native {
                    let dir = self.inner.root.join("stacks").join(name);
                    if old.runtime == Runtime::Docker {
                        bounded(stack_compose(&dir, name)?.args(["down", "--timeout", "15"]), 30)?;
                    } else {
                        bounded(Command::new("kubectl").args(["delete", "--ignore-not-found", "-f"]).arg(dir.join("stack.yaml")), 60)?;
                    }
                }
            }
            return Ok(ApplyReport { runtime: runtime_name(record.stack.runtime).into(), lines: plan_lines(name, &record),
                native: vec![], routes: vec![], remove_native: record.applied });
        }
        converge(name, &record, &self.inner.root)
    }
}

fn plan_lines(name: &str, record: &StackRecord) -> Vec<String> {
    let mut lines = vec![format!("stack {name} via {}", runtime_name(record.stack.runtime))];
    let project = if record.stack.project.is_empty() { name } else { &record.stack.project };
    for workload in &record.stack.workloads {
        match record.stack.runtime {
            Runtime::Native => lines.push(format!(
                "native {project}/{} x{}  {} {}",
                workload.name,
                workload.replicas,
                workload.script,
                workload.args.join(" ")
            )),
            Runtime::Docker => lines.push(format!("docker image {} replicas {} port {}", workload.image, workload.replicas, workload.port)),
            Runtime::Kubernetes => lines.push(format!("deployment {} image {} replicas {}", workload.name, workload.image, workload.replicas)),
        }
        if !workload.host.is_empty() && workload.port != 0 {
            lines.push(format!("route Host(`{}`) -> 127.0.0.1:{}", workload.host, workload.port));
        }
    }
    let next: Vec<_> = record.stack.workloads.iter().map(|item| item.name.as_str()).collect();
    for old in &record.applied {
        if !next.contains(&old.as_str()) {
            lines.push(format!("remove service {old}"));
        }
    }
    lines
}

fn converge(name: &str, record: &StackRecord, root: &PathBuf) -> Result<ApplyReport, String> {
    let project = if record.stack.project.is_empty() { name.to_string() } else { record.stack.project.clone() };
    let mut lines = plan_lines(name, record);
    let mut native = Vec::new();
    let mut routes = Vec::new();
    match record.stack.runtime {
        Runtime::Native => {
            for workload in &record.stack.workloads {
                native.push(NativeWorkload {
                    project: project.clone(),
                    name: workload.name.clone(),
                    script: workload.script.clone(),
                    args: workload.args.clone(),
                    cwd: workload.cwd.clone(),
                    env: workload.env.clone(),
                    replicas: workload.replicas,
                    port: workload.port,
                    host: workload.host.clone(),
                });
                if !workload.host.is_empty() && workload.port != 0 {
                    routes.push(RouteBind {
                        name: format!("stack-{name}-{}", workload.name),
                        host: workload.host.clone(),
                        upstream: format!("http://127.0.0.1:{}", workload.port),
                    });
                }
            }
        }
        Runtime::Docker => {
            if !command_ok("docker", &["version"]) {
                return Err("Docker is not installed on this machine".into());
            }
            let dir = root.join("stacks").join(name);
            std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
            let mut command = stack_compose(&dir, name)?;
            std::fs::write(dir.join("compose.yaml"), compose_yaml(&record.stack)?).map_err(|error| error.to_string())?;
            bounded(command
                .args(["up", "-d", "--wait", "--wait-timeout", "90", "--remove-orphans"]), 120)?;
            lines.push("Compose services started.".into());
            push_routes(name, &record.stack, &mut routes);
        }
        Runtime::Kubernetes => {
            if !command_ok("kubectl", &["version", "--client"]) {
                return Err("kubectl is not installed on this machine".into());
            }
            let dir = root.join("stacks").join(name);
            std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
            std::fs::write(dir.join("stack.yaml"), k8s_yaml(name, &record.stack)?).map_err(|error| error.to_string())?;
            bounded(Command::new("kubectl").args(["apply", "-f"]).arg(dir.join("stack.yaml")), 60)?;
            for workload in &record.stack.workloads {
                bounded(Command::new("kubectl").args(["rollout", "status", &format!("deployment/{name}-{}", workload.name), "--timeout=60s"]), 65)?;
            }
            lines.push("Deployment rollout completed.".into());
            push_routes(name, &record.stack, &mut routes);
        }
    }
    let next: Vec<_> = record.stack.workloads.iter().map(|item| item.name.clone()).collect();
    let remove_native = record.applied.iter().filter(|name| !next.contains(name)).cloned().collect();
    lines.retain(|line| !line.is_empty());
    Ok(ApplyReport { runtime: runtime_name(record.stack.runtime).into(), lines, native, remove_native, routes })
}

fn push_routes(name: &str, stack: &Stack, routes: &mut Vec<RouteBind>) {
    for workload in &stack.workloads {
        if !workload.host.is_empty() && workload.port != 0 {
            routes.push(RouteBind {
                name: format!("stack-{name}-{}", workload.name),
                host: workload.host.clone(),
                upstream: format!("http://127.0.0.1:{}", workload.port),
            });
        }
    }
}

// Keep the original directory-based name for stacks already provisioned
// by an older Pinghub. Never use a new user's stack name or an inherited
// COMPOSE_PROJECT_NAME to select an external Compose project.
fn stack_compose(dir: &std::path::Path, name: &str) -> Result<Command, String> {
    let marker = dir.join("compose-project");
    let file = dir.join("compose.yaml");
    let project = if marker.exists() {
        std::fs::read_to_string(&marker).map_err(|e| e.to_string())?
    } else if file.exists() {
        name.to_ascii_lowercase()
    } else {
        let id = format!("ph_stack_{}", crate::token().to_ascii_lowercase());
        std::fs::write(marker, &id).map_err(|e| e.to_string())?;
        id
    };
    validate_name(&project)?;
    let mut cmd = Command::new("docker");
    cmd.args(["compose", "-p", &project, "-f"]).arg(file);
    Ok(cmd)
}

fn compose_yaml(stack: &Stack) -> Result<String, String> {
    let mut out = String::from("services:\n");
    for workload in &stack.workloads {
        out.push_str(&format!("  {}:\n    image: {}\n", workload.name, yaml_quote(&workload.image.replace('$', "$$"))));
        if workload.replicas > 1 {
            out.push_str(&format!("    deploy:\n      replicas: {}\n", workload.replicas));
        }
        if workload.port != 0 {
            out.push_str(&format!("    ports:\n      - \"127.0.0.1:{}:{}\"\n", workload.port, workload.port));
        }
        if !workload.env.is_empty() {
            out.push_str("    environment:\n");
            for (key, value) in &workload.env {
                out.push_str(&format!("      {}: {}\n", yaml_quote(key), yaml_quote(&value.replace('$', "$$"))));
            }
        }
    }
    Ok(out)
}

fn k8s_yaml(name: &str, stack: &Stack) -> Result<String, String> {
    let mut out = String::new();
    for workload in &stack.workloads {
        out.push_str(&format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {name}-{svc}\n  labels:\n    app: {name}-{svc}\nspec:\n  replicas: {replicas}\n  selector:\n    matchLabels:\n      app: {name}-{svc}\n  template:\n    metadata:\n      labels:\n        app: {name}-{svc}\n    spec:\n      containers:\n        - name: {svc}\n          image: {image}\n",
            svc = workload.name,
            replicas = workload.replicas,
            image = workload.image
        ));
        if workload.port != 0 {
            out.push_str(&format!("          ports:\n            - containerPort: {}\n", workload.port));
        }
        if !workload.env.is_empty() {
            out.push_str("          env:\n");
            for (key, value) in &workload.env {
                out.push_str(&format!("            - name: {key}\n              value: {}\n", yaml_quote(value)));
            }
        }
        out.push_str("---\n");
        if workload.port != 0 {
            out.push_str(&format!(
                "apiVersion: v1\nkind: Service\nmetadata:\n  name: {name}-{svc}\nspec:\n  selector:\n    app: {name}-{svc}\n  ports:\n    - port: {port}\n      targetPort: {port}\n---\n",
                svc = workload.name,
                port = workload.port
            ));
        }
    }
    Ok(out)
}

fn yaml_quote(value: &str) -> String {
    serde_json::to_string(value).expect("strings serialize to valid YAML scalars")
}

fn runtime_name(runtime: Runtime) -> &'static str {
    match runtime {
        Runtime::Native => "native",
        Runtime::Docker => "docker",
        Runtime::Kubernetes => "kubernetes",
    }
}

fn bounded(command: &mut Command, seconds: u64) -> Result<(), String> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
        .map_err(|error| error.to_string())?;
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(format!("Stack provider exited with {status}. Check provider events.")),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(80)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Stack provider timed out. Check runtime state.".into());
            }
        }
    }
}

fn command_ok(program: &str, args: &[&str]) -> bool {
    bounded(Command::new(program).args(args), 4).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Host;

    #[test]
    fn compose_projects_are_isolated_and_survive_edits() {
        let dir = std::env::temp_dir().join(format!("ph-compose-{}", crate::token()));
        std::fs::create_dir_all(&dir).unwrap();
        let project = || stack_compose(&dir, "shop").unwrap().get_args().nth(2).unwrap().to_os_string();
        let first = project();
        assert_ne!(first, "shop");
        std::fs::write(dir.join("compose.yaml"), "services: {}").unwrap();
        assert_eq!(project(), first);
        std::fs::remove_file(dir.join("compose-project")).unwrap();
        assert_eq!(project(), "shop");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rollback_uses_the_previous_healthy_revision() {
        let root = std::env::temp_dir().join(format!("pinghub-stack-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        for description in ["A", "B"] {
            host.upsert_stack("app", Stack { description: description.into(), ..Stack::default() }).unwrap();
            host.stage_stack("app", false).unwrap();
            host.finish_stack("app", false, true).unwrap();
        }
        assert_eq!(host.stage_stack("app", true).unwrap().0.description, "A");
        host.finish_stack("app", true, true).unwrap();
        assert_eq!(host.stack_active("app").unwrap().unwrap().description, "A");
        assert!(host.stage_stack("app", true).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn a_native_plan_names_the_command() {
        let root = std::env::temp_dir().join(format!("pinghub-stack-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let host = Host::open(&root, "127.0.0.1:9").unwrap();
        host.upsert_stack(
            "shop",
            Stack {
                project: "shop".into(),
                runtime: Runtime::Native,
                description: "web".into(),
                workloads: vec![Workload {
                    name: "web".into(),
                    script: "node".into(),
                    args: vec!["server.js".into()],
                    replicas: 2,
                    ..empty_workload()
                }],
            },
        )
        .unwrap();
        let plan = host.plan_stack("shop").unwrap();
        assert!(plan.iter().any(|line| line.contains("node server.js")));
    }

    fn empty_workload() -> Workload {
        Workload {
            name: String::new(),
            image: String::new(),
            script: String::new(),
            args: Vec::new(),
            cwd: String::new(),
            env: BTreeMap::new(),
            replicas: 1,
            port: 0,
            host: String::new(),
            memory_mb: 0,
            cpu_percent: 0,
        }
    }
}
