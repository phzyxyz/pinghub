//! A stack is a small deployment: native processes, Docker Compose, or Kubernetes.
//! Plan shows the diff. Apply converges. Rollback reapplies the previous revision.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        RuntimeInfo { native: true, docker: command_ok("docker", &["version"]), kubernetes: command_ok("kubectl", &["version", "--client"]) }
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
            })
            .collect()
    }

    pub fn upsert_stack(&self, name: &str, stack: Stack) -> Result<(), String> {
        validate_name(name)?;
        for workload in &stack.workloads {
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
        state.stacks.insert(name.to_string(), StackRecord { stack, applied, revisions });
        self.save(&state)
    }

    pub fn delete_stack(&self, name: &str) -> Result<Vec<String>, String> {
        let mut state = self.lock();
        let Some(record) = state.stacks.remove(name) else { return Err("stack not found".into()) };
        self.save(&state)?;
        Ok(record.applied)
    }

    pub fn plan_stack(&self, name: &str) -> Result<Vec<String>, String> {
        let state = self.lock();
        let Some(record) = state.stacks.get(name) else { return Err("stack not found".into()) };
        Ok(plan_lines(name, record))
    }

    pub fn apply_stack(&self, name: &str) -> Result<ApplyReport, String> {
        let mut state = self.lock();
        let Some(record) = state.stacks.get(name).cloned() else { return Err("stack not found".into()) };
        let mut revisions = record.revisions.clone();
        revisions.push(record.stack.clone());
        if revisions.len() > 10 {
            revisions.remove(0);
        }
        let report = converge(name, &record, &self.inner.root)?;
        let applied: Vec<String> = report.native.iter().map(|item| item.name.clone()).collect();
        state.stacks.insert(
            name.to_string(),
            StackRecord { stack: record.stack, applied, revisions },
        );
        self.save(&state)?;
        Ok(report)
    }

    pub fn rollback_stack(&self, name: &str) -> Result<ApplyReport, String> {
        let previous = {
            let mut state = self.lock();
            let Some(record) = state.stacks.get_mut(name) else { return Err("stack not found".into()) };
            let Some(previous) = record.revisions.pop() else { return Err("nothing to roll back".into()) };
            record.stack = previous;
            self.save(&state)?;
            true
        };
        let _ = previous;
        self.apply_stack(name)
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
            lines.push(format!("remove native service {old}"));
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
            std::fs::write(dir.join("compose.yaml"), compose_yaml(&record.stack)?).map_err(|error| error.to_string())?;
            let output = Command::new("docker")
                .args(["compose", "-f"])
                .arg(dir.join("compose.yaml"))
                .args(["up", "-d", "--remove-orphans"])
                .output()
                .map_err(|error| error.to_string())?;
            lines.push(String::from_utf8_lossy(&output.stdout).trim().to_string());
            lines.push(String::from_utf8_lossy(&output.stderr).trim().to_string());
            if !output.status.success() {
                return Err(lines.join("\n"));
            }
            push_routes(name, &record.stack, &mut routes);
        }
        Runtime::Kubernetes => {
            if !command_ok("kubectl", &["version", "--client"]) {
                return Err("kubectl is not installed on this machine".into());
            }
            let dir = root.join("stacks").join(name);
            std::fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
            std::fs::write(dir.join("stack.yaml"), k8s_yaml(name, &record.stack)?).map_err(|error| error.to_string())?;
            let output = Command::new("kubectl")
                .args(["apply", "-f"])
                .arg(dir.join("stack.yaml"))
                .output()
                .map_err(|error| error.to_string())?;
            lines.push(String::from_utf8_lossy(&output.stdout).trim().to_string());
            if !output.status.success() {
                lines.push(String::from_utf8_lossy(&output.stderr).trim().to_string());
                return Err(lines.join("\n"));
            }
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

fn compose_yaml(stack: &Stack) -> Result<String, String> {
    let mut out = String::from("services:\n");
    for workload in &stack.workloads {
        out.push_str(&format!("  {}:\n    image: {}\n", workload.name, yaml_quote(&workload.image)));
        if workload.replicas > 1 {
            out.push_str(&format!("    deploy:\n      replicas: {}\n", workload.replicas));
        }
        if workload.port != 0 {
            out.push_str(&format!("    ports:\n      - \"{}:{}\"\n", workload.port, workload.port));
        }
        if !workload.env.is_empty() {
            out.push_str("    environment:\n");
            for (key, value) in &workload.env {
                out.push_str(&format!("      {}: {}\n", key, yaml_quote(value)));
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
    if value.chars().any(|ch| ch.is_whitespace() || ch == ':' || ch == '#') {
        format!("\"{}\"", value.replace('"', "\\\""))
    } else {
        value.to_string()
    }
}

fn runtime_name(runtime: Runtime) -> &'static str {
    match runtime {
        Runtime::Native => "native",
        Runtime::Docker => "docker",
        Runtime::Kubernetes => "kubernetes",
    }
}

fn command_ok(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().map(|output| output.status.success()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Host;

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
