//! Run one job's steps on this machine. Commands come from the saved catalog.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tokio::process::Command;

use crate::junit::{self, Counts};
use crate::model::{relative_path, Step};
use crate::hub::Launch;

const ARTIFACT_CAP: u64 = 32 * 1024 * 1024;

pub async fn execute(hub: &crate::Hub, launch: Launch) {
    if launch.approval || !launch.reviewed_inputs.is_empty() {
        let checked = check_review(hub, &launch).await;
        if let Err(error) = checked {
            let _ = append(&launch.log_path, &format!("{error}\n"));
            hub.finish_job(&launch, End::Failed);
            return;
        }
        if launch.approval { return; }
    }
    let mut failed: Option<String> = None;
    for (index, step) in launch.steps.iter().enumerate() {
        if hub.job_should_stop(&launch.run_id) {
            hub.finish_job(&launch, End::Stopped);
            return;
        }
        let label = step_label(step);
        if let Err(error) = hub.mark_step(&launch.run_id, &launch.job, index, StepMark::Running, "") {
            tracing::error!(%error, "could not persist step start");
            hub.finish_job(&launch, End::Failed);
            return;
        }
        let _ = append(&launch.log_path, &format!("--- {label} ---\n"));
        match perform(hub, &launch, step).await {
            Ok(detail) => if let Err(error) = hub.mark_step(&launch.run_id, &launch.job, index, StepMark::Success, &detail) {
                tracing::error!(%error, "could not persist step result");
                failed = Some(error);
                break;
            },
            Err(error) => {
                let _ = append(&launch.log_path, &format!("{error}\n"));
                if let Err(reason) = hub.mark_step(&launch.run_id, &launch.job, index, StepMark::Failed, &error) {
                    tracing::error!(%reason, "could not persist step failure");
                }
                failed = Some(error);
                break;
            }
        }
    }
    match failed {
        Some(_) => hub.finish_job(&launch, End::Failed),
        None => hub.finish_job(&launch, End::Success),
    }
}

#[derive(Clone, Copy)]
pub enum StepMark {
    Running,
    Success,
    Failed,
}

#[derive(Clone, Copy)]
pub enum End {
    Success,
    Failed,
    Stopped,
}

async fn perform(hub: &crate::Hub, launch: &Launch, step: &Step) -> Result<String, String> {
    match step {
        Step::Checkout => checkout(hub, launch).await,
        Step::Run { name, command, cwd } => {
            let dir = if cwd.is_empty() {
                launch.workspace.clone()
            } else {
                joined(&launch.workspace, cwd)?
            };
            let title = if name.is_empty() { "run" } else { name.as_str() };
            run_shell(hub, launch, &dir, command, title).await
        }
        Step::RestoreCache { key, paths } => cache_restore(launch, key, paths),
        Step::SaveCache { key, paths } => cache_save(launch, key, paths),
        Step::StoreArtifacts { path } => store_artifacts(hub, launch, path),
        Step::StoreTestResults { path } => store_tests(hub, launch, path),
        Step::PersistToWorkspace { paths } => persist(launch, paths),
        Step::AttachWorkspace => attach(launch),
        Step::Promote { project, service } => {
            hub.note_promotion(&launch.run_id, project, service)?;
            Ok(format!("will start {project}/{service} after the workflow succeeds"))
        }
    }
}

// Only hash when a gate opens and before a direct consumer starts. No directory
// scans on the scheduler thread or while the catalog mutex is held.
async fn check_review(hub: &crate::Hub, launch: &Launch) -> Result<(), String> {
    if launch.approval && matches!(launch.source, crate::model::Source::Git { .. }) {
        checkout(hub, launch).await?;
    }
    let mut revision = String::new();
    if launch.workspace.join(".git").exists() || matches!(launch.source, crate::model::Source::Git { .. }) {
        let mut git = Command::new("git");
        git.current_dir(&launch.workspace).args(["rev-parse", "--verify", "HEAD"]).kill_on_drop(true);
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), git.output()).await
            .map_err(|_| "Git revision lookup timed out.")?.map_err(|_| "Cannot inspect the Git revision.")?;
        let sha = String::from_utf8_lossy(&result.stdout).trim().to_owned();
        if !result.status.success() || !matches!(sha.len(), 40 | 64) || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("No verified Git revision. Check out the source and rerun.".into());
        }
        revision = format!("{sha} ");
    }
    let folder = launch.workspace.clone();
    let state = launch.state_dir.clone();
    let tree = tokio::task::spawn_blocking(move || workspace_digest(folder, state))
        .await.map_err(|_| "Source review interrupted.")??;
    let source = format!("{revision}{tree}");
    if launch.reviewed_inputs.iter().any(|s| s != &source) {
        return Err("Workspace changed after review. Inspect the source and rerun for a new approval.".into());
    }
    if launch.approval { hub.hold(launch, source)?; }
    Ok(())
}

fn workspace_digest(folder: PathBuf, state: PathBuf) -> Result<String, String> {
    use std::io::Read;
    let failure = "Cannot verify workspace. Use an isolated, readable source directory.";
    let root = fs::canonicalize(folder).map_err(|_| failure)?;
    let state = fs::canonicalize(state).map_err(|_| failure)?;
    let mut pending = vec![root.clone()];
    let mut remaining = 128 * 1024 * 1024_u64;
    let mut count = 0usize;
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 32 * 1024];
    while let Some(directory) = pending.pop() {
        let mut paths = Vec::new();
        for entry in fs::read_dir(directory).map_err(|_| failure)? {
            let path = entry.map_err(|_| failure)?.path();
            if path == state || path == root.join(".git") { continue; }
            count += 1;
            if count > 20_000 { return Err("Review exceeds 20,000 entries. Use a smaller source directory.".into()); }
            paths.push(path);
        }
        paths.sort();
        for path in paths {
            let info = path.symlink_metadata().map_err(|_| failure)?;
            let key = path.strip_prefix(&root).map_err(|_| failure)?.as_os_str().as_encoded_bytes();
            digest.update((key.len() as u64).to_be_bytes());
            digest.update(key);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                digest.update(info.permissions().mode().to_be_bytes());
            }
            if info.is_dir() {
                digest.update([0]);
                pending.push(path);
            } else if info.is_file() {
                digest.update([1]);
                digest.update(info.len().to_be_bytes());
                remaining = remaining.checked_sub(info.len()).ok_or("Review exceeds 128 MiB. Use a smaller source directory.")?;
                let mut file = fs::File::open(path).map_err(|_| failure)?.take(info.len() + 1);
                let mut total = 0u64;
                loop {
                    let n = file.read(&mut buffer).map_err(|_| failure)?;
                    if n == 0 { break; }
                    total += n as u64;
                    digest.update(&buffer[..n]);
                }
                if total != info.len() { return Err("Source changed while reading.".into()); }
            } else if info.is_symlink() && path.canonicalize().is_ok_and(|dest| dest.starts_with(&root)
                && !dest.starts_with(&state) && !dest.starts_with(root.join(".git"))) {
                digest.update([2]);
                let target = fs::read_link(&path).map_err(|_| failure)?;
                digest.update(Sha256::digest(target.as_os_str().as_encoded_bytes()));
            } else {
                return Err("Approval requires regular files and links confined to the source tree.".into());
            }
        }
    }
    Ok(format!("{:x}", digest.finalize()))
}

async fn checkout(hub: &crate::Hub, launch: &Launch) -> Result<String, String> {
    match &launch.source {
        crate::model::Source::Path { path } => {
            let workspace = PathBuf::from(path);
            if !workspace.is_dir() {
                return Err(format!("source path {} is not a directory", workspace.display()));
            }
            Ok(format!("using {}", workspace.display()))
        }
        crate::model::Source::Git { url, branch } => {
            let branch = if launch.branch.is_empty() { branch.clone() } else { launch.branch.clone() };
            if !crate::model::valid_branch(&branch) {
                return Err("branch is not allowed".into());
            }
            if url.starts_with('-') || url.chars().any(|c| c.is_whitespace()) {
                return Err("git url is not allowed".into());
            }
            if launch.workspace.join(".git").exists() {
                return Ok(format!("already checked out {branch}"));
            }
            if let Some(parent) = launch.workspace.parent() {
                fs::create_dir_all(parent).map_err(|error| error.to_string())?;
            }
            let log = append_file(&launch.log_path)?;
            let mut command = Command::new("git");
            command
                .arg("clone")
                .arg("--depth")
                .arg("1")
                .arg("--branch")
                .arg(&branch)
                .arg("--")
                .arg(url)
                .arg(&launch.workspace)
                .stdout(log.try_clone().map_err(|error| error.to_string())?)
                .stderr(log);
            let status = run_process(hub, launch, &mut command, "git clone").await?;
            if status.success() {
                Ok(format!("checked out {branch}"))
            } else {
                Err(format!("git clone failed ({})", status.code().unwrap_or(-1)))
            }
        }
    }
}

async fn run_shell(hub: &crate::Hub, launch: &Launch, dir: &Path, command: &str, title: &str) -> Result<String, String> {
    fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    let log = append_file(&launch.log_path)?;
    let stdout = log.try_clone().map_err(|error| error.to_string())?;
    let mut cmd = Command::new(shell());
    cmd.arg(shell_flag()).arg(command).current_dir(dir).stdout(stdout).stderr(log);
    for (key, value) in &launch.env {
        cmd.env(key, value);
    }
    cmd.env("PINGHUB_PIPELINE", &launch.pipeline);
    cmd.env("PINGHUB_RUN", &launch.run_id);
    cmd.env("PINGHUB_JOB", &launch.job);
    let status = run_process(hub, launch, &mut cmd, title).await?;
    if status.success() {
        Ok(format!("{title} finished"))
    } else {
        Err(format!("{title} exit {}", status.code().unwrap_or(-1)))
    }
}

async fn run_process(
    hub: &crate::Hub, launch: &Launch, command: &mut Command, title: &str,
) -> Result<std::process::ExitStatus, String> {
    // Git and build steps must not inherit daemon or deployment secrets.
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("PINGHUB_SECRET_") || upper.starts_with("PH_SECRET_")
            || upper.starts_with("PINGHUB_DEPLOYMENT_")
            || upper.starts_with("PINGHUB_PLUGIN_") || upper.starts_with("PINGHUB_HOSTINGER_")
            || upper.starts_with("PINGHUB_ADMIN_") || upper.starts_with("PINGHUB_VIEWER_") || upper == "PINGHUB_PUBLISH_TOKEN" {
            command.env_remove(key);
        }
    }
    command.kill_on_drop(true);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.as_std_mut().process_group(0);
    }
    let mut child = command.spawn().map_err(|error| format!("Could not start {title}. {error}"))?;
    let pid = child.id();
    if let Some(pid) = pid {
        if !hub.note_pid(&launch.run_id, &launch.job, pid) {
            kill_tree(pid);
            let _ = child.start_kill();
            let _ = child.wait().await;
            return Err("The run was canceled.".into());
        }
    }
    let result = tokio::time::timeout(launch.timeout, child.wait()).await;
    hub.clear_pid(&launch.run_id, &launch.job);
    match result {
        Ok(result) => result.map_err(|error| error.to_string()),
        Err(_) => {
            if let Some(pid) = pid {
                kill_tree(pid);
            }
            let _ = child.start_kill();
            let _ = child.wait().await;
            Err(format!("{title} timed out"))
        }
    }
}

fn cache_restore(launch: &Launch, key: &str, paths: &[String]) -> Result<String, String> {
    let dir = cache_dir(launch, key)?;
    if !dir.exists() {
        return Ok("cache miss".into());
    }
    for path in paths {
        let from = joined(&dir, path)?;
        if !from.exists() {
            continue;
        }
        let to = joined(&launch.workspace, path)?;
        copy_tree(&from, &to, &mut 0, u64::MAX)?;
    }
    Ok("cache restored".into())
}

fn cache_save(launch: &Launch, key: &str, paths: &[String]) -> Result<String, String> {
    let dir = cache_dir(launch, key)?;
    if dir.exists() {
        fs::remove_dir_all(&dir).map_err(|error| error.to_string())?;
    }
    fs::create_dir_all(&dir).map_err(|error| error.to_string())?;
    for path in paths {
        let from = joined(&launch.workspace, path)?;
        if !from.exists() {
            return Err(format!("cache path `{path}` is missing"));
        }
        copy_tree(&from, &joined(&dir, path)?, &mut 0, u64::MAX)?;
    }
    fs::write(dir.join("key.txt"), expand_key(key, &launch.workspace)?).map_err(|error| error.to_string())?;
    Ok("cache saved".into())
}

fn store_artifacts(hub: &crate::Hub, launch: &Launch, path: &str) -> Result<String, String> {
    let from = joined(&launch.workspace, path)?;
    if !from.exists() {
        return Err(format!("artifact `{path}` is missing"));
    }
    let dest_root = launch.artifact_root.clone();
    fs::create_dir_all(&dest_root).map_err(|error| error.to_string())?;
    let mut used = dir_size(&dest_root);
    let to = joined(&dest_root, path)?;
    copy_tree(&from, &to, &mut used, ARTIFACT_CAP)?;
    let mut names = Vec::new();
    collect_files(&dest_root, &dest_root, &mut names)?;
    hub.note_artifacts(&launch.run_id, &launch.job, names);
    Ok(format!("stored {path}"))
}

fn store_tests(hub: &crate::Hub, launch: &Launch, path: &str) -> Result<String, String> {
    let from = joined(&launch.workspace, path)?;
    let mut counts = Counts::default();
    read_junit(&from, &mut counts)?;
    hub.note_tests(&launch.run_id, &launch.job, counts);
    Ok(format!("{} tests, {} failures, {} errors", counts.tests, counts.failures, counts.errors))
}

fn persist(launch: &Launch, paths: &[String]) -> Result<String, String> {
    fs::create_dir_all(&launch.handoff).map_err(|error| error.to_string())?;
    for path in paths {
        let from = joined(&launch.workspace, path)?;
        if !from.exists() {
            return Err(format!("workspace path `{path}` is missing"));
        }
        copy_tree(&from, &joined(&launch.handoff, path)?, &mut 0, ARTIFACT_CAP)?;
    }
    Ok("persisted to the workspace".into())
}

fn attach(launch: &Launch) -> Result<String, String> {
    if !launch.handoff.exists() {
        return Ok("nothing to attach".into());
    }
    copy_tree(&launch.handoff, &launch.workspace, &mut 0, ARTIFACT_CAP)?;
    Ok("workspace attached".into())
}

fn cache_dir(launch: &Launch, key: &str) -> Result<PathBuf, String> {
    let expanded = expand_key(key, &launch.workspace)?;
    let mut hasher = Sha256::new();
    hasher.update(expanded.as_bytes());
    Ok(launch.cache_root.join(hex(&hasher.finalize())))
}

pub fn expand_key(key: &str, workspace: &Path) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = key;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| "cache key has an unclosed {{".to_string())?;
        let expr = after[..end].trim();
        let value = if let Some(inner) = expr.strip_prefix("checksum") {
            let inner = inner.trim().trim_matches('"').trim();
            relative_path(inner)?;
            let path = joined(workspace, inner)?;
            if !path.is_file() {
                "missing".into()
            } else {
                let bytes = fs::read(&path).map_err(|error| error.to_string())?;
                let mut hasher = Sha256::new();
                hasher.update(bytes);
                hex(&hasher.finalize())
            }
        } else {
            return Err(format!("unsupported cache expression `{expr}`"));
        };
        out.push_str(&value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn read_junit(path: &Path, counts: &mut Counts) -> Result<(), String> {
    if path.is_file() {
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
        let parsed = junit::parse_junit(&text);
        counts.tests += parsed.tests;
        counts.failures += parsed.failures;
        counts.errors += parsed.errors;
        return Ok(());
    }
    if path.is_dir() {
        for entry in fs::read_dir(path).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if entry.path().is_dir() || name.ends_with(".xml") {
                read_junit(&entry.path(), counts)?;
            }
        }
        return Ok(());
    }
    Err(format!("test results `{}` are missing", path.display()))
}

fn copy_tree(from: &Path, to: &Path, used: &mut u64, cap: u64) -> Result<(), String> {
    let meta = fs::symlink_metadata(from).map_err(|error| error.to_string())?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to copy symlink {}", from.display()));
    }
    if meta.is_file() {
        *used = used.saturating_add(meta.len());
        if *used > cap {
            return Err("the copy is over the 32 MiB cap".into());
        }
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        fs::copy(from, to).map_err(|error| error.to_string())?;
        return Ok(());
    }
    if meta.is_dir() {
        fs::create_dir_all(to).map_err(|error| error.to_string())?;
        for entry in fs::read_dir(from).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            copy_tree(&entry.path(), &to.join(entry.file_name()), used, cap)?;
        }
        return Ok(());
    }
    Err(format!("cannot copy {}", from.display()))
}

fn collect_files(root: &Path, dir: &Path, names: &mut Vec<String>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if path.is_dir() {
            collect_files(root, &path, names)?;
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                names.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    Ok(())
}

fn dir_size(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    }
    let mut total: u64 = 0;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_size(&entry.path()));
        }
    }
    total
}

pub fn joined(root: &Path, rel: &str) -> Result<PathBuf, String> {
    relative_path(rel)?;
    Ok(root.join(rel))
}

fn append(path: &Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let mut file = append_file(path)?;
    file.write_all(text.as_bytes()).map_err(|error| error.to_string())
}

fn append_file(path: &Path) -> Result<fs::File, String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    fs::OpenOptions::new().create(true).append(true).open(path).map_err(|error| error.to_string())
}

fn shell() -> &'static str {
    if cfg!(windows) {
        "cmd"
    } else {
        "sh"
    }
}

fn shell_flag() -> &'static str {
    if cfg!(windows) {
        "/C"
    } else {
        "-c"
    }
}

#[cfg(unix)]
fn job_group(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|&id| id > 1)
}

pub(crate) fn kill_tree(pid: u32) {
    #[cfg(unix)]
    {
        let Some(id) = job_group(pid) else { return };
        // run_process creates a fresh group led by this child. Never pass a
        // negative PID through a command-line option parser. Only signal a
        // group while the registered child is still its leader.
        // SAFETY: both calls take numeric IDs and do not access Rust memory.
        unsafe {
            if libc::getpgid(id) == id && libc::getpgrp() != id {
                libc::killpg(id, libc::SIGKILL);
            }
        }
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill").args(["/F", "/T", "/PID", &pid.to_string()]).status();
    }
}

#[cfg(all(test, unix))]
mod process_tests {
    use super::{job_group, kill_tree};
    use std::os::unix::process::CommandExt;
    use tokio::process::Command;
    use tokio::time::{timeout, Duration};

    #[test]
    fn group_ids_keep_all_digits_and_exclude_reserved_values() {
        for invalid in [0, 1, i32::MAX as u32 + 1, u32::MAX] {
            assert_eq!(job_group(invalid), None);
        }
        for pid in [2, 101, 12_345, i32::MAX as u32] {
            assert_eq!(job_group(pid), Some(pid as libc::pid_t));
        }
    }

    #[tokio::test]
    async fn cancelling_one_job_leaves_another_group_running() {
        let spawn = || {
            let mut cmd = Command::new("sleep");
            cmd.arg("15").kill_on_drop(true);
            cmd.as_std_mut().process_group(0);
            cmd.spawn().unwrap()
        };
        let mut job = spawn();
        let mut other = spawn();
        kill_tree(job.id().unwrap());
        let outcome = timeout(Duration::from_secs(3), job.wait()).await.unwrap().unwrap();
        assert!(!outcome.success());
        assert!(other.try_wait().unwrap().is_none());
        other.kill().await.unwrap();
    }
}

pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(H[(byte >> 4) as usize] as char);
        out.push(H[(byte & 0xf) as usize] as char);
    }
    out
}

fn step_label(step: &Step) -> String {
    match step {
        Step::Checkout => "checkout".into(),
        Step::Run { name, command, .. } => {
            if name.is_empty() {
                format!("run {command}")
            } else {
                format!("run {name}")
            }
        }
        Step::RestoreCache { key, .. } => format!("restore cache {key}"),
        Step::SaveCache { key, .. } => format!("save cache {key}"),
        Step::StoreArtifacts { path } => format!("store artifacts {path}"),
        Step::StoreTestResults { path } => format!("store test results {path}"),
        Step::PersistToWorkspace { .. } => "persist to workspace".into(),
        Step::AttachWorkspace => "attach workspace".into(),
        Step::Promote { project, service } => format!("promote {project}/{service}"),
    }
}
