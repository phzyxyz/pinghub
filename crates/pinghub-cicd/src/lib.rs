//! Host-local pipelines: workflows, approvals, caches, artifacts, and signed webhooks.
//! The proxy request path does not call into this crate.

mod cron;
mod exec;
mod hub;
mod junit;
mod model;

pub use hub::{ContextView, ExecutionStatus, Hub, PipelineSummary, RunSummary, Status, StoredJob, StoredRun, RUNS_DISABLED};
pub use model::{Pipeline, Source};

/// Cap signed deliveries before buffering over HTTP or doing any work in the hub.
pub const MAX_WEBHOOK_BYTES: usize = 2 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::junit::parse_junit;
    use crate::model::{Pipeline, Trigger};

    fn scratch() -> std::path::PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("pinghub-cicd-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn hub() -> (std::path::PathBuf, Hub) {
        let dir = scratch();
        let hub = Hub::open(&dir).unwrap();
        (dir, hub)
    }

    fn path_pipeline(command: &str) -> String {
        format!(
            "source:\n  kind: path\n  path: .\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - run:\n        command: {command}\n"
        )
    }

    #[test]
    fn yaml_round_trip_rejects_unknown_fields_and_cycles() {
        let (dir, hub) = hub();
        hub.save_pipeline_yaml("web", &path_pipeline("echo ok")).unwrap();
        let yaml = hub.pipeline_yaml("web").unwrap();
        let parsed: Pipeline = serde_yaml::from_str(&yaml).unwrap();
        assert!(matches!(parsed.source, Source::Path { .. }));
        let err = hub.save_pipeline_yaml("web", "source:\n  kind: path\n  path: .\ntriggers:\n- manual\nextra: 1\nworkflows: []\n").unwrap_err();
        assert!(err.contains("unknown field"));
        let cycle = "source:\n  kind: path\n  path: .\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: a\n    requires: [b]\n    steps:\n    - run:\n        command: echo a\n  - name: b\n    requires: [a]\n    steps:\n    - run:\n        command: echo b\n";
        assert!(hub.save_pipeline_yaml("loop", cycle).unwrap_err().contains("cycle"));
        let escape = "source:\n  kind: path\n  path: .\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - storeArtifacts:\n        path: ../secret\n";
        assert!(hub.save_pipeline_yaml("escape", escape).unwrap_err().contains("workspace"));
        let _ = dir;
    }

    #[test]
    fn context_redaction_keeps_the_stored_token() {
        let (dir, hub) = hub();
        let mut env = BTreeMap::new();
        env.insert("TOKEN".into(), "s3cret-value".into());
        hub.save_context("deploy", env).unwrap();
        let shown = hub.contexts().unwrap();
        assert_eq!(shown[0].env.get("TOKEN").map(String::as_str), Some("***"));
        let mut again = BTreeMap::new();
        again.insert("TOKEN".into(), "***".into());
        hub.save_context("deploy", again).unwrap();
        let raw = fs::read_to_string(dir.join("pipelines.yaml")).unwrap();
        assert!(raw.contains("s3cret-value"));
        assert!(!hub.contexts().unwrap()[0].env.values().any(|value| value.contains("s3cret")));
        let mut pipeline = path_pipeline("echo ok");
        pipeline = pipeline.replace("triggers:", "context: deploy\ntriggers:");
        pipeline.push_str("- webhook:\n    secret: '***'\n");
        hub.save_pipeline_yaml("web", &path_pipeline("echo ok")).unwrap();
        hub.save_pipeline_yaml("web", "context: deploy\nsource:\n  kind: path\n  path: .\ntriggers:\n- manual\n- webhook:\n    secret: hook-secret\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - run:\n        command: echo ok\n").unwrap();
        let editor = hub.pipeline_yaml("web").unwrap();
        assert!(editor.contains("***"));
        assert!(!editor.contains("hook-secret"));
        hub.save_pipeline_yaml("web", &editor).unwrap();
        let raw = fs::read_to_string(dir.join("pipelines.yaml")).unwrap();
        assert!(raw.contains("hook-secret"));
        assert!(raw.contains("s3cret-value"));
        let _ = pipeline;
    }

    #[tokio::test]
    async fn a_failed_test_blocks_the_deploy_and_an_approval_holds() {
        let (dir, hub) = hub();
        let fail = if cfg!(windows) { "exit /b 1" } else { "false" };
        hub.save_pipeline_yaml("web", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - run:\n        command: \"{fail}\"\n  - name: deploy\n    requires: [test]\n    steps:\n    - run:\n        command: echo ship\n", dir.display())).unwrap();
        hub.enqueue("web", None, None).unwrap();
        hub.drive().await;
        let run = hub.get_run("r1").unwrap();
        assert_eq!(run.status, Status::Failed);
        assert_eq!(run.jobs.iter().find(|job| job.name == "deploy").unwrap().status, Status::Blocked);

        hub.save_pipeline_yaml("gate", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: hold\n    kind: approval\n  - name: after\n    requires: [hold]\n    steps:\n    - run:\n        command: echo after\n", dir.display())).unwrap();
        hub.enqueue("gate", None, None).unwrap();
        hub.drive().await;
        let run = hub.get_run("r2").unwrap();
        assert_eq!(run.jobs[0].status, Status::Holding);
        hub.approve("r2", "hold").unwrap();
        hub.drive().await;
        let run = hub.get_run("r2").unwrap();
        assert_eq!(run.status, Status::Success);
        assert!(hub.job_log("r2", "after", 20).unwrap().contains("after"));
    }

    #[tokio::test]
    async fn an_approval_cannot_run_a_changed_workspace() {
        let (dir, hub) = hub();
        let source = dir.join("source");
        fs::create_dir(&source).unwrap();
        let file = source.join("input.txt");
        fs::write(&file, "A").unwrap();
        hub.save_pipeline_yaml("gate", &format!("source:\n  kind: path\n  path: '{}'\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: hold\n    kind: approval\n  - name: after\n    requires: [hold]\n    steps:\n    - run:\n        command: echo changed > marker\n", source.display())).unwrap();
        let id = hub.enqueue("gate", None, None).unwrap();
        hub.drive().await;
        assert_eq!(hub.get_run(&id).unwrap().jobs[0].reviewed_source.len(), 64);
        fs::write(file, "B").unwrap();
        hub.approve(&id, "hold").unwrap();
        hub.drive().await;
        assert_eq!(hub.get_run(&id).unwrap().status, Status::Failed);
        assert!(!source.join("marker").exists());
        let retry = hub.rerun(&id, true).unwrap();
        hub.drive().await;
        assert_eq!(hub.get_run(&retry).unwrap().jobs[0].status, Status::Holding);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn rerun_from_failed_skips_the_job_that_passed() {
        let (dir, hub) = hub();
        let fail = if cfg!(windows) { "exit /b 1" } else { "false" };
        hub.save_pipeline_yaml("web", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: passed\n    steps:\n    - run:\n        command: echo fine\n  - name: broken\n    requires: [passed]\n    steps:\n    - run:\n        command: \"{fail}\"\n", dir.display())).unwrap();
        hub.enqueue("web", None, None).unwrap();
        hub.drive().await;
        let id = hub.rerun("r1", true).unwrap();
        let run = hub.get_run(&id).unwrap();
        assert_eq!(run.jobs.iter().find(|job| job.name == "passed").unwrap().status, Status::Skipped);
        assert_eq!(run.jobs.iter().find(|job| job.name == "broken").unwrap().status, Status::Queued);
    }

    #[test]
    fn webhook_signature_and_badge_hide_the_secret() {
        let (dir, hub) = hub();
        hub.save_pipeline_yaml("web", "source:\n  kind: git\n  url: https://example.com/app.git\n  branch: main\ntriggers:\n- webhook:\n    secret: hook-secret\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - run:\n        command: echo ok\n").unwrap();
        let body = br#"{"ref":"refs/heads/release"}"#;
        let mac = sign(b"hook-secret", body);
        assert!(hub.webhook("web", body, "sha256=00").is_err());
        assert_eq!(hub.webhook("web", b"[", "sha256=00").unwrap_err(), "bad signature");
        let large = vec![b' '; MAX_WEBHOOK_BYTES + 1];
        assert_eq!(hub.webhook("web", &large, "").unwrap_err(), "webhook body too large");
        assert!(hub.list_runs("web").unwrap().is_empty());
        let id = hub.webhook("web", body, &format!("sha256={mac}")).unwrap();
        assert_eq!(hub.get_run(&id).unwrap().branch, "release");
        let badge = hub.badge_svg("web").unwrap();
        assert!(badge.contains("queued"));
        assert!(!badge.contains("hook-secret"));
        let raw = fs::read_to_string(dir.join("pipelines.yaml")).unwrap();
        assert!(raw.contains("hook-secret"));
    }

    #[test]
    fn a_schedule_fires_once_in_the_same_minute() {
        let (_dir, hub) = hub();
        hub.save_pipeline_yaml("web", "source:\n  kind: path\n  path: .\ntriggers:\n- schedule:\n    cron: '@hourly'\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - run:\n        command: echo ok\n").unwrap();
        let when = local_at(2026, 10, 22, 4, 0);
        assert_eq!(hub.schedule_at(when), 1);
        assert_eq!(hub.schedule_at(when), 0);
        assert_eq!(hub.list_runs("web").unwrap().len(), 1);
    }

    #[tokio::test]
    async fn echo_lands_in_the_log_and_sleep_times_out() {
        let (dir, hub) = hub();
        hub.save_pipeline_yaml("web", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - run:\n        command: echo pinghub-cicd\n", dir.display())).unwrap();
        hub.enqueue("web", None, None).unwrap();
        hub.drive().await;
        let log = hub.job_log("r1", "test", 40).unwrap();
        assert!(log.contains("pinghub-cicd"), "{log}");
        assert_eq!(hub.get_run("r1").unwrap().status, Status::Success);

        let sleep = if cfg!(windows) { "ping -n 30 127.0.0.1" } else { "sleep 30" };
        hub.save_pipeline_yaml("slow", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    timeoutSecs: 1\n    steps:\n    - run:\n        command: {sleep}\n", dir.display())).unwrap();
        hub.enqueue("slow", None, None).unwrap();
        hub.drive().await;
        let run = hub.get_run("r2").unwrap();
        assert_eq!(run.status, Status::Failed);
        assert!(run.jobs[0].steps[0].detail.contains("timed out"), "{}", run.jobs[0].steps[0].detail);
    }

    #[tokio::test]
    async fn promote_calls_the_host_after_success() {
        let (dir, hub) = hub();
        let hits = Arc::new(AtomicU64::new(0));
        let seen = hits.clone();
        hub.set_promoter(Arc::new(move |project, service| {
            assert_eq!(project, "shop");
            assert_eq!(service, "web");
            seen.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));
        hub.save_pipeline_yaml("web", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: ship\n    steps:\n    - promote:\n        project: shop\n        service: web\n", dir.display())).unwrap();
        hub.enqueue("web", None, None).unwrap();
        hub.drive().await;
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert!(hub.get_run("r1").unwrap().promotion.unwrap().applied);
    }

    #[tokio::test]
    async fn disabling_execution_drains_started_work_and_preserves_the_queue_on_restart() {
        let dir = scratch();
        let hub = Hub::configure(&dir, false).unwrap();
        assert!(!hub.execution_status().enabled);
        assert!(!dir.join("cicd").exists());
        fs::write(dir.join("artifact.txt"), "preserved").unwrap();
        hub.save_pipeline_yaml("gate", &format!(r#"
source:
  kind: path
  path: '{}'
concurrency: 1
triggers:
- manual
- webhook:
    secret: fixture-signing-key
workflows:
- name: main
  jobs:
  - name: review
    kind: approval
  - name: finish
    requires: [review]
    steps:
    - run:
        command: echo finished-while-off
    - storeArtifacts:
        path: artifact.txt
"#, dir.display())).unwrap();
        hub.save_pipeline_yaml("scheduled", &path_pipeline("echo scheduled")
            .replace("- manual", "- schedule:\n    cron: '@hourly'")).unwrap();
        assert_eq!(hub.enqueue("gate", None, None).unwrap_err(), RUNS_DISABLED);
        hub.set_enabled(true).unwrap();
        let active = hub.enqueue("gate", None, None).unwrap();
        let queued = hub.enqueue("gate", None, None).unwrap();
        hub.drive().await;
        assert_eq!(hub.get_run(&active).unwrap().jobs[0].status, Status::Holding);
        assert_eq!(hub.get_run(&queued).unwrap().status, Status::Queued);

        let disabled = hub.set_enabled(false).unwrap();
        assert!(!disabled.enabled);
        assert_eq!((disabled.active_runs, disabled.queued_runs), (1, 1));
        assert_eq!(hub.enqueue("gate", None, None).unwrap_err(), RUNS_DISABLED);
        let payload = br#"{"ref":"refs/heads/main"}"#;
        let signature = format!("sha256={}", sign(b"fixture-signing-key", payload));
        assert_eq!(hub.webhook("gate", payload, &signature).unwrap_err(), RUNS_DISABLED);
        assert_eq!(hub.schedule_at(local_at(2026, 10, 22, 4, 0)), 0);
        hub.approve(&active, "review").unwrap();
        hub.drive().await;
        assert_eq!(hub.get_run(&active).unwrap().status, Status::Success);
        assert_eq!(hub.get_run(&queued).unwrap().status, Status::Queued);
        assert_eq!(hub.rerun(&active, false).unwrap_err(), RUNS_DISABLED);

        drop(hub);
        let hub = Hub::configure(&dir, true).unwrap();
        assert!(!hub.execution_status().enabled);
        assert_eq!(hub.get_run(&queued).unwrap().status, Status::Queued);
        assert_eq!(hub.get_run(&active).unwrap().status, Status::Success);
        assert!(hub.job_log(&active, "finish", 20).unwrap().contains("finished-while-off"));
        assert_eq!(hub.artifact(&active, "finish", "artifact.txt").unwrap(), b"preserved");
        hub.set_enabled(true).unwrap();
        hub.drive().await;
        assert_eq!(hub.get_run(&queued).unwrap().jobs[0].status, Status::Holding);
        hub.set_enabled(false).unwrap();
        hub.cancel(&queued).unwrap();
        assert_eq!(hub.get_run(&queued).unwrap().status, Status::Canceled);
        assert_eq!(hub.list_runs("gate").unwrap().len(), 2);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_execution_setting_write_leaves_admission_unchanged() {
        let dir = scratch();
        let hub = Hub::configure(&dir, false).unwrap();
        fs::create_dir_all(dir.join("cicd/enabled")).unwrap();
        assert!(hub.set_enabled(true).is_err());
        assert!(!hub.execution_status().enabled);
        assert_eq!(hub.enqueue("missing", None, None).unwrap_err(), RUNS_DISABLED);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn junit_counts_failures() {
        let counts = parse_junit(r#"<testsuite tests="2" failures="1" errors="0"><testcase name="a"/><testcase name="b"><failure>nope</failure></testcase></testsuite>"#);
        assert_eq!(counts.tests, 2);
        assert_eq!(counts.failures, 1);
        assert_eq!(counts.errors, 0);
    }

    #[tokio::test]
    async fn cache_checksum_and_junit_file_are_recorded() {
        let (dir, hub) = hub();
        fs::write(dir.join("Cargo.lock"), "lock").unwrap();
        fs::write(dir.join("report.xml"), r#"<testsuite tests="1" failures="0" errors="0"></testsuite>"#).unwrap();
        fs::write(dir.join("note.txt"), "hello").unwrap();
        hub.save_pipeline_yaml("web", &format!("source:\n  kind: path\n  path: {}\ntriggers:\n- manual\nworkflows:\n- name: main\n  jobs:\n  - name: test\n    steps:\n    - saveCache:\n        key: 'deps-{{{{ checksum \"Cargo.lock\" }}}}'\n        paths: [Cargo.lock]\n    - storeTestResults:\n        path: report.xml\n    - storeArtifacts:\n        path: note.txt\n", dir.display())).unwrap();
        hub.enqueue("web", None, None).unwrap();
        hub.drive().await;
        let run = hub.get_run("r1").unwrap();
        assert_eq!(run.status, Status::Success, "{:?}", run.jobs[0].steps);
        assert_eq!(run.jobs[0].tests.tests, 1);
        assert_eq!(run.jobs[0].artifacts, vec!["note.txt".to_string()]);
        assert_eq!(hub.artifact("r1", "test", "note.txt").unwrap(), b"hello");
    }

    fn sign(key: &[u8], body: &[u8]) -> String {
        let mac = hmac(key, body);
        crate::exec::hex(&mac)
    }

    fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        use sha2::Digest;
        let mut block = [0u8; 64];
        if key.len() > 64 {
            let digest = sha2::Sha256::digest(key);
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
        let mut inner = sha2::Sha256::new();
        inner.update(ipad);
        inner.update(message);
        let inner = inner.finalize();
        let mut outer = sha2::Sha256::new();
        outer.update(opad);
        outer.update(inner);
        let outer = outer.finalize();
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&outer);
        mac
    }

    fn local_at(y: i16, m: i8, d: i8, h: i8, min: i8) -> jiff::civil::DateTime {
        jiff::civil::datetime(y, m, d, h, min, 0, 0)
    }

    #[allow(dead_code)]
    fn _json() -> serde_json::Value {
        json!({})
    }

    #[test]
    fn trigger_manual_parses() {
        let trigger: Trigger = serde_yaml::from_str("manual").unwrap();
        assert!(matches!(trigger, Trigger::Manual));
    }
}
