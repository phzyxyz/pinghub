//! Audit console changes only. Keep route templates and typed action labels,
//! never arbitrary paths, form values, cookies or response bodies.
use super::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Serialize, Deserialize)]
struct Entry {
    at: u64,
    user: String,
    ip: IpAddr,
    action: String,
    status: u16,
}
#[derive(Default)]
pub(super) struct Journal {
    entries: ArcSwap<VecDeque<Entry>>,
    writer: Arc<tokio::sync::Mutex<()>>,
    failed: AtomicBool,
    unreadable: bool,
}
#[derive(Clone)]
pub(super) struct Action(pub String);
impl Journal {
    pub fn load(dir: &std::path::Path) -> Self {
        let mut j = Self::default();
        let file = dir.join("activity.json");
        match std::fs::symlink_metadata(&file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return j,
            Ok(m) if m.is_file() && m.len() <= 4 * 1024 * 1024 => {
                if let Some(rows) = std::fs::read(file)
                    .ok()
                    .and_then(|d| serde_json::from_slice::<VecDeque<Entry>>(&d).ok())
                    .filter(|v| v.len() <= 1024)
                {
                    j.entries.store(Arc::new(rows));
                    return j;
                }
            }
            _ => {}
        }
        tracing::error!("Console activity file unreadable. Recording paused to preserve the file.");
        j.unreadable = true;
        j
    }
    pub fn unhealthy(&self) -> bool {
        self.unreadable || self.failed.load(Ordering::Relaxed)
    }
}

pub(super) async fn read(State(state): State<Arc<Admin>>, headers: HeaderMap) -> Outcome {
    if current(&state, &headers).is_none_or(|s| s.viewer) {
        return Err(denied());
    }
    let journal = &state.security.journal;
    let rows = journal.entries.load_full();
    let healthy = !journal.unhealthy();
    let limit = state.security.store.load().policy.audit_limit;
    ok(json!({"entries":&*rows,"healthy":healthy,"limit":limit}))
}

pub(super) async fn record(
    state: Arc<Admin>,
    user: String,
    ip: IpAddr,
    action: String,
    status: u16,
    previous: usize,
) {
    let journal = &state.security.journal;
    if journal.unreadable {
        return;
    }
    let guard = journal.writer.clone().lock_owned().await;
    let active = state.security.store.load().policy.audit_limit;
    let limit = if active == 0 { previous } else { active };
    if limit == 0 {
        return;
    }
    // Once admitted the write survives a browser disconnect.
    let _ = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let j = &state.security.journal;
        let mut rows = (**j.entries.load()).clone();
        rows.truncate(limit - 1);
        rows.push_front(Entry {
            at: unix(),
            user,
            ip,
            action,
            status,
        });
        let failed = accounts::write_private(&state.security.dir, "activity.json", &rows).is_err();
        if failed && !j.failed.load(Ordering::Relaxed) {
            tracing::error!("Cannot persist console activity. Check disk space and permissions.");
        }
        j.failed.store(failed, Ordering::Relaxed);
        j.entries.store(Arc::new(rows));
    })
    .await;
}
