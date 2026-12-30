use super::*;
use std::time::Instant;

// Keep just the new revision here. The installed pair stays authoritative until
// commit, including samples collected while the operator is reviewing.
pub(super) struct Review {
    revision: Revision,
    overflow: Option<std::fs::File>,
    token: String,
    generation: u64,
    deadline: Instant,
}
impl Review {
    pub(super) fn id(&self) -> &str {
        self.revision.id()
    }
}

// A second upgrade already has an active and rollback revision. Hold
// only the approval metadata and latest reading in memory while waiting.
// The private file has no reusable pathname and never becomes live state.
fn park(root: &Path, revision: &mut Revision) -> Result<std::fs::File> {
    use std::io::{Seek, Write};
    check_root(root)?;
    let path = root.join(format!(
        ".review-{}",
        pinghub_private::random_hex::<16>().map_err(|_| "Cannot create review name")?
    ));
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_DELETE_ON_CLOSE. No other process can reopen the file.
        options.share_mode(0).custom_flags(0x0400_0000);
    }
    let mut file = options
        .open(&path)
        .map_err(|_| "Cannot create private review file")?;
    #[cfg(unix)]
    std::fs::remove_file(&path).map_err(|_| "Cannot unlink review file")?;
    let data = (
        std::mem::take(&mut revision.package),
        std::mem::take(&mut revision.history),
    );
    let mut writer = std::io::BufWriter::new(&mut file);
    serde_json::to_writer(&mut writer, &data).map_err(|_| "Cannot stage monitor update")?;
    writer.flush().map_err(|_| "Cannot stage monitor update")?;
    drop(writer);
    if file
        .stream_position()
        .map_err(|_| "Cannot measure review")?
        > MAX_STATE as u64
    {
        return Err("Staged monitor exceeds storage budget".into());
    }
    file.sync_data()
        .and_then(|_| file.rewind())
        .map_err(|_| "Cannot persist review")?;
    Ok(file)
}

pub(super) struct Reservation<'a> {
    manager: &'a Manager,
    id: String,
    pub(super) cancel: Arc<Notify>,
}
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.manager.pending.lock().unwrap().remove(&self.id);
    }
}
impl Manager {
    pub(super) fn reserve(&self, id: &str) -> Result<Reservation<'_>> {
        let mut pending = self.pending.lock().unwrap();
        if pending.contains_key(id) {
            return Err("This monitor is busy. Retry shortly.".into());
        }
        let cancel = Arc::new(Notify::new());
        pending.insert(id.into(), cancel.clone());
        Ok(Reservation {
            manager: self,
            id: id.into(),
            cancel,
        })
    }
    pub(super) async fn unchanged(&self, b: &Action, old: &Option<Arc<Entry>>) -> Result<()> {
        self.writable()?;
        let latest = self.lookup(&b.id).await.ok();
        if !match (old, latest) {
            (None, None) => true,
            (Some(a), Some(c)) => Arc::ptr_eq(a, &c),
            _ => false,
        } {
            return Err("Monitor changed. Review again.".into());
        }
        if old.is_none() && self.entries.read().await.len() + self.damaged.len() >= MAX_PLUGINS {
            return Err("Maximum of eight plugins".into());
        }
        Ok(())
    }
    pub(super) async fn stage(
        &self,
        b: &Action,
        mut r: Revision,
        old: &Option<Arc<Entry>>,
    ) -> Result<Value> {
        policy::check(&r).await?;
        let overflow = if old.as_ref().is_some_and(|e| e.previous.is_some()) {
            let root = self.root.clone();
            let (meta, file) = tokio::task::spawn_blocking(move || {
                let file = park(&root, &mut r)?;
                Ok::<_, String>((r, file))
            })
            .await
            .map_err(|_| "Review storage interrupted")??;
            r = meta;
            Some(file)
        } else {
            None
        };
        let _gate = self.change.lock().await;
        self.unchanged(b, old).await?;
        let token = pinghub_private::random_hex::<24>().map_err(|_| "Cannot issue review")?;
        let ttl = r.interval.min(120);
        let response = json!({"ticket":token,"expires":now()+ttl,"latest":r.latest,"binding":r.binding,
            "interval":r.interval,"retention":r.retention,"digest":r.digest(),"generation":b.generation,"id":b.id});
        let mut slot = self.staged.lock().await;
        if slot
            .as_ref()
            .is_some_and(|p| p.deadline > Instant::now() && p.id() != b.id)
        {
            return Err(
                "Another monitor is awaiting approval. Cancel it or wait for expiry.".into(),
            );
        }
        *slot = Some(Review {
            revision: r,
            overflow,
            token,
            generation: b.generation,
            deadline: Instant::now() + Duration::from_secs(ttl),
        });
        self.review_changed.notify_one();
        Ok(response)
    }

    // One timer for the single review slot. Never spawn a task per preview
    // and never retain a package indefinitely after the client disconnects.
    pub(super) async fn expire_reviews(&self) {
        loop {
            let deadline = {
                let mut slot = self.staged.lock().await;
                if slot.as_ref().is_some_and(|r| r.deadline <= Instant::now()) {
                    *slot = None;
                }
                slot.as_ref().map(|r| r.deadline)
            };
            if let Some(deadline) = deadline {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline.into()) => {},
                    _ = self.review_changed.notified() => {},
                }
            } else {
                self.review_changed.notified().await;
            }
        }
    }
    pub(super) async fn take(&self, b: &Action) -> Result<Revision> {
        let mut slot = self.staged.lock().await;
        let v = slot
            .as_ref()
            .ok_or("No pending review. Check readings again.")?;
        if v.deadline <= Instant::now()
            || v.id() != b.id
            || v.generation != b.generation
            || Some(&v.token) != b.ticket.as_ref()
        {
            return Err("Expired or mismatched review. Check readings again.".into());
        }
        approve(b, &v.revision)?;
        let Review {
            mut revision,
            overflow,
            deadline,
            ..
        } = slot.take().unwrap();
        drop(slot);
        if b.action != "cancel" {
            if let Some(file) = overflow {
                (revision.package, revision.history) = tokio::task::spawn_blocking(move || {
                    serde_json::from_reader(std::io::BufReader::new(file))
                        .map_err(|_| "Cannot read staged package")
                })
                .await
                .map_err(|_| "Review read interrupted")??;
                if Instant::now() >= deadline {
                    return Err("Review expired. Check readings again.".into());
                }
            }
        }
        Ok(revision)
    }
    pub(super) async fn clear(&self, id: &str) {
        let mut slot = self.staged.lock().await;
        if slot.as_ref().is_some_and(|v| v.id() == id) {
            *slot = None
        }
    }
}

pub(super) fn compatible_settings(r: &mut Revision, old: &Revision) -> Result<()> {
    if old.info["publisher"] != r.info["publisher"] {
        return Err(
            "Publisher changed. Verify the key independently before a clean install.".into(),
        );
    }
    let version = |v: &Revision| {
        semver::Version::parse(v.info["manifest"]["version"].as_str().unwrap_or(""))
            .map_err(|_| "Invalid version")
    };
    if version(r)?.cmp_precedence(&version(old)?).is_le() {
        return Err("Install a newer version or choose rollback".into());
    }
    if r.source() == old.source() {
        r.interval = old.interval.max(
            r.info["manifest"]["minimumIntervalSeconds"]
                .as_u64()
                .ok_or("Invalid interval")?,
        );
        r.retention = old.retention;
        r.alerts = old.alerts;
    }
    Ok(())
}

pub(super) async fn read_once(
    s: &Arc<Admin>,
    r: &mut Revision,
    machine: Option<&Value>,
    reservation: Option<&Reservation<'_>>,
) -> Result<()> {
    let pending = reservation.ok_or("Missing monitor reservation")?;
    tokio::select! {
        biased;
        _ = pending.cancel.notified() => Err("Collection cancelled".into()),
        result = first_observation(s, r, machine) => result,
    }
}

async fn first_observation(
    s: &Arc<Admin>,
    r: &mut Revision,
    machine: Option<&Value>,
) -> Result<()> {
    verify(r).await?;
    if r.source() == "hostinger" {
        let requested = machine.ok_or("Confirm the Hostinger VPS")?;
        let vm = s
            .plugins
            .broker
            .details(requested["id"].as_u64().ok_or("Invalid VM")?)
            .await?;
        if !samples::matches_vm(requested, &vm)
            || ["hostname", "plan", "ips"]
                .iter()
                .any(|k| vm[*k] != requested[*k])
        {
            return Err("VPS details changed. Review the VPS again.".into());
        }
        if !r
            .binding
            .as_ref()
            .is_some_and(|old| samples::matches_vm(old, &vm))
        {
            r.latest = Value::Null;
            r.history.clear()
        }
        r.binding = Some(vm);
    }
    samples::collect(s, r, true).await?;
    if !samples::fresh(r) {
        return Err("No fresh observation. Check the source.".into());
    }
    if !r.latest["values"]
        .as_array()
        .is_some_and(|v| v.iter().any(Value::is_number))
    {
        return Err("No usable readings. Check the input and panel mappings.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn abandoned_review_releases_its_slot_without_another_request() {
        let path = std::env::temp_dir().join(pinghub_private::random_hex::<16>().unwrap());
        let manager = Manager::new(&path);
        *manager.staged.lock().await = Some(Review {
            revision: Revision::blank(String::new(), json!({})),
            overflow: None,
            token: "unused".into(),
            generation: 0,
            deadline: Instant::now(),
        });
        tokio::select! {
            biased;
            _ = manager.expire_reviews() => panic!("review cleanup exited"),
            _ = tokio::task::yield_now() => {}
        }
        assert!(manager.staged.lock().await.is_none());
    }
}
