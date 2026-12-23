use super::*;
use std::time::Instant;

// Keep just the new revision here. The installed pair stays authoritative until
// commit, including samples collected while the operator is reviewing.
pub(super) struct Review {
    revision: Revision,
    token: String,
    generation: u64,
    deadline: Instant,
}
impl Review {
    pub(super) fn id(&self) -> &str {
        self.revision.id()
    }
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
    pub(super) async fn stage(&self, b: &Action, r: Revision) -> Result<Value> {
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
            token,
            generation: b.generation,
            deadline: Instant::now() + Duration::from_secs(ttl),
        });
        Ok(response)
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
        Ok(slot.take().unwrap().revision)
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
