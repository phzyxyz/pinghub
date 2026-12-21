//! Site updates build a private tree and switch a single catalog pointer.
//! A blank pointer refers to the original, pre-revisions directory.
use super::*;
use std::fs;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Release {
    pub active: String,
    previous: Option<String>,
    revision: String,
    publisher: String,
    last_request: Option<String>,
}

impl Host {
    pub(super) fn site_root(&self, name: &str, id: &str) -> PathBuf {
        if id.is_empty() {
            self.inner.root.join("sites").join(name)
        } else {
            self.inner.root.join("site-releases").join(name).join(id)
        }
    }

    /// Inventory reads only the catalog. Do not walk every site on each
    /// dashboard refresh or expose any publisher credentials.
    pub fn site_inventory(&self) -> Vec<(String, String)> {
        self.lock()
            .sites
            .iter()
            .map(|(name, site)| (name.clone(), site.host.clone()))
            .collect()
    }

    pub fn list_sites(&self) -> Vec<SiteView> {
        let state = self.lock();
        let items: Vec<_> = state
            .sites
            .iter()
            .map(|(name, site)| {
                (
                    name.clone(),
                    site.clone(),
                    state.releases.get(name).cloned().unwrap_or_default(),
                )
            })
            .collect();
        drop(state);
        items
            .into_iter()
            .map(|(name, site, release)| {
                let (files, bytes) = tally(&self.site_root(&name, &release.active));
                SiteView {
                    name,
                    site,
                    files,
                    bytes,
                    revision: release.revision,
                    can_rollback: release.previous.is_some(),
                    publisher_enabled: !release.publisher.is_empty(),
                }
            })
            .collect()
    }

    pub fn upsert_site(&self, name: &str, site: Site) -> Result<(), String> {
        validate_name(name)?;
        let _gate = self.inner.publication.lock().unwrap();
        let mut state = self.lock();
        let mut next = state.clone();
        if let Some(old) = next.sites.get(name) {
            if project_of(&old.project, name) != project_of(&site.project, name) {
                return Err("A published site cannot change quota projects.".into());
            }
        }
        let release = next.releases.entry(name.into()).or_default();
        release.revision = token()?;
        release.last_request = None;
        fs::create_dir_all(self.site_root(name, &release.active)).map_err(err)?;
        next.sites.insert(name.into(), site);
        self.save(&next)?;
        *state = next;
        Ok(())
    }

    pub fn delete_site(&self, name: &str) -> Result<(), String> {
        validate_name(name)?;
        let _gate = self.inner.publication.lock().unwrap();
        let mut state = self.lock();
        let mut next = state.clone();
        let site = next.sites.remove(name).ok_or("Unknown site.")?;
        next.releases.remove(name);
        self.save(&next)?;
        *state = next;
        drop(state);
        for dir in [
            self.site_root(name, ""),
            self.inner.root.join("site-releases").join(name),
        ] {
            if dir.exists() {
                let bytes = dir_size(&dir);
                fs::remove_dir_all(dir).map_err(err)?;
                self.inner
                    .book
                    .release_disk(&project_of(&site.project, name), bytes);
            }
        }
        Ok(())
    }

    pub fn site_publisher(&self, name: &str) -> Option<(String, String)> {
        let state = self.lock();
        state
            .releases
            .get(name)
            .map(|r| (r.publisher.clone(), r.revision.clone()))
    }

    pub fn set_site_publisher(&self, name: &str, hash: String) -> Result<(), String> {
        let _gate = self.inner.publication.lock().unwrap();
        let mut state = self.lock();
        if !state.sites.contains_key(name) {
            return Err("Unknown site.".into());
        }
        let mut next = state.clone();
        let r = next.releases.entry(name.into()).or_default();
        r.publisher = hash;
        r.last_request = None;
        r.revision = token()?;
        self.save(&next)?;
        *state = next;
        Ok(())
    }

    pub fn rollback_site(&self, name: &str) -> Result<(), String> {
        let _gate = self.inner.publication.lock().unwrap();
        let mut state = self.lock();
        let mut next = state.clone();
        let r = next.releases.get_mut(name).ok_or("No site revision.")?;
        let old = r.previous.take().ok_or("No previous site revision.")?;
        if !self.site_root(name, &old).is_dir() {
            return Err("Previous files are missing.".into());
        }
        r.previous = Some(std::mem::replace(&mut r.active, old));
        r.revision = token()?;
        r.last_request = None;
        self.save(&next)?;
        *state = next;
        Ok(())
    }

    pub fn write_site_file(&self, name: &str, path: &str, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() as u64 > FILE_CAP {
            return Err("File exceeds 32 MiB.".into());
        }
        let rel = checked_path(path)?;
        self.publish(name, None, |src, stage| {
            copy_tree(src, stage)?;
            let file = stage.join(rel);
            fs::create_dir_all(file.parent().unwrap()).map_err(err)?;
            fs::write(file, bytes).map_err(err)
        })
        .map(|_| ())
    }

    pub fn import_site_zip(&self, name: &str, bytes: &[u8]) -> Result<usize, String> {
        self.publish_archive(name, bytes, None)
            .map(|(count, _)| count)
    }

    /// Scoped publication rechecks the grant and version inside the same gate
    /// that serializes manual uploads, key rotation and rollback. Return the
    /// revision from this commit, even if another operation follows immediately.
    pub fn publish_archive(
        &self,
        name: &str,
        bytes: &[u8],
        grant: Option<(&str, &str, &str)>,
    ) -> Result<(usize, String), String> {
        if bytes.len() as u64 > DISK_CAP {
            return Err("Archive exceeds 200 MiB.".into());
        }
        self.publish(name, grant, |_, stage| {
            let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(err)?;
            if archive.len() > 8000 {
                return Err("Too many ZIP entries.".into());
            }
            let mut total = 0;
            let mut count = 0;
            for index in 0..archive.len() {
                let file = archive.by_index(index).map_err(err)?;
                if file.is_dir() {
                    continue;
                }
                let dest = stage.join(checked_path(&file.name().map_err(err)?)?);
                count += 1;
                if count > 4000 || file.size() > FILE_CAP {
                    return Err("Site exceeds file count or size limit.".into());
                }
                fs::create_dir_all(dest.parent().unwrap()).map_err(err)?;
                let mut out = fs::File::create_new(dest).map_err(err)?;
                let expected = file.size();
                let size = std::io::copy(&mut file.take(FILE_CAP + 1), &mut out).map_err(err)?;
                total += size;
                if size != expected || total > DISK_CAP {
                    return Err("Invalid or oversized site archive.".into());
                }
            }
            Ok(())
        })
    }

    fn publish(
        &self,
        name: &str,
        grant: Option<(&str, &str, &str)>,
        build: impl FnOnce(&Path, &Path) -> Result<(), String>,
    ) -> Result<(usize, String), String> {
        validate_name(name)?;
        let _gate = self.inner.publication.lock().unwrap();
        let (project, old) = {
            let state = self.lock();
            let site = state.sites.get(name).ok_or("Unknown site.")?;
            (
                project_of(&site.project, name),
                state.releases.get(name).cloned().unwrap_or_default(),
            )
        };
        let src = self.site_root(name, &old.active);
        if let Some((hash, expected, request)) = grant {
            if hash.is_empty() || old.publisher != hash {
                return Err("Publisher revoked.".into());
            }
            if old.last_request.as_deref() == Some(request) {
                return Ok((tally(&src).0 as usize, old.revision));
            }
            if old.revision != expected {
                return Err("Stale site release.".into());
            }
        }
        let id = token()?;
        let stage = self.site_root(name, &id);
        fs::create_dir_all(stage.parent().unwrap()).map_err(err)?;
        fs::create_dir(&stage).map_err(err)?;
        let result = (|| {
            build(&src, &stage)?;
            let (count, bytes) = tally(&stage);
            if count == 0 || count > 4000 || bytes > DISK_CAP {
                return Err("Empty or oversized site.".into());
            }
            let previous = (tally(&src).0 > 0).then_some(old.active.clone());
            let mut state = self.lock();
            let mut next = state.clone();
            next.releases.insert(
                name.into(),
                Release {
                    active: id.clone(),
                    previous,
                    revision: id.clone(),
                    publisher: old.publisher,
                    last_request: grant.map(|(_, _, v)| v.to_string()),
                },
            );
            self.inner.book.admit_disk(&project, bytes)?;
            if let Err(error) = self.save(&next) {
                self.inner.book.release_disk(&project, bytes);
                return Err(error);
            }
            *state = next;
            drop(state);
            if let Some(rev) = old.previous {
                let expired = self.site_root(name, &rev);
                let bytes = dir_size(&expired);
                if fs::remove_dir_all(expired).is_ok() {
                    self.inner.book.release_disk(&project, bytes);
                }
            }
            Ok((count as usize, id))
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(stage);
        }
        result
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn checked_path(path: &str) -> Result<PathBuf, String> {
    if path.starts_with('/') || path.contains(['\\', ':']) || path.split('/').count() > 48 {
        return Err("Invalid site path.".into());
    }
    if path.split('/').any(|part| {
        // safe_rel trims the input. Match the on-disk name, including on
        // filesystems that ignore trailing dots and spaces.
        let name = part
            .trim()
            .trim_end_matches(['.', ' '])
            .to_ascii_lowercase();
        name == ".git" || name == ".env" || name.starts_with(".env.")
    }) {
        return Err("Remove Git metadata and environment files from the site.".into());
    }
    let rel = safe_rel(path)?;
    if rel.as_os_str().is_empty() {
        return Err("Missing site path.".into());
    }
    Ok(rel)
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    for entry in fs::read_dir(from).map_err(err)? {
        let entry = entry.map_err(err)?;
        let out = to.join(entry.file_name());
        let ty = entry.file_type().map_err(err)?;
        if ty.is_dir() {
            fs::create_dir(&out).map_err(err)?;
            copy_tree(&entry.path(), &out)?;
        } else if ty.is_file() {
            fs::copy(entry.path(), out).map_err(err)?;
        } else {
            return Err("Site contains a link or special file.".into());
        }
    }
    Ok(())
}
