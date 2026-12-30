use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::model::Config;
use crate::validate::{load_yaml, ValidationError};

const KEEP: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryItem {
    pub id: u64,
    pub saved_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<HistoryAudit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryAudit {
    pub actor: String,
    pub source_scopes: Vec<String>,
}

pub struct HistoryStore {
    file: PathBuf,
    root: PathBuf,
}

impl HistoryStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self { file: root.join("config.yaml"), root }
    }

    pub fn for_file(file: PathBuf) -> Self {
        let root = file.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new(".")).to_path_buf();
        Self { root, file }
    }

    pub fn config_path(&self) -> PathBuf {
        self.file.clone()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn load_current(&self) -> Result<Option<(Config, String)>, Vec<ValidationError>> {
        let path = self.config_path();
        if !path.exists() {
            return Ok(None);
        }
        let yaml = fs::read_to_string(&path).map_err(|error| {
            vec![ValidationError {
                path: path.display().to_string(),
                message: error.to_string(),
            }]
        })?;
        let config = load_yaml(&yaml)?;
        crate::require_resolved_credentials(&config)?;
        Ok(Some((config, yaml)))
    }

    pub fn record(&self, yaml: &str, _config: &Config) -> std::io::Result<HistoryItem> {
        self.record_with_audit(yaml, None)
    }

    pub fn record_with_audit(&self, yaml: &str, audit: Option<HistoryAudit>) -> std::io::Result<HistoryItem> {
        let id = self.next_id()?;
        let saved_at_unix = now_unix();
        let item = HistoryItem { id, saved_at_unix, audit };
        let history_file = self.history_dir().join(format!("{id:06}.json"));
        ensure_parent(&history_file)?;
        pinghub_private::state_directory(&self.history_dir())?;
        ensure_parent(&self.config_path())?;
        #[derive(Serialize)]
        struct Saved<'a> {
            #[serde(flatten)]
            item: &'a HistoryItem,
            yaml: &'a str,
        }
        let payload = Saved { item: &item, yaml };
        write_atomic(&history_file, &serde_json::to_vec_pretty(&payload)?)?;
        if let Err(error) = write_atomic(&self.config_path(), yaml.as_bytes()) {
            let _ = fs::remove_file(history_file);
            return Err(error);
        }
        let _ = self.prune();
        Ok(item)
    }

    pub fn list(&self) -> std::io::Result<Vec<HistoryItem>> {
        let dir = self.history_dir();
        match pinghub_private::state_directory(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        }
        let mut items = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let Ok(id) = stem.parse::<u64>() else { continue };
            let file = format!("{id:06}.json");
            if name != file { continue; }
            let Some(text) = pinghub_private::read_private(&self.history_dir().join(file))? else { continue };
            let mut item = serde_json::from_str::<HistoryItem>(&text)
                .unwrap_or(HistoryItem { id, saved_at_unix: 0, audit: None });
            item.id = id;
            items.push(item);
        }
        items.sort_by_key(|item| item.id);
        Ok(items)
    }

    pub fn load_yaml(&self, id: u64) -> std::io::Result<Option<String>> {
        let dir = self.history_dir();
        match pinghub_private::state_directory(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        #[derive(Deserialize)]
        struct Saved {
            id: u64,
            yaml: String,
        }
        // Resolve the requested number only against canonical snapshot entries.
        // read_private still checks the opened file for links and permissions.
        let expected = format!("{id:06}.json");
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_name() != expected.as_str() {
                continue;
            }
            let Some(text) = pinghub_private::read_private(&entry.path())? else {
                return Ok(None);
            };
            let saved: Saved = serde_json::from_str(&text)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
            if saved.id != id {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Snapshot number does not match the history entry",
                ));
            }
            return Ok(Some(saved.yaml));
        }
        Ok(None)
    }

    fn history_dir(&self) -> PathBuf {
        if self.file.file_name().is_some_and(|name| name == "config.yaml") {
            self.root.join("history")
        } else {
            let mut name = self.file.file_name().unwrap_or_default().to_owned();
            name.push(".history");
            self.root.join(name)
        }
    }

    fn next_id(&self) -> std::io::Result<u64> {
        let items = self.list()?;
        items.last().map_or(Ok(1), |item| item.id.checked_add(1)
            .ok_or_else(|| std::io::Error::other("History ID space exhausted.")))
    }

    fn prune(&self) -> std::io::Result<()> {
        let items = self.list()?;
        if items.len() <= KEEP {
            return Ok(());
        }
        let drop_count = items.len() - KEEP;
        for item in items.into_iter().take(drop_count) {
            let path = self.history_dir().join(format!("{:06}.json", item.id));
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn ensure_parent(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pinghub-history-{}",
            pinghub_private::random_hex::<16>().unwrap()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn refuse_linked_snapshots_before_reading_or_changing_permissions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = test_dir();
        let store = HistoryStore::new(&dir);
        assert!(store.load_yaml(1).unwrap().is_none());
        fs::create_dir(store.history_dir()).unwrap();
        let snapshot = store.history_dir().join("000001.json");
        let other = dir.join("other");
        fs::write(&other, r#"{"yaml":"unrelated"}"#).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o644)).unwrap();
        for hard in [false, true] {
            if hard {
                fs::hard_link(&other, &snapshot).unwrap();
            } else {
                symlink(&other, &snapshot).unwrap();
            }
            assert!(store.load_yaml(1).is_err());
            assert!(store.list().is_err());
            assert_eq!(fs::metadata(&other).unwrap().permissions().mode() & 0o777, 0o644);
            fs::remove_file(&snapshot).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn history_ignores_aliases_and_rejects_id_overflow() {
        let dir = test_dir();
        let store = HistoryStore::new(&dir);
        fs::create_dir(store.history_dir()).unwrap();
        fs::write(store.history_dir().join("+1.json"), "{}").unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(store.load_yaml(1).unwrap().is_none());
        store.record_with_audit("one", None).unwrap();
        fs::rename(store.history_dir().join("000001.json"), store.history_dir().join("000002.json")).unwrap();
        assert_eq!(store.load_yaml(2).unwrap_err().kind(), std::io::ErrorKind::InvalidData);
        fs::write(store.history_dir().join(format!("{}.json", u64::MAX)), "{}").unwrap();
        assert!(store.next_id().is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn records_and_restores_a_snapshot() {
        let dir = test_dir();
        let store = HistoryStore::new(&dir);
        let yaml = r#"
entryPoints:
  web:
    address: "127.0.0.1:8080"
http:
  services:
    app:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:9
  routers:
    app:
      rule: Host(`localhost`)
      service: app
"#;
        let config = load_yaml(yaml).unwrap();
        let item = store.record(yaml, &config).unwrap();
        assert_eq!(item.id, 1);
        let loaded = store.load_yaml(1).unwrap().unwrap();
        assert!(loaded.contains("localhost"));
        assert!(store.config_path().exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

pub use pinghub_private::write_atomic;
