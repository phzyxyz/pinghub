use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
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
        load_yaml(&yaml).map(|config| Some((config, yaml)))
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
        if !dir.exists() {
            return Ok(Vec::new());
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
            let text = fs::read_to_string(entry.path())?;
            let mut item = serde_json::from_str::<HistoryItem>(&text)
                .unwrap_or(HistoryItem { id, saved_at_unix: 0, audit: None });
            item.id = id;
            items.push(item);
        }
        items.sort_by_key(|item| item.id);
        Ok(items)
    }

    pub fn load_yaml(&self, id: u64) -> std::io::Result<Option<String>> {
        let path = self.history_dir().join(format!("{id:06}.json"));
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(path)?;
        let value: serde_json::Value = serde_json::from_str(&text)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        Ok(value
            .get("yaml")
            .and_then(|item| item.as_str())
            .map(str::to_string))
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
        Ok(items.last().map(|item| item.id + 1).unwrap_or(1))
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

    #[test]
    fn records_and_restores_a_snapshot() {
        let dir = std::env::temp_dir().join(format!(
            "pinghub-history-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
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

pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let id = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_extension(format!("{}-{id}.tmp", std::process::id()));
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        #[cfg(unix)]
        if let Some(parent) = path.parent() {
            let _ = fs::File::open(parent).and_then(|directory| directory.sync_all());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}
