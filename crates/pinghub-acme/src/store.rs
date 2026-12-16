use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertRecord {
    pub name: String,
    pub names: Vec<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub not_after_unix: i64,
    pub issuer: String,
    pub status: String,
    pub error: Option<String>,
}

impl CertRecord {
    pub fn public_view(&self) -> CertRecord {
        let mut clone = self.clone();
        clone.key_pem.clear();
        clone
    }
}

pub struct CertStore {
    dir: PathBuf,
    records: RwLock<HashMap<String, CertRecord>>,
    writer: std::sync::Mutex<()>,
    renew: RwLock<HashSet<String>>,
    retry_after: RwLock<HashMap<String, std::time::Instant>>,
    pub(crate) staples: super::local::status::Cache,
    pub(crate) issuer: tokio::sync::Mutex<()>,
}

impl CertStore {
    pub fn open(dir: impl Into<PathBuf>) -> std::io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(dir.join("names"))?;
        let mut records = HashMap::new();
        let names = dir.join("names");
        if names.exists() {
            for entry in fs::read_dir(names)? {
                let entry = entry?;
                let meta_path = entry.path().join("meta.json");
                if !meta_path.exists() {
                    continue;
                }
                let text = fs::read_to_string(meta_path)?;
                let record: CertRecord = serde_json::from_str(&text).map_err(|_| std::io::Error::new(
                    std::io::ErrorKind::InvalidData, "certificate metadata is unreadable, restore the certificate store from backup"))?;
                records.insert(record.name.clone(), record);
            }
        }
        Ok(Self {
            dir,
            records: RwLock::new(records),
            writer: std::sync::Mutex::new(()),
            renew: RwLock::new(HashSet::new()),
            retry_after: RwLock::new(HashMap::new()),
            staples: Default::default(),
            issuer: tokio::sync::Mutex::new(()),
        })
    }

    pub fn try_issuer(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, tokio::sync::TryLockError> {
        self.issuer.try_lock()
    }

    pub fn request_renew(&self, name: &str) {
        self.renew.write().expect("renew").insert(name.to_string());
    }

    pub(crate) fn retry_allowed(&self, name: &str) -> bool {
        self.retry_after.read().expect("certificate retry").get(name).is_none_or(|time| *time <= std::time::Instant::now())
    }

    pub(crate) fn retry_later(&self, name: &str) {
        let now = std::time::Instant::now();
        let mut retries = self.retry_after.write().expect("certificate retry");
        retries.retain(|_, expiration| *expiration > now);
        retries.insert(name.to_owned(), now + std::time::Duration::from_secs(300));
    }

    pub fn renew_requested(&self, name: &str) -> bool {
        self.renew.read().expect("renew").contains(name)
    }

    pub fn clear_renew(&self, name: &str) {
        self.renew.write().expect("renew").remove(name);
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn dns_cleanup_pending(&self) -> bool {
        crate::dns::cleanup_pending(&self.dir)
    }

    pub fn get(&self, name: &str) -> Option<CertRecord> {
        self.records.read().expect("certs").get(name).cloned()
    }

    pub fn list(&self) -> Vec<CertRecord> {
        let mut records: Vec<_> = self.records.read().expect("certs").values().cloned().collect();
        records.sort_by(|left, right| left.name.cmp(&right.name));
        records
    }

    pub fn put(&self, record: CertRecord) -> std::io::Result<()> {
        let _writer = self.writer.lock().unwrap_or_else(|p| p.into_inner());
        let component = safe_name(&record.name);
        if component.is_empty() || component == "." || component == ".." {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid certificate name"));
        }
        let dir = self.dir.join("names").join(component);
        fs::create_dir_all(&dir)?;
        // One atomic, private record contains both halves of the generation.
        // Older stores used the same record plus redundant PEM files.
        let data = serde_json::to_vec(&record).map_err(std::io::Error::other)?;
        pinghub_config::write_atomic(&dir.join("meta.json"), &data)?;
        self.retry_after.write().expect("certificate retry").remove(&record.name);
        self.records.write().expect("certs").insert(record.name.clone(), record);
        Ok(())
    }

    pub fn mark(&self, name: &str, status: &str, error: Option<String>) {
        let mut records = self.records.write().expect("certs");
        if let Some(record) = records.get_mut(name) {
            record.status = status.to_string();
            record.error = error;
        } else {
            records.insert(
                name.to_string(),
                CertRecord {
                    name: name.to_string(),
                    names: vec![name.to_string()],
                    cert_pem: String::new(),
                    key_pem: String::new(),
                    not_after_unix: 0,
                    issuer: String::new(),
                    status: status.to_string(),
                    error,
                },
            );
        }
    }

    pub fn expiring_within(&self, seconds: i64) -> usize {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(0);
        self.records
            .read()
            .expect("certs")
            .values()
            .filter(|record| record.not_after_unix > 0 && record.not_after_unix - now < seconds)
            .count()
    }
}

fn safe_name(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

#[derive(Default)]
pub struct ChallengeStore {
    tokens: RwLock<HashMap<String, String>>,
}

impl ChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: &str, key_authorization: &str) {
        self.tokens
            .write()
            .expect("challenges")
            .insert(token.to_string(), key_authorization.to_string());
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.read().expect("challenges").get(token).cloned()
    }

    pub fn remove(&self, token: &str) {
        self.tokens.write().expect("challenges").remove(token);
    }
}
