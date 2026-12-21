use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Record {
    hook_env: String,
    owner: String,
    value: String,
}

impl Record {
    pub(crate) fn new(hook_env: &str, name: &str, value: String) -> Result<Self> {
        let domain = name.strip_prefix("*.").unwrap_or(name);
        let record = Self {
            hook_env: hook_env.to_owned(),
            owner: format!("_acme-challenge.{domain}"),
            value,
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> Result<()> {
        let domain = self
            .owner
            .strip_prefix("_acme-challenge.")
            .unwrap_or_default();
        if !self.hook_env.starts_with("PINGHUB_DNS_HOOK_")
            || !self
                .hook_env
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            || self.owner.len() > 253
            || !domain.contains('.')
            || !domain.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            || self.value.len() != 43
            || !self
                .value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            bail!("invalid DNS-01 record");
        }
        Ok(())
    }

    pub(crate) async fn present(&self, dir: &Path) -> Result<()> {
        let path = journal(dir);
        if path.try_exists()? {
            bail!("a previous DNS-01 record still needs cleanup");
        }
        let program = self.program()?;
        pinghub_config::write_atomic(&path, &serde_json::to_vec(self)?)
            .context("save DNS-01 cleanup record")?;
        self.run(program, "present", Duration::from_secs(120)).await
    }

    pub(crate) async fn cleanup(&self, dir: &Path) -> Result<()> {
        let path = journal(dir);
        match std::fs::read(&path) {
            Ok(data)
                if serde_json::from_slice::<Self>(&data).is_ok_and(|record| record == *self) => {}
            Ok(_) => bail!("a different DNS-01 record still needs cleanup"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        self.run(self.program()?, "cleanup", Duration::from_secs(20))
            .await?;
        std::fs::remove_file(path).context("clear DNS-01 cleanup record")?;
        Ok(())
    }

    fn program(&self) -> Result<PathBuf> {
        let path = std::env::var_os(&self.hook_env)
            .map(PathBuf::from)
            .context("DNS-01 hook is not configured in the daemon environment")?;
        if !path.is_absolute() {
            bail!("DNS-01 hook must be an absolute executable path");
        }
        #[cfg(windows)]
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            bail!("DNS-01 hook must be a Windows executable");
        }
        Ok(path)
    }

    async fn run(&self, program: PathBuf, action: &'static str, limit: Duration) -> Result<()> {
        let mut command = tokio::process::Command::new(program);
        pinghub_private::strip_secrets(command.as_std_mut());
        // The hook receives only ACME TXT data as arguments. Its output can
        // include provider credentials, so it is never collected or logged.
        command
            .args([action, &self.owner, &self.value])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let result = tokio::time::timeout(limit, command.status())
            .await
            .with_context(|| format!("DNS-01 hook {action} timed out"))?
            .map_err(|_| anyhow::anyhow!("could not run DNS-01 hook {action}"))?;
        if !result.success() {
            bail!("DNS-01 hook {action} failed");
        }
        Ok(())
    }
}

fn journal(dir: &Path) -> PathBuf {
    dir.join("dns01-pending.json")
}

pub(crate) fn cleanup_pending(dir: &Path) -> bool {
    journal(dir).try_exists().unwrap_or(true)
}

pub(crate) async fn recover<'a>(
    dir: &Path,
    mut hooks: impl Iterator<Item = &'a str>,
) -> Result<()> {
    let data = match std::fs::read(journal(dir)) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let record: Record = serde_json::from_slice(&data)
        .map_err(|_| anyhow::anyhow!("invalid DNS-01 cleanup record"))?;
    record.validate()?;
    if !hooks.any(|name| name == record.hook_env) {
        bail!("restore the DNS-01 hook setting to finish pending cleanup");
    }
    record.cleanup(dir).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apex_and_wildcard_share_the_txt_owner() {
        let hook = "PINGHUB_DNS_HOOK_TEST";
        let value = "x".repeat(43);
        let apex = Record::new(hook, "example.test", value.clone()).unwrap();
        let wildcard = Record::new(hook, "*.example.test", value.clone()).unwrap();
        assert_eq!(apex.owner, "_acme-challenge.example.test");
        assert_eq!(wildcard.owner, apex.owner);
        assert!(Record::new(hook, "*.*.example.test", value.clone()).is_err());
        assert!(Record::new("PATH", "example.test", value).is_err());
    }

    #[tokio::test]
    async fn a_different_record_cannot_clear_the_pending_journal() {
        let dir = std::env::temp_dir().join(format!("pinghub-dns-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hook = "PINGHUB_DNS_HOOK_TEST";
        let pending = Record::new(hook, "*.example.test", "x".repeat(43)).unwrap();
        let other = Record::new(hook, "*.other.test", "y".repeat(43)).unwrap();
        let bytes = serde_json::to_vec(&pending).unwrap();
        std::fs::write(journal(&dir), &bytes).unwrap();
        assert!(other.cleanup(&dir).await.is_err());
        assert_eq!(std::fs::read(journal(&dir)).unwrap(), bytes);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
