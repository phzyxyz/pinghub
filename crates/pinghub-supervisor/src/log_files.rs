use std::io::Write;
use std::path::{Path, PathBuf};

use jiff::{civil::DateTime, tz::TimeZone, Timestamp};

use crate::model::{LogRetention, ServiceSpec, MAX_LOG_BACKUPS};

pub struct ServiceLogFiles {
    pub root: PathBuf,
    pub files: Vec<(PathBuf, &'static str)>,
    pub recent_streams: Vec<&'static str>,
    pub custom_paths: bool,
    pub shared_names: bool,
}

pub(crate) fn managed_root(root: &Path) -> PathBuf {
    root.join("proc-logs")
}

pub(crate) fn log_path(
    root: &Path,
    spec: &ServiceSpec,
    project: &str,
    service: &str,
    instance: u32,
    stream: &str,
) -> PathBuf {
    let custom = if stream == "err" {
        &spec.error_log
    } else {
        &spec.out_log
    };
    if !custom.trim().is_empty() {
        return PathBuf::from(custom);
    }
    let name = if spec.merge_logs {
        format!("{service}.{stream}.log")
    } else {
        format!("{service}-{instance}.{stream}.log")
    };
    managed_root(root).join(project).join(name)
}

pub(crate) fn numbered(path: &Path, index: u8) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

pub(crate) fn append(
    path: &Path,
    retention: LogRetention,
    at_ms: u64,
    timestamped: bool,
    instance: u32,
    text: &str,
) {
    let mut record = format!("[{instance}] {text}\n");
    if timestamped {
        if let Some(timestamp) = i64::try_from(at_ms).ok().and_then(|ms| Timestamp::from_millisecond(ms).ok()) {
            let local = timestamp.to_zoned_datetime(TimeZone::system());
            let prefix = if local.offset() == jiff::tz::Offset::UTC {
                local.strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
            } else {
                local.strftime("%Y-%m-%dT%H:%M:%S%.3f%:z").to_string()
            };
            record.insert_str(0, &format!("{prefix} "));
        }
    }
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let limit = u64::from(retention.file_mib) * 1024 * 1024;
    if std::fs::metadata(path)
        .is_ok_and(|meta| meta.len() > 0 && meta.len().saturating_add(record.len() as u64) > limit)
    {
        rotate(path, retention.backups);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = file.write_all(record.as_bytes());
    }
}

fn rotate(path: &Path, keep: u8) {
    for index in keep.max(1)..=MAX_LOG_BACKUPS {
        let _ = std::fs::remove_file(numbered(path, index));
    }
    if keep == 0 {
        let _ = std::fs::remove_file(path);
        return;
    }
    for index in (1..keep).rev() {
        let _ = std::fs::rename(numbered(path, index), numbered(path, index + 1));
    }
    let _ = std::fs::rename(path, numbered(path, 1));
}

/// Parse both the offset-bearing prefix and the legacy server-local timestamp.
/// A record written with timePrefix disabled has no time to filter by.
pub fn parse_log_line(line: &str) -> Option<(Option<u64>, u32, &str)> {
    let index = line.find('[')?;
    let (prefix, record) = line.split_at(index);
    let (instance, text) = record.strip_prefix('[')?.split_once("] ")?;
    let instance = instance.parse().ok()?;
    let time = prefix.trim();
    let time = if time.is_empty() {
        None
    } else {
        let ms = match time.parse::<Timestamp>() {
            Ok(timestamp) => timestamp.as_millisecond(),
            Err(_) => {
                let local = DateTime::strptime("%Y-%m-%d %H:%M:%S", time).ok()?;
                TimeZone::system().to_ambiguous_timestamp(local).unambiguous().ok()?.as_millisecond()
            }
        };
        Some(u64::try_from(ms).ok()?)
    };
    Some((time, instance, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_and_legacy_prefixes_keep_instance_and_time() {
        assert_eq!(
            parse_log_line("2025-04-12T08:00:00.123+05:30 [2] online"),
            Some((Some(1_744_425_000_123), 2, "online"))
        );
        let (time, instance, text) = parse_log_line("2025-04-12 08:00:00 [1] legacy").unwrap();
        assert!(time.is_some());
        assert_eq!((instance, text), (1, "legacy"));
        assert_eq!(parse_log_line("[0] untimed"), Some((None, 0, "untimed")));
    }

    #[test]
    fn rotation_applies_the_service_budget_and_removes_excess_backups() {
        let dir =
            std::env::temp_dir().join(format!("pinghub-log-retention-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("web.out.log");
        let policy = LogRetention {
            file_mib: 1,
            backups: 2,
        };
        std::fs::write(numbered(&path, 2), "second oldest").unwrap();
        std::fs::write(numbered(&path, 5), "unneeded rotation").unwrap();
        std::fs::write(numbered(&path, 1), "first backup").unwrap();
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(1024 * 1024).unwrap();
        drop(file);
        append(&path, policy, 1000, false, 0, "active");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[0] active\n");
        assert_eq!(
            std::fs::read_to_string(numbered(&path, 2)).unwrap(),
            "first backup"
        );
        assert!(!numbered(&path, 5).exists());
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_len(1024 * 1024).unwrap();
        drop(file);
        append(
            &path,
            LogRetention {
                backups: 0,
                ..policy
            },
            1000,
            false,
            0,
            "current only",
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "[0] current only\n"
        );
        assert!(!numbered(&path, 1).exists());
        assert!(!numbered(&path, 2).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
