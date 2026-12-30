//! Linux unified hierarchy. Runs in the dashboard/monitor sampler, never a proxy worker.
use super::SystemSample;
use std::{
    fs,
    path::{Component, Path, PathBuf},
    time::Instant,
};

#[derive(Default)]
struct Usage {
    last: Option<(PathBuf, Instant, u64, f64, Option<f32>)>,
}

impl Usage {
    // Two observers sampling together must not turn a sub-millisecond interval
    // into a spurious spike. Never mix counters across moves or changed quotas.
    fn percent(&mut self, dir: &Path, now: Instant, micros: u64, cores: f64) -> Option<f32> {
        let mut result = None;
        if let Some((prev, at, old, capacity, cached)) = &self.last {
            if dir == prev && cores == *capacity && micros >= *old {
                let seconds = now.saturating_duration_since(*at).as_secs_f64();
                if seconds < 0.25 {
                    return *cached;
                }
                let ratio = (micros - old) as f64 / 1_000_000.0 / seconds / cores;
                result = Some((ratio * 100.0).clamp(0.0, 100.0) as f32);
            }
        }
        self.last = Some((dir.to_owned(), now, micros, cores, result));
        result
    }
}

fn group(membership: &str, root: &Path) -> Option<PathBuf> {
    let suffix = membership.lines().find_map(|l| l.strip_prefix("0::/"))?;
    if !suffix.split('/').all(|c| c != ".." && c != ".")
        || !Path::new(suffix)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    Some(root.join(suffix))
}

fn cpu_count(s: &str) -> Option<usize> {
    let mut end = None;
    let mut count = 0usize;
    for range in s.trim().split(',') {
        let (lo, hi) = range.split_once('-').unwrap_or((range, range));
        let (lo, hi) = (lo.parse::<usize>().ok()?, hi.parse::<usize>().ok()?);
        if end.is_some_and(|e| lo <= e) || hi < lo {
            return None;
        }
        end = Some(hi);
        count = count.checked_add((hi - lo).checked_add(1)?)?;
    }
    Some(count)
}

fn quota(text: &str) -> Option<f64> {
    let mut parts = text.split_whitespace();
    let limit = parts.next()?.parse::<u64>().ok()?;
    let period = parts.next()?.parse::<u64>().ok()?;
    (period != 0 && limit != 0 && parts.next().is_none()).then(|| limit as f64 / period as f64)
}

fn read(dir: &Path, name: &str) -> Option<String> {
    fs::read_to_string(dir.join(name)).ok()
}

fn sample(
    host: &mut SystemSample,
    root: &Path,
    dir: &Path,
    isolated: bool,
    online: usize,
    history: &mut Usage,
) {
    let cpus = read(dir, "cpuset.cpus.effective").and_then(|s| cpu_count(&s));
    let capacity = cpus.unwrap_or(online).min(online);
    let mut cores = capacity as f64;
    let mut ceiling = host.memory_total;
    // Account for stricter visible parents, but never add usage by siblings.
    for parent in dir.ancestors().take_while(|p| p.starts_with(root)) {
        if let Some(limit) = read(parent, "cpu.max").and_then(|s| quota(&s)) {
            cores = cores.min(limit);
        }
        if let Some(limit) = read(parent, "memory.max").and_then(|s| s.trim().parse::<u64>().ok()) {
            ceiling = ceiling.min(limit);
        }
    }
    if isolated || ceiling < host.memory_total {
        if let Some(used) = read(dir, "memory.current").and_then(|s| s.trim().parse::<u64>().ok()) {
            host.memory_scope = Some(if ceiling < host.memory_total {
                "limit"
            } else {
                "shared"
            });
            host.memory_total = ceiling;
            // memory.current includes charged page cache, and can briefly exceed memory.max.
            host.memory_used = used;
        }
    }
    if cores > 0.0 && (isolated || cores < online as f64) {
        let usage = read(dir, "cpu.stat").and_then(|s| {
            s.lines()
                .find_map(|line| line.strip_prefix("usage_usec ")?.trim().parse::<u64>().ok())
        });
        if let Some(us) = usage {
            let value = history.percent(dir, Instant::now(), us, cores);
            host.cpu_capacity = Some(cores);
            host.cpu_warming = value.is_none();
            host.cpu_percent = value.unwrap_or_default();
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) fn apply(host: &mut SystemSample, stat: &str) {
    static LAST: std::sync::Mutex<Usage> = std::sync::Mutex::new(Usage { last: None });
    let root = Path::new("/sys/fs/cgroup");
    let Some(dir) = fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|s| group(&s, root))
    else {
        return;
    };
    let isolated = if dir == root {
        // A genuine v2 hierarchy root has no cpu.max or memory.max.
        dir.join("cpu.max").exists() || dir.join("memory.max").exists()
    } else {
        Path::new("/.dockerenv").exists()
            || Path::new("/run/.containerenv").exists()
            || dir.components().any(|p| {
                let s = p.as_os_str().as_encoded_bytes();
                [
                    b"kubepods".as_slice(),
                    b"docker-",
                    b"libpod-",
                    b"cri-containerd-",
                ]
                .iter()
                .any(|prefix| s.starts_with(prefix))
            })
    };
    let online = stat
        .lines()
        .filter(|l| l.as_bytes().get(3).is_some_and(u8::is_ascii_digit) && l.starts_with("cpu"))
        .count();
    let mut usage = LAST.lock().unwrap_or_else(|e| e.into_inner());
    sample(host, root, &dir, isolated, online, &mut usage);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "launch inside a Linux cgroup v2 container with --cpus .5 --memory 128m"]
    fn container_resource_limits() {
        let first = super::super::system();
        assert!(first.cpu_warming);
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(450) {
            std::hint::spin_loop();
        }
        let next = super::super::system();
        assert_eq!(next.cpu_capacity, Some(0.5));
        assert!(!next.cpu_warming && next.cpu_percent > 0.0 && next.cpu_percent <= 100.);
        assert_eq!(next.memory_scope, Some("limit"));
        assert_eq!(next.memory_total, 128 * 1024 * 1024);
        assert!(next.memory_used > 0 && next.memory_used <= next.memory_total);
        println!(
            "CPU {}% of 0.5 core, RAM {} of {} bytes",
            next.cpu_percent, next.memory_used, next.memory_total
        );
    }

    #[test]
    fn paths_lists_and_quota() {
        let root = Path::new("root");
        assert_eq!(group("0::/\n", root).unwrap(), root);
        assert_eq!(
            group("1:cpu:/other\n0::/user.slice/worker", root).unwrap(),
            root.join("user.slice/worker")
        );
        for value in ["0::/../outside", "0:://outside", "1:cpu:/group"] {
            assert!(group(value, root).is_none());
        }
        assert_eq!(cpu_count("0-1,4,8-10\n"), Some(6));
        for s in ["", "1-0", "0-8,2", "0-"] {
            assert_eq!(cpu_count(s), None);
        }
        assert_eq!(quota("25000 100000"), Some(0.25));
        for s in ["max 100000", "1 0", "0 1", "bad"] {
            assert_eq!(quota(s), None);
        }
    }

    #[test]
    fn rates_follow_elapsed_time_and_reset_on_moves() {
        let d = Path::new("one");
        let mut h = Usage::default();
        let t = Instant::now();
        assert_eq!(h.percent(d, t, 10, 0.5), None);
        let t = t + Duration::from_secs(2);
        assert_eq!(h.percent(d, t, 500010, 0.5), Some(50.0));
        assert_eq!(h.percent(d, t, 500010, 0.5), Some(50.0));
        assert_eq!(h.percent(d, t, 0, 0.5), None);
        assert_eq!(h.percent(d, t, 1, 1.0), None);
        assert_eq!(h.percent(Path::new("two"), t, 10, 1.0), None);
    }

    #[test]
    fn visible_parent_limits_leaf_usage_and_host_fallback() {
        let root = std::env::temp_dir().join(format!(
            "pinghub-cgroup-{}-{}",
            std::process::id(),
            super::super::now_minute()
        ));
        fs::create_dir(&root).unwrap();
        let dir = root.join("leaf");
        fs::create_dir(&dir).unwrap();
        let host = SystemSample {
            memory_total: 5000,
            memory_used: 2000,
            cpu_percent: 37.,
            ..Default::default()
        };
        let mut out = host.clone();
        let mut h = Usage::default();
        sample(&mut out, &root, &dir, true, 8, &mut h);
        assert_eq!(out.cpu_percent, 37.);
        assert_eq!(out.memory_scope, None);
        fs::write(dir.join("cpu.max"), "max 100000").unwrap();
        fs::write(dir.join("cpu.stat"), "usage_usec 110\nuser_usec 20").unwrap();
        fs::write(dir.join("cpuset.cpus.effective"), "1,3").unwrap();
        fs::write(dir.join("memory.current"), "500").unwrap();
        sample(&mut out, &root, &dir, true, 8, &mut h);
        assert_eq!(out.cpu_capacity, Some(2.));
        assert_eq!(out.memory_scope, Some("shared"));
        assert_eq!(out.memory_total, 5000);
        fs::write(root.join("cpu.max"), "50000 100000").unwrap();
        fs::write(root.join("memory.max"), "1000").unwrap();
        fs::write(dir.join("memory.max"), "2000").unwrap();
        let mut out = host;
        sample(&mut out, &root, &dir, false, 8, &mut h);
        assert_eq!((out.memory_total, out.memory_used), (1000, 500));
        assert_eq!(out.memory_scope, Some("limit"));
        assert_eq!(out.cpu_capacity, Some(0.5));
        assert!(out.cpu_warming);
        fs::remove_dir_all(root).unwrap();
    }
}
