//! RSS and CPU for a child pid.
//! Windows uses the process APIs. Linux reads `/proc`. Other Unix servers
//! (`ps` is on FreeBSD, NetBSD, and macOS) use `ps` so a missing procfs
//! does not make every process look idle.

use std::time::Instant;

#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub rss: u64,
    /// Process CPU time in units of `hertz` (100ns on Windows, clock ticks on Unix).
    pub cpu: u64,
    pub hertz: f64,
    pub at: Instant,
}

pub fn percent(prev: &Sample, next: &Sample) -> f32 {
    let wall = next.at.saturating_duration_since(prev.at).as_secs_f64();
    if wall < 0.05 || next.hertz <= 0.0 {
        return 0.0;
    }
    let used = next.cpu.saturating_sub(prev.cpu) as f64 / next.hertz;
    let pct = (used / wall) * 100.0;
    if pct.is_finite() { pct.min(999.0) as f32 } else { 0.0 }
}

pub fn sample(pid: u32) -> Option<Sample> {
    if pid == 0 {
        return None;
    }
    read(pid)
}

#[cfg(windows)]
fn read(pid: u32) -> Option<Sample> {
    use std::ffi::c_void;
    const QUERY: u32 = 0x1000;
    #[repr(C)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }
    #[repr(C)]
    struct Counters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn GetProcessTimes(
            handle: *mut c_void,
            created: *mut FileTime,
            exited: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn K32GetProcessMemoryInfo(handle: *mut c_void, counters: *mut Counters, cb: u32) -> i32;
    }
    unsafe {
        let handle = OpenProcess(QUERY, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut created = FileTime { lo: 0, hi: 0 };
        let mut exited = FileTime { lo: 0, hi: 0 };
        let mut kernel = FileTime { lo: 0, hi: 0 };
        let mut user = FileTime { lo: 0, hi: 0 };
        let times_ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        let mut counters = std::mem::zeroed::<Counters>();
        counters.cb = std::mem::size_of::<Counters>() as u32;
        let mem_ok = K32GetProcessMemoryInfo(handle, &mut counters, counters.cb);
        CloseHandle(handle);
        if times_ok == 0 || mem_ok == 0 {
            return None;
        }
        let cpu = (u64::from(kernel.hi) << 32 | u64::from(kernel.lo))
            + (u64::from(user.hi) << 32 | u64::from(user.lo));
        Some(Sample {
            rss: counters.working_set_size as u64,
            cpu,
            hertz: 10_000_000.0,
            at: Instant::now(),
        })
    }
}

#[cfg(target_os = "linux")]
fn read(pid: u32) -> Option<Sample> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (cpu, rss_pages) = parse_linux_stat(&stat)?;
    Some(Sample {
        rss: rss_pages.saturating_mul(linux_page_size()),
        cpu,
        hertz: linux_clock_ticks(),
        at: Instant::now(),
    })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn read(pid: u32) -> Option<Sample> {
    // rc and some service managers omit /usr/bin. /bin/ps is the usual location.
    let output = command_output(
        &["ps", "/bin/ps", "/usr/bin/ps"],
        &["-p", &pid.to_string(), "-o", "rss=", "-o", "time="],
    )?;
    let text = String::from_utf8_lossy(&output.stdout);
    let (rss_kb, centiseconds) = parse_ps_rss_time(text.trim())?;
    Some(Sample {
        rss: rss_kb.saturating_mul(1024),
        cpu: centiseconds,
        hertz: 100.0,
        at: Instant::now(),
    })
}

/// `/proc/<pid>/stat` after the comm field, which may itself contain `)`.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_linux_stat(text: &str) -> Option<(u64, u64)> {
    let end = text.rfind(')')?;
    let fields: Vec<&str> = text[end + 1..].split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let rss_pages: u64 = fields.get(21)?.parse().ok()?;
    Some((utime.saturating_add(stime), rss_pages))
}

/// `ps -o rss= -o time=` on FreeBSD and macOS. `time` is `mm:ss`, `hh:mm:ss`,
/// `d-hh:mm:ss`, or `mm:ss.ss`.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_ps_rss_time(text: &str) -> Option<(u64, u64)> {
    let mut parts = text.split_whitespace();
    let rss_kb: u64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    Some((rss_kb, parse_ps_time(time)?))
}

#[cfg_attr(windows, allow(dead_code))]
pub fn parse_ps_time(text: &str) -> Option<u64> {
    let (days, clock) = match text.split_once('-') {
        Some((days, rest)) => (days.parse::<u64>().ok()?, rest),
        None => (0, text),
    };
    let mut bits = clock.split(':').collect::<Vec<_>>();
    let mut fraction = 0u64;
    if let Some(last) = bits.last_mut() {
        if let Some((whole, frac)) = last.split_once('.') {
            fraction = frac.chars().take(2).collect::<String>().parse().unwrap_or(0);
            if frac.len() == 1 {
                fraction *= 10;
            }
            *last = whole;
        }
    }
    let numbers: Vec<u64> = bits.iter().map(|item| item.parse().ok()).collect::<Option<_>>()?;
    let (hours, minutes, seconds) = match numbers.as_slice() {
        [seconds] => (0, 0, *seconds),
        [minutes, seconds] => (0, *minutes, *seconds),
        [hours, minutes, seconds] => (*hours, *minutes, *seconds),
        _ => return None,
    };
    let centiseconds = days
        .saturating_mul(24 * 60 * 60 * 100)
        .saturating_add(hours.saturating_mul(60 * 60 * 100))
        .saturating_add(minutes.saturating_mul(60 * 100))
        .saturating_add(seconds.saturating_mul(100))
        .saturating_add(fraction);
    Some(centiseconds)
}

#[cfg(target_os = "linux")]
fn linux_clock_ticks() -> f64 {
    let value = unsafe { libc_sysconf(2) };
    if value > 0 { value as f64 } else { 100.0 }
}

#[cfg(target_os = "linux")]
fn linux_page_size() -> u64 {
    let value = unsafe { libc_sysconf(30) };
    if value > 0 { value as u64 } else { 4096 }
}

/// `_SC_CLK_TCK` is 2 and `_SC_PAGESIZE` is 30 on glibc and musl.
/// `long` is 32 bits on i686 and armv7, so the return must not be declared `i64`.
#[cfg(target_os = "linux")]
unsafe fn libc_sysconf(name: i32) -> i64 {
    extern "C" {
        fn sysconf(name: i32) -> std::ffi::c_long;
    }
    sysconf(name) as i64
}

#[cfg(all(unix, not(target_os = "linux")))]
fn command_output(programs: &[&str], args: &[&str]) -> Option<std::process::Output> {
    for program in programs {
        if let Ok(output) = std::process::Command::new(program).args(args).output() {
            if output.status.success() {
                return Some(output);
            }
        }
    }
    None
}

#[cfg(not(any(windows, unix)))]
fn read(_pid: u32) -> Option<Sample> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_stat_allows_a_paren_in_the_process_name() {
        let text = "12 (nginx: worker) S 1 1 1 0 -1 0 0 0 0 0 5 7 0 0 0 0 1 0 123 4096 9";
        let (cpu, rss) = parse_linux_stat(text).unwrap();
        assert_eq!(cpu, 12);
        assert_eq!(rss, 9);
    }

    #[test]
    fn ps_time_covers_linux_and_bsd() {
        assert_eq!(parse_ps_time("1:02"), Some(6200));
        assert_eq!(parse_ps_time("1:02.5"), Some(6250));
        assert_eq!(parse_ps_time("2:03:04"), Some((2 * 3600 + 3 * 60 + 4) * 100));
        assert_eq!(parse_ps_rss_time("2048 0:01"), Some((2048, 100)));
    }
}

/// Snapshot descendants of the managed process. Limit each inspection to prevent
/// large worker trees from monopolizing the admin runtime.
#[cfg(target_os = "linux")]
pub fn descendants(root: u32, limit: usize) -> Vec<(u32, u32)> {
    let mut visited = std::collections::HashSet::from([root]);
    let mut pending = std::collections::VecDeque::from([root]);
    let mut children = Vec::new();
    while let Some(parent) = pending.pop_front() {
        let Ok(threads) = std::fs::read_dir(format!("/proc/{parent}/task")) else { continue; };
        for thread in threads.flatten().take(128) {
            let Ok(list) = std::fs::read_to_string(thread.path().join("children")) else { continue; };
            for pid in list.split_whitespace().filter_map(|pid| pid.parse::<u32>().ok()) {
                if visited.insert(pid) {
                    children.push((parent, pid));
                    pending.push_back(pid);
                    if children.len() >= limit { return children; }
                }
            }
        }
    }
    children
}

#[cfg(not(target_os = "linux"))]
pub fn descendants(root: u32, limit: usize) -> Vec<(u32, u32)> {
    #[cfg(windows)]
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
            "Get-CimInstance Win32_Process | ForEach-Object { [string]$_.ParentProcessId + ' ' + [string]$_.ProcessId }"])
        .output();
    #[cfg(not(windows))]
    let output = std::process::Command::new("ps").args(["-axo", "ppid=,pid="]).output();
    let mut by_parent: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();
    if let Ok(output) = output {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace().filter_map(|field| field.parse::<u32>().ok());
            if let (Some(parent), Some(child)) = (fields.next(), fields.next()) {
                by_parent.entry(parent).or_default().push(child);
            }
        }
    }
    let mut visited = std::collections::HashSet::from([root]);
    let mut pending = std::collections::VecDeque::from([root]);
    let mut children = Vec::new();
    while let Some(parent) = pending.pop_front() {
        for pid in by_parent.remove(&parent).unwrap_or_default() {
            if visited.insert(pid) {
                children.push((parent, pid));
                pending.push_back(pid);
                if children.len() >= limit { return children; }
            }
        }
    }
    children
}
