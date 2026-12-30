//! Per-project caps. Zero means unlimited. Hard stops a process that crosses
//! memory or CPU. Ceiling only refuses new processes, writes, and bandwidth.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use pinghub_supervisor::Budget;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Ceiling,
    Hard,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Quota {
    #[serde(default)]
    pub memory_mb: u64,
    #[serde(default)]
    pub cpu_percent: u32,
    #[serde(default)]
    pub disk_mb: u64,
    #[serde(default)]
    pub bandwidth_mb: u64,
    #[serde(default)]
    pub processes: u32,
    #[serde(default)]
    pub mode: Mode,
}

impl Default for Quota {
    fn default() -> Self {
        Self {
            memory_mb: 0,
            cpu_percent: 0,
            disk_mb: 0,
            bandwidth_mb: 0,
            processes: 0,
            mode: Mode::Ceiling,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuotaView {
    pub project: String,
    #[serde(flatten)]
    pub quota: Quota,
    pub processes_used: u32,
    pub disk_bytes: u64,
    pub bandwidth_bytes: u64,
}

#[cfg(any(target_os = "linux", test))]
mod cgroup;

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSample {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_capacity: Option<f64>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cpu_warming: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_scope: Option<&'static str>,
    pub cpu_percent: f32,
    pub memory_used: u64,
    pub memory_total: u64,
}

struct Usage {
    procs: u32,
    disk: u64,
    minute: u64,
    bandwidth: u64,
    samples: HashMap<u32, (u64, f32)>,
}

pub struct Book {
    inner: Mutex<HashMap<String, Quota>>,
    usage: Mutex<HashMap<String, Usage>>,
}

impl Book {
    pub fn new(saved: HashMap<String, Quota>) -> Self {
        Self {
            inner: Mutex::new(saved),
            usage: Mutex::new(HashMap::new()),
        }
    }

    pub fn list(&self) -> Vec<QuotaView> {
        let quotas = self.lock();
        let usage = self.use_lock();
        let mut names: Vec<_> = quotas.keys().cloned().collect();
        names.sort();
        names
            .into_iter()
            .map(|project| {
                let quota = quotas.get(&project).cloned().unwrap_or_default();
                let used = usage.get(&project);
                QuotaView {
                    project,
                    quota,
                    processes_used: used.map(|item| item.procs).unwrap_or(0),
                    disk_bytes: used.map(|item| item.disk).unwrap_or(0),
                    bandwidth_bytes: used.map(|item| item.bandwidth).unwrap_or(0),
                }
            })
            .collect()
    }

    pub fn snapshot(&self) -> HashMap<String, Quota> {
        self.lock().clone()
    }

    pub fn set(&self, project: &str, quota: Quota) {
        self.lock().insert(project.to_string(), quota);
    }

    pub fn remove(&self, project: &str) {
        self.lock().remove(project);
    }

    pub fn quota_for(&self, project: &str) -> Quota {
        let quotas = self.lock();
        quotas.get(project).cloned().or_else(|| quotas.get("*").cloned()).unwrap_or_default()
    }

    pub fn admit_disk(&self, project: &str, adding: u64) -> Result<(), String> {
        let quota = self.quota_for(project);
        let mut usage = self.use_lock();
        let slot = usage.entry(project.to_string()).or_insert_with(Usage::default);
        if quota.disk_mb > 0 {
            let cap = quota.disk_mb.saturating_mul(1024 * 1024);
            if slot.disk.saturating_add(adding) > cap {
                return Err(format!(
                    "{} disk cap is {} MB",
                    if quota.mode == Mode::Hard { "hard" } else { "ceiling" },
                    quota.disk_mb
                ));
            }
        }
        slot.disk = slot.disk.saturating_add(adding);
        Ok(())
    }

    pub fn release_disk(&self, project: &str, bytes: u64) {
        if let Some(slot) = self.use_lock().get_mut(project) {
            slot.disk = slot.disk.saturating_sub(bytes);
        }
    }

    pub fn admit_bandwidth(&self, project: &str, bytes: u64) -> Result<(), String> {
        let quota = self.quota_for(project);
        let minute = now_minute();
        let mut usage = self.use_lock();
        let slot = usage.entry(project.to_string()).or_insert_with(Usage::default);
        if slot.minute != minute {
            slot.minute = minute;
            slot.bandwidth = 0;
        }
        if quota.bandwidth_mb > 0 {
            let cap = quota.bandwidth_mb.saturating_mul(1024 * 1024);
            if slot.bandwidth.saturating_add(bytes) > cap {
                return Err(format!(
                    "{} bandwidth cap is {} MB this minute",
                    if quota.mode == Mode::Hard { "hard" } else { "ceiling" },
                    quota.bandwidth_mb
                ));
            }
        }
        slot.bandwidth = slot.bandwidth.saturating_add(bytes);
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Quota>> {
        self.inner.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn use_lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Usage>> {
        self.usage.lock().unwrap_or_else(|error| error.into_inner())
    }
}

impl Default for Usage {
    fn default() -> Self {
        Self { procs: 0, disk: 0, minute: 0, bandwidth: 0, samples: HashMap::new() }
    }
}

impl Budget for Book {
    fn try_acquire(&self, project: &str) -> bool {
        let quota = self.quota_for(project);
        let mut usage = self.use_lock();
        let slot = usage.entry(project.to_string()).or_insert_with(Usage::default);
        if quota.processes > 0 && slot.procs >= quota.processes {
            return false;
        }
        slot.procs = slot.procs.saturating_add(1);
        true
    }

    fn release(&self, project: &str) {
        if let Some(slot) = self.use_lock().get_mut(project) {
            slot.procs = slot.procs.saturating_sub(1);
        }
    }

    fn over_hard(&self, project: &str, instance: u32, rss: u64, cpu: f32) -> bool {
        let quota = self.quota_for(project);
        if quota.mode != Mode::Hard {
            return false;
        }
        let mut usage = self.use_lock();
        let slot = usage.entry(project.to_string()).or_insert_with(Usage::default);
        slot.samples.insert(instance, (rss, cpu));
        let memory: u64 = slot.samples.values().map(|(rss, _)| *rss).sum();
        let cpu_sum: f32 = slot.samples.values().map(|(_, cpu)| *cpu).sum();
        let memory_over = quota.memory_mb > 0 && memory > quota.memory_mb.saturating_mul(1024 * 1024);
        let cpu_over = quota.cpu_percent > 0 && cpu_sum > quota.cpu_percent as f32;
        memory_over || cpu_over
    }
}

pub fn system() -> SystemSample {
    #[cfg(windows)]
    {
        windows_sample()
    }
    #[cfg(target_os = "macos")]
    {
        macos_sample()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        unix_sample()
    }
    #[cfg(not(any(windows, unix)))]
    {
        SystemSample::default()
    }
}

fn now_minute() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() / 60).unwrap_or(0)
}

#[cfg(windows)]
fn windows_sample() -> SystemSample {
    use std::sync::Mutex as StdMutex;
    #[repr(C)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }
    #[repr(C)]
    struct MemoryStatus {
        length: u32,
        load: u32,
        total: u64,
        avail: u64,
        total_page: u64,
        avail_page: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended: u64,
    }
    extern "system" {
        fn GetSystemTimes(idle: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
        fn GlobalMemoryStatusEx(status: *mut MemoryStatus) -> i32;
    }
    fn ticks(value: FileTime) -> u64 {
        u64::from(value.lo) | (u64::from(value.hi) << 32)
    }
    static LAST: StdMutex<Option<(u64, u64)>> = StdMutex::new(None);
    unsafe {
        let mut idle = FileTime { lo: 0, hi: 0 };
        let mut kernel = FileTime { lo: 0, hi: 0 };
        let mut user = FileTime { lo: 0, hi: 0 };
        let mut mem = std::mem::zeroed::<MemoryStatus>();
        mem.length = std::mem::size_of::<MemoryStatus>() as u32;
        let times_ok = GetSystemTimes(&mut idle, &mut kernel, &mut user);
        let mem_ok = GlobalMemoryStatusEx(&mut mem);
        let idle_t = ticks(idle);
        // GetSystemTimes includes idle ticks in the kernel total.
        let total = ticks(kernel).saturating_add(ticks(user));
        let cpu = if times_ok == 0 {
            0.0
        } else {
            cpu_delta(&LAST, idle_t, total)
        };
        SystemSample {
            cpu_percent: cpu,
            memory_total: if mem_ok == 0 { 0 } else { mem.total },
            memory_used: if mem_ok == 0 { 0 } else { mem.total.saturating_sub(mem.avail) },
            ..Default::default()
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_sample() -> SystemSample {
    use std::sync::{LazyLock, OnceLock};

    static HOST: LazyLock<libc::mach_port_t> = LazyLock::new(|| {
        #[allow(deprecated)]
        unsafe { libc::mach_host_self() }
    });
    static TOTAL: OnceLock<u64> = OnceLock::new();
    static LAST: Mutex<Option<(u64, u64)>> = Mutex::new(None);
    let total = *TOTAL.get_or_init(|| sysctl_u64("hw.memsize").unwrap_or(0));
    let mut cpu = std::mem::MaybeUninit::<libc::host_cpu_load_info>::zeroed();
    let mut cpu_count = libc::HOST_CPU_LOAD_INFO_COUNT;
    let mut memory = std::mem::MaybeUninit::<libc::vm_statistics64>::zeroed();
    let mut vm_count = libc::HOST_VM_INFO64_COUNT;
    let (cpu, used) = unsafe {
        let cpu_status = libc::host_statistics(
            *HOST,
            libc::HOST_CPU_LOAD_INFO,
            cpu.as_mut_ptr().cast(),
            &mut cpu_count,
        );
        let cpu = if cpu_status == libc::KERN_SUCCESS {
            let ticks = cpu.assume_init().cpu_ticks.map(u64::from);
            cpu_delta(&LAST, ticks[libc::CPU_STATE_IDLE as usize], ticks.into_iter().sum())
        } else {
            0.0
        };
        let vm_status = libc::host_statistics64(
            *HOST,
            libc::HOST_VM_INFO64,
            memory.as_mut_ptr().cast(),
            &mut vm_count,
        );
        let page_size = libc::sysconf(libc::_SC_PAGESIZE);
        let used = if vm_status == libc::KERN_SUCCESS && page_size > 0 {
            let memory = memory.assume_init();
            let pages = u64::from(memory.internal_page_count)
                .saturating_add(u64::from(memory.wire_count))
                .saturating_add(u64::from(memory.compressor_page_count))
                .saturating_sub(u64::from(memory.purgeable_count));
            Some(pages.saturating_mul(page_size as u64))
        } else {
            None
        };
        (cpu, used)
    };
    SystemSample {
        cpu_percent: cpu,
        memory_total: used.map_or(0, |_| total),
        memory_used: used.unwrap_or(0).min(total),
        ..Default::default()
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn unix_sample() -> SystemSample {
    if let Some(sample) = linux_host_sample() {
        return sample;
    }
    bsd_host_sample()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_host_sample() -> Option<SystemSample> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let (total, available) = parse_meminfo(&meminfo)?;
    if total == 0 {
        return None;
    }
    #[allow(unused_mut)]
    let mut sample = SystemSample {
        cpu_percent: host_cpu_from_proc(&stat),
        memory_total: total,
        memory_used: total.saturating_sub(available),
        ..Default::default()
    };
    #[cfg(target_os = "linux")]
    cgroup::apply(&mut sample, &stat);
    Some(sample)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn bsd_host_sample() -> SystemSample {
    let total = sysctl_u64("hw.physmem").or_else(|| sysctl_u64("hw.memsize")).unwrap_or(0);
    let page = sysctl_u64("hw.pagesize").unwrap_or(4096);
    // FreeBSD, macOS, and NetBSD publish free pages under different names.
    let free_pages = sysctl_u64("vm.stats.vm.v_free_count")
        .or_else(|| sysctl_u64("vm.page_free_count"))
        .or_else(|| sysctl_u64("vm.uvmexp.free"))
        .unwrap_or(0);
    let available = free_pages.saturating_mul(page);
    let cpu = sysctl_cpu();
    SystemSample {
        cpu_percent: cpu,
        memory_total: total,
        memory_used: total.saturating_sub(available.min(total)),
        ..Default::default()
    }
}

#[cfg(unix)]
fn sysctl_u64(name: &str) -> Option<u64> {
    let output = tool_output(
        &["sysctl", "/sbin/sysctl", "/usr/sbin/sysctl", "/bin/sysctl"],
        &["-n", name],
    )?;
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn sysctl_cpu() -> f32 {
    use std::sync::Mutex as StdMutex;
    static LAST: StdMutex<Option<(u64, u64)>> = StdMutex::new(None);
    let Some(output) = tool_output(
        &["sysctl", "/sbin/sysctl", "/usr/sbin/sysctl", "/bin/sysctl"],
        &["-n", "kern.cp_time"],
    ) else {
        return 0.0;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let Some((idle, total)) = parse_bsd_cp_time(&text) else {
        return 0.0;
    };
    cpu_delta(&LAST, idle, total)
}

#[cfg(any(unix, windows))]
fn cpu_delta(last: &std::sync::Mutex<Option<(u64, u64)>>, idle: u64, total: u64) -> f32 {
    let mut slot = last.lock().unwrap_or_else(|error| error.into_inner());
    let pct = if let Some((prev_idle, prev_total)) = *slot {
        let idle_d = idle.saturating_sub(prev_idle) as f64;
        let total_d = total.saturating_sub(prev_total) as f64;
        if total_d > 0.0 { ((total_d - idle_d) / total_d * 100.0) as f32 } else { 0.0 }
    } else {
        0.0
    };
    *slot = Some((idle, total));
    if pct.is_finite() { pct.clamp(0.0, 100.0) } else { 0.0 }
}

#[cfg_attr(windows, allow(dead_code))]
pub fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let mut total = 0u64;
    let mut available = None;
    let mut free = 0u64;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let value = parts.next().and_then(|item| item.parse::<u64>().ok()).unwrap_or(0).saturating_mul(1024);
        if key.starts_with("MemTotal") {
            total = value;
        } else if key.starts_with("MemAvailable") {
            available = Some(value);
        } else if key.starts_with("MemFree") {
            free = value;
        }
    }
    if total == 0 { None } else { Some((total, available.unwrap_or(free))) }
}

#[cfg(unix)]
fn tool_output(programs: &[&str], args: &[&str]) -> Option<std::process::Output> {
    for program in programs {
        if let Ok(output) = std::process::Command::new(program).args(args).output() {
            if output.status.success() {
                return Some(output);
            }
        }
    }
    None
}

#[cfg_attr(windows, allow(dead_code))]
pub fn parse_cpu_numbers(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|line| line.starts_with("cpu "))?;
    let numbers: Vec<u64> = line.split_whitespace().skip(1).filter_map(|item| item.parse().ok()).collect();
    if numbers.len() < 4 {
        return None;
    }
    let idle = numbers[3].saturating_add(numbers.get(4).copied().unwrap_or(0));
    // Linux already includes guest and guest_nice in user and nice.
    let total = numbers.iter().take(8).try_fold(0u64, |a, &b| a.checked_add(b))?;
    Some((idle, total))
}

#[cfg_attr(windows, allow(dead_code))]
pub fn parse_bsd_cp_time(text: &str) -> Option<(u64, u64)> {
    let numbers: Vec<u64> = text.split_whitespace().filter_map(|item| item.parse().ok()).collect();
    if numbers.len() < 2 {
        return None;
    }
    let idle = *numbers.last()?;
    // Linux already includes guest and guest_nice in user and nice.
    let total = numbers.iter().take(8).try_fold(0u64, |a, &b| a.checked_add(b))?;
    Some((idle, total))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn host_cpu_from_proc(stat: &str) -> f32 {
    use std::sync::Mutex as StdMutex;
    static LAST: StdMutex<Option<(u64, u64)>> = StdMutex::new(None);
    let Some((idle, total)) = parse_cpu_numbers(stat) else {
        return 0.0;
    };
    cpu_delta(&LAST, idle, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ceiling_blocks_the_next_process_without_killing() {
        let book = Book::new(HashMap::from([(
            "shop".into(),
            Quota { processes: 1, mode: Mode::Ceiling, ..Quota::default() },
        )]));
        assert!(book.try_acquire("shop"));
        assert!(!book.try_acquire("shop"));
        assert!(!book.over_hard("shop", 0, 999_999_999, 400.0));
        book.release("shop");
        assert!(book.try_acquire("shop"));
    }

    #[test]
    fn linux_and_bsd_host_counters_parse() {
        let (total, available) = parse_meminfo("MemTotal: 2048 kB\nMemAvailable: 1024 kB\n").unwrap();
        assert_eq!(total, 2048 * 1024);
        assert_eq!(available, 1024 * 1024);
        let (old_total, old_free) = parse_meminfo("MemTotal: 4096 kB\nMemFree: 512 kB\n").unwrap();
        assert_eq!(old_total, 4096 * 1024);
        assert_eq!(old_free, 512 * 1024);
        assert_eq!(parse_cpu_numbers("cpu 30 20 10 40 0 0 0 0 15 5"), Some((40, 100)));
        let (idle, all) = parse_cpu_numbers("cpu  10 0 10 70 10 0 0\ncpu0 1 0 1 1 0 0 0\n").unwrap();
        assert_eq!(idle, 80);
        assert_eq!(all, 100);
        let (bsd_idle, bsd_all) = parse_bsd_cp_time("10 0 10 5 75").unwrap();
        assert_eq!(bsd_idle, 75);
        assert_eq!(bsd_all, 100);
    }

    #[test]
    fn hard_memory_is_reported() {
        let book = Book::new(HashMap::from([(
            "shop".into(),
            Quota { memory_mb: 1, mode: Mode::Hard, ..Quota::default() },
        )]));
        assert!(book.over_hard("shop", 0, 2 * 1024 * 1024, 0.0));
    }

    #[test]
    fn disk_ceiling_rejects_the_write() {
        let book = Book::new(HashMap::from([("shop".into(), Quota { disk_mb: 1, ..Quota::default() })]));
        assert!(book.admit_disk("shop", 1000).is_ok());
        assert!(book.admit_disk("shop", 2 * 1024 * 1024).is_err());
    }
}
