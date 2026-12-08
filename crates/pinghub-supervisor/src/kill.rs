//! Stop a child and the processes it started. Windows has no signal for a
//! console tree, so a new process group gets a console break and then taskkill.

pub fn gentle(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        // A console break is unreliable from a service process. Ending the
        // tree and waiting `killTimeout` is the graceful step; force follows.
        let _ = std::process::Command::new("taskkill")
            .args(["/T", "/PID", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(unix)]
    unsafe {
        kill(-(pid as i32), 2);
        kill(pid as i32, 2);
    }
}

pub fn force(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(unix)]
    unsafe {
        kill(-(pid as i32), 9);
        kill(pid as i32, 9);
    }
}

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}
