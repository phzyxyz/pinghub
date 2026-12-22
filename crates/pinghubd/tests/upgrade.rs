//! The listen socket moves to a new pinghubd process. After the first process
//! exits, the same port still answers.

#![cfg(any(unix, windows))]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn stop_process(pid: u32) {
    assert!(pid > 1);
    #[cfg(windows)]
    let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).status();
    #[cfg(unix)]
    let _ = Command::new("/bin/kill").args(["-KILL", &pid.to_string()]).status();
}

#[test]
fn a_new_process_keeps_serving_after_the_old_one_exits() {
    let dir = std::env::temp_dir().join(format!("pinghub-upgrade-{}", pinghub_private::random_hex::<16>().unwrap()));
    std::fs::create_dir(&dir).unwrap();
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in upstream.incoming() {
            let Ok(mut socket) = stream else { continue };
            let mut buf = [0u8; 2048];
            let _ = socket.read(&mut buf);
            let body = b"ok";
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
            let _ = socket.write_all(head.as_bytes());
            let _ = socket.write_all(body);
        }
    });
    let http_port = free_port();
    let admin_port = free_port();
    let host_port = free_port();
    let yaml = format!(
        r#"
entryPoints:
  web:
    address: "127.0.0.1:{http_port}"
http:
  routers:
    app:
      rule: Host(`localhost`)
      service: app
  services:
    app:
      loadBalancer:
        servers:
          - url: http://127.0.0.1:{upstream_port}
admin:
  address: "127.0.0.1:{admin_port}"
"#
    );
    let config_path = dir.join("config.yaml");
    std::fs::write(&config_path, yaml).unwrap();
    let log_path = dir.join("parent.log");
    let log = std::fs::File::create(&log_path).unwrap();
    let password = pinghub_private::random_hex::<32>().unwrap();
    let mut parent = Command::new(env!("CARGO_BIN_EXE_pinghubd"))
        .arg("--config")
        .arg(&config_path)
        .current_dir(&dir)
        .env("PINGHUB_ADMIN_PASSWORD", &password)
        .env("PINGHUB_HOST_ADDRESS", format!("127.0.0.1:{host_port}"))
        .env("RUST_LOG", "warn")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .expect("spawn pinghubd");

    let parent_pid = parent.id();
    let log_path_fail = log_path.clone();
    let fail = move |message: String| -> ! {
        stop_process(parent_pid);
        let log = std::fs::read_to_string(&log_path_fail).unwrap_or_default();
        panic!("{message}\n--- parent log ---\n{log}");
    };

    if !wait_http(http_port, Duration::from_secs(25)) {
        fail(format!("127.0.0.1:{http_port} did not answer"));
    }

    let login_body = serde_json::json!({"user": "admin", "password": password}).to_string();
    let login = http(
        admin_port,
        &format!(
            "POST /api/login HTTP/1.1\r\nHost: localhost\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{login_body}",
            login_body.len()
        ),
    );
    let Some(cookie) = login.split("pinghub_session=").nth(1).and_then(|rest| rest.split(';').next()) else {
        fail(format!("login failed: {login}"));
    };
    let upgrade = http(
        admin_port,
        &format!("POST /api/upgrade HTTP/1.1\r\nHost: localhost\r\ncookie: pinghub_session={cookie}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"),
    );
    if !upgrade.contains("200") || !upgrade.contains("child ") {
        fail(format!("upgrade failed: {upgrade}"));
    }
    let pid = upgrade
        .split("child ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|pid| *pid > 1 && *pid != parent_pid)
        .unwrap_or_else(|| fail("missing replacement PID".into()));

    let _ = parent.kill();
    let _ = parent.wait();
    let mut still = false;
    let mut last = String::new();
    for _ in 0..40 {
        last = http(http_port, "GET / HTTP/1.1\r\nHost: localhost\r\nconnection: close\r\n\r\n");
        if last.contains("200") && last.contains("ok") {
            still = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    stop_process(pid);
    assert!(!std::fs::read_dir(&dir).unwrap().flatten()
        .any(|file| file.file_name().to_string_lossy().starts_with(".pinghub-handoff-")));
    if !still {
        panic!("the port stopped answering after the first process exited: {last}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn wait_http(port: u16, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        let body = http(port, "GET / HTTP/1.1\r\nHost: localhost\r\nconnection: close\r\n\r\n");
        if body.contains("200") && body.contains("ok") {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

fn http(port: u16, request: &str) -> String {
    let Ok(mut socket) = TcpStream::connect(format!("127.0.0.1:{port}")) else { return String::new() };
    let _ = socket.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = socket.write_all(request.as_bytes());
    let mut buf = Vec::new();
    let _ = socket.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}
