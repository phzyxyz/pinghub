use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};

fn main() {
    if let Err(error) = run() {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

fn package(path: &str) -> Result<String> {
    use base64::Engine;
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(524_289)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 524_288 {
        bail!("Plugin exceeds 512 KiB.");
    }
    Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
}

fn package_input(source: &str) -> Result<Value> {
    Ok(if let Some(id) = source.strip_prefix("builtin:") {
        json!({"builtin":id})
    } else {
        json!({"package":package(source)?})
    })
}
fn confirmation(prompt: &str, word: &str) -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        bail!("Use an explicit approval file in automation.")
    }
    eprintln!("{prompt} Type {word} to continue.");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != word {
        bail!("Cancelled.")
    }
    Ok(())
}
fn interactive(base: &str, token: &str, action: &str, target: &str) -> Result<()> {
    let get = |path: &str| call(base, "GET", path, None, Some(token)).map(|r| r.1);
    let post =
        |body: &Value| call(base, "POST", "/api/plugins", Some(body), Some(token)).map(|r| r.1);
    let file = matches!(action, "try" | "update" | "add");
    let mut body = if file {
        package_input(target)?
    } else {
        json!({})
    };
    let index = get("/api/plugins")?;
    let info = if file {
        call(
            base,
            "POST",
            "/api/plugins/inspect",
            Some(&body),
            Some(token),
        )?
        .1
    } else {
        Value::Null
    };
    let id = if file {
        info["manifest"]["id"]
            .as_str()
            .context("Missing package ID")?
    } else {
        target
    };
    let old = index["plugins"]
        .as_array()
        .context("Missing plugin list")?
        .iter()
        .find(|p| p["info"]["manifest"]["id"] == id);
    if old.is_none() && !matches!(action, "try" | "add") {
        bail!("No such monitor")
    }
    if old.is_some() && action == "add" {
        bail!("Already installed. Use update.")
    }
    let current = old.unwrap_or(&Value::Null);
    let selected = if file {
        &info
    } else if action == "rollback" {
        &current["previous"]
    } else {
        &current["info"]
    };
    if selected.is_null() {
        bail!("No revision to review")
    }
    if file && selected["review"]["trusted"] != true {
        bail!("Cannot approve. {}", selected["review"]["reason"])
    }
    if action == "update" {
        eprintln!(
            "Installed settings and grant set\n{}",
            serde_json::to_string_pretty(current)?
        );
    }
    eprintln!(
        "Requested revision\n{}",
        serde_json::to_string_pretty(selected)?
    );
    body["id"] = json!(id);
    body["generation"] = json!(current["generation"].as_u64().unwrap_or(0));
    body["digest"] = selected["digest"].clone();
    body["grants"] = selected["manifest"]["permissions"].clone();
    if selected["manifest"]["source"] == "hostinger"
        && (file || action == "enable" || action == "rollback" && current["enabled"] == true)
    {
        confirmation(
            "Read the VPS list with the configured Hostinger token?",
            "list",
        )?;
        body["action"] = json!("machines");
        let choices = post(&body)?;
        eprintln!(
            "{}\nEnter the VM ID to confirm.",
            serde_json::to_string_pretty(&choices)?
        );
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let id = line.trim().parse::<u64>()?;
        body["machine"] = choices
            .as_array()
            .context("No machines")?
            .iter()
            .find(|m| m["id"] == id)
            .context("Unknown VM")?
            .clone();
    }
    if file || action == "enable" {
        confirmation("Allow one read with these permissions?", "read")?;
        body["action"] = json!("try");
        let mut sample = post(&body)?;
        let ticket = sample["ticket"].take();
        eprintln!("{}", serde_json::to_string_pretty(&sample)?);
        body.as_object_mut().unwrap().remove("package");
        body.as_object_mut().unwrap().remove("builtin");
        body["ticket"] = ticket;
        let approval = if action == "try" {
            Ok(())
        } else {
            confirmation("Enable scheduled monitoring?", "enable")
        };
        if action == "try" || approval.is_err() {
            body["action"] = json!("cancel");
            post(&body)?;
            return approval;
        }
        body["action"] = json!(if action == "update" {
            "update"
        } else {
            "activate"
        });
    } else {
        confirmation(
            if action == "remove" {
                "Delete both revisions and history?"
            } else {
                "Apply the reviewed action?"
            },
            action,
        )?;
        body["action"] = json!(if action == "remove" {
            "uninstall"
        } else {
            action
        });
    }
    println!("{}", serde_json::to_string_pretty(&post(&body)?)?);
    Ok(())
}
fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("trust" | "untrust")) {
        return pinghub_trust::run(&args);
    }
    if args
        .first()
        .is_some_and(|arg| arg == "--version" || arg == "-V")
    {
        println!(
            "pinghubctl {} ({})",
            env!("CARGO_PKG_VERSION"),
            option_env!("PINGHUB_BUILD_ID").unwrap_or("local")
        );
        return Ok(());
    }
    if args.first().is_none_or(|arg| {
        arg == "--help" || matches!(arg.as_str(), "migrate" | "plugins") && args.len() == 1
    }) {
        println!("{}\n", pinghub_trust::HELP);
        println!("pinghubctl plugins list | browse | doctor | show ID | inspect FILE | review FILE | try FILE | add FILE | update FILE | enable ID | disable ID | disconnect ID | rollback ID | remove ID | install FILE APPROVAL.json | apply ACTION.json");
        println!("pinghubctl migrate list | preview PLAN.json | show ID | watch ID | start ID | cancel ID | rollback ID");
        println!(
            "For plugins and migration, set PINGHUB_ADMIN_PASSWORD and optionally PINGHUB_ADMIN_USER or PINGHUB_ADMIN_URL. For MFA, set PINGHUB_ADMIN_CODE to a fresh authenticator code."
        );
        return Ok(());
    }
    let (method, path, body, watch) = match args.as_slice() {
        [root, action] if root == "plugins" && matches!(action.as_str(), "doctor" | "browse") => (
            "GET",
            format!(
                "/api/plugins/tools/{}",
                if action == "browse" {
                    "catalog"
                } else {
                    "doctor"
                }
            ),
            None,
            false,
        ),
        [root, action, _]
            if root == "plugins"
                && matches!(
                    action.as_str(),
                    "try"
                        | "add"
                        | "update"
                        | "enable"
                        | "disable"
                        | "rollback"
                        | "remove"
                        | "disconnect"
                ) =>
        {
            ("INTERACTIVE", String::new(), None, false)
        }
        [root, action] if root == "plugins" && action == "list" => {
            ("GET", "/api/plugins".to_string(), None, false)
        }
        [root, action, id] if root == "plugins" && action == "show" => {
            if !id.starts_with(|c: char| c.is_ascii_lowercase())
                || !id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.'))
            {
                bail!("Invalid plugin ID.");
            }
            ("GET", format!("/api/plugins/{id}"), None, false)
        }
        [root, action, file]
            if root == "plugins" && matches!(action.as_str(), "inspect" | "review") =>
        {
            (
                "POST",
                "/api/plugins/inspect".into(),
                Some(package_input(file)?),
                false,
            )
        }
        [root, action, file, approval] if root == "plugins" && action == "install" => {
            let mut plan: Value = serde_json::from_slice(&std::fs::read(approval)?)?;
            if !plan.is_object() {
                bail!("Expected an approval object.");
            }
            plan["action"] = json!("install");
            plan["package"] = json!(package(file)?);
            ("POST", "/api/plugins".into(), Some(plan), false)
        }
        [root, action, file] if root == "plugins" && action == "apply" => {
            let plan: Value = serde_json::from_slice(&std::fs::read(file)?)?;
            ("POST", "/api/plugins".into(), Some(plan), false)
        }
        [root, action] if root == "migrate" && action == "list" => {
            ("GET", "/api/migration".to_string(), None, false)
        }
        [root, action, file] if root == "migrate" && action == "preview" => {
            let text =
                std::fs::read_to_string(file).context("Could not read the preview JSON file")?;
            let plan: Value = serde_json::from_str(&text).context("Invalid preview JSON")?;
            ("POST", "/api/migration".into(), Some(plan), false)
        }
        [root, action, id] if root == "migrate" => {
            if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                bail!("Invalid migration ID.");
            }
            match action.as_str() {
                "show" | "watch" => (
                    "GET",
                    format!("/api/migration/{id}"),
                    None,
                    action == "watch",
                ),
                "start" | "cancel" | "rollback" => {
                    ("POST", format!("/api/migration/{id}/{action}"), None, false)
                }
                _ => bail!("Run pinghubctl --help for usage."),
            }
        }
        _ => bail!("Run pinghubctl --help for usage."),
    };
    let base =
        std::env::var("PINGHUB_ADMIN_URL").unwrap_or_else(|_| "http://127.0.0.1:9080".into());
    let base = base.trim_end_matches('/');
    let parts = base
        .split_once("://")
        .ok_or_else(|| anyhow!("Invalid admin URL."))?;
    let authority = parts.1.parse::<http::uri::Authority>();
    let is_local = authority.as_ref().is_ok_and(|authority| {
        authority
            .host()
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
            || authority.host() == "localhost"
    });
    if authority.is_err()
        || parts.1.contains('@')
        || !(parts.0 == "https" || parts.0 == "http" && is_local)
    {
        bail!("Use a loopback HTTP URL or an HTTPS URL for the admin console.");
    }
    let user = std::env::var("PINGHUB_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    let password = std::env::var("PINGHUB_ADMIN_PASSWORD")
        .context("Set PINGHUB_ADMIN_PASSWORD to authenticate")?;
    let login = call(
        base,
        "POST",
        "/api/login",
        Some(
            &json!({"user": user, "password": password, "code": std::env::var("PINGHUB_ADMIN_CODE").unwrap_or_default()}),
        ),
        None,
    )?;
    let token = login
        .0
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if !name.eq_ignore_ascii_case("set-cookie") {
                return None;
            }
            let cookie = value
                .trim()
                .strip_prefix("pinghub_session=")?
                .split(';')
                .next()?;
            (cookie.len() == 64 && cookie.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .then_some(cookie)
        })
        .ok_or_else(|| anyhow!("Login response is missing a session cookie."))?;
    if method == "INTERACTIVE" {
        return interactive(base, token, &args[1], &args[2]);
    }
    if !watch {
        let (_, response) = call(base, method, &path, body.as_ref(), Some(token))?;
        println!("{}", serde_json::to_string_pretty(&response)?);
        return Ok(());
    }
    let mut shown = 0;
    loop {
        let (_, response) = call(base, method, &path, None, Some(token))?;
        if let Some(steps) = response.get("steps").and_then(Value::as_array) {
            for (index, step) in steps.iter().enumerate().skip(shown) {
                if let (Some(phase), Some(message)) =
                    (step["phase"].as_str(), step["message"].as_str())
                {
                    let elapsed = index.checked_sub(1).and_then(|previous| {
                        let start = steps[previous]["atMillis"].as_u64()?;
                        Some(step["atMillis"].as_u64()?.saturating_sub(start))
                    });
                    if let Some(elapsed) = elapsed {
                        println!("{phase:>16}  {message} (+{:.1}s)", elapsed as f64 / 1_000.0);
                    } else {
                        println!("{phase:>16}  {message}");
                    }
                }
            }
            shown = steps.len();
        }
        if !matches!(
            response["phase"].as_str(),
            Some("discovering" | "staging" | "movingTraffic" | "verifying" | "reverting")
        ) {
            match response["interruptionMs"].as_u64() {
                Some(0) => println!("No interruption detected by the cutover probe."),
                Some(milliseconds) => println!("Observed traffic interruption: {milliseconds} ms."),
                None => {}
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn call(
    base: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
    token: Option<&str>,
) -> Result<(String, Value)> {
    let mut command = Command::new("curl");
    pinghub_private::strip_secrets(&mut command);
    let mut process = command
        .args([
            "-q",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--include",
            "--max-time",
            "75",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("Could not launch curl")?;
    let stdin = process
        .stdin
        .as_mut()
        .context("Could not open curl input")?;
    writeln!(stdin, "url = {}", quoted(&format!("{base}{path}")))?;
    writeln!(stdin, "request = {}", quoted(method))?;
    if let Some(token) = token {
        writeln!(
            stdin,
            "header = {}",
            quoted(&format!("Cookie: pinghub_session={token}"))
        )?;
    }
    if let Some(body) = body {
        writeln!(stdin, "header = \"Content-Type: application/json\"")?;
        writeln!(stdin, "header = \"Expect:\"")?;
        writeln!(
            stdin,
            "data-binary = {}",
            quoted(&serde_json::to_string(body)?)
        )?;
    }
    let output = process.wait_with_output()?;
    if !output.status.success() {
        bail!("Could not reach the Pinghub administration endpoint.");
    }
    let text = String::from_utf8(output.stdout)?;
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow!("Unexpected admin response."))?;
    let status = headers
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let response: Value =
        serde_json::from_str(body).context("Expected a JSON response from Pinghub")?;
    if !(200..300).contains(&status) {
        bail!(
            "HTTP {status}: {}",
            response["message"].as_str().unwrap_or("Request failed.")
        );
    }
    Ok((headers.into(), response))
}

fn quoted(text: &str) -> String {
    let mut value = String::with_capacity(text.len() + 2);
    value.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => value.push_str("\\\\"),
            '"' => value.push_str("\\\""),
            '\n' => value.push_str("\\n"),
            '\r' => value.push_str("\\r"),
            '\t' => value.push_str("\\t"),
            ch => value.push(ch),
        }
    }
    value.push('"');
    value
}
