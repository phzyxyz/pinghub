//! Explicit, local-only trust changes. No daemon connection, key reads or network fetch.
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
mod root;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::*;
    pub const SCOPE: &str = "unsupported platform";
    pub struct Native;
    impl Store for Native {
        fn status(&self, _: &Root) -> Result<State> {
            bail!("Use your system's manual CA instructions.")
        }
        fn change(&self, _: &Root, _: bool) -> Result<()> {
            bail!("No native trust backend.")
        }
    }
}

use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use root::{fingerprint, Root};

pub const HELP: &str = "\
pinghubctl trust [--ca FILE] [--fingerprint SHA256] [--yes]
pinghubctl trust --status [--ca FILE | --fingerprint SHA256]
pinghubctl trust --list
pinghubctl untrust [--ca FILE] [--fingerprint SHA256] [--yes]

Run on the client. Default CA: ./data/certs/ca.pem. Use --ca for a downloaded
public root or custom storage. Compare SHA-256 with the server independently.
Unattended changes require --yes and --fingerprint. OS approval may still
be required. Use untrust --fingerprint SHA256 after deleting the demo.";

#[derive(Default)]
struct Options {
    path: Option<PathBuf>,
    pin: Option<String>,
    remove: bool,
    yes: bool,
    status: bool,
    list: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self> {
        let mut it = args.iter().map(String::as_str);
        let mut options = Self::default();
        match it.next() {
            Some("untrust") => options.remove = true,
            Some("trust") => (),
            _ => bail!("{HELP}"),
        }
        while let Some(arg) = it.next() {
            match arg {
                "--ca" if options.path.is_none() => {
                    let path = it
                        .next()
                        .filter(|s| !s.is_empty() && !s.starts_with("--"))
                        .context("--ca requires a file path.")?;
                    options.path = Some(path.into());
                }
                "--fingerprint" if options.pin.is_none() => {
                    options.pin = Some(fingerprint(
                        it.next().context("Missing SHA-256 fingerprint.")?,
                    )?);
                }
                "--yes" if !options.yes => options.yes = true,
                "--list" if !options.remove && args.len() == 2 => options.list = true,
                "--status" if !options.remove && !options.status => options.status = true,
                _ => bail!("{HELP}"),
            }
        }
        ensure!(
            !options.yes || (options.pin.is_some() && !options.status),
            "--yes requires --fingerprint SHA256 and a change."
        );
        Ok(options)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Absent,
    Present,
    Incomplete,
}

trait Store {
    fn status(&self, root: &Root) -> Result<State>;
    fn change(&self, root: &Root, add: bool) -> Result<()>;
}

fn interactive() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: these calls only inspect the controlling terminal and process
        // group. Reading a background terminal would suspend the daemon.
        if unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) != libc::getpgrp() } {
            return false;
        }
    }
    io::stdin().is_terminal() && io::stderr().is_terminal()
}

/// The daemon also requires its built-in sample, a brand-new directory and no handoff.
pub fn can_offer() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no arguments or preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return false;
        }
    }
    interactive()
        && io::stdout().is_terminal()
        && [
            "CI",
            "SSH_CLIENT",
            "SSH_CONNECTION",
            "SSH_TTY",
            "INVOCATION_ID",
            "container",
            "KUBERNETES_SERVICE_HOST",
        ]
        .iter()
        .all(|k| std::env::var_os(k).is_none())
        && !Path::new("/.dockerenv").exists()
        && !Path::new("/run/.containerenv").exists()
}

fn state_dir() -> Result<PathBuf> {
    let base = if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    };
    let home = std::env::var_os(base)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .with_context(|| format!("Set {base} to your absolute user directory."))?;
    Ok(home.join(".pinghub").join("trust-v1"))
}

fn lock(dir: &Path) -> Result<File> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    let meta = dir.symlink_metadata()?;
    ensure!(meta.is_dir(), "Invalid trust receipt directory.");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no arguments or preconditions.
        ensure!(
            meta.mode() & 0o077 == 0 && meta.uid() == unsafe { libc::geteuid() },
            "Trust receipt directory must be private and owned by you: {}",
            dir.display()
        );
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join(".lock"))?;
    file.try_lock()
        .context("Another Pinghub trust change is in progress. Try again.")?;
    Ok(file)
}

fn receipt(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.pem"))
}

fn list(dir: &Path, store: &impl Store) -> Result<()> {
    let mut count = 0;
    if dir.try_exists()? {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_none_or(|e| e != "pem") {
                continue;
            }
            let root = Root::read(&path, false)?;
            ensure!(
                path == receipt(dir, &root.id),
                "Trust receipt fingerprint changed."
            );
            println!("{}  {:?}", root.id, store.status(&root)?);
            count += 1;
        }
    }
    if count == 0 {
        println!("No Pinghub trust receipts for this user.");
    }
    Ok(())
}

fn check_key_privacy(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if path.file_name().is_some_and(|s| s == "ca.pem") {
        use std::os::unix::fs::MetadataExt;
        let key = path.with_file_name("ca.key");
        if key.try_exists()? {
            let info = key.symlink_metadata()?;
            ensure!(info.is_file() && info.mode() & 0o077 == 0,
                "The local CA key is not private. Use a fresh demo in a private directory. Never trust an exposed key.");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn select(options: &Options, dir: &Path) -> Result<Root> {
    let installing = !options.status && !options.remove;
    let path = match (&options.path, &options.pin) {
        (Some(path), _) => path.clone(),
        (None, Some(pin)) if !installing => receipt(dir, pin),
        _ => {
            ensure!(
                std::env::var_os("PINGHUB_CONFIG").is_none(),
                "Custom configuration detected. Specify --ca FILE."
            );
            PathBuf::from("data/certs/ca.pem")
        }
    };
    if installing {
        check_key_privacy(&path)?;
    }
    let root = Root::read(&path, installing)?;
    if let Some(pin) = &options.pin {
        ensure!(
            *pin == root.id,
            "SHA-256 mismatch. No trust settings changed."
        );
    }
    eprintln!("Certificate file: {:?}", path);
    Ok(root)
}

fn confirm(add: bool) -> Result<bool> {
    ensure!(
        interactive(),
        "No interactive terminal. Use --yes with a separately verified --fingerprint SHA256."
    );
    eprint!(
        "{} this exact CA? [y/N] ",
        if add { "Trust" } else { "Remove" }
    );
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "yes" | "y"
    ))
}

fn apply(
    dir: &Path,
    store: &impl Store,
    root: &Root,
    opts: &Options,
    consent: impl FnOnce(bool) -> Result<bool>,
) -> Result<()> {
    let file = receipt(dir, &root.id);
    let add = !opts.remove;
    let managed = file.try_exists()?;
    if managed {
        ensure!(
            Root::read(&file, false)?.id == root.id,
            "Trust receipt changed. No changes made."
        );
    }
    let before = store.status(root)?;
    if opts.status {
        println!(
            "Store entry: {before:?}. Pinghub receipt: {}.",
            if managed { "yes" } else { "no" }
        );
        return Ok(());
    }
    if add && before == State::Present {
        println!(
            "Already present. {}",
            if managed {
                "No change."
            } else {
                "Externally managed. No ownership taken."
            }
        );
        return Ok(());
    }
    if !add && !managed {
        ensure!(
            before == State::Absent,
            "No matching Pinghub receipt. Remove externally installed trust with your OS tools."
        );
        println!("Already absent.");
        return Ok(());
    }
    ensure!(
        before != State::Incomplete || managed,
        "Unexpected existing CA entry. Inspect the system store first."
    );
    if add {
        eprintln!("This root can authenticate other sites too. Only trust a CA you control.\nCheck the fingerprint independently. Undo: pinghubctl untrust --fingerprint {}", root.id);
    } else {
        eprintln!("Sites relying on this root may stop verifying on this device.");
    }
    if !opts.yes && !consent(add)? {
        println!("Skipped. No trust settings changed.");
        return Ok(());
    }
    // Declining or inspecting must not create a receipt directory. Lock only
    // for the mutation, then recheck both sources of state after consent.
    let _lock = lock(dir)?;
    ensure!(
        file.try_exists()? == managed
            && (!managed || Root::read(&file, false)?.id == root.id)
            && store.status(root)? == before,
        "Trust store changed during confirmation. Try again."
    );
    // Journal the checked public root before any OS mutation. It survives a crash,
    // a deleted demo or partial installation, and is removed only after verification.
    if add && !managed {
        let pending = dir.join(format!("{}.pending", root.id));
        if pending.try_exists()? {
            fs::remove_file(&pending)?;
        }
        let mut tmp = File::create_new(&pending)?;
        tmp.write_all(root.pem.as_bytes())?;
        tmp.sync_all()?;
        drop(tmp);
        fs::rename(pending, &file)?;
    }
    let wanted = if add { State::Present } else { State::Absent };
    if before != wanted {
        let change = store.change(root, add);
        let after = store.status(root).with_context(|| {
            format!(
                "Could not verify the change. Check pinghubctl trust --status --fingerprint {}",
                root.id
            )
        })?;
        if after == State::Absent && add && !managed {
            fs::remove_file(&file)?;
        }
        change.with_context(|| {
            format!("Store now {after:?}. Inspect pinghubctl trust --list before retrying")
        })?;
        ensure!(
            after == wanted,
            "Store now {after:?}. Check pinghubctl trust --list and retry."
        );
    }
    if add {
        println!("Installed and checked the root entry. Restart browsers if needed. Some clients use a separate store.");
    } else {
        fs::remove_file(file)?;
        println!("Removed the managed root entry. Server certificates and keys are unchanged.");
    }
    Ok(())
}

fn execute(options: Options, root: Root, dir: &Path) -> Result<()> {
    eprintln!(
        "Pinghub Local CA\nSHA-256: {}\nScope: {}",
        root.id,
        platform::SCOPE
    );
    apply(dir, &platform::Native, &root, &options, confirm)
}

pub fn run(args: &[String]) -> Result<()> {
    if args.len() == 2 && matches!(args[1].as_str(), "--help" | "-h") {
        println!("{HELP}");
        return Ok(());
    }
    let opts = Options::parse(args)?;
    let dir = state_dir()?;
    if opts.list {
        return list(&dir, &platform::Native);
    }
    if opts.remove && opts.path.is_none() {
        if let Some(pin) = &opts.pin {
            if !receipt(&dir, pin).try_exists()? {
                println!("No managed receipt for this fingerprint. No changes made.");
                return Ok(());
            }
        }
    }
    let root = select(&opts, &dir)?;
    execute(opts, root, &dir)
}

/// The caller must only pass the freshly generated in-memory CA.
pub fn offer(pem: &str, path: &Path) -> Result<()> {
    check_key_privacy(path)?;
    let root = Root::parse(pem, true)?;
    eprintln!("Optional local HTTPS setup. Decline to continue without browser trust.");
    execute(Options::default(), root, &state_dir()?)
}

#[cfg(test)]
mod tests;
