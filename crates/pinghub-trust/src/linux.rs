//! Ubuntu/Debian. Never run the daemon or a project script as root.
//! Only fixed OS utilities see sudo. No user path is passed across that boundary.
use super::*;
use std::process::{Command, Stdio};

pub(super) const SCOPE: &str =
    "Ubuntu/Debian system CA bundle, all users (administrator approval required)";
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";
const UPDATE: &str = "/usr/sbin/update-ca-certificates";

pub(super) struct Native;

fn anchor(root: &Root) -> PathBuf {
    Path::new("/usr/local/share/ca-certificates").join(format!("pinghub-{}.crt", root.id))
}

fn anchor_exists(root: &Root) -> Result<bool> {
    let path = anchor(root);
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
        Ok(_) => {
            ensure!(
                Root::read(&path, false)?.id == root.id,
                "Another certificate occupies {}. Refusing to overwrite or delete it.",
                path.display()
            );
            Ok(true)
        }
    }
}

fn in_bundle(bundle: &str, root: &Root) -> bool {
    use base64::{engine::general_purpose::STANDARD, Engine};
    bundle
        .split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|block| block.split_once("-----END CERTIFICATE-----"))
        .any(|(body, _)| {
            STANDARD
                .decode(body.split_ascii_whitespace().collect::<String>())
                .is_ok_and(|der| der == root.der)
        })
}

fn utility(path: &'static str) -> Command {
    // SAFETY: geteuid has no arguments or preconditions.
    let mut cmd = if unsafe { libc::geteuid() } == 0 {
        Command::new(path)
    } else {
        let mut sudo = Command::new("/usr/bin/sudo");
        if !interactive() {
            sudo.arg("-n");
        }
        sudo.arg("--").arg(path);
        sudo
    };
    cmd.current_dir("/")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd
}

fn checked(cmd: &mut Command, input: Option<&[u8]>) -> Result<()> {
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let mut child = cmd
        .spawn()
        .context("Check sudo and the ca-certificates package")?;
    let write = if let Some(bytes) = input {
        child
            .stdin
            .take()
            .context("Missing CA pipe")?
            .write_all(bytes)
    } else {
        Ok(())
    };
    let status = child.wait()?;
    ensure!(
        status.success(),
        "System trust update failed. Check sudo access and ca-certificates."
    );
    write?;
    Ok(())
}

impl Store for Native {
    fn status(&self, root: &Root) -> Result<State> {
        ensure!(
            Path::new(UPDATE).is_file(),
            "Requires Ubuntu/Debian ca-certificates. Use --cacert for this connection."
        );
        let file = anchor_exists(root)?;
        let bundle = fs::read_to_string(BUNDLE).context("Cannot read the system CA bundle")?;
        Ok(match (file, in_bundle(&bundle, root)) {
            (true, false) => State::Incomplete,
            (_, true) => State::Present,
            _ => State::Absent,
        })
    }

    fn change(&self, root: &Root, add: bool) -> Result<()> {
        let path = anchor(root);
        let exists = anchor_exists(root)?;
        if add && !exists {
            checked(
                utility("/usr/bin/install")
                    .args(["-m", "0644", "--", "/dev/stdin"])
                    .arg(&path),
                Some(root.pem.as_bytes()),
            )?;
            ensure!(anchor_exists(root)?, "Missing local anchor after install.");
        } else if !add && exists {
            checked(utility("/usr/bin/rm").arg("--").arg(&path), None)?;
        }
        // An interrupted refresh can leave a stale bundle. Rebuild even if
        // the exact anchor was already removed by a previous attempt.
        let mut refresh = utility(UPDATE);
        if !add {
            refresh.arg("--fresh");
        }
        checked(&mut refresh, None)?;
        ensure!(
            anchor_exists(root)? == add,
            "Local CA anchor changed during refresh."
        );
        Ok(())
    }
}
