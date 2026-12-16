use super::*;
use std::ffi::c_void;
use std::process::Command;
use std::ptr::{null, null_mut};

const SECURITY: &str = "/usr/bin/security";
pub(super) const SCOPE: &str = "macOS login keychain, this user, SSL policy";
pub(super) struct Native;

type Ref = *const c_void;
#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFDataCreate(allocator: Ref, bytes: *const u8, len: isize) -> Ref;
    fn CFRelease(object: Ref);
}
#[link(name = "Security", kind = "framework")]
extern "C" {
    fn SecCertificateCreateWithData(allocator: Ref, data: Ref) -> Ref;
    fn SecTrustSettingsCopyTrustSettings(cert: Ref, domain: u32, settings: *mut Ref) -> i32;
}

// A keychain entry by itself does not establish trust. In particular, macOS
// can add the certificate before the operator cancels the system prompt.
fn has_settings(root: &Root) -> Result<bool> {
    // SAFETY: CFData copies the bounded backing slice while it is live. The
    // certificate retains the data it needs. All Create/Copy references are
    // released exactly once, with null results checked before use.
    unsafe {
        let data = CFDataCreate(null(), root.der.as_ptr(), root.der.len() as isize);
        ensure!(!data.is_null(), "Could not allocate certificate data.");
        let cert = SecCertificateCreateWithData(null(), data);
        CFRelease(data);
        ensure!(!cert.is_null(), "macOS rejected this certificate.");
        let mut settings: Ref = null_mut();
        let status = SecTrustSettingsCopyTrustSettings(cert, 0, &mut settings);
        CFRelease(cert);
        if !settings.is_null() {
            CFRelease(settings);
        }
        match status {
            0 => Ok(true),
            -25300 | -25263 => Ok(false), // errSecItemNotFound / errSecNoTrustSettings
            _ => bail!("Cannot read user trust settings (OSStatus {status})."),
        }
    }
}

fn login() -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os("HOME").context("Missing home directory")?)
        .join("Library/Keychains/login.keychain-db");
    ensure!(
        path.is_file(),
        "Open your login keychain first or use Keychain Access manually."
    );
    Ok(path)
}

fn contains(root: &Root, keychain: &Path) -> Result<bool> {
    let out = Command::new(SECURITY)
        .args(["find-certificate", "-a", "-Z", "-c", "Pinghub Local CA"])
        .arg(keychain)
        .output()?;
    ensure!(
        out.status.success(),
        "Unable to inspect the login keychain."
    );
    Ok(String::from_utf8_lossy(&out.stdout).lines().any(|line| {
        line.split_whitespace()
            .last()
            .is_some_and(|v| v.eq_ignore_ascii_case(&root.id))
    }))
}

fn add_command(keychain: &Path) -> Command {
    let mut cmd = Command::new(SECURITY);
    cmd.args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"])
        .arg(keychain);
    cmd
}

fn checked(cmd: &mut Command) -> Result<()> {
    ensure!(
        cmd.status()?.success(),
        "macOS did not complete the keychain change."
    );
    Ok(())
}

fn delete(root: &Root, keychain: &Path) -> Result<()> {
    checked(
        Command::new(SECURITY)
            .args(["delete-certificate", "-Z", &root.id])
            .arg(keychain),
    )
}

impl Store for Native {
    fn status(&self, root: &Root) -> Result<State> {
        Ok(match (contains(root, &login()?)?, has_settings(root)?) {
            (true, true) => State::Present,
            (false, false) => State::Absent,
            _ => State::Incomplete,
        })
    }

    fn change(&self, root: &Root, add: bool) -> Result<()> {
        let keychain = login()?;
        let file = receipt(&state_dir()?, &root.id);
        ensure!(
            Root::read(&file, add)?.id == root.id,
            "Trust receipt changed."
        );
        if add {
            let existing = contains(root, &keychain)?;
            let result = checked(add_command(&keychain).arg(&file));
            if result.is_err() && !existing && !has_settings(root)? && contains(root, &keychain)? {
                delete(root, &keychain)?;
            }
            result
        } else {
            if has_settings(root)? {
                checked(Command::new(SECURITY).arg("remove-trusted-cert").arg(&file))?;
            }
            if contains(root, &keychain)? {
                delete(root, &keychain)?;
            }
            Ok(())
        }
    }
}

#[test]
fn isolated_keychain_and_offline_ssl_policy() {
    let one = crate::tests::sample();
    let two = crate::tests::sample();
    let dir = std::env::temp_dir().join(format!("ph-mac-{}", one.id));
    fs::create_dir(&dir).unwrap();
    let kc = dir.join("test.keychain-db");
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = Command::new(SECURITY)
                .arg("delete-keychain")
                .arg(self.0.join("test.keychain-db"))
                .status();
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(dir.clone());
    checked(
        Command::new(SECURITY)
            .args(["create-keychain", "-p", &two.id])
            .arg(&kc),
    )
    .unwrap();
    for root in [&one, &two] {
        let pem = dir.join("ca.pem");
        let policy = dir.join("policy.plist");
        fs::write(&pem, &root.pem).unwrap();
        assert!(!has_settings(root).unwrap());
        // -o writes trust settings to a file instead of the user's live domain.
        checked(add_command(&kc).arg("-o").arg(&policy).arg(&pem)).unwrap();
        assert!(policy.metadata().unwrap().len() > 0);
        assert!(!has_settings(root).unwrap());
        assert!(contains(root, &kc).unwrap());
    }
    delete(&one, &kc).unwrap();
    assert!(!contains(&one, &kc).unwrap());
    assert!(contains(&two, &kc).unwrap());
    delete(&two, &kc).unwrap();
}
