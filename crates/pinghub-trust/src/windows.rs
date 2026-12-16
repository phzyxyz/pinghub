use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use std::process::Command;

pub(super) const SCOPE: &str = "Windows CurrentUser\\Root, this user's trusted root authorities";
pub(super) struct Native;

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$bytes = [Convert]::FromBase64String($env:PH_PUBLIC_DER)
$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
$store = [System.Security.Cryptography.X509Certificates.X509Store]::new($env:PH_STORE, 'CurrentUser')
try {
    $access = if ($env:PH_CHANGE -eq 'read') { 'ReadOnly' } else { 'ReadWrite' }
    $store.Open($access)
    $matchesExact = @($store.Certificates | Where-Object {
        [Convert]::ToBase64String($_.RawData) -ceq $env:PH_PUBLIC_DER
    })
    if ($matchesExact.Count -gt 1) { throw 'Ambiguous certificate entry' }
    if ($env:PH_CHANGE -eq 'add' -and !$matchesExact.Count) { $store.Add($cert) }
    if ($env:PH_CHANGE -eq 'remove' -and $matchesExact.Count) { $store.Remove($matchesExact[0]) }
    if ($matchesExact.Count) { 'present' } else { 'absent' }
} finally { $store.Close(); $cert.Dispose() }
"#;

fn operate(root: &Root, store: &str, action: &str) -> Result<State> {
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").context("Missing Windows system directory")?);
    ensure!(system.is_absolute(), "Invalid Windows system directory.");
    let out = Command::new(system.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .env("PH_PUBLIC_DER", STANDARD.encode(&root.der))
        .env("PH_STORE", store)
        .env("PH_CHANGE", action)
        .output()
        .context("Cannot start Windows PowerShell")?;
    ensure!(out.status.success(), "Windows did not complete the certificate operation. Check your desktop confirmation and device policy.");
    match String::from_utf8_lossy(&out.stdout).trim() {
        "present" => Ok(State::Present),
        "absent" => Ok(State::Absent),
        _ => bail!("Unexpected Windows certificate store response."),
    }
}

impl Store for Native {
    fn status(&self, root: &Root) -> Result<State> {
        operate(root, "Root", "read")
    }

    fn change(&self, root: &Root, add: bool) -> Result<()> {
        operate(root, "Root", if add { "add" } else { "remove" })?;
        Ok(())
    }
}

#[test]
fn isolated_current_user_store_preserves_another_ca_with_same_name() {
    let one = crate::tests::sample();
    let two = crate::tests::sample();
    let name = format!("PinghubTest{}", &one.id[..16]);
    struct Cleanup(String);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let status = Command::new("powershell.exe").args(["-NoProfile", "-NonInteractive", "-Command",
                r#"$ErrorActionPreference = 'Stop'; Remove-Item -LiteralPath ('HKCU:\Software\Microsoft\SystemCertificates\' + $env:PH_STORE) -Recurse -Force"#])
                .env("PH_STORE",&self.0).status().unwrap();
            assert!(status.success());
        }
    }
    let _cleanup = Cleanup(name.clone());
    assert_eq!(operate(&one, &name, "add").unwrap(), State::Absent);
    assert_eq!(operate(&one, &name, "read").unwrap(), State::Present);
    assert_eq!(operate(&two, &name, "add").unwrap(), State::Absent);
    assert_eq!(operate(&one, &name, "remove").unwrap(), State::Present);
    assert_eq!(operate(&one, &name, "read").unwrap(), State::Absent);
    assert_eq!(operate(&two, &name, "read").unwrap(), State::Present);
    assert_eq!(operate(&two, &name, "remove").unwrap(), State::Present);
}
