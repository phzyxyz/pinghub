use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use std::cell::Cell;

pub(super) fn sample() -> Root {
    Root::parse(&make("Pinghub Local CA", true, false), true).unwrap()
}

fn make(name: &str, ca: bool, expired: bool) -> String {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    if ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    }
    if expired {
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
    }
    params
        .self_signed(&KeyPair::generate().unwrap())
        .unwrap()
        .pem()
}

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("ph-test-{}", sample().id));
        drop(lock(&dir).unwrap());
        Self(dir)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestStore(Cell<State>, Cell<bool>);
impl Store for TestStore {
    fn status(&self, _: &Root) -> Result<State> {
        Ok(self.0.get())
    }
    fn change(&self, _: &Root, add: bool) -> Result<()> {
        if self.1.get() {
            self.0.set(State::Incomplete);
            bail!("simulated refresh failure");
        }
        self.0.set(if add { State::Present } else { State::Absent });
        Ok(())
    }
}

#[test]
fn only_a_single_valid_self_signed_root_qualifies() {
    let good = sample();
    for bad in [
        "".to_string(),
        make("Other root", true, false),
        make("Pinghub Local CA", false, false),
        format!("{}{}", good.pem, good.pem),
        format!("{}extra", good.pem),
        format!(
            "{}{}",
            good.pem,
            KeyPair::generate().unwrap().serialize_pem()
        ),
    ] {
        assert!(Root::parse(&bad, true).is_err());
    }
    let expired = make("Pinghub Local CA", true, true);
    assert!(Root::parse(&expired, true).is_err());
    assert!(Root::parse(&expired, false).is_ok());
    let mut corrupt = good.der.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    use base64::{engine::general_purpose::STANDARD, Engine};
    assert!(Root::parse(
        &format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            STANDARD.encode(corrupt)
        ),
        true
    )
    .is_err());
    assert_eq!(
        Root::parse(&good.pem.replace('\n', "\r\n"), true)
            .unwrap()
            .id,
        good.id
    );
}

fn args(s: &str) -> Result<Options> {
    Options::parse(&s.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
}

#[test]
fn unattended_consent_requires_an_exact_pin() {
    for bad in [
        "trust --yes",
        "untrust --yes",
        "trust --ca",
        "trust --fingerprint 123",
        "trust --list --yes",
        "trust --status --yes",
        "untrust --status",
        "trust --ca one --ca two",
    ] {
        assert!(args(bad).is_err());
    }
    let dir = Temp::new();
    let path = dir.0.join("ca.pem");
    let one = sample();
    let two = sample();
    fs::write(&path, &one.pem).unwrap();
    let mut opts = args(&format!(
        "trust --yes --fingerprint {}",
        one.id.to_uppercase()
    ))
    .unwrap();
    opts.path = Some(path.clone());
    assert_eq!(select(&opts, &dir.0).unwrap().id, one.id);
    fs::write(&path, two.pem).unwrap();
    assert!(select(&opts, &dir.0).is_err());
}

#[test]
fn refusal_and_external_trust_leave_no_receipts() {
    let dir = Temp::new();
    let root = sample();
    let store = TestStore(Cell::new(State::Absent), Cell::new(false));
    let opts = Options::default();
    apply(&dir.0, &store, &root, &opts, |_| Ok(false)).unwrap();
    assert_eq!(store.0.get(), State::Absent);
    store.0.set(State::Present);
    apply(&dir.0, &store, &root, &opts, |_| panic!()).unwrap();
    assert!(apply(
        &dir.0,
        &store,
        &root,
        &args("untrust").unwrap(),
        |_| panic!()
    )
    .is_err());
    assert!(!receipt(&dir.0, &root.id).exists());
    assert_eq!(store.0.get(), State::Present);
}

#[test]
fn retry_after_interruption_and_remove_without_original_ca() {
    let dir = Temp::new();
    let root = sample();
    let store = TestStore(Cell::new(State::Absent), Cell::new(true));
    let opts = Options::default();
    assert!(apply(&dir.0, &store, &root, &opts, |_| Ok(true)).is_err());
    store.1.set(false);
    apply(&dir.0, &store, &root, &opts, |_| Ok(true)).unwrap();
    apply(&dir.0, &store, &root, &opts, |_| panic!()).unwrap();
    let remove = args(&format!("untrust --fingerprint {}", root.id)).unwrap();
    let recovered = select(&remove, &dir.0).unwrap();
    let file = receipt(&dir.0, &root.id);
    fs::write(&file, sample().pem).unwrap();
    assert!(apply(&dir.0, &store, &root, &remove, |_| panic!()).is_err());
    fs::write(&file, &root.pem).unwrap();
    apply(&dir.0, &store, &recovered, &remove, |_| Ok(true)).unwrap();
    apply(&dir.0, &store, &recovered, &remove, |_| panic!()).unwrap();
    assert!(!file.exists());
    assert_eq!(store.0.get(), State::Absent);
}

#[test]
fn concurrent_or_stale_changes_are_refused() {
    let dir = Temp::new();
    let store = TestStore(Cell::new(State::Absent), Cell::new(false));
    let root = sample();
    let held = lock(&dir.0).unwrap();
    assert!(apply(&dir.0, &store, &root, &Options::default(), |_| Ok(true)).is_err());
    drop(held);
    assert!(apply(&dir.0, &store, &root, &Options::default(), |_| {
        store.0.set(State::Present);
        Ok(true)
    })
    .is_err());
    assert!(!receipt(&dir.0, &root.id).exists());
}

#[test]
fn decline_never_writes_client_state() {
    let home = Temp::new();
    let dir = home.0.join("new-client");
    let store = TestStore(Cell::new(State::Absent), Cell::new(false));
    apply(&dir, &store, &sample(), &Options::default(), |_| Ok(false)).unwrap();
    assert!(!dir.exists());
}

#[cfg(unix)]
#[test]
fn exposed_key_prevents_installation() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Temp::new();
    let ca = dir.0.join("ca.pem");
    let key = ca.with_file_name("ca.key");
    fs::write(&key, "fixture").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(check_key_privacy(&ca).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    check_key_privacy(&ca).unwrap();
}
