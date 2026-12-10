use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::{TrafficLimit, ValidationError};

const MAX_RULES: usize = 64;
const MAX_RANGES: usize = 256;
const MAX_EXPIRY: u64 = 253_402_300_799;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize,
)]
#[serde(rename_all = "camelCase")]
pub enum AddressSource {
    #[default]
    Peer,
    ProxyClient,
    ForwardedClient,
}

/// An address is supplied only after the corresponding transport or forwarding
/// check established its provenance. A fallback address never fills a client field.
#[derive(Debug, Clone, Copy, Default)]
pub struct SourceAddresses {
    pub peer: Option<IpAddr>,
    pub proxy_client: Option<IpAddr>,
    pub forwarded_client: Option<IpAddr>,
}

impl SourceAddresses {
    /// A direct sender must be in the configured trust set before its XFF value
    /// can be used. Read only through the trusted suffix to the first client.
    pub fn forwarded(trusted: &[IpNet], sender: IpAddr, chain: &str) -> Option<IpAddr> {
        if !Self::trusts(trusted, sender) {
            return None;
        }
        for item in chain.rsplit(',') {
            let address = item.trim().parse::<IpAddr>().ok()?;
            if !Self::trusts(trusted, address) {
                return Some(address.to_canonical());
            }
        }
        None
    }

    pub fn trusts(trusted: &[IpNet], address: IpAddr) -> bool {
        let canonical = address.to_canonical();
        trusted
            .iter()
            .any(|net| net.contains(&address) || net.contains(&canonical))
    }

    pub fn trusts_configured(trusted: &[String], address: IpAddr) -> bool {
        trusted
            .iter()
            .filter_map(|net| net.parse::<IpNet>().ok())
            .any(|net| Self::trusts(std::slice::from_ref(&net), address))
    }

    pub fn address(self, source: AddressSource) -> Option<IpAddr> {
        match source {
            AddressSource::Peer => self.peer,
            AddressSource::ProxyClient => self.proxy_client,
            AddressSource::ForwardedClient => self.forwarded_client,
        }
        .map(|address| address.to_canonical())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OverrideMode {
    #[default]
    Enforce,
    Observe,
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceOverride<L> {
    pub name: String,
    #[serde(default)]
    pub source: AddressSource,
    pub source_range: Vec<String>,
    #[serde(default)]
    pub mode: OverrideMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub limits: L,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConcurrentOverride {
    pub per_ip: TrafficLimit,
    /// A finite budget shared by the addresses using this rule.
    pub total: NonZeroU32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateOverride {
    pub average: TrafficLimit,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<NonZeroU32>,
    pub total_average: NonZeroU32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_burst: Option<NonZeroU32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(transparent, bound(deserialize = "L: Deserialize<'de>"))]
pub struct SourceOverrides<L> {
    pub rules: Vec<SourceOverride<L>>,
    #[serde(skip)]
    compiled: Option<Arc<CompiledOverrides<L>>>,
}

impl<L> Default for SourceOverrides<L> {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            compiled: None,
        }
    }
}

impl<L: PartialEq> PartialEq for SourceOverrides<L> {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules
    }
}

impl<L: Eq> Eq for SourceOverrides<L> {}

impl<L: Copy> SourceOverrides<L> {
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn compiled(&self) -> Option<&Arc<CompiledOverrides<L>>> {
        self.compiled.as_ref()
    }

    pub fn prepare_preview(
        mut self,
        supported: &[AddressSource],
    ) -> Result<Arc<CompiledOverrides<L>>, Vec<ValidationError>> {
        let mut errors = Vec::new();
        validate_overrides(&self, "overrides", supported, &mut errors);
        if !errors.is_empty() {
            return Err(errors);
        }
        self.seal(&OverrideRegistry::default(), "preview");
        Ok(self.compiled.unwrap_or_else(|| {
            Arc::new(CompiledOverrides {
                rules: Vec::new(),
                ranges: Vec::new(),
                has_enforce: false,
                has_observe: false,
            })
        }))
    }

    pub(crate) fn seal(&mut self, registry: &OverrideRegistry, scope: &str) {
        if self.rules.is_empty() {
            return;
        }
        let now = Instant::now();
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut compiled = CompiledOverrides {
            rules: Vec::new(),
            ranges: Vec::new(),
            has_enforce: false,
            has_observe: false,
        };
        for rule in &self.rules {
            let expires = rule.expires_at_unix.map(|epoch| {
                now.checked_add(Duration::from_secs(epoch).saturating_sub(unix))
                    .unwrap_or(now)
            });
            let index = compiled.rules.len();
            compiled.rules.push(CompiledOverride {
                name: Arc::from(rule.name.as_str()),
                source: rule.source,
                mode: rule.mode,
                limits: rule.limits,
                expires,
                runtime: registry.get(scope, &rule.name),
            });
            match rule.mode {
                OverrideMode::Disabled => continue,
                OverrideMode::Enforce => compiled.has_enforce = true,
                OverrideMode::Observe => compiled.has_observe = true,
            }
            for net in rule
                .source_range
                .iter()
                .filter_map(|raw| parse_source_range(raw))
            {
                compiled.ranges.push((rule.source, net, index));
            }
        }
        compiled.ranges.sort_unstable_by_key(|(source, net, _)| {
            // An attributed client match takes precedence over a proxy peer match.
            (
                std::cmp::Reverse(*source),
                std::cmp::Reverse(net.prefix_len()),
            )
        });
        self.compiled = Some(Arc::new(compiled));
    }
}

#[derive(Debug)]
pub struct CompiledOverrides<L> {
    pub rules: Vec<CompiledOverride<L>>,
    ranges: Vec<(AddressSource, IpNet, usize)>,
    has_enforce: bool,
    has_observe: bool,
}

#[derive(Debug)]
pub struct CompiledOverride<L> {
    pub name: Arc<str>,
    pub source: AddressSource,
    pub mode: OverrideMode,
    pub limits: L,
    expires: Option<Instant>,
    pub runtime: Arc<OverrideRuntime>,
}

impl<L> CompiledOverride<L> {
    pub fn expired(&self) -> bool {
        self.expires.is_some_and(|expiry| Instant::now() >= expiry)
    }
}

pub struct OverrideSelection<'a, L> {
    pub enforce: Option<(&'a CompiledOverride<L>, IpAddr)>,
    pub observe: Option<(&'a CompiledOverride<L>, IpAddr)>,
}

impl<L> CompiledOverrides<L> {
    pub fn select(&self, addresses: SourceAddresses) -> OverrideSelection<'_, L> {
        let mut result = OverrideSelection {
            enforce: None,
            observe: None,
        };
        for (source, net, index) in &self.ranges {
            let Some(address) = addresses.address(*source) else {
                continue;
            };
            if !net.contains(&address) {
                continue;
            }
            let rule = &self.rules[*index];
            if rule.expired() {
                continue;
            }
            match rule.mode {
                OverrideMode::Enforce if result.enforce.is_none() => {
                    result.enforce = Some((rule, address))
                }
                OverrideMode::Observe if result.observe.is_none() => {
                    result.observe = Some((rule, address))
                }
                _ => {}
            }
            if (result.enforce.is_some() || !self.has_enforce)
                && (result.observe.is_some() || !self.has_observe)
            {
                break;
            }
        }
        result
    }
}

#[derive(Debug, Default)]
pub struct OverrideRuntime {
    active: AtomicU32,
    clients: Mutex<HashMap<IpAddr, u32>>,
    admitted: AtomicU64,
    limited: AtomicU64,
    observed: AtomicU64,
    would_admit: AtomicU64,
    would_limit: AtomicU64,
    pub rate: Mutex<Option<OverrideBucket>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideCapacity {
    PerIp,
    Total,
    ClientTable,
}

pub struct OverrideHold {
    runtime: Arc<OverrideRuntime>,
    address: IpAddr,
}

impl Drop for OverrideHold {
    fn drop(&mut self) {
        let mut clients = self
            .runtime
            .clients
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(count) = clients.get_mut(&self.address) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.address);
            }
            self.runtime.active.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OverrideBucket {
    pub tokens: f64,
    pub updated: Instant,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverrideStats {
    pub active: u32,
    pub admitted: u64,
    pub limited: u64,
    pub observed: u64,
    pub would_admit: u64,
    pub would_limit: u64,
}

impl OverrideRuntime {
    pub fn try_hold(
        self: &Arc<Self>,
        address: IpAddr,
        limits: ConcurrentOverride,
    ) -> Result<OverrideHold, OverrideCapacity> {
        let mut clients = self
            .clients
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if self.active.load(Ordering::Relaxed) >= limits.total.get() {
            return Err(OverrideCapacity::Total);
        }
        let address = address.to_canonical();
        let count = clients.get(&address).copied().unwrap_or(0);
        if TrafficLimit::resolve(Some(limits.per_ip), u32::MAX).is_some_and(|limit| count >= limit)
        {
            return Err(OverrideCapacity::PerIp);
        }
        if count == 0 && clients.len() >= 4096 {
            return Err(OverrideCapacity::ClientTable);
        }
        clients.insert(address, count + 1);
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok(OverrideHold {
            runtime: Arc::clone(self),
            address,
        })
    }

    pub fn record(&self, admitted: bool) {
        let counter = if admitted {
            &self.admitted
        } else {
            &self.limited
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn observe(&self, current: bool, proposed: bool) {
        self.observed.fetch_add(1, Ordering::Relaxed);
        if current != proposed {
            let counter = if proposed {
                &self.would_admit
            } else {
                &self.would_limit
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn stats(&self) -> OverrideStats {
        OverrideStats {
            active: self.active.load(Ordering::Relaxed),
            admitted: self.admitted.load(Ordering::Relaxed),
            limited: self.limited.load(Ordering::Relaxed),
            observed: self.observed.load(Ordering::Relaxed),
            would_admit: self.would_admit.load(Ordering::Relaxed),
            would_limit: self.would_limit.load(Ordering::Relaxed),
        }
    }
}

/// Kept across snapshots. A tracked rule can be edited, disabled or restored while
/// its existing permits still hold the group's capacity.
#[derive(Debug, Default)]
pub(crate) struct OverrideRegistry(Mutex<HashMap<(String, String), Weak<OverrideRuntime>>>);

impl OverrideRegistry {
    fn get(&self, scope: &str, name: &str) -> Arc<OverrideRuntime> {
        let mut saved = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let key = (scope.to_owned(), name.to_owned());
        if let Some(runtime) = saved.get(&key).and_then(Weak::upgrade) {
            return runtime;
        }
        saved.retain(|_, runtime| runtime.strong_count() != 0);
        let runtime = Arc::new(OverrideRuntime::default());
        saved.insert(key, Arc::downgrade(&runtime));
        runtime
    }
}

pub(crate) fn validate_overrides<L: Copy>(
    rules: &SourceOverrides<L>,
    scope: &str,
    supported: &[AddressSource],
    errors: &mut Vec<ValidationError>,
) {
    let error = |path: String, message: &str| ValidationError {
        path,
        message: message.into(),
    };
    if rules.rules.len() > MAX_RULES {
        errors.push(error(scope.into(), "use up to 64 overrides in this scope"));
        return;
    }
    let mut names = HashSet::new();
    let mut seen = HashSet::new();
    let mut count = 0usize;
    for (index, rule) in rules.rules.iter().enumerate() {
        let path = format!("{scope}[{index}]");
        if rule.name.is_empty()
            || rule.name.len() > 48
            || !rule
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            errors.push(error(
                format!("{path}.name"),
                "use up to 48 letters, numbers, hyphens or underscores",
            ));
        } else if !names.insert(rule.name.as_str()) {
            errors.push(error(
                format!("{path}.name"),
                "this override name is already in use",
            ));
        }
        if !supported.contains(&rule.source) {
            errors.push(error(
                format!("{path}.source"),
                "this address source is unavailable in this scope",
            ));
        }
        if rule
            .expires_at_unix
            .is_some_and(|epoch| epoch == 0 || epoch > MAX_EXPIRY)
        {
            errors.push(error(
                format!("{path}.expiresAtUnix"),
                "enter a valid Unix time in seconds",
            ));
        }
        if rule.reason.len() > 256 || rule.reason.chars().any(char::is_control) {
            errors.push(error(
                format!("{path}.reason"),
                "use up to 256 bytes of plain text",
            ));
        }
        count += rule.source_range.len();
        if count > MAX_RANGES {
            errors.push(error(
                scope.into(),
                "use up to 256 source ranges in this scope",
            ));
            return;
        }
        if rule.source_range.is_empty() {
            errors.push(error(
                format!("{path}.sourceRange"),
                "enter at least one IP address or CIDR",
            ));
        }
        for (range_index, raw) in rule.source_range.iter().enumerate() {
            let field = format!("{path}.sourceRange[{range_index}]");
            let Some(net) = parse_source_range(raw) else {
                errors.push(error(field, "enter an IPv4 or IPv6 address or CIDR"));
                continue;
            };
            if !seen.insert((rule.source, net)) {
                errors.push(error(
                    field,
                    "this range is already configured for the same address source",
                ));
            }
        }
    }
}

fn parse_source_range(raw: &str) -> Option<IpNet> {
    let net = raw
        .parse::<IpNet>()
        .ok()
        .or_else(|| raw.parse::<IpAddr>().ok().map(IpNet::from))?;
    if let IpNet::V6(v6) = net {
        if let Some(v4) = v6.addr().to_ipv4_mapped() {
            if let Some(prefix) = v6.prefix_len().checked_sub(96) {
                return IpNet::new(v4.into(), prefix).ok().map(|net| net.trunc());
            }
        }
    }
    Some(net.trunc())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"
- { name: peer, sourceRange: [192.0.2.0/24], limits: { perIp: 4, total: 8 } }
- { name: proxy, source: proxyClient, sourceRange: [198.51.100.0/24], limits: { perIp: 5, total: 9 } }
- { name: client, source: forwardedClient, sourceRange: ["2001:db8::/32"], limits: { perIp: 6, total: 10 } }
- { name: specific, source: forwardedClient, sourceRange: ["2001:db8:55::/48"], limits: { perIp: off, total: 8 } }
- { name: observe, mode: observe, source: forwardedClient, sourceRange: ["2001:db8:55::/64"], limits: { perIp: 2, total: 3 } }
- { name: expired, expiresAtUnix: 1, source: forwardedClient, sourceRange: ["2001:db8:55::10"], limits: { perIp: 7, total: 11 } }
"#;

    #[test]
    fn chooses_verified_source_then_prefix_and_keeps_observe_independent() {
        let rules: SourceOverrides<ConcurrentOverride> = serde_yaml::from_str(POLICY).unwrap();
        let compiled = rules
            .prepare_preview(&[
                AddressSource::Peer,
                AddressSource::ProxyClient,
                AddressSource::ForwardedClient,
            ])
            .unwrap();
        let peer = Some("::ffff:192.0.2.10".parse().unwrap());
        let proxy_client = Some("198.51.100.9".parse().unwrap());
        let forwarded_client = Some("2001:db8:55::10".parse().unwrap());
        let selected = compiled.select(SourceAddresses {
            peer,
            proxy_client,
            forwarded_client,
        });
        assert_eq!(selected.enforce.unwrap().0.name.as_ref(), "specific");
        assert_eq!(selected.observe.unwrap().0.name.as_ref(), "observe");
        let selected = compiled.select(SourceAddresses {
            peer,
            proxy_client,
            forwarded_client: None,
        });
        assert_eq!(selected.enforce.unwrap().0.name.as_ref(), "proxy");
        let selected = compiled.select(SourceAddresses {
            peer,
            ..Default::default()
        });
        assert_eq!(selected.enforce.unwrap().0.name.as_ref(), "peer");
    }

    #[test]
    fn duplicate_mapped_ranges_and_missing_shared_limits_are_rejected() {
        let duplicated = r#"
- { name: first, sourceRange: [192.0.2.0/24], limits: { perIp: 4, total: 8 } }
- { name: second, sourceRange: ["::ffff:192.0.2.2/120"], limits: { perIp: 5, total: 9 } }
"#;
        let rules: SourceOverrides<ConcurrentOverride> = serde_yaml::from_str(duplicated).unwrap();
        let errors = rules.prepare_preview(&[AddressSource::Peer]).unwrap_err();
        assert!(
            errors
                .iter()
                .any(|error| error.path == "overrides[1].sourceRange[0]")
        );
        assert!(
            serde_yaml::from_str::<SourceOverrides<ConcurrentOverride>>(
                "- { name: missing, sourceRange: [192.0.2.0/24], limits: { perIp: off } }",
            )
            .is_err()
        );
    }

    #[test]
    fn forwarded_identity_requires_a_trusted_sender_and_a_valid_suffix() {
        let trusted = ["10.0.0.0/24".parse().unwrap()];
        let sender = "10.0.0.9".parse().unwrap();
        let client = "203.0.113.42".parse().unwrap();
        assert_eq!(
            SourceAddresses::forwarded(&trusted, sender, "198.51.100.7, 203.0.113.42, 10.0.0.1"),
            Some(client)
        );
        assert!(SourceAddresses::forwarded(&trusted, client, "198.51.100.7").is_none());
        assert!(
            SourceAddresses::forwarded(&trusted, sender, "203.0.113.42, malformed, 10.0.0.1")
                .is_none()
        );
        assert!(SourceAddresses::forwarded(&trusted, sender, "10.0.0.2, 10.0.0.1").is_none());
    }
}
