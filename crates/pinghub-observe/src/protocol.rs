//! Fixed-cardinality protocol counters. The proxy supplies the wire version
//! and native RPC outcome from its request lifecycle.
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpVersion {
    Http10,
    Http11,
    Http2,
    Http3,
    Other,
}

impl HttpVersion {
    const ALL: [Self; 5] = [
        Self::Http10,
        Self::Http11,
        Self::Http2,
        Self::Http3,
        Self::Other,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http10 => "1.0",
            Self::Http11 => "1.1",
            Self::Http2 => "2",
            Self::Http3 => "3",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrpcOutcome(u8);

impl GrpcOutcome {
    const LABELS: [&'static str; 20] = [
        "OK",
        "CANCELLED",
        "UNKNOWN",
        "INVALID_ARGUMENT",
        "DEADLINE_EXCEEDED",
        "NOT_FOUND",
        "ALREADY_EXISTS",
        "PERMISSION_DENIED",
        "RESOURCE_EXHAUSTED",
        "FAILED_PRECONDITION",
        "ABORTED",
        "OUT_OF_RANGE",
        "UNIMPLEMENTED",
        "INTERNAL",
        "UNAVAILABLE",
        "DATA_LOSS",
        "UNAUTHENTICATED",
        "missing",
        "malformed",
        "interrupted",
    ];
    pub const MISSING: Self = Self(17);
    pub const MALFORMED: Self = Self(18);
    pub const INTERRUPTED: Self = Self(19);

    pub fn from_code(code: u8) -> Self {
        if code <= 16 {
            Self(code)
        } else {
            Self::MALFORMED
        }
    }

    pub fn as_str(self) -> &'static str {
        Self::LABELS[self.0 as usize]
    }
}

#[derive(Default, Clone, Copy)]
pub struct RequestProtocol {
    pub http: Option<HttpVersion>,
    pub grpc: Option<GrpcOutcome>,
}

#[derive(Default)]
pub(crate) struct ProtocolCounters {
    http: [AtomicU64; HttpVersion::ALL.len()],
    grpc: [AtomicU64; GrpcOutcome::LABELS.len()],
}

impl ProtocolCounters {
    pub(crate) fn record(&self, protocol: RequestProtocol) {
        if let Some(version) = protocol.http {
            self.http[version as usize].fetch_add(1, Ordering::Relaxed);
        }
        if let Some(outcome) = protocol.grpc {
            self.grpc[outcome.0 as usize].fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Serialize)]
pub struct ProtocolCount {
    pub label: &'static str,
    pub count: u64,
}

#[derive(Clone, Serialize)]
pub struct ProtocolView {
    pub http: [ProtocolCount; HttpVersion::ALL.len()],
    pub grpc: Vec<ProtocolCount>,
}

#[derive(Default)]
pub(crate) struct ProtocolTotals {
    http: [u64; HttpVersion::ALL.len()],
    grpc: [u64; GrpcOutcome::LABELS.len()],
}

impl ProtocolTotals {
    pub(crate) fn add(&mut self, counters: &ProtocolCounters) {
        for (total, counter) in self.http.iter_mut().zip(&counters.http) {
            *total += counter.load(Ordering::Relaxed);
        }
        for (total, counter) in self.grpc.iter_mut().zip(&counters.grpc) {
            *total += counter.load(Ordering::Relaxed);
        }
    }

    pub(crate) fn view(&self) -> ProtocolView {
        ProtocolView {
            http: std::array::from_fn(|i| ProtocolCount {
                label: HttpVersion::ALL[i].as_str(),
                count: self.http[i],
            }),
            grpc: GrpcOutcome::LABELS
                .iter()
                .zip(self.grpc)
                .filter(|(_, count)| *count != 0)
                .map(|(label, count)| ProtocolCount { label, count })
                .collect(),
        }
    }
}

#[derive(Clone, Copy)]
pub enum ConnectEvent {
    Established,
    InvalidPreface,
    UpstreamFailed,
    ClientDisconnected,
    Rejected,
    Closed,
}

impl ConnectEvent {
    pub(crate) const ALL: [Self; 6] = [
        Self::Established,
        Self::InvalidPreface,
        Self::UpstreamFailed,
        Self::ClientDisconnected,
        Self::Rejected,
        Self::Closed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Established => "established",
            Self::InvalidPreface => "invalid_preface",
            Self::UpstreamFailed => "upstream_failed",
            Self::ClientDisconnected => "client_disconnected",
            Self::Rejected => "rejected",
            Self::Closed => "closed",
        }
    }
}
