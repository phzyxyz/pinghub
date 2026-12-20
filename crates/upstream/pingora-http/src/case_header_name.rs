// Copyright 2026 Cloudflare, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::*;
use bytes::Bytes;
use http::header;

#[derive(Debug, Clone)]
pub struct CaseHeaderName(Bytes);

impl CaseHeaderName {
    pub fn new(name: String) -> Self {
        CaseHeaderName(name.into())
    }
}

impl CaseHeaderName {
    // Pinghub: exact wire spellings can use the standard key and a static
    // spelling. Mixed case and all extensions still use the HTTP validator.
    pub(super) fn parsed(
        self,
    ) -> std::result::Result<(HeaderName, Self), header::InvalidHeaderName> {
        if let Some(pair) = Self::known(self.as_slice()) {
            return Ok(pair);
        }
        Ok((HeaderName::from_bytes(self.as_slice())?, self))
    }

    // Modified for Pinghub. Match the parser's borrowed spelling first.
    // A static key never needs a temporary reference to the receive buffer.
    #[inline]
    pub(super) fn from_wire(
        source: &Bytes,
        range: std::ops::Range<usize>,
    ) -> Result<(HeaderName, Self)> {
        let raw = source.get(range.clone()).ok_or_else(|| {
            pingora_error::Error::explain(InvalidHTTPHeader, "invalid header name range")
        })?;
        if let Some(pair) = Self::known(raw) {
            return Ok(pair);
        }
        let name = HeaderName::from_bytes(raw).or_err(InvalidHTTPHeader, "invalid header name")?;
        Ok((name, Self(source.slice(range))))
    }

    fn known(raw: &[u8]) -> Option<(HeaderName, Self)> {
        macro_rules! common {
            ($($key:ident => $wire:literal),* $(,)?) => {
                match raw {
                    $($wire => Some((header::$key, Self(Bytes::from_static($wire))))),*,
                    _ => None,
                }
            };
        }
        // Frequently forwarded extension fields have no standard http key.
        // Each spelling is exact and its normalized token is checked at
        // compile time. Never intern names supplied by a peer.
        macro_rules! extensions {
            ($($wire:literal => $lower:literal),* $(,)?) => {
                match raw {
                    $($wire => return Some((
                        const {
                            assert!($wire.eq_ignore_ascii_case($lower.as_bytes()));
                            HeaderName::from_static($lower)
                        },
                        Self(Bytes::from_static($wire)),
                    )),)*
                    _ => {}
                }
            };
        }
        if matches!(raw.first(), Some(b'X' | b'x' | b'T' | b't' | b'F' | b'f')) {
            extensions! {
                b"X-Request-Id" => "x-request-id",
                b"X-Request-ID" => "x-request-id",
                b"x-request-id" => "x-request-id",
                b"X-Forwarded-For" => "x-forwarded-for",
                b"x-forwarded-for" => "x-forwarded-for",
                b"X-Forwarded-Host" => "x-forwarded-host",
                b"x-forwarded-host" => "x-forwarded-host",
                b"X-Forwarded-Proto" => "x-forwarded-proto",
                b"x-forwarded-proto" => "x-forwarded-proto",
                b"X-Real-IP" => "x-real-ip",
                b"x-real-ip" => "x-real-ip",
                b"Forwarded" => "forwarded",
                b"forwarded" => "forwarded",
                b"Traceparent" => "traceparent",
                b"traceparent" => "traceparent",
                b"Tracestate" => "tracestate",
                b"tracestate" => "tracestate",
            }
        }
        common! {
            HOST => b"Host", HOST => b"host",
            ACCEPT => b"Accept", ACCEPT => b"accept",
            USER_AGENT => b"User-Agent", USER_AGENT => b"user-agent",
            ACCEPT_ENCODING => b"Accept-Encoding", ACCEPT_ENCODING => b"accept-encoding",
            CONNECTION => b"Connection", CONNECTION => b"connection",
            CONTENT_LENGTH => b"Content-Length", CONTENT_LENGTH => b"content-length",
            CONTENT_TYPE => b"Content-Type", CONTENT_TYPE => b"content-type",
            DATE => b"Date", DATE => b"date",
            SERVER => b"Server", SERVER => b"server",
            ACCEPT_LANGUAGE => b"Accept-Language", ACCEPT_LANGUAGE => b"accept-language",
            AUTHORIZATION => b"Authorization", AUTHORIZATION => b"authorization",
            COOKIE => b"Cookie", COOKIE => b"cookie",
            REFERER => b"Referer", REFERER => b"referer",
            CACHE_CONTROL => b"Cache-Control", CACHE_CONTROL => b"cache-control",
            VARY => b"Vary", VARY => b"vary",
            ETAG => b"ETag", ETAG => b"etag",
            IF_NONE_MATCH => b"If-None-Match", IF_NONE_MATCH => b"if-none-match",
            RANGE => b"Range", RANGE => b"range",
            CONTENT_RANGE => b"Content-Range", CONTENT_RANGE => b"content-range",
            ACCEPT_RANGES => b"Accept-Ranges", ACCEPT_RANGES => b"accept-ranges",
            CONTENT_ENCODING => b"Content-Encoding", CONTENT_ENCODING => b"content-encoding",
            CONTENT_DISPOSITION => b"Content-Disposition", CONTENT_DISPOSITION => b"content-disposition",
            IF_MODIFIED_SINCE => b"If-Modified-Since", IF_MODIFIED_SINCE => b"if-modified-since",
            LAST_MODIFIED => b"Last-Modified", LAST_MODIFIED => b"last-modified",
            TRANSFER_ENCODING => b"Transfer-Encoding", TRANSFER_ENCODING => b"transfer-encoding",
            SET_COOKIE => b"Set-Cookie", SET_COOKIE => b"set-cookie",
            LOCATION => b"Location", LOCATION => b"location",
            ORIGIN => b"Origin", ORIGIN => b"origin",
            UPGRADE => b"Upgrade", UPGRADE => b"upgrade",
            VIA => b"Via", VIA => b"via",
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn from_slice(buf: &[u8]) -> Self {
        CaseHeaderName(Bytes::copy_from_slice(buf))
    }
}

/// A trait that converts into case-sensitive header names.
pub trait IntoCaseHeaderName {
    fn into_case_header_name(self) -> CaseHeaderName;
}

impl IntoCaseHeaderName for CaseHeaderName {
    fn into_case_header_name(self) -> CaseHeaderName {
        self
    }
}

impl IntoCaseHeaderName for String {
    fn into_case_header_name(self) -> CaseHeaderName {
        CaseHeaderName(self.into())
    }
}

impl IntoCaseHeaderName for &'static str {
    fn into_case_header_name(self) -> CaseHeaderName {
        CaseHeaderName(self.into())
    }
}

impl IntoCaseHeaderName for HeaderName {
    fn into_case_header_name(self) -> CaseHeaderName {
        CaseHeaderName(titled_header_name(&self))
    }
}

impl IntoCaseHeaderName for &HeaderName {
    fn into_case_header_name(self) -> CaseHeaderName {
        CaseHeaderName(titled_header_name(self))
    }
}

impl IntoCaseHeaderName for Bytes {
    fn into_case_header_name(self) -> CaseHeaderName {
        CaseHeaderName(self)
    }
}

fn titled_header_name(header_name: &HeaderName) -> Bytes {
    titled_header_name_str(header_name).map_or_else(
        || Bytes::copy_from_slice(header_name.as_str().as_bytes()),
        |s| Bytes::from_static(s.as_bytes()),
    )
}

pub(crate) fn titled_header_name_str(header_name: &HeaderName) -> Option<&'static str> {
    Some(match *header_name {
        header::ACCEPT_RANGES => "Accept-Ranges",
        header::AGE => "Age",
        header::CACHE_CONTROL => "Cache-Control",
        header::CONNECTION => "Connection",
        header::CONTENT_TYPE => "Content-Type",
        header::CONTENT_ENCODING => "Content-Encoding",
        header::CONTENT_LENGTH => "Content-Length",
        header::DATE => "Date",
        header::TRANSFER_ENCODING => "Transfer-Encoding",
        header::HOST => "Host",
        header::SERVER => "Server",
        header::SET_COOKIE => "Set-Cookie",
        // TODO: add more const header here to map to their titled case
        // TODO: automatically upper case the first letter?
        _ => {
            return None;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_case_header_name() {
        assert_eq!("FoO".into_case_header_name().as_slice(), b"FoO");
        assert_eq!("FoO".to_string().into_case_header_name().as_slice(), b"FoO");
        assert_eq!(header::SERVER.into_case_header_name().as_slice(), b"Server");
    }
}
