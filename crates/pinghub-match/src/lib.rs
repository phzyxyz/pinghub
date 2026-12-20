//! Router rule language, in the shape of Traefik's matchers.
//!
//! `Host(\`app.example.com\`) && PathPrefix(\`/api\`)`

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;

use ipnet::IpNet;
use regex::Regex;
use thiserror::Error;

#[derive(Debug, Clone)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Host(String),
    Path(String),
    PathPrefix(String),
    PathRegexp(Regex),
    Method(String),
    Header(String, String),
    HeaderRegexp(String, Regex),
    Query(String, String),
    ClientIp(IpNet),
}

pub trait HeaderLookup {
    fn header(&self, name: &str) -> Option<&str>;
}

impl HeaderLookup for [(String, String)] {
    fn header(&self, name: &str) -> Option<&str> {
        self.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

impl HeaderLookup for Vec<(String, String)> {
    fn header(&self, name: &str) -> Option<&str> {
        self.as_slice().header(name)
    }
}

#[derive(Debug, Clone)]
pub struct Request<'a, H: HeaderLookup + ?Sized = [(String, String)]> {
    pub host: &'a str,
    pub path: &'a str,
    pub method: &'a str,
    pub query: &'a str,
    pub client_ip: IpAddr,
    pub headers: &'a H,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("empty rule")]
    Empty,
    #[error("at position {position}: {message}")]
    At { position: usize, message: String },
}

pub fn parse(input: &str) -> Result<Expr, ParseError> {
    let mut parser = Parser {
        src: input,
        pos: 0,
    };
    parser.skip();
    if parser.eof() {
        return Err(ParseError::Empty);
    }
    let expr = parser.parse_or()?;
    parser.skip();
    if !parser.eof() {
        return Err(parser.err(format!("unexpected {:?}", parser.peek())));
    }
    Ok(expr)
}

/// Higher means a more specific rule. Host length dominates, then path length.
/// Exact paths outrank prefixes of the same length.
pub fn specificity(expr: &Expr) -> i64 {
    fn walk(expr: &Expr, host: &mut i64, path: &mut i64) {
        match expr {
            Expr::And(xs) | Expr::Or(xs) => {
                for item in xs {
                    walk(item, host, path);
                }
            }
            Expr::Not(inner) => walk(inner, host, path),
            Expr::Host(value) => {
                let wild = value.split('.').any(|label| label == "*");
                let score = value.len() as i64 + if wild { 0 } else { 1_000 };
                *host = (*host).max(score);
            }
            Expr::Path(value) => *path = (*path).max(10_000 + value.len() as i64),
            Expr::PathPrefix(value) => *path = (*path).max(value.len() as i64),
            Expr::PathRegexp(_) => *path = (*path).max(1),
            _ => {}
        }
    }
    let (mut host, mut path) = (0, 0);
    walk(expr, &mut host, &mut path);
    host * 1_000_000 + path
}

/// Host literals this rule can obtain a certificate for.
pub fn certificate_names(expr: &Expr) -> Vec<String> {
    collect_certificate_names(expr, false)
}

/// DNS-01 also authorizes a wildcard in the leftmost label.
pub fn dns_certificate_names(expr: &Expr) -> Vec<String> {
    collect_certificate_names(expr, true)
}

fn collect_certificate_names(expr: &Expr, wildcard: bool) -> Vec<String> {
    let mut names = Vec::new();
    fn walk(expr: &Expr, wildcard: bool, names: &mut Vec<String>) {
        match expr {
            Expr::And(xs) | Expr::Or(xs) => xs.iter().for_each(|item| walk(item, wildcard, names)),
            Expr::Not(_) => {}
            Expr::Host(value) if !value.contains('*') => names.push(value.clone()),
            Expr::Host(value) if wildcard && value.strip_prefix("*.").is_some_and(|tail| !tail.contains('*')) => names.push(value.clone()),
            _ => {}
        }
    }
    walk(expr, wildcard, &mut names);
    names.sort();
    names.dedup();
    names
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    pub text: String,
    pub matched: bool,
}

/// Why a rule matched or missed. Traefik's usual failure is a silent 404.
pub fn explain<H: HeaderLookup + ?Sized>(expr: &Expr, request: &Request<'_, H>) -> Vec<Clause> {
    let mut clauses = Vec::new();
    walk_explain(expr, request, &mut clauses);
    clauses
}

fn walk_explain<H: HeaderLookup + ?Sized>(expr: &Expr, request: &Request<'_, H>, out: &mut Vec<Clause>) {
    match expr {
        Expr::And(items) | Expr::Or(items) => {
            for item in items {
                walk_explain(item, request, out);
            }
        }
        Expr::Not(inner) => walk_explain(inner, request, out),
        other => out.push(Clause {
            matched: matches(other, request),
            text: format!("{other}"),
        }),
    }
}

/// A `*` label matches one DNS label. `*.example.com` matches `a.example.com`
/// and does not match `example.com` or `a.b.example.com`.
fn host_matches(host: &str, expected: &str) -> bool {
    // The request and compiled literal are normally already normalized.
    // Keep literal wildcard input on the label-by-label path.
    if !expected.as_bytes().contains(&b'*') {
        return host == expected || host.eq_ignore_ascii_case(expected);
    }
    let mut host_labels = host.split('.');
    let mut expected_labels = expected.split('.');
    loop {
        match (host_labels.next(), expected_labels.next()) {
            (None, None) => return true,
            (Some(got), Some("*")) if !got.is_empty() => {}
            (Some(got), Some(want)) if got.eq_ignore_ascii_case(want) => {}
            _ => return false,
        }
    }
}

/// Host buckets built once per config. A request checks its host and the rules
/// that name no host, instead of every rule.
#[derive(Debug, Clone, Default)]
pub struct RouteIndex {
    exact: HashMap<String, Vec<usize>, HostBuild>,
    wild: HashMap<String, Vec<usize>, HostBuild>,
    open: Vec<usize>,
}

#[derive(Clone, Debug, Default)]
struct HostBuild;

impl BuildHasher for HostBuild {
    type Hasher = HostHasher;

    fn build_hasher(&self) -> HostHasher {
        HostHasher(0xcbf29ce484222325)
    }
}

struct HostHasher(u64);

impl Hasher for HostHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 ^= u64::from(*byte);
            self.0 = self.0.wrapping_mul(0x100000001b3);
        }
    }
}

impl RouteIndex {
    pub fn build<'a>(exprs: impl IntoIterator<Item = &'a Expr>) -> Self {
        let mut index = Self::default();
        for (at, expr) in exprs.into_iter().enumerate() {
            match constraint(expr) {
                Gate::Open => index.open.push(at),
                Gate::Only { exact, wild } if exact.is_empty() && wild.is_empty() => {}
                Gate::Only { exact, wild } => {
                    for host in exact {
                        index.exact.entry(host).or_default().push(at);
                    }
                    for suffix in wild {
                        index.wild.entry(suffix).or_default().push(at);
                    }
                }
            }
        }
        index
    }

    pub fn for_each(&self, host: &str, mut visit: impl FnMut(usize) -> bool) {
        let mut lists: [&[usize]; 3] = [&[], &[], &[]];
        let mut count = 0;
        if let Some(found) = self.exact.get(host) {
            lists[count] = found;
            count += 1;
        }
        if let Some((label, suffix)) = host.split_once('.') {
            if !label.is_empty() {
                if let Some(found) = self.wild.get(suffix) {
                    lists[count] = found;
                    count += 1;
                }
            }
        }
        if !self.open.is_empty() {
            lists[count] = &self.open;
            count += 1;
        }
        if count == 0 {
            return;
        }
        if count == 1 {
            for &value in lists[0] {
                if visit(value) {
                    return;
                }
            }
            return;
        }
        let mut cursor = [0usize; 3];
        loop {
            let mut best = None;
            for at in 0..count {
                if cursor[at] >= lists[at].len() {
                    continue;
                }
                let value = lists[at][cursor[at]];
                if best.is_none_or(|current| value < current) {
                    best = Some(value);
                }
            }
            let Some(value) = best else { return };
            for at in 0..count {
                if cursor[at] < lists[at].len() && lists[at][cursor[at]] == value {
                    cursor[at] += 1;
                }
            }
            if visit(value) {
                return;
            }
        }
    }
}

#[derive(Clone)]
enum Gate {
    Open,
    Only { exact: BTreeSet<String>, wild: BTreeSet<String> },
}

fn constraint(expr: &Expr) -> Gate {
    match expr {
        Expr::Host(value) => gate_host(value),
        Expr::And(items) => {
            let mut acc = Gate::Open;
            for item in items {
                acc = and_gate(acc, constraint(item));
            }
            acc
        }
        Expr::Or(items) => {
            if items.is_empty() {
                return Gate::Only { exact: BTreeSet::new(), wild: BTreeSet::new() };
            }
            let mut acc = constraint(&items[0]);
            for item in &items[1..] {
                acc = or_gate(acc, constraint(item));
            }
            acc
        }
        Expr::Not(_) => Gate::Open,
        _ => Gate::Open,
    }
}

fn gate_host(value: &str) -> Gate {
    let value = value.to_ascii_lowercase();
    if let Some(suffix) = value.strip_prefix("*.") {
        if !suffix.is_empty() && !suffix.contains('*') {
            let mut wild = BTreeSet::new();
            wild.insert(suffix.to_string());
            return Gate::Only { exact: BTreeSet::new(), wild };
        }
    }
    if value.contains('*') {
        return Gate::Open;
    }
    let mut exact = BTreeSet::new();
    exact.insert(value);
    Gate::Only { exact, wild: BTreeSet::new() }
}

fn and_gate(left: Gate, right: Gate) -> Gate {
    match (left, right) {
        (Gate::Open, other) => other,
        (other, Gate::Open) => other,
        (Gate::Only { exact: left_exact, wild: left_wild }, Gate::Only { exact: right_exact, wild: right_wild }) => {
            let mut exact = left_exact.intersection(&right_exact).cloned().collect::<BTreeSet<_>>();
            for host in &left_exact {
                if right_wild.iter().any(|suffix| wild_hit(host, suffix)) {
                    exact.insert(host.clone());
                }
            }
            for host in &right_exact {
                if left_wild.iter().any(|suffix| wild_hit(host, suffix)) {
                    exact.insert(host.clone());
                }
            }
            let wild = left_wild.intersection(&right_wild).cloned().collect();
            Gate::Only { exact, wild }
        }
    }
}

fn or_gate(left: Gate, right: Gate) -> Gate {
    match (left, right) {
        (Gate::Open, _) | (_, Gate::Open) => Gate::Open,
        (Gate::Only { exact: left_exact, wild: left_wild }, Gate::Only { exact: right_exact, wild: right_wild }) => Gate::Only {
            exact: left_exact.union(&right_exact).cloned().collect(),
            wild: left_wild.union(&right_wild).cloned().collect(),
        },
    }
}

fn wild_hit(host: &str, suffix: &str) -> bool {
    let Some(prefix) = host.strip_suffix(suffix) else { return false };
    let Some(label) = prefix.strip_suffix('.') else { return false };
    !label.is_empty() && !label.contains('.')
}

/// True when this rule cannot match `host`, so the proxy can skip it.
pub fn misses_host(expr: &Expr, host: &str) -> bool {
    match expr {
        Expr::And(items) => items.iter().any(|item| misses_host(item, host)),
        Expr::Or(items) => !items.is_empty() && items.iter().all(|item| misses_host(item, host)),
        Expr::Host(expected) => !host_matches(host, expected),
        _ => false,
    }
}

pub fn matches<H: HeaderLookup + ?Sized>(expr: &Expr, request: &Request<'_, H>) -> bool {
    match expr {
        Expr::And(xs) => xs.iter().all(|item| matches(item, request)),
        Expr::Or(xs) => xs.iter().any(|item| matches(item, request)),
        Expr::Not(inner) => !matches(inner, request),
        Expr::Host(expected) => host_matches(request.host, expected),
        Expr::Path(expected) => request.path == *expected,
        Expr::PathPrefix(prefix) => {
            request.path.starts_with(prefix.as_str())
                && (request.path.len() == prefix.len()
                    || prefix.ends_with('/')
                    || request.path.as_bytes().get(prefix.len()) == Some(&b'/'))
        }
        Expr::PathRegexp(pattern) => pattern.is_match(&request.path),
        Expr::Method(expected) => request.method.eq_ignore_ascii_case(expected),
        Expr::Header(name, value) => request.headers.header(name).is_some_and(|got| got == value),
        Expr::HeaderRegexp(name, pattern) => request.headers.header(name).is_some_and(|got| pattern.is_match(got)),
        Expr::Query(name, value) => query_pairs(&request.query)
            .any(|(key, got)| key == name && got == value),
        Expr::ClientIp(net) => net.contains(&request.client_ip),
    }
}

/// Decode the path once, then collapse `.`, `..`, and repeated slashes.
/// `%2e%2e` and `%2f` are decoded so the route and the origin see the same path.
/// A broken escape is rejected.
pub fn normalize_path(path: &str) -> Result<String, ()> {
    let mut owned = path.to_string();
    normalize_path_buf(&mut owned)?;
    Ok(owned)
}

/// Decode and collapse using the buffer the caller already owns.
/// A path that is already a single clean URL path is left untouched.
pub fn normalize_path_buf(path: &mut String) -> Result<(), ()> {
    if is_literal_path(path) {
        return Ok(());
    }
    let next = collapse_path(&decode_path(path)?);
    *path = next;
    Ok(())
}

fn is_literal_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') {
        return false;
    }
    let mut previous_slash = false;
    let mut segment_start = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        match byte {
            b'%' | 0 | b'\r' | b'\n' => return false,
            b'/' => {
                if previous_slash || segment_is_dot(&bytes[segment_start..index]) {
                    return false;
                }
                previous_slash = true;
                segment_start = index + 1;
            }
            _ => previous_slash = false,
        }
    }
    !segment_is_dot(&bytes[segment_start..])
}

fn segment_is_dot(segment: &[u8]) -> bool {
    segment == b"." || segment == b".."
}

fn decode_path(path: &str) -> Result<String, ()> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_value(bytes[index + 1]).ok_or(())?;
            let lo = hex_value(bytes[index + 2]).ok_or(())?;
            let byte = (hi << 4) | lo;
            if matches!(byte, 0 | b'\r' | b'\n') {
                return Err(());
            }
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn collapse_path(path: &str) -> String {
    if path.is_empty() {
        return "/".into();
    }
    let mut segments = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return "/".into();
    }
    let mut out = String::new();
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    if path.ends_with('/') {
        out.push('/');
    }
    out
}

pub fn normalize_host(raw: &str) -> String {
    let mut owned = raw.to_string();
    normalize_host_buf(&mut owned);
    owned
}

/// Lowercase and strip a port using the buffer the caller already owns.
pub fn normalize_host_buf(raw: &mut String) {
    let bytes = raw.as_bytes();
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let slice = &bytes[start..end];
    let (host_start, host_end) = if slice.first() == Some(&b'[') {
        if let Some(rel) = slice.iter().position(|byte| *byte == b']') {
            (start + 1, start + rel)
        } else {
            (start, end)
        }
    } else if slice.iter().filter(|byte| **byte == b':').count() > 1 {
        (start, end)
    } else if let Some(rel) = slice.iter().position(|byte| *byte == b':') {
        (start, start + rel)
    } else {
        (start, end)
    };
    if host_end < raw.len() {
        raw.truncate(host_end);
    }
    if host_start > 0 {
        raw.replace_range(..host_start, "");
    }
    raw.make_ascii_lowercase();
}

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Expr::And(xs) => join_display(f, xs, " && "),
            Expr::Or(xs) => join_display(f, xs, " || "),
            Expr::Not(inner) => write!(f, "!{inner}"),
            Expr::Host(value) => write!(f, "Host(`{value}`)"),
            Expr::Path(value) => write!(f, "Path(`{value}`)"),
            Expr::PathPrefix(value) => write!(f, "PathPrefix(`{value}`)"),
            Expr::PathRegexp(pattern) => write!(f, "PathRegexp(`{}`)", pattern.as_str()),
            Expr::Method(value) => write!(f, "Method(`{value}`)"),
            Expr::Header(name, value) => write!(f, "Header(`{name}`, `{value}`)"),
            Expr::HeaderRegexp(name, pattern) => {
                write!(f, "HeaderRegexp(`{name}`, `{}`)", pattern.as_str())
            }
            Expr::Query(name, value) => write!(f, "Query(`{name}`, `{value}`)"),
            Expr::ClientIp(net) => write!(f, "ClientIP(`{net}`)"),
        }
    }
}

fn join_display(f: &mut fmt::Formatter<'_>, items: &[Expr], sep: &str) -> fmt::Result {
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            f.write_str(sep)?;
        }
        let needs_paren = matches!(item, Expr::Or(_) if sep == " && ");
        if needs_paren {
            write!(f, "({item})")?;
        } else {
            write!(f, "{item}")?;
        }
    }
    Ok(())
}

fn query_pairs(query: &str) -> impl Iterator<Item = (&str, &str)> {
    query.split('&').filter(|pair| !pair.is_empty()).map(|pair| {
        pair.split_once('=')
            .map(|(key, value)| (key, value))
            .unwrap_or((pair, ""))
    })
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn parse_or(&mut self) -> Result<Expr, ParseError> {
        let mut items = vec![self.parse_and()?];
        while self.consume("||") {
            items.push(self.parse_and()?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(Expr::Or(items))
        }
    }

    fn parse_and(&mut self) -> Result<Expr, ParseError> {
        let mut items = vec![self.parse_unary()?];
        while self.consume("&&") {
            items.push(self.parse_unary()?);
        }
        if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(Expr::And(items))
        }
    }

    fn parse_unary(&mut self) -> Result<Expr, ParseError> {
        self.skip();
        if self.consume("!") {
            return Ok(Expr::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, ParseError> {
        self.skip();
        if self.consume("(") {
            let expr = self.parse_or()?;
            if !self.consume(")") {
                return Err(self.err("expected `)`".to_string()));
            }
            return Ok(expr);
        }
        let name = self.ident()?;
        if !self.consume("(") {
            return Err(self.err("expected `(` after matcher".to_string()));
        }
        let args = self.args()?;
        if !self.consume(")") {
            return Err(self.err("expected `)`".to_string()));
        }
        self.matcher(&name, args)
    }

    fn matcher(&self, name: &str, args: Vec<String>) -> Result<Expr, ParseError> {
        let one = |args: Vec<String>| -> Result<String, ParseError> {
            if args.len() != 1 {
                return Err(self.err(format!("{name} takes one argument")));
            }
            Ok(args.into_iter().next().unwrap())
        };
        let two = |args: Vec<String>| -> Result<(String, String), ParseError> {
            if args.len() != 2 {
                return Err(self.err(format!("{name} takes two arguments")));
            }
            let mut args = args.into_iter();
            Ok((args.next().unwrap(), args.next().unwrap()))
        };
        match name {
            "Host" => Ok(Expr::Host(normalize_host(&one(args)?))),
            "Path" => {
                let path = one(args)?;
                if !path.starts_with('/') {
                    return Err(self.err("Path must start with /".to_string()));
                }
                Ok(Expr::Path(path))
            }
            "PathPrefix" => {
                let path = one(args)?;
                if !path.starts_with('/') {
                    return Err(self.err("PathPrefix must start with /".to_string()));
                }
                Ok(Expr::PathPrefix(path))
            }
            "PathRegexp" => {
                let pattern = one(args)?;
                Regex::new(&pattern)
                    .map(Expr::PathRegexp)
                    .map_err(|error| self.err(format!("invalid PathRegexp: {error}")))
            }
            "Method" => Ok(Expr::Method(one(args)?.to_ascii_uppercase())),
            "Header" => {
                let (name, value) = two(args)?;
                Ok(Expr::Header(name, value))
            }
            "HeaderRegexp" => {
                let (name, pattern) = two(args)?;
                Regex::new(&pattern)
                    .map(|pattern| Expr::HeaderRegexp(name, pattern))
                    .map_err(|error| self.err(format!("invalid HeaderRegexp: {error}")))
            }
            "Query" => {
                let (name, value) = two(args)?;
                Ok(Expr::Query(name, value))
            }
            "ClientIP" => {
                let raw = one(args)?;
                parse_net(&raw).map(Expr::ClientIp).map_err(|error| self.err(error))
            }
            other => Err(self.err(format!("unknown matcher {other}"))),
        }
    }

    fn args(&mut self) -> Result<Vec<String>, ParseError> {
        self.skip();
        if self.peek() == Some(')') {
            return Ok(Vec::new());
        }
        let mut args = vec![self.string()?];
        while self.consume(",") {
            args.push(self.string()?);
        }
        Ok(args)
    }

    fn string(&mut self) -> Result<String, ParseError> {
        self.skip();
        if !self.consume("`") {
            return Err(self.err("expected a backtick string".to_string()));
        }
        let start = self.pos;
        while let Some(ch) = self.peek() {
            if ch == '`' {
                let value = self.src[start..self.pos].to_string();
                self.pos += 1;
                return Ok(value);
            }
            self.pos += ch.len_utf8();
        }
        Err(self.err("unterminated string".to_string()))
    }

    fn ident(&mut self) -> Result<String, ParseError> {
        self.skip();
        let start = self.pos;
        let Some(first) = self.peek() else {
            return Err(self.err("expected a matcher name".to_string()));
        };
        if !first.is_ascii_alphabetic() {
            return Err(self.err("expected a matcher name".to_string()));
        }
        self.pos += 1;
        while self.peek().is_some_and(|ch| ch.is_ascii_alphanumeric()) {
            self.pos += 1;
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn consume(&mut self, token: &str) -> bool {
        self.skip();
        if self.src[self.pos..].starts_with(token) {
            self.pos += token.len();
            true
        } else {
            false
        }
    }

    fn skip(&mut self) {
        while self.peek().is_some_and(|ch| ch.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn err(&self, message: String) -> ParseError {
        ParseError::At {
            position: self.pos,
            message,
        }
    }
}

fn parse_net(raw: &str) -> Result<IpNet, String> {
    if raw.contains('/') {
        raw.parse::<IpNet>()
            .map_err(|error| format!("invalid ClientIP `{raw}`: {error}"))
    } else {
        let ip: IpAddr = raw
            .parse()
            .map_err(|error| format!("invalid ClientIP `{raw}`: {error}"))?;
        Ok(IpNet::from(ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn headers() -> &'static [(String, String)] {
        use std::sync::OnceLock;
        static HEADERS: OnceLock<Vec<(String, String)>> = OnceLock::new();
        HEADERS.get_or_init(|| vec![("X-Debug".into(), "1".into())])
    }

    #[test]
    fn a_host_is_normalized_in_its_own_buffer() {
        let mut host = "Example.COM:443".to_string();
        let ptr = host.as_ptr();
        normalize_host_buf(&mut host);
        assert_eq!(host, "example.com");
        assert_eq!(host.as_ptr(), ptr);
        assert_eq!(normalize_host("[2001:DB8::1]:443"), "2001:db8::1");
        assert_eq!(normalize_host("  Example.COM  "), "example.com");
        let mut bare = "[2001:DB8::1]".to_string();
        normalize_host_buf(&mut bare);
        assert_eq!(bare, "2001:db8::1");
    }

    fn req<'a>(host: &'a str, path: &'a str) -> Request<'a> {
        Request {
            host,
            path,
            method: "GET",
            query: "",
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)),
            headers: headers(),
        }
    }

    #[test]
    fn a_header_rule_reads_through_the_lookup() {
        struct OnlyDebug;
        impl HeaderLookup for OnlyDebug {
            fn header(&self, name: &str) -> Option<&str> {
                name.eq_ignore_ascii_case("x-debug").then_some("1")
            }
        }
        let expr = parse("Header(`X-Debug`, `1`)").unwrap();
        let request = Request {
            host: "localhost",
            path: "/",
            method: "GET",
            query: "",
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            headers: &OnlyDebug,
        };
        assert!(matches(&expr, &request));
    }

    #[test]
    fn many_hosts_keep_their_own_route() {
        let exprs: Vec<_> = (0..64).map(|index| parse(&format!("Host(`h{index}.test`)")).unwrap()).collect();
        let index = RouteIndex::build(exprs.iter());
        for index_at in 0..64 {
            let mut seen = Vec::new();
            index.for_each(&format!("h{index_at}.test"), |at| {
                seen.push(at);
                false
            });
            assert_eq!(seen, vec![index_at]);
        }
        let mut missed = Vec::new();
        index.for_each("missing.test", |at| {
            missed.push(at);
            false
        });
        assert!(missed.is_empty());
    }

    #[test]
    fn a_host_index_skips_other_sites() {
        let exprs = vec![
            parse("Host(`a.test`) && Path(`/one`)").unwrap(),
            parse("Host(`b.test`) || Host(`c.test`)").unwrap(),
            parse("Path(`/health`)").unwrap(),
            parse("Host(`*.example.com`)").unwrap(),
            parse("Host(`a.test`) && Host(`b.test`)").unwrap(),
        ];
        let index = RouteIndex::build(exprs.iter());
        let mut seen = Vec::new();
        index.for_each("a.test", |at| { seen.push(at); false });
        assert_eq!(seen, vec![0, 2]);
        seen.clear();
        index.for_each("api.example.com", |at| { seen.push(at); false });
        assert_eq!(seen, vec![2, 3]);
        seen.clear();
        index.for_each("example.com", |at| { seen.push(at); false });
        assert_eq!(seen, vec![2]);
        seen.clear();
        index.for_each("a.b.example.com", |at| { seen.push(at); false });
        assert_eq!(seen, vec![2]);
        seen.clear();
        index.for_each("c.test", |at| { seen.push(at); false });
        assert_eq!(seen, vec![1, 2]);
    }

    #[test]
    fn explain_names_the_clause_that_missed() {
        let expr = parse("Host(`shop.test`) && PathPrefix(`/api`)").unwrap();
        let clauses = explain(&expr, &req("other.test", "/api"));
        assert!(clauses.iter().any(|clause| clause.text.contains("shop.test") && !clause.matched));
        assert!(clauses.iter().any(|clause| clause.text.contains("/api") && clause.matched));
    }

    #[test]
    fn a_wildcard_host_matches_one_label() {
        let expr = parse("Host(`*.Example.com`) && PathPrefix(`/api`)").unwrap();
        assert!(matches(&expr, &req("shop.example.com", "/api")));
        assert!(!matches(&expr, &req("example.com", "/api")));
        assert!(!matches(&expr, &req("a.b.example.com", "/api")));
        assert!(certificate_names(&expr).is_empty());
        assert!(misses_host(&expr, "other.test"));
        assert!(!misses_host(&expr, "shop.example.com"));
        let either = parse("Host(`a.test`) || Host(`b.test`)").unwrap();
        assert!(!misses_host(&either, "b.test"));
        assert!(misses_host(&either, "c.test"));
        let open = parse("PathPrefix(`/`)").unwrap();
        assert!(!misses_host(&open, "anywhere.test"));
        let exact = parse("Host(`www.example.com`)").unwrap();
        let wild = parse("Host(`*.example.com`)").unwrap();
        assert!(specificity(&exact) > specificity(&wild));
    }

    #[test]
    fn a_dot_segment_cannot_hide_the_path() {
        assert_eq!(normalize_path("/public/../admin").unwrap(), "/admin");
        assert_eq!(normalize_path("/api/./v1").unwrap(), "/api/v1");
        assert_eq!(normalize_path("//api//v1/").unwrap(), "/api/v1/");
        assert_eq!(normalize_path("/../secret").unwrap(), "/secret");
        assert_eq!(normalize_path("/").unwrap(), "/");
        assert_eq!(normalize_path("/api/%2e%2e/admin").unwrap(), "/admin");
        assert_eq!(normalize_path("/api%2Fsecret").unwrap(), "/api/secret");
        assert!(normalize_path("/api/%zz").is_err());
        assert!(normalize_path("/api/%0a").is_err());
        let mut clean = "/api/items".to_string();
        let ptr = clean.as_ptr();
        normalize_path_buf(&mut clean).unwrap();
        assert_eq!(clean, "/api/items");
        assert_eq!(clean.as_ptr(), ptr);
        let mut encoded = "/api/%2e%2e/admin".to_string();
        normalize_path_buf(&mut encoded).unwrap();
        assert_eq!(encoded, "/admin");
        let mut broken = "/api/%zz".to_string();
        assert!(normalize_path_buf(&mut broken).is_err());
        assert_eq!(broken, "/api/%zz");
    }

    #[test]
    fn host_and_prefix() {
        let expr = parse("Host(`App.Example.com`) && PathPrefix(`/api`)").unwrap();
        assert!(matches(&expr, &req("app.example.com", "/api/v1")));
        assert!(!matches(&expr, &req("app.example.com", "/other")));
        assert!(!matches(&expr, &req("other.example.com", "/api")));
        assert!(certificate_names(&expr).contains(&"app.example.com".to_string()));
    }

    #[test]
    fn prefix_does_not_match_a_longer_segment() {
        let expr = parse("PathPrefix(`/api`)").unwrap();
        assert!(!matches(&expr, &req("h", "/apiv2")));
        assert!(matches(&expr, &req("h", "/api")));
        assert!(matches(&expr, &req("h", "/api/")));
    }

    #[test]
    fn or_and_not_and_client_ip() {
        let expr = parse("Host(`a.test`) || Host(`b.test`) && !ClientIP(`203.0.113.0/24`)").unwrap();
        assert!(matches(&expr, &req("a.test", "/")));
        assert!(!matches(&expr, &req("b.test", "/")));
    }

    #[test]
    fn header_method_and_query() {
        let expr = parse("Method(`get`) && Header(`X-Debug`, `1`) && Query(`q`, `1`)").unwrap();
        let request = Request { query: "q=1", ..req("h", "/") };
        assert!(matches(&expr, &request));
        let missed = Request { method: "POST", ..request };
        assert!(!matches(&expr, &missed));
    }

    #[test]
    fn rejects_unknown_matcher_and_bad_path() {
        assert!(parse("Nope(`x`)").is_err());
        assert!(parse("Path(`relative`)").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn specificity_prefers_longer_host_and_exact_path() {
        let broad = parse("Host(`a.test`)").unwrap();
        let narrow = parse("Host(`api.a.test`) && Path(`/v1`)").unwrap();
        assert!(specificity(&narrow) > specificity(&broad));
    }
}
