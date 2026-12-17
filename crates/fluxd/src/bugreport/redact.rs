//! Zero-allocation-fast-path, strictly `O(N)` privacy redaction engine for
//! `fluxd bugreport` (`docs/spec/interaction.md`).
//!
//! Each per-line pass operates over `Cow<'a, str>` with lazy allocation on
//! first actual modification, stack-only token classifiers, and deterministic
//! byte-visit accounting so algorithmic complexity can be proven without
//! wall-clock timing flakes (`docs/spec/contract.md`).

use std::borrow::Cow;

const SAFE_TAGS: [&str; 15] = [
    "DIRECT", "REJECT", "PROXY", "GLOBAL", "AUTO", "dns-out", "dns-in", "block", "fakeip", "dns",
    "HK", "TW", "JP", "SG", "US",
];

const DIAGNOSTIC_EXTENSIONS: [&str; 16] = [
    "json", "toml", "log", "txt", "zip", "srs", "list", "sock", "lock", "db", "prop", "xml",
    "original", "cfg", "conf", "raw",
];

/// Extensions that double as real ccTLDs: exempt only on two-label filenames
/// (e.g. `service.sh`, `main.rs`, `README.md`, `libc.so`), not multi-label
/// hostnames (e.g. `node.myvpn.sh`).
const FILENAME_ONLY_EXTENSIONS: [&str; 4] = ["sh", "rs", "md", "so"];

/// Android system-property namespaces (`ro.build.*`, `sys.*`, `persist.*`,
/// `net.*`, `vm.*`, `debug.*`, `dalvik.*`) that look dotted like domains but
/// carry platform/kernel diagnostic metadata rather than hostnames.
const SYSPROP_PREFIXES: [&str; 7] = ["ro", "sys", "persist", "net", "vm", "debug", "dalvik"];

/// Dotted Flux / sing-box schema keys that do not contain `_` (keys with `_`
/// such as `experimental.clash_api.*` and `cache_file.path` are already
/// excluded by RFC 1035 hostname syntax).
const FLUX_CONFIG_KEYS: [&str; 7] = [
    "route.rules",
    "route.final",
    "tls.insecure",
    "dns.servers",
    "dns.fakeip",
    "dns.rules",
    "dns.strategy",
];

/// Masks IPv4 (keeping the first octet), MAC-like, IPv6-like and quoted
/// decimal NFLOG-cookie tokens, multiline PEM blocks, URI payloads/userinfo/
/// paths/queries/fragments, credential headers/assignments, domain-like tokens,
/// and custom node tags.
pub fn redact(text: &str) -> String {
    redact_with_steps(text).0
}

fn split_line_ending(line: &str) -> (&str, &str) {
    if let Some(body) = line.strip_suffix("\r\n") {
        (body, "\r\n")
    } else if let Some(body) = line.strip_suffix('\n') {
        (body, "\n")
    } else {
        (line, "")
    }
}

fn find_pem_marker(s: &str, prefix: &str) -> Option<(usize, usize)> {
    let mut from = 0usize;
    while let Some(rel) = s[from..].find(prefix) {
        let start = from + rel;
        let label_start = start + prefix.len();
        if let Some(close) = s[label_start..].find("-----") {
            let label = &s[label_start..label_start + close];
            if !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
            {
                return Some((start, label_start + close + 5));
            }
        }
        from = label_start;
    }
    None
}

fn redact_line_passes_into(line: &str, out: &mut String, steps: &mut usize) {
    let p1 = redact_uris(line, steps);
    let p2 = redact_assignments(p1.as_ref(), steps);
    let p3 = redact_tags(p2.as_ref(), steps);
    let p4 = redact_line_addrs(p3.as_ref(), steps);
    redact_domains_into(p4.as_ref(), out, steps);
}

fn redact_inline_pem_spans<'a>(body: &'a str) -> Cow<'a, str> {
    let Some(mut begin) = find_pem_marker(body, "-----BEGIN ") else {
        return Cow::Borrowed(body);
    };
    let mut out: Option<String> = None;
    let mut copied = 0usize;
    loop {
        let (_, b_end) = begin;
        let Some((e_rel, e_end_rel)) = find_pem_marker(&body[b_end..], "-----END ") else {
            break;
        };
        let e_start = b_end + e_rel;
        let e_end = b_end + e_end_rel;
        if e_start > b_end {
            let buf = out.get_or_insert_with(|| String::with_capacity(body.len()));
            buf.push_str(&body[copied..b_end]);
            buf.push_str("[pem-redacted]");
            buf.push_str(&body[e_start..e_end]);
            copied = e_end;
        }
        match find_pem_marker(&body[e_end..], "-----BEGIN ") {
            Some((ns, ne)) => begin = (e_end + ns, e_end + ne),
            None => break,
        }
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&body[copied..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(body),
    }
}

fn matches_json_literal(tail: &[u8]) -> bool {
    [b"null".as_slice(), b"true".as_slice(), b"false".as_slice()]
        .into_iter()
        .any(|lit| {
            tail.starts_with(lit)
                && !tail
                    .get(lit.len())
                    .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PemState {
    None,
    AfterBegin,
    InBody,
}

fn is_pem_outer_punct(b: u8) -> bool {
    matches!(b, b'"' | b'\'' | b',' | b'\\' | b';' | b']' | b'}')
}

fn is_pem_line_prefix_only(s: &str) -> bool {
    s.trim().bytes().all(is_pem_outer_punct)
}

fn split_pem_log_prefix(s: &str) -> (&str, &str) {
    match s.rfind(": ") {
        Some(idx) => (&s[..idx + 2], &s[idx + 2..]),
        None => ("", s),
    }
}

fn split_rfc1421_header(body: &str) -> Option<(&str, &'static str, bool)> {
    for (hdr, sensitive) in [("Proc-Type:", false), ("DEK-Info:", true)] {
        if let Some(pos) = body.find(hdr) {
            let prefix = &body[..pos];
            if is_pem_line_prefix_only(prefix) || prefix.trim_end().ends_with(':') {
                return Some((prefix, hdr, sensitive));
            }
        }
    }
    None
}

fn is_pem_body_token(token: &str, in_body: bool) -> bool {
    let token = token.trim_matches(|c: char| c.is_ascii() && is_pem_outer_punct(c as u8));
    if token == "[pem-redacted]" {
        return true;
    }
    let core = token.trim_end_matches('=');
    let pad = token.len() - core.len();
    if pad > 2
        || core.is_empty()
        || !core
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    {
        return false;
    }
    token.len() >= 16 || pad > 0 || (in_body && token.len() >= 4 && token.len().is_multiple_of(4))
}

pub(crate) fn redact_with_steps(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut steps = 0usize;
    let mut pem = PemState::None;
    for line in text.split_inclusive('\n') {
        let (body, nl) = split_line_ending(line);
        if pem != PemState::None {
            if let Some((end_start, end_stop)) = find_pem_marker(body, "-----END ") {
                steps += line.len();
                let (prefix, before_end) = split_pem_log_prefix(&body[..end_start]);
                if !prefix.is_empty() {
                    redact_line_passes_into(prefix, &mut out, &mut steps);
                }
                if is_pem_line_prefix_only(before_end) {
                    out.push_str(before_end);
                } else {
                    out.push_str("[pem-redacted]");
                }
                out.push_str(&body[end_start..end_stop]);
                let rest = &body[end_stop..];
                if is_pem_line_prefix_only(rest) {
                    out.push_str(rest);
                } else {
                    redact_line_passes_into(rest, &mut out, &mut steps);
                }
                out.push_str(nl);
                pem = PemState::None;
                continue;
            }
            if pem == PemState::AfterBegin {
                if let Some((prefix, hdr, sensitive)) = split_rfc1421_header(body) {
                    steps += line.len();
                    if sensitive {
                        if is_pem_line_prefix_only(prefix) {
                            out.push_str(prefix);
                        } else {
                            redact_line_passes_into(prefix, &mut out, &mut steps);
                        }
                        out.push_str(hdr);
                        out.push_str(" [pem-redacted]");
                    } else {
                        redact_line_passes_into(body, &mut out, &mut steps);
                    }
                    out.push_str(nl);
                    continue;
                }
            }
            let (prefix, tail) = split_pem_log_prefix(body);
            let trimmed_tail = tail.trim();
            if pem == PemState::AfterBegin && trimmed_tail.is_empty() {
                redact_line_passes_into(line, &mut out, &mut steps);
                continue;
            }
            if is_pem_body_token(trimmed_tail, pem == PemState::InBody) {
                steps += line.len();
                if !prefix.is_empty() {
                    redact_line_passes_into(prefix, &mut out, &mut steps);
                }
                out.push_str("[pem-redacted]");
                out.push_str(nl);
                pem = PemState::InBody;
                continue;
            }
            // Non-PEM line after a `BEGIN` marker (e.g. unclosed prose like
            // `error: missing: -----BEGIN CERTIFICATE-----`): exit PEM mode and
            // process this line normally so the rest of the log is never wiped.
            pem = PemState::None;
        }
        if let Some((b_start, b_end)) = find_pem_marker(body, "-----BEGIN ") {
            let after = &body[b_end..];
            if find_pem_marker(after, "-----END ").is_none() {
                let before = &body[..b_start];
                let starts_line = before
                    .trim_start()
                    .bytes()
                    .all(|b| matches!(b, b'"' | b'\'' | b'\\'));
                let log_prefixed = before.trim_end().ends_with(':');
                if starts_line || log_prefixed {
                    steps += line.len();
                    if starts_line {
                        out.push_str(before);
                    } else {
                        redact_line_passes_into(before, &mut out, &mut steps);
                    }
                    out.push_str(&body[b_start..b_end]);
                    if is_pem_line_prefix_only(after) {
                        out.push_str(after);
                        pem = PemState::AfterBegin;
                    } else {
                        out.push_str("[pem-redacted]");
                        pem = PemState::InBody;
                    }
                    out.push_str(nl);
                    continue;
                }
            } else {
                let scrubbed = redact_inline_pem_spans(body);
                redact_line_passes_into(scrubbed.as_ref(), &mut out, &mut steps);
                out.push_str(nl);
                continue;
            }
        }
        redact_line_passes_into(line, &mut out, &mut steps);
    }
    (out, steps)
}

struct CowWriter<'a> {
    line: &'a str,
    buf: Option<String>,
    copied: usize,
}

impl<'a> CowWriter<'a> {
    fn new(line: &'a str) -> Self {
        Self {
            line,
            buf: None,
            copied: 0,
        }
    }

    fn splice(&mut self, replace_start: usize, replace_end: usize) -> &mut String {
        let line = self.line;
        let copied = self.copied;
        let out = self.buf.get_or_insert_with(|| {
            let mut s = String::with_capacity(line.len() + 32);
            s.push_str(&line[..copied]);
            s
        });
        out.push_str(&line[copied..replace_start]);
        self.copied = replace_end;
        out
    }

    fn finish(self) -> Cow<'a, str> {
        match self.buf {
            Some(mut out) => {
                if self.copied < self.line.len() {
                    out.push_str(&self.line[self.copied..]);
                }
                Cow::Owned(out)
            }
            None => Cow::Borrowed(self.line),
        }
    }
}

fn is_uri_stop_byte(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b')' | b'>' | b',' | b';' | b'}')
}

fn is_json_uri_escape(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && ((bytes[..5].eq_ignore_ascii_case(b"\\u002")
            && matches!(bytes[5], b'3' | b'6' | b'f' | b'F'))
            || (bytes[..5].eq_ignore_ascii_case(b"\\u003")
                && matches!(
                    bytes[5],
                    b'c' | b'C' | b'd' | b'D' | b'e' | b'E' | b'f' | b'F'
                ))
            || bytes[..6].eq_ignore_ascii_case(b"\\u0040"))
}

fn find_ascii_or_escape(s: &str, ch: u8, esc: &[u8; 6]) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    if !b.contains(&b'\\') {
        return b.iter().position(|&x| x == ch).map(|p| (p, 1));
    }
    let mut i = 0;
    while i < b.len() {
        if b[i] == ch {
            return Some((i, 1));
        }
        if b[i] == b'\\' && i + 6 <= b.len() && b[i..i + 6].eq_ignore_ascii_case(esc) {
            return Some((i, 6));
        }
        i += 1;
    }
    None
}

fn rfind_ascii_or_escape(s: &str, ch: u8, esc: &[u8; 6]) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    if !b.contains(&b'\\') {
        return b.iter().rposition(|&x| x == ch).map(|p| (p, 1));
    }
    let mut last = None;
    let mut i = 0;
    while i < b.len() {
        if b[i] == ch {
            last = Some((i, 1));
        } else if b[i] == b'\\' && i + 6 <= b.len() && b[i..i + 6].eq_ignore_ascii_case(esc) {
            last = Some((i, 6));
            i += 6;
            continue;
        }
        i += 1;
    }
    last
}

fn find_path_delim(s: &str) -> Option<(usize, usize)> {
    let b = s.as_bytes();
    if !b.contains(&b'\\') {
        return b.iter().position(|&x| x == b'/').map(|p| (p, 1));
    }
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'/' {
            return Some((i, 1));
        }
        if b[i] == b'\\' {
            if b.get(i + 1) == Some(&b'/') {
                return Some((i, 2));
            }
            if i + 6 <= b.len() && b[i..i + 6].eq_ignore_ascii_case(b"\\u002f") {
                return Some((i, 6));
            }
        }
        i += 1;
    }
    None
}

/// Single-pass `O(N)` URI redactor masking opaque payloads (`vmess://`,
/// `ssr://`, legacy `@`-less `ss://`), authority `userinfo@`, non-`/` paths,
/// `?query` strings, and non-standard `#fragment` node tags without swallowing
/// surrounding JSON/log delimiters.
fn redact_uris<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    if !line.contains("://") && !line.contains(":\\/\\/") {
        *steps += line.len();
        return Cow::Borrowed(line);
    }
    let bytes = line.as_bytes();
    let mut w = CowWriter::new(line);
    let mut i = 0;

    while i < bytes.len() {
        *steps += 1;
        if bytes[i].is_ascii_alphabetic() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut s_end = i + 1;
            while s_end < bytes.len()
                && (bytes[s_end].is_ascii_alphanumeric()
                    || matches!(bytes[s_end], b'+' | b'-' | b'.'))
            {
                *steps += 1;
                s_end += 1;
            }
            let sep_len = if bytes[s_end..].starts_with(b"://") {
                3
            } else if bytes[s_end..].starts_with(b":\\/\\/") {
                5
            } else {
                0
            };
            if sep_len > 0 {
                let raw_scheme = &line[i..s_end];
                let tail_scheme = raw_scheme
                    .rsplit(['.', '-', '+'])
                    .next()
                    .unwrap_or(raw_scheme)
                    .trim_start_matches(|c: char| !c.is_ascii_alphabetic());
                let body_start = s_end + sep_len;
                let mut end = body_start;
                let mut bracket_depth = 0usize;
                while end < bytes.len() && !is_uri_stop_byte(bytes[end]) {
                    *steps += 1;
                    if bytes[end] == b'\\' {
                        if bytes[end..].starts_with(b"\\/") {
                            end += 2;
                            continue;
                        }
                        if is_json_uri_escape(&bytes[end..]) {
                            end += 6;
                            continue;
                        }
                        break;
                    }
                    match bytes[end] {
                        b'[' => bracket_depth += 1,
                        b']' => {
                            if bracket_depth == 0 {
                                break;
                            }
                            bracket_depth -= 1;
                        }
                        _ => {}
                    }
                    end += 1;
                }
                let body = &line[body_start..end];
                let (no_frag, frag) = match find_ascii_or_escape(body, b'#', b"\\u0023") {
                    Some((h, dlen)) => (&body[..h], Some(&body[h + dlen..])),
                    None => (body, None),
                };
                let (authority_and_path, query) =
                    match find_ascii_or_escape(no_frag, b'?', b"\\u003f") {
                        Some((q, dlen)) => (&no_frag[..q], Some(&no_frag[q + dlen..])),
                        None => (no_frag, None),
                    };
                let (authority, path) = match find_path_delim(authority_and_path) {
                    Some((sl, dlen)) => (
                        &authority_and_path[..sl],
                        Some((
                            &authority_and_path[sl..sl + dlen],
                            &authority_and_path[sl + dlen..],
                        )),
                    ),
                    None => (authority_and_path, None),
                };

                let at_split = rfind_ascii_or_escape(authority, b'@', b"\\u0040");
                let is_opaque = tail_scheme.eq_ignore_ascii_case("vmess")
                    || tail_scheme.eq_ignore_ascii_case("ssr")
                    || (tail_scheme.eq_ignore_ascii_case("ss") && at_split.is_none());

                let needs_change = if is_opaque {
                    body != "[payload-redacted]"
                } else {
                    at_split.is_some_and(|(at, _)| &authority[..at] != "[userinfo-redacted]")
                        || path.is_some_and(|(_, rest)| {
                            !rest.is_empty()
                                && rest != "[path-redacted]"
                                && !tail_scheme.eq_ignore_ascii_case("file")
                        })
                        || query.is_some_and(|q| q != "[query-redacted]")
                        || frag.is_some_and(|f| {
                            !f.is_empty() && f != "[node-redacted]" && !SAFE_TAGS.contains(&f)
                        })
                };

                if needs_change {
                    let out = w.splice(body_start, end);
                    if is_opaque {
                        out.push_str("[payload-redacted]");
                    } else {
                        if let Some((at, dlen)) = at_split {
                            out.push_str("[userinfo-redacted]@");
                            out.push_str(&authority[at + dlen..]);
                        } else {
                            out.push_str(authority);
                        }
                        if let Some((delim, rest)) = path {
                            if !rest.is_empty() && !tail_scheme.eq_ignore_ascii_case("file") {
                                out.push_str(delim);
                                out.push_str("[path-redacted]");
                            } else {
                                out.push_str(delim);
                                out.push_str(rest);
                            }
                        }
                        if query.is_some() {
                            out.push_str("?[query-redacted]");
                        }
                        if let Some(f) = frag {
                            if f.is_empty() {
                                out.push('#');
                            } else if SAFE_TAGS.contains(&f) {
                                out.push('#');
                                out.push_str(f);
                            } else {
                                out.push_str("#[node-redacted]");
                            }
                        }
                    }
                }
                i = end;
                continue;
            }
            i = s_end;
            continue;
        }
        i += utf8_len(bytes[i]).min(bytes.len() - i);
    }
    w.finish()
}

fn is_secret_key(raw: &str) -> (bool, bool) {
    let mut stack = [0u8; 128];
    let mut heap = Vec::new();
    let mut len = 0usize;
    for b in raw.bytes() {
        if b == b'_' || b == b'-' {
            continue;
        }
        let lower = b.to_ascii_lowercase();
        if !heap.is_empty() {
            heap.push(lower);
        } else if len < stack.len() {
            stack[len] = lower;
            len += 1;
        } else {
            heap.extend_from_slice(&stack);
            heap.push(lower);
        }
    }
    let key = if heap.is_empty() {
        &stack[..len]
    } else {
        heap.as_slice()
    };
    let is_ssid_key = key.ends_with(b"ssid") && !key.ends_with(b"bssid");
    let to_eol =
        key.ends_with(b"authorization") || is_ssid_key || key == b"cookie" || key == b"setcookie";
    let matched = to_eol
        || matches!(
            key,
            b"passwd"
                | b"authstr"
                | b"key"
                | b"clientkey"
                | b"licensekey"
                | b"sessionkey"
                | b"masterkey"
                | b"encryptionkey"
                | b"signingkey"
                | b"hmackey"
                | b"psk"
                | b"pbk"
                | b"sid"
        )
        || key.ends_with(b"password")
        || key.ends_with(b"passphrase")
        || key.ends_with(b"secret")
        || key.ends_with(b"token")
        || key.ends_with(b"uuid")
        || key.ends_with(b"auth")
        || key.ends_with(b"privatekey")
        || key.ends_with(b"publickey")
        || key.ends_with(b"presharedkey")
        || key.ends_with(b"apikey")
        || key.ends_with(b"secretkey")
        || key.ends_with(b"accesskey")
        || key.ends_with(b"authkey")
        || key.ends_with(b"certificatekey")
        || key.ends_with(b"hostkey")
        || key.ends_with(b"sharedkey")
        || key.ends_with(b"credential")
        || key.ends_with(b"credentials")
        || key.ends_with(b"shortid")
        || key.ends_with(b"shortids")
        || key.ends_with(b"echconfig")
        || key.ends_with(b"pinsha256")
        || key.ends_with(b"certsha256");
    (matched, to_eol)
}

/// Scans optional closing key quote (`"` / `'` / `\"` / `\'`), whitespace,
/// `:` or `=` separator, and the assigned value (escaped-quoted, quoted,
/// line-remainder for HTTP `Authorization`, or balanced-`[...]` token),
/// redacting in place when `should_redact` returns `true`.
fn redact_kv_after_key(
    w: &mut CowWriter<'_>,
    key_end: usize,
    to_eol: bool,
    replacement: &str,
    should_redact: impl FnOnce(&str) -> bool,
    steps: &mut usize,
) -> Option<usize> {
    let bytes = w.line.as_bytes();
    let mut j = key_end;
    if j + 1 < bytes.len() && bytes[j] == b'\\' && matches!(bytes[j + 1], b'"' | b'\'') {
        j += 2;
    } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
        j += 1;
    }
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        *steps += 1;
        j += 1;
    }
    if j >= bytes.len() || !matches!(bytes[j], b':' | b'=') {
        return None;
    }
    j += 1;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        *steps += 1;
        j += 1;
    }
    let val_start = j;

    let quoted = if j + 1 < bytes.len() && bytes[j] == b'\\' && matches!(bytes[j + 1], b'"' | b'\'')
    {
        j += 2;
        Some((bytes[j - 1], true))
    } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
        j += 1;
        Some((bytes[j - 1], false))
    } else {
        None
    };

    if let Some((quote, escaped)) = quoted {
        let start = j;
        let mut closed = false;
        while j < bytes.len() && bytes[j] != b'\n' {
            *steps += 1;
            if bytes[j] == b'\\' {
                let bs_start = j;
                while j < bytes.len() && bytes[j] == b'\\' {
                    j += 1;
                }
                let count = j - bs_start;
                *steps += count.saturating_sub(1);
                if bytes.get(j) == Some(&quote) {
                    if escaped {
                        if count % 4 == 1 {
                            // `\"` or `\\\\\"`: closes the inner escaped quote.
                            j -= 1;
                            closed = true;
                            break;
                        }
                        if count.is_multiple_of(2) {
                            // `\\"`: closes an outer unescaped quote; leave it intact.
                            break;
                        }
                        // `\\\"`: escaped quote inside the inner string; keep scanning.
                        j += 1;
                        continue;
                    }
                    if count.is_multiple_of(2) {
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                continue;
            }
            if bytes[j] == quote {
                closed = !escaped;
                break;
            }
            j += 1;
        }
        let after = j + if !closed {
            0
        } else if escaped {
            2
        } else {
            1
        };
        if should_redact(&w.line[start..j]) {
            let out = w.splice(val_start, after);
            if escaped {
                out.push('\\');
            }
            out.push(quote as char);
            out.push_str(replacement);
            if closed {
                if escaped {
                    out.push('\\');
                }
                out.push(quote as char);
            }
        }
        return Some(after);
    }

    if bytes.get(val_start) == Some(&b'{') {
        return Some(val_start + 1);
    }
    let skip_to_eol =
        bytes.get(val_start) == Some(&b'[') || matches_json_literal(&bytes[val_start..]);
    if to_eol && !skip_to_eol {
        while j < bytes.len() && !matches!(bytes[j], b'\r' | b'\n') {
            *steps += 1;
            j += 1;
        }
    } else {
        let mut bracket_depth = 0usize;
        let mut in_quote: Option<u8> = None;
        while j < bytes.len() {
            let b = bytes[j];
            if matches!(b, b'\r' | b'\n') {
                break;
            }
            if bracket_depth == 0 && b.is_ascii_whitespace() {
                break;
            }
            *steps += 1;
            if let Some(q) = in_quote {
                if b == b'\\' && j + 1 < bytes.len() && !matches!(bytes[j + 1], b'\r' | b'\n') {
                    j += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
            } else if bracket_depth > 0 && matches!(b, b'"' | b'\'') {
                in_quote = Some(b);
            } else if b == b'[' {
                bracket_depth += 1;
            } else if b == b']' {
                if bracket_depth == 0 {
                    break;
                }
                bracket_depth -= 1;
            } else if bracket_depth == 0
                && matches!(b, b',' | b'}' | b')' | b';' | b'"' | b'\'' | b'\\')
            {
                break;
            }
            j += 1;
        }
    }
    let val = &w.line[val_start..j];
    let is_safe_bare_literal = matches!(val, "null" | "true" | "false")
        || (!val.is_empty() && val.len() <= 5 && val.bytes().all(|b| b.is_ascii_digit()));
    if !is_safe_bare_literal && should_redact(val) {
        w.splice(val_start, j).push_str(replacement);
    }
    Some(j)
}

fn redact_assignments<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    let bytes = line.as_bytes();
    if !bytes.iter().any(|&b| b == b':' || b == b'=') {
        *steps += bytes.len();
        return Cow::Borrowed(line);
    }
    let mut w = CowWriter::new(line);
    let mut i = 0;

    while i < bytes.len() {
        *steps += 1;
        if bytes[i].is_ascii_alphabetic()
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-'))
        {
            let mut k_end = i + 1;
            while k_end < bytes.len()
                && (bytes[k_end].is_ascii_alphanumeric()
                    || bytes[k_end] == b'_'
                    || bytes[k_end] == b'-')
            {
                *steps += 1;
                k_end += 1;
            }
            let (is_secret, is_auth_header) = is_secret_key(&line[i..k_end]);
            if is_secret {
                if let Some(after) = redact_kv_after_key(
                    &mut w,
                    k_end,
                    is_auth_header,
                    "[credential-redacted]",
                    |val| val != "[credential-redacted]",
                    steps,
                ) {
                    i = after;
                    continue;
                }
            }
            i = k_end;
            continue;
        }
        i += utf8_len(bytes[i]).min(bytes.len() - i);
    }
    w.finish()
}

fn redact_tags<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    let bytes = line.as_bytes();
    if bytes.len() < 4 || !bytes.iter().any(|&b| b == b':' || b == b'=') {
        *steps += bytes.len();
        return Cow::Borrowed(line);
    }
    let mut w = CowWriter::new(line);
    let mut i = 0;

    while i < bytes.len() {
        *steps += 1;
        if key_at(bytes, i, b"tag") {
            if let Some(after) = redact_kv_after_key(
                &mut w,
                i + 3,
                false,
                "[node-redacted]",
                |tag| tag != "[node-redacted]" && !SAFE_TAGS.contains(&tag),
                steps,
            ) {
                i = after;
                continue;
            }
        }
        i += utf8_len(bytes[i]).min(bytes.len() - i);
    }
    w.finish()
}

fn key_at(bytes: &[u8], i: usize, key: &[u8]) -> bool {
    if i + key.len() > bytes.len() {
        return false;
    }
    if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
        return false;
    }
    if !bytes[i..i + key.len()].eq_ignore_ascii_case(key) {
        return false;
    }
    let after = i + key.len();
    after == bytes.len() || !bytes[after].is_ascii_alphanumeric()
}

fn is_dash_mac_at(bytes: &[u8], i: usize) -> bool {
    i + 17 <= bytes.len()
        && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-'))
        && (i + 17 == bytes.len()
            || !(bytes[i + 17].is_ascii_alphanumeric() || bytes[i + 17] == b'-'))
        && is_mac_sep(&bytes[i..i + 17], b'-')
}

fn redact_line_addrs<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    let bytes = line.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == b'.' || b == b':' || b == b'-' || b == b'"')
    {
        *steps += bytes.len();
        return Cow::Borrowed(line);
    }
    let mut w = CowWriter::new(line);
    let mut i = 0;

    while i < bytes.len() {
        *steps += 1;
        if bytes[i] == b'"' {
            i += 1;
            let digits = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                *steps += 1;
                i += 1;
            }
            if i - digits >= 6 && bytes.get(i) == Some(&b':') {
                i += 1;
                w.splice(digits, i).push_str("[cookie-redacted]:");
                continue;
            }
            i = digits;
            continue;
        }
        if is_dash_mac_at(bytes, i) {
            w.splice(i, i + 17).push_str("[mac-redacted]");
            i += 17;
            continue;
        }
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let mut w_end = i + 1;
            let mut all_hex = bytes[i].is_ascii_hexdigit();
            while w_end < bytes.len()
                && (bytes[w_end].is_ascii_alphanumeric() || bytes[w_end] == b'_')
            {
                *steps += 1;
                all_hex &= bytes[w_end].is_ascii_hexdigit();
                w_end += 1;
            }
            if !all_hex {
                i = w_end;
                continue;
            }
        }
        if !is_addr_byte(bytes[i]) {
            i += utf8_len(bytes[i]).min(bytes.len() - i);
            continue;
        }
        let start = i;
        while i < bytes.len() && is_addr_byte(bytes[i]) {
            *steps += 1;
            i += 1;
        }
        write_masked_addr(&mut w, start, i);
    }
    w.finish()
}

fn is_addr_byte(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':'
}

fn utf8_len(b: u8) -> usize {
    match b {
        _ if b >= 0xF0 => 4,
        _ if b >= 0xE0 => 3,
        _ if b >= 0xC0 => 2,
        _ => 1,
    }
}

#[derive(Clone, Copy)]
enum AddrMask<'a> {
    Ipv4 {
        first_octet: &'a str,
        port: Option<&'a str>,
    },
    Mac,
    Ipv6,
}

impl AddrMask<'_> {
    fn write_into(self, out: &mut String) {
        match self {
            Self::Ipv4 { first_octet, port } => {
                out.push_str(first_octet);
                out.push_str(".x.x.x");
                if let Some(p) = port {
                    out.push(':');
                    out.push_str(p);
                }
            }
            Self::Mac => out.push_str("[mac-redacted]"),
            Self::Ipv6 => out.push_str("[v6-redacted]"),
        }
    }
}

#[derive(Clone, Copy)]
enum AddrClass<'a> {
    Exempt,
    Mask(AddrMask<'a>),
    NotAddr,
}

fn is_exempt_ipv4([a, b, c, d]: [u8; 4]) -> bool {
    // Zero-PII universal and Flux-fixed anchor constants:
    // unspecified (`0.0.0.0`), loopback (`127.0.0.0/8`), and `flux0` anchor (`198.51.100.1`).
    (a == 0 && b == 0 && c == 0 && d == 0)
        || a == 127
        || (a == 198 && b == 51 && c == 100 && d == 1)
}

fn is_exempt_ipv6(token: &str) -> bool {
    let Ok(addr) = token.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    // Zero-PII universal and Flux-fixed anchor constants:
    // unspecified (`::`), loopback (`::1`), bare link-local prefix (`fe80::`),
    // and `flux0` anchor (`2001:db8:0:1::2`). Host-bearing link-local addresses
    // (e.g. `fe80::1`, `fe80::<eui64>`) remain masked.
    addr.is_unspecified()
        || addr.is_loopback()
        || addr == std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)
        || addr == std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 0, 0, 0, 2)
}

fn write_masked_addr(w: &mut CowWriter<'_>, token_start: usize, token_end: usize) {
    let token = &w.line[token_start..token_end];
    let (lead, core) = if token.starts_with(':') && !token.starts_with("::") {
        (&token[..1], &token[1..])
    } else if token.starts_with('.') {
        let rest = token.trim_start_matches('.');
        (&token[..token.len() - rest.len()], rest)
    } else {
        ("", token)
    };
    let mut trimmed = core.trim_end_matches('.');
    if trimmed.ends_with(":::") || (trimmed.ends_with(':') && !trimmed.ends_with("::")) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() {
        return;
    }
    let trail = &core[trimmed.len()..];

    let (hex_prefix, mask) = match classify_trimmed_address(trimmed) {
        AddrClass::Exempt => return,
        AddrClass::Mask(mask) => (None, mask),
        AddrClass::NotAddr => {
            if let Some((prefix, rest)) = trimmed.split_once(':') {
                if !prefix.is_empty()
                    && prefix.bytes().all(|b| b.is_ascii_hexdigit())
                    && !rest.is_empty()
                {
                    match classify_trimmed_address(rest) {
                        AddrClass::Exempt => return,
                        AddrClass::Mask(mask) => (Some(prefix), mask),
                        AddrClass::NotAddr => match split_trailing_ipv4(trimmed) {
                            Some((pfx, mask)) => (Some(pfx), mask),
                            None => return,
                        },
                    }
                } else {
                    return;
                }
            } else {
                return;
            }
        }
    };

    let out = w.splice(token_start, token_end);
    out.push_str(lead);
    if let Some(prefix) = hex_prefix {
        out.push_str(prefix);
        out.push(':');
    }
    mask.write_into(out);
    out.push_str(trail);
}

/// Splits multi-label hex prefixes such as `a:b:203.0.113.9` or `a:b:203.0.113.9:8443`
/// in `O(token.len())` time without quadratic slicing.
fn split_trailing_ipv4(trimmed: &str) -> Option<(&str, AddrMask<'_>)> {
    let pos1 = trimmed.rfind(':')?;
    let try_split = |pos: usize| {
        let (pfx, rest) = (&trimmed[..pos], &trimmed[pos + 1..]);
        if !pfx.is_empty()
            && pfx.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
            && !pfx.ends_with(':')
        {
            if let Some((first_octet, octets, port)) = parse_ipv4_parts(rest) {
                if !is_exempt_ipv4(octets) {
                    return Some((pfx, AddrMask::Ipv4 { first_octet, port }));
                }
            }
        }
        None
    };
    if let Some(hit) = try_split(pos1) {
        return Some(hit);
    }
    if trimmed[pos1 + 1..].bytes().all(|b| b.is_ascii_digit()) {
        if let Some(pos2) = trimmed[..pos1].rfind(':') {
            return try_split(pos2);
        }
    }
    None
}

fn classify_trimmed_address(trimmed: &str) -> AddrClass<'_> {
    if let Some((first_octet, octets, port)) = parse_ipv4_parts(trimmed) {
        return if is_exempt_ipv4(octets) {
            AddrClass::Exempt
        } else {
            AddrClass::Mask(AddrMask::Ipv4 { first_octet, port })
        };
    }
    if is_mac(trimmed) {
        return AddrClass::Mask(AddrMask::Mac);
    }
    if is_ipv6_like(trimmed) {
        return if is_exempt_ipv6(trimmed) {
            AddrClass::Exempt
        } else {
            AddrClass::Mask(AddrMask::Ipv6)
        };
    }
    AddrClass::NotAddr
}

/// Zero-allocation `a.b.c.d[:port]` validator returning `(first_octet, octets, port)`.
fn parse_ipv4_parts(token: &str) -> Option<(&str, [u8; 4], Option<&str>)> {
    let (addr, port) = match token.split_once(':') {
        Some((addr, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (addr, Some(port))
        }
        Some(_) => return None,
        None => (token, None),
    };
    let mut parts = addr.split('.');
    let first = parts.next()?;
    let second = parts.next()?;
    let third = parts.next()?;
    let fourth = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let mut octets = [0u8; 4];
    for (slot, octet) in octets.iter_mut().zip([first, second, third, fourth]) {
        if octet.is_empty() || octet.len() > 3 || !octet.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = octet.parse::<u8>().ok()?;
    }
    Some((first, octets, port))
}

/// Zero-allocation six `sep`-separated two-hex-digit MAC check.
fn is_mac_sep(bytes: &[u8], sep: u8) -> bool {
    if bytes.len() != 17 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if idx % 3 == 2 {
            if b != sep {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_mac(token: &str) -> bool {
    is_mac_sep(token.as_bytes(), b':')
}

fn is_port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && s.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
}

fn is_hextet(group: &str) -> bool {
    !group.is_empty() && group.len() <= 4 && group.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Stack-only IPv6 classifier covering compressed IPv6, full 8-group all-digit
/// IPv6, compressed/uncompressed IPv4-mapped IPv6 (with optional `:port`), and
/// 4+ group hex prefixes while leaving timestamps (`12:34:56`) untouched.
fn is_ipv6_like(token: &str) -> bool {
    let colons = token.bytes().filter(|b| *b == b':').count();
    if !(2..=8).contains(&colons) {
        return false;
    }
    if let Some((left, right)) = token.split_once("::") {
        if right.contains("::") || !token.bytes().any(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let left_ok = left.is_empty() || left.split(':').all(is_hextet);
        if !left_ok {
            return false;
        }
        if right.is_empty() {
            return true;
        }
        let mut right_groups = [""; 9];
        let mut rlen = 0usize;
        for g in right.split(':') {
            if rlen >= right_groups.len() {
                return false;
            }
            right_groups[rlen] = g;
            rlen += 1;
        }
        let head_ok = right_groups[..rlen - 1].iter().copied().all(is_hextet);
        let last = right_groups[rlen - 1];
        if head_ok && (is_hextet(last) || parse_ipv4_parts(last).is_some()) {
            return true;
        }
        if rlen >= 2 && head_ok && is_port(last) {
            return true;
        }
        return rlen >= 2
            && right_groups[..rlen - 2].iter().copied().all(is_hextet)
            && parse_ipv4_parts(right_groups[rlen - 2]).is_some()
            && !last.is_empty()
            && last.bytes().all(|b| b.is_ascii_digit());
    }

    let mut groups = [""; 9];
    let mut glen = 0usize;
    for g in token.split(':') {
        if glen >= groups.len() {
            return false;
        }
        groups[glen] = g;
        glen += 1;
    }
    if glen == 8 && groups[..8].iter().copied().all(is_hextet) {
        return true;
    }
    if glen == 9 && groups[..8].iter().copied().all(is_hextet) && is_port(groups[8]) {
        return true;
    }
    if glen == 8
        && groups[..6].iter().copied().all(is_hextet)
        && parse_ipv4_parts(groups[6]).is_some()
        && !groups[7].is_empty()
        && groups[7].bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if glen == 7
        && groups[..6].iter().copied().all(is_hextet)
        && parse_ipv4_parts(groups[6]).is_some()
    {
        return true;
    }
    let has_hex_letter = token
        .bytes()
        .any(|b| b.is_ascii_hexdigit() && !b.is_ascii_digit());
    has_hex_letter && colons >= 3 && groups[..glen].iter().copied().all(is_hextet)
}

/// Appends `line` into `out`, masking domain/package-like tokens with zero
/// per-token heap allocations.
fn redact_domains_into(line: &str, out: &mut String, steps: &mut usize) {
    let bytes = line.as_bytes();
    if !bytes.contains(&b'.') {
        *steps += bytes.len();
        out.push_str(line);
        return;
    }
    let mut index = 0;
    while index < bytes.len() {
        *steps += 1;
        if !is_domain_byte(bytes[index]) {
            let width = utf8_len(bytes[index]).min(bytes.len() - index);
            out.push_str(&line[index..index + width]);
            index += width;
            continue;
        }
        let start = index;
        let mut has_dot = bytes[index] == b'.';
        index += 1;
        while index < bytes.len() && is_domain_byte(bytes[index]) {
            *steps += 1;
            has_dot |= bytes[index] == b'.';
            index += 1;
        }
        let token = &line[start..index];
        // A token immediately preceded by `/` (outside a URI `://` or `:\/\/`
        // authority) is a filesystem path segment such as `/proc/config.gz` or
        // `/etc/resolv.conf`, never a hostname.
        let is_path_segment = start > 0
            && bytes[start - 1] == b'/'
            && !(start >= 3 && &bytes[start - 3..start] == b"://")
            && !(start >= 5 && &bytes[start - 5..start] == b":\\/\\/");
        if has_dot && !is_path_segment && is_domain_like(token) {
            out.push_str("[domain-redacted]");
        } else {
            out.push_str(token);
        }
    }
}

fn is_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Zero-allocation RFC-1035 domain/package-name detector.
///
/// Disallows `_` (exempting dotted identifiers such as `cache_file.path` and
/// `experimental.clash_api.*`), exempts Android sysprop namespaces and Flux
/// dotted config keys, and retains bare diagnostic filenames.
fn is_domain_like(token: &str) -> bool {
    let token = token.trim_matches(|character| matches!(character, '.' | '-'));
    if !token.as_bytes().contains(&b'.') || token.as_bytes().contains(&b'_') {
        return false;
    }
    if FLUX_CONFIG_KEYS
        .iter()
        .any(|key| token.eq_ignore_ascii_case(key))
    {
        return false;
    }
    let mut label_count = 0usize;
    let mut first_label = "";
    let mut last_label = "";
    for label in token.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        {
            return false;
        }
        if label_count == 0 {
            first_label = label;
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return false;
    }
    if SYSPROP_PREFIXES.contains(&first_label) {
        return false;
    }
    if DIAGNOSTIC_EXTENSIONS
        .iter()
        .any(|ext| last_label.eq_ignore_ascii_case(ext))
    {
        return false;
    }
    if label_count == 2
        && FILENAME_ONLY_EXTENSIONS
            .iter()
            .any(|ext| last_label.eq_ignore_ascii_case(ext))
    {
        return false;
    }
    last_label.len() >= 2 && last_label.bytes().all(|byte| byte.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_masks_addresses_but_not_timestamps() {
        let input = "peer 192.168.1.5:8443 via fe80::1 mac aa:bb:cc:dd:ee:11 cookie \"123456789: at 12:34:56 host api.example.com package com.example.app sing-box.json\n\
                     plain 10.0.0.1 and version 1.2.3 and 300.1.2.3 stay sane\n\
                     trailing 192.168.1.5. and fe80::1: and 240e:390:abcd::/64 and 2001:db8::/32 and fe80::/64 and 2001:db8::: plus packages.list control.sock daemon.lock sing-box.db module.prop\n";
        let out = redact(input);
        assert!(out.contains("192.x.x.x:8443"), "{out}");
        assert!(out.contains("192.x.x.x."), "{out}");
        assert!(out.contains("[v6-redacted]:"), "{out}");
        assert!(out.contains("[v6-redacted]/64"), "{out}");
        assert!(out.contains("[v6-redacted]/32"), "{out}");
        assert!(
            !out.contains("240e:390"),
            "ISP IPv6 prefix must be masked: {out}"
        );
        assert!(!out.contains("2001:db8"), "{out}");
        assert!(
            !out.contains("fe80::1"),
            "host link-local must be masked: {out}"
        );
        assert!(
            out.contains("fe80::/64"),
            "bare link-local prefix fe80::/64 should stay diagnostic: {out}"
        );
        assert!(out.contains("[mac-redacted]"), "{out}");
        assert!(out.contains("\"[cookie-redacted]:"), "{out}");
        assert!(out.contains("12:34:56"), "timestamps must survive: {out}");
        assert!(out.contains("10.x.x.x"), "{out}");
        assert!(
            out.contains("1.2.3"),
            "a three-part version is not an IP: {out}"
        );
        assert!(out.contains("300.1.2.3"), "octet >255 is not an IP: {out}");
        assert!(!out.contains("192.168.1.5"), "{out}");
        assert!(!out.contains("123456789"), "{out}");
        assert!(!out.contains("api.example.com"), "{out}");
        assert!(!out.contains("com.example.app"), "{out}");
        for keep in [
            "sing-box.json",
            "packages.list",
            "control.sock",
            "daemon.lock",
            "sing-box.db",
            "module.prop",
        ] {
            assert!(out.contains(keep), "{keep} should stay diagnostic: {out}");
        }
    }

    #[test]
    fn canary_secret_does_not_survive_default_redaction() {
        const CANARY: &str = "flux-canary-7f3a9c1b";
        let input = format!(
            "fetch https://user:{CANARY}@example.invalid/api/{CANARY}/sub?token={CANARY}\n\
             Authorization: Bearer {CANARY}\n\
             tls handshake failed password={CANARY} uuid={CANARY} pbk={CANARY} auth_str={CANARY}\n\
             {{\"secret\": \"{CANARY}\", \"password\": \"{CANARY}\", \"tag\": \"{CANARY}\"}}\n\
             vmess://{CANARY} and ss://{CANARY}\n\
             outbound tag={CANARY} beside tag=DIRECT\n"
        );
        let out = redact(&input);
        assert!(!out.contains(CANARY), "{out}");
        assert!(out.contains("[userinfo-redacted]"), "{out}");
        assert!(out.contains("[path-redacted]"), "{out}");
        assert!(out.contains("[query-redacted]"), "{out}");
        assert!(out.contains("[credential-redacted]"), "{out}");
        assert!(out.contains("[payload-redacted]"), "{out}");
        assert!(out.contains("[node-redacted]"), "{out}");
        assert!(out.contains("tag=DIRECT"), "{out}");

        for empty_eol in [
            "password : \n",
            "tag: \nservice.log\n",
            "Authorization: \r\n",
        ] {
            let once = redact(empty_eol);
            assert_eq!(redact(&once), once, "{empty_eol:?}");
            assert_eq!(once.matches('\n').count(), empty_eol.matches('\n').count());
        }
    }

    #[test]
    fn w3_5_adversarial_redaction_bypasses_delimiter_preservation_and_linear_work_bound() {
        const SECRET: &str = "SuperSecretCanary987654";

        // 1. Legacy base64 `ss://` with `#fragment` containing `/...@` must NOT leak payload.
        let ss_frag_bypass =
            "ss://YWVzLTI1Ni1nY206U3VwZXJTZWNyZXRDYW5hcnk5ODc2NTRAMjAzLjAuMTEzLjk6ODM4OA#tg/contact@airport";
        let out = redact(ss_frag_bypass);
        assert!(
            !out.contains("YWVzLTI1Ni1nY206"),
            "legacy ss:// base64 payload leaked via #fragment/@: {out}"
        );

        // 2. IPv4 glued after words ending in `[a-fA-F]:` (`src:`, `bind:`, `via:`, `node:`, `fd:`).
        let glued_v4 =
            "src:203.0.113.9 bind:198.51.100.7:8443 via:192.0.2.44 node:10.20.30.40 fd:172.16.5.9";
        let out = redact(glued_v4);
        for leaked in [
            "203.0.113.9",
            "198.51.100.7",
            "192.0.2.44",
            "10.20.30.40",
            "172.16.5.9",
        ] {
            assert!(!out.contains(leaked), "glued IPv4 `{leaked}` leaked: {out}");
        }

        // 3. All-digit 8-group IPv6, uncompressed IPv4-mapped IPv6, and dash-MACs.
        let v6_and_mac = "cmcc 2408:8207:1820:5410:1024:7788:9900:1234 dns 2001:4860:4860:0:0:0:0:8888 mapped 0:0:0:0:0:ffff:203.0.113.9 bssid aa-bb-cc-dd-ee-11 at 12:34:56";
        let out = redact(v6_and_mac);
        assert!(!out.contains("2408:8207"), "all-digit IPv6 leaked: {out}");
        assert!(!out.contains("2001:4860"), "all-digit IPv6 leaked: {out}");
        assert!(
            !out.contains("203.0.113.9"),
            "uncompressed v4-mapped IPv6 leaked: {out}"
        );
        assert!(!out.contains("aa-bb-cc-dd-ee-11"), "dash MAC leaked: {out}");
        assert!(out.contains("12:34:56"), "timestamp must survive: {out}");

        // 4. Escaped quotes in JSON secrets, camelCase/protocol keys, SSID, and URI `#fragment`.
        let secrets = format!(
            "{{\"password\":\"prefix\\\"{SECRET}\",\"obfsPassword\":\"{SECRET}\",\"privateKey\":\"{SECRET}\",\"preSharedKey\":\"{SECRET}\"}}\n\
             pre_shared_key={SECRET} short_id={SECRET} sid={SECRET} ssid=\"{SECRET}\"\n\
             trojan://pw@example.com:443#{SECRET}\n"
        );
        let out = redact(&secrets);
        assert!(!out.contains(SECRET), "secret survived redaction: {out}");

        // 5. Quoted URL with `?query` inside compact JSON must NOT swallow closing quote & fields,
        // and `.raw` source-cache filenames must survive diagnostics.
        let compact_json = r#"{"err":"fetch \"https://a.example/sub?token=123\" failed","state":"Active","cache":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.raw"}"#;
        let out = redact(compact_json);
        assert!(
            out.contains(r#""state":"Active""#),
            "query redactor swallowed JSON structure: {out}"
        );
        assert!(
            out.contains("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.raw"),
            ".raw cache filename should stay diagnostic: {out}"
        );

        // 6. `"http://a;" * k` must NOT collapse the line, and 256 KiB `"ss://a;" * k + "@"`
        // must execute within a deterministic linear byte-visit bound (zero
        // wall-clock VM flake while mathematically rejecting any O(N^2) regression).
        let repeated_http = "http://1.2.3.4/secret;".repeat(2_000);
        let out_http = redact(&repeated_http);
        assert_eq!(
            out_http.matches("/[path-redacted]").count(),
            2_000,
            "semicolon-separated URLs collapsed: len={}",
            out_http.len()
        );

        let mut adversarial = "ss://a;".repeat(37_449);
        adversarial.push('@');
        let (masked_adv, steps) = redact_with_steps(&adversarial);
        assert_eq!(masked_adv.matches("[payload-redacted]").count(), 37_449);
        // Output expands `ss://a;` (7 B) -> `ss://[payload-redacted];` (24 B, ~900 KiB).
        // Five linear passes over `<= 900 KiB` take `< 24 * input_len` visits, whereas
        // an O(N^2) scan over 37,449 URIs takes `> 700,000,000` (`> 2,500 * input_len`).
        assert!(
            steps <= adversarial.len() * 32,
            "256 KiB adversarial ss://...@ redaction took {steps} byte visits for {} input bytes (O(N^2) regression)",
            adversarial.len()
        );

        // 7. Glued `-`/`.` prefixes before opaque schemes, Go `encoding/json` `\u0026`
        // query escapes, escaped-quote/delimited `tag`, `*_key` secrets, trailing `\` before `\n`,
        // and unbracketed v4-mapped IPv6 with `:port`.
        let redteam = format!(
            "parse-vmess://eyJhZGQiOiIyMDMuMC4xMTMuOSIsImlkIjoiU3VwZXJTZWNyZXRDYW5hcnk5ODc2NTQifQ== \
             err.ss://YWVzLTI1Ni1nY206U3VwZXJTZWNyZXRDYW5hcnk5ODc2NTRAMjAzLjAuMTEzLjk6ODM4OA\n\
             {{\"url\":\"https://sub.example/api?a=1\\u0026token={SECRET}\\u0026b=2\",\"ok\":false}}\n\
             nested \\\"tag\\\":\\\"{SECRET}\\\" and (tag={SECRET}) and {{tag:{SECRET}}}\n\
             api_key={SECRET} secret_key=\"{SECRET}\" accessKey={SECRET}\n\
             \\\"password\\\":\\\"{SECRET}\\\\\n\
             peer ::ffff:203.0.113.9:443 done\n"
        );
        let out_rt = redact(&redteam);
        assert!(!out_rt.contains(SECRET), "red-team secret leaked: {out_rt}");
        assert!(
            !out_rt.contains("eyJhZGQi") && !out_rt.contains("YWVzLTI1Ni1nY206"),
            "glued prefix bypassed opaque base64 URI redaction: {out_rt}"
        );
        assert!(
            out_rt.contains(r#""ok":false}"#),
            "Go JSON \\u0026 URI scan swallowed JSON tail: {out_rt}"
        );
        assert!(
            out_rt.contains("(tag=[node-redacted])") && out_rt.contains("{tag:[node-redacted]}"),
            "unquoted tag delimiter swallowed: {out_rt}"
        );
        assert!(
            !out_rt.contains("203.0.113.9"),
            "unbracketed v4-mapped IPv6 with port leaked: {out_rt}"
        );
        assert_eq!(
            out_rt.lines().count(),
            6,
            "escaped-quote assignment before newline swallowed line break: {out_rt:?}"
        );
    }

    #[test]
    fn seeded_canary_zero_leak_idempotency_and_linear_work_property() {
        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn range(&mut self, upper: usize) -> usize {
                (self.next_u64() as usize) % upper
            }
        }

        let mut rng = Rng(0xB062_E907_2026_0003);

        for trial in 0..250 {
            let canary = format!("Canary{trial}x{:016x}", rng.next_u64());
            let mut o1 = 11 + (rng.range(200) as u8);
            if o1 == 127 {
                o1 = 128;
            }
            let o2 = 1 + (rng.range(250) as u8);
            let o3 = 1 + (rng.range(250) as u8);
            let o4 = 1 + (rng.range(250) as u8);
            let ipv4 = format!("{o1}.{o2}.{o3}.{o4}");
            let h1 = 0x2001u16;
            let h2 = 0x0db8 + (rng.range(0x100) as u16);
            let h3 = 0x1000 + (rng.range(0x8000) as u16);
            let ipv6_comp = format!("{h1:x}:{h2:x}:{h3:x}::1");
            let ipv6_digits = format!(
                "2408:8207:{:04}:{:04}:1024:7788:9900:{:04}",
                1000 + rng.range(8999),
                1000 + rng.range(8999),
                1000 + rng.range(8999)
            );
            let mac_colon = format!(
                "{:02x}:{:02x}:{:02x}:dd:ee:{:02x}",
                0x10 + rng.range(0xef),
                0x10 + rng.range(0xef),
                0x10 + rng.range(0xef),
                0x10 + rng.range(0xef)
            );
            let mac_dash = mac_colon.replace(':', "-");
            let domain = format!("sub{:04x}.airport-node.net", rng.range(0xffff));

            // Inject `canary` + network identifiers across all 12 sensitive contexts.
            let sample = format!(
                "12:34:56 [1] vmess://{canary} parse-vmess://{canary} err.ss://{canary}#tg/a@b\n\
                 [2] https://user:{canary}@{domain}/api/{canary}?a=1\\u0026token={canary}#{canary}\n\
                 [3] {{\"password\":\"pre\\\"{canary}\",\"privateKey\":\"{canary}\",\"apiKey\":\"{canary}\"}}\n\
                 [4] nested \\\"secret\\\":\\\"{canary}\\\" and \\\"tag\\\":\\\"{canary}\\\"\n\
                 [5] auth_str={canary} pre_shared_key={canary} short_id={canary} ssid=\"{canary}\"\n\
                 [6] Authorization: Bearer {canary}\n\
                 [7] route (tag={canary}) {{tag:{canary}}} [tag={canary}] beside tag=DIRECT\n\
                 [8] src:{ipv4} fd:{ipv4}:8443 v6 {ipv6_comp} cmcc {ipv6_digits} map ::ffff:{ipv4}:443\n\
                 [9] lladdr {mac_colon} bssid {mac_dash} cookie \"987654321: keep packages.list 0123456789abcdef.raw\n"
            );

            let (redacted, steps) = redact_with_steps(&sample);

            assert!(
                !redacted.contains(&canary),
                "trial {trial}: canary `{canary}` leaked in:\n{redacted}"
            );
            assert!(
                !redacted.contains(&ipv4),
                "trial {trial}: IPv4 `{ipv4}` leaked in:\n{redacted}"
            );
            assert!(
                !redacted.contains(&ipv6_comp) && !redacted.contains(&ipv6_digits),
                "trial {trial}: IPv6 leaked in:\n{redacted}"
            );
            assert!(
                !redacted.contains(&mac_colon) && !redacted.contains(&mac_dash),
                "trial {trial}: MAC leaked in:\n{redacted}"
            );
            assert!(
                !redacted.contains(&domain),
                "trial {trial}: domain `{domain}` leaked in:\n{redacted}"
            );
            assert!(
                redacted.contains("12:34:56")
                    && redacted.contains("tag=DIRECT")
                    && redacted.contains("packages.list")
                    && redacted.contains("0123456789abcdef.raw"),
                "trial {trial}: diagnostic tokens lost in:\n{redacted}"
            );
            assert_eq!(
                redacted.matches('\n').count(),
                sample.matches('\n').count(),
                "trial {trial}: newline count changed"
            );

            // Idempotency: `redact(&redact(x)) == redact(x)`.
            let twice = redact(&redacted);
            assert_eq!(
                twice, redacted,
                "trial {trial}: redaction is not idempotent!\nonce:\n{redacted}\ntwice:\n{twice}"
            );

            // Deterministic linear work bound.
            assert!(
                steps <= sample.len() * 32 + 64,
                "trial {trial}: non-linear step count {steps} for len {}",
                sample.len()
            );
        }
    }

    #[test]
    fn phase3_redaction_fixes_false_negatives_and_stays_idempotent() {
        const S: &str = "TopSecretCanary42";
        let long_key = format!("{}_secret", "very_long_prefix".repeat(4));
        let input = format!(
            "nested \\\"password\\\":\\\"pre\\\\\\\"{S}\\\"\n\
             {{\"private_key\": [\"{S}1\", \"{S}2\"], \"ok\": true}}\n\
             password=\\\"{S}\\\"\n\
             {long_key}={S}\n\
             Cookie: session={S}; theme=dark\n\
             Set-Cookie: sid={S}; HttpOnly\n\
             {{\"key\":\"{S}\",\"certificate_key\":\"{S}\",\"host_key\":\"{S}\",\"shared_key\":\"{S}\",\"credentials\":\"{S}\",\"short_ids\":[\"{S}\"],\"ech_config\":\"{S}\",\"pin_sha256\":\"{S}\",\"cert_sha256\":\"{S}\",\"id_token\":\"{S}\",\"session_uuid\":\"{S}\",\"proxy_auth\":\"{S}\"}}\n\
             -----BEGIN PRIVATE KEY-----\n\
             MIIE{S}BodyLine1\n\
             MIIE{S}BodyLine2\n\
             -----END PRIVATE KEY-----\n\
             SSID: My Home {S} WiFi\n\
             {{\"u\":\"https://a.example/api?x=1\\u003ctag\\u003e\\u0026k={S}\\u0023{S}\"}}\n\
             {{\"e\":\"https:\\/\\/user:{S}@a.example\\/sub\\/{S}?t={S}\"}}\n\
             domains node.myvpn.sh api.example.rs my-node.example.com keep service.sh main.rs README.md libc.so\n\
             addrs 2001:db8::1:51820 2408:8207:1820:5410:1024:7788:9900:1234:443 host.203.0.113.9 a:b:203.0.113.9:8443\n"
        );
        let out = redact(&input);
        assert!(!out.contains(S), "secret leaked:\n{out}");
        assert!(
            out.contains("\"ok\": true"),
            "array redaction ate sibling:\n{out}"
        );
        assert!(out.contains("-----BEGIN PRIVATE KEY-----"), "{out}");
        assert!(out.contains("-----END PRIVATE KEY-----"), "{out}");
        assert!(
            !out.contains("My Home") && !out.contains("WiFi"),
            "SSID with spaces leaked:\n{out}"
        );
        assert!(
            !out.contains("node.myvpn.sh"),
            "multi-label .sh leaked:\n{out}"
        );
        assert!(
            !out.contains("api.example.rs"),
            "multi-label .rs leaked:\n{out}"
        );
        assert!(
            !out.contains("my-node.example.com"),
            "hyphenated domain leaked:\n{out}"
        );
        for keep in ["service.sh", "main.rs", "README.md", "libc.so"] {
            assert!(
                out.contains(keep),
                "diagnostic filename `{keep}` stripped:\n{out}"
            );
        }
        assert!(!out.contains("2001:db8"), "v6:51820 leaked:\n{out}");
        assert!(
            !out.contains("2408:8207"),
            "all-digit v6:443 leaked:\n{out}"
        );
        assert!(out.contains("host.203.x.x.x"), "host.IPv4 leaked:\n{out}");
        assert!(
            out.contains("a:b:203.x.x.x:8443"),
            "a:b:IPv4 leaked:\n{out}"
        );
        assert_eq!(out.matches('\n').count(), input.matches('\n').count());
        assert_eq!(redact(&out), out, "not idempotent:\n{out}");
    }

    #[test]
    fn pem_inline_and_unclosed_prose_and_json_ssid_literals() {
        const S: &str = "PemCanary918273";
        // Inline single-line PEM must redact payload without leaking or entering in_pem.
        let inline =
            format!("-----BEGIN PRIVATE KEY-----MIIE{S}-----END PRIVATE KEY-----\nafter line ok\n");
        let inline_out = redact(&inline);
        assert!(!inline_out.contains(S), "{inline_out}");
        assert!(
            inline_out
                .contains("-----BEGIN PRIVATE KEY-----[pem-redacted]-----END PRIVATE KEY-----"),
            "{inline_out}"
        );
        assert!(inline_out.contains("after line ok"), "{inline_out}");
        assert_eq!(redact(&inline_out), inline_out);

        // Line-start BEGIN with trailing payload (even ending in `-----`) must mask tail.
        let trailing =
            format!("-----BEGIN PRIVATE KEY-----MIIE{S}-----\n-----END PRIVATE KEY-----\nkept\n");
        let trailing_out = redact(&trailing);
        assert!(!trailing_out.contains(S), "{trailing_out}");
        assert!(
            trailing_out.starts_with("-----BEGIN PRIVATE KEY-----[pem-redacted]\n"),
            "{trailing_out}"
        );
        assert!(trailing_out.contains("kept"), "{trailing_out}");
        assert_eq!(redact(&trailing_out), trailing_out);

        // Mid-line prose mentioning a BEGIN marker must NOT wipe subsequent lines.
        let prose =
            "error: expected -----BEGIN CERTIFICATE----- header\nstill visible diagnostic\n";
        let prose_out = redact(prose);
        assert!(
            prose_out.contains("still visible diagnostic"),
            "{prose_out}"
        );

        // JSON null/object/array under `ssid` must stay valid JSON and preserve sibling fields.
        let json_null = r#"{"ssid": null, "error": "timeout"}"#;
        let json_null_out = redact(json_null);
        assert_eq!(json_null_out, json_null);
        let parsed: serde_json::Value =
            serde_json::from_str(&json_null_out).expect("redacted JSON null must stay valid JSON");
        assert!(parsed["ssid"].is_null());
        assert_eq!(parsed["error"], "timeout");

        let json_obj = r#"{"ssid": {"connected": true}, "error": "ok"}"#;
        let json_obj_out = redact(json_obj);
        assert!(
            json_obj_out.contains("\"connected\": true"),
            "{json_obj_out}"
        );
        assert!(json_obj_out.contains("\"error\": \"ok\""), "{json_obj_out}");

        let json_arr = format!(r#"{{"ssid": ["Home{S}", "Guest"], "error": "ok"}}"#);
        let json_arr_out = redact(&json_arr);
        assert!(!json_arr_out.contains(S), "{json_arr_out}");
        assert!(json_arr_out.contains("\"error\": \"ok\""), "{json_arr_out}");

        // Timestamp/log-prefixed multiline PEM is redacted while keeping log tags.
        let prefixed = format!(
            "12-17 06:00:00.123  1000  1000 E sing-box: -----BEGIN PRIVATE KEY-----\n\
             12-17 06:00:00.123  1000  1000 E sing-box: MIIEvQIB{S}BgkqhkiG\n\
             12-17 06:00:00.123  1000  1000 E sing-box: AAAA==\n\
             12-17 06:00:00.123  1000  1000 E sing-box: -----END PRIVATE KEY-----\n\
             12-17 06:00:00.124  1000  1000 I sing-box: resumed ok\n"
        );
        let prefixed_out = redact(&prefixed);
        assert!(!prefixed_out.contains(S), "{prefixed_out}");
        assert!(!prefixed_out.contains("AAAA=="), "{prefixed_out}");
        assert!(
            prefixed_out.contains("E sing-box: -----BEGIN PRIVATE KEY-----"),
            "{prefixed_out}"
        );
        assert!(
            prefixed_out.contains("E sing-box: [pem-redacted]"),
            "{prefixed_out}"
        );
        assert!(
            prefixed_out.contains("E sing-box: -----END PRIVATE KEY-----"),
            "{prefixed_out}"
        );
        assert!(
            prefixed_out.contains("I sing-box: resumed ok"),
            "{prefixed_out}"
        );
        assert_eq!(redact(&prefixed_out), prefixed_out);

        // Unclosed colon-prefixed prose must NOT wipe subsequent non-PEM lines.
        let colon_prose =
            "error: missing: -----BEGIN CERTIFICATE-----\nstill visible diagnostic\nfoo=bar\n";
        let colon_out = redact(colon_prose);
        assert!(
            colon_out.contains("still visible diagnostic"),
            "{colon_out}"
        );
        assert!(colon_out.contains("foo=bar"), "{colon_out}");
        assert_eq!(redact(&colon_out), colon_out);

        // Multiline quoted JSON-array PEM (incl. short unpadded 4/8/12-char final lines).
        let json_pem = format!(
            "  \"key\": [\n    \"-----BEGIN PRIVATE KEY-----\",\n    \"MIIEvQIB{S}BgkqhkiG\",\n    \"ABCD\",\n    \"EFGH1234\",\n    \"IJKL5678MNOP\",\n    \"-----END PRIVATE KEY-----\"\n  ]\n  \"after\": \"kept\"\n"
        );
        let json_pem_out = redact(&json_pem);
        for leaked in [S, "ABCD", "EFGH1234", "IJKL5678MNOP"] {
            assert!(
                !json_pem_out.contains(leaked),
                "leaked {leaked}:\n{json_pem_out}"
            );
        }
        assert!(
            json_pem_out.contains("\"after\": \"kept\""),
            "{json_pem_out}"
        );
        assert_eq!(redact(&json_pem_out), json_pem_out);

        // RFC 1421 encrypted private key (Proc-Type, DEK-Info IV, blank line, body).
        let enc_pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n\
             Proc-Type: 4,ENCRYPTED\n\
             DEK-Info: AES-256-CBC,0123456789ABCDEF{S}\n\
             \n\
             MIIEpAIB{S}AAKCAQEA\n\
             WXYZ\n\
             -----END RSA PRIVATE KEY-----\n\
             after encrypted pem\n"
        );
        let enc_out = redact(&enc_pem);
        assert!(!enc_out.contains(S), "{enc_out}");
        assert!(!enc_out.contains("0123456789ABCDEF"), "{enc_out}");
        assert!(!enc_out.contains("WXYZ"), "{enc_out}");
        assert!(enc_out.contains("Proc-Type: 4,ENCRYPTED"), "{enc_out}");
        assert!(enc_out.contains("DEK-Info: [pem-redacted]"), "{enc_out}");
        assert!(enc_out.contains("after encrypted pem"), "{enc_out}");
        assert_eq!(redact(&enc_out), enc_out);
    }

    #[test]
    fn diagnostic_false_positives_are_preserved_without_weakening_pii_masking() {
        let diag = "\
            ro.build.version.release=16 ro.build.version.sdk=36 ro.product.model=SM-S9180\n\
            sys.boot_completed=1 persist.sys.timezone=UTC net.ipv4.ip_forward=1 vm.memfd_noexec=2 debug.sf.hw=1 dalvik.vm.heapsize=512m\n\
            /proc/config.gz /etc/resolv.conf /system/bin/ip /data/adb/modules/flux/flux.toml\n\
            {\"key\": 0, \"value\": 1, \"ssid\": null, \"auth\": false}\n\
            bssid: aa:bb:cc:dd:ee:11 ok\n\
            addr 0.0.0.0 127.0.0.1:9090 127.0.0.53 198.51.100.1 :: ::1/128 fe80::/64 2001:db8:0:1::2/128\n\
            warn route.rules tls.insecure experimental.clash_api.secret cache_file.path\n\
            leak fe80::1 and 198.51.100.7 and 192.168.1.9 and api.example.com and https://node.example.com/secret\n";
        let out = redact(diag);

        for keep in [
            "ro.build.version.release=16",
            "ro.build.version.sdk=36",
            "ro.product.model=SM-S9180",
            "sys.boot_completed=1",
            "persist.sys.timezone=UTC",
            "net.ipv4.ip_forward=1",
            "vm.memfd_noexec=2",
            "debug.sf.hw=1",
            "dalvik.vm.heapsize=512m",
            "/proc/config.gz",
            "/etc/resolv.conf",
            "{\"key\": 0, \"value\": 1, \"ssid\": null, \"auth\": false}",
            "bssid: [mac-redacted] ok",
            "0.0.0.0",
            "127.0.0.1:9090",
            "127.0.0.53",
            "198.51.100.1",
            ":: ::1/128",
            "fe80::/64",
            "2001:db8:0:1::2/128",
            "route.rules",
            "tls.insecure",
            "experimental.clash_api.secret",
            "cache_file.path",
        ] {
            assert!(
                out.contains(keep),
                "diagnostic token `{keep}` was mangled:\n{out}"
            );
        }

        // JSON line must still parse cleanly as valid JSON.
        let json_line = out.lines().nth(3).expect("json line");
        let parsed: serde_json::Value = serde_json::from_str(json_line)
            .expect("bpftool/status JSON line must remain valid JSON");
        assert_eq!(parsed["key"], 0);
        assert!(parsed["ssid"].is_null());

        // Real PII/hosts on the last line must still be masked.
        for secret in [
            "aa:bb:cc:dd:ee:11",
            "fe80::1",
            "198.51.100.7",
            "192.168.1.9",
            "api.example.com",
            "node.example.com",
            "/secret",
        ] {
            assert!(
                !out.contains(secret),
                "sensitive value `{secret}` leaked:\n{out}"
            );
        }
        assert_eq!(redact(&out), out, "not idempotent:\n{out}");
    }

    #[test]
    fn real_device_bugreport_excerpt_preserves_diagnostics_and_masks_canaries() {
        let excerpt = "\
            === meta.txt ===\n\
            ro.build.version.release: 16\n\
            ro.build.version.sdk: 36\n\
            ro.product.model: SM-S9180\n\
            kernel_config: /proc/config.gz (CONFIG_BPF_SYSCALL=y)\n\
            === observe.txt ===\n\
            8990: from all uidrange 10123-10123 goto 8992 proto 202\n\
            default dev flux0 table 20260 proto 202\n\
            local ::1/128 dev lo proto kernel\n\
            203.0.113.42 via 192.168.1.1 dev wlan0 src 10.20.30.40\n\
            2408:8207:1820:5410:1024:7788:9900:1234 dev rmnet_data0\n\
            bssid: aa:bb:cc:dd:ee:11 ssid: HomeOffice5G\n\
            === bpftool ===\n\
            [{\"key\": 0, \"value\": 42}, {\"key\": 1, \"value\": 0}]\n\
            === status.json ===\n\
            {\"state\":\"Active\",\"traffic\":\"proxied\",\"ssid\": null,\"warnings\":[\"no hijack-dns rule in route.rules\",\"insecure_tls:1 outbound(s) have tls.insecure = true\"]}\n\
            === fluxd.log ===\n\
            clash_api bound 127.0.0.1:9090 (secret=canary-clash-9981)\n\
            sing-box: outbound/trojan[hk-vip-canary-node]: dial tcp 198.51.100.99:443: tls handshake timeout\n\
            fetch https://user:canary-pw-7741@sub.private-provider.invalid/api?token=canary-tok-5532\n\
            Authorization: Bearer canary-bearer-4410\n\
            -----BEGIN PRIVATE KEY-----\n\
            MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCcanaryPemBody\n\
            -----END PRIVATE KEY-----\n";

        let out = redact(excerpt);

        // Diagnostic fidelity: an operator must still be able to triage platform,
        // routing tables, BPF map entries, warnings, and sing-box failure reason.
        for diagnostic in [
            "ro.build.version.release: 16",
            "ro.build.version.sdk: 36",
            "ro.product.model: SM-S9180",
            "/proc/config.gz",
            "proto 202",
            "dev flux0 table 20260",
            "::1/128",
            "dev wlan0",
            "dev rmnet_data0",
            "bssid: [mac-redacted]",
            "{\"key\": 0, \"value\": 42}",
            "\"ssid\": null",
            "route.rules",
            "tls.insecure",
            "127.0.0.1:9090",
            "tls handshake timeout",
        ] {
            assert!(
                out.contains(diagnostic),
                "real-device diagnostic `{diagnostic}` was blinded:\n{out}"
            );
        }

        // BPF JSON and status JSON lines must remain syntactically valid JSON.
        let bpftool_line = out
            .lines()
            .find(|line| line.starts_with("[{\"key\":"))
            .expect("bpftool JSON line preserved");
        let bpftool_val: serde_json::Value =
            serde_json::from_str(bpftool_line).expect("bpftool output must stay valid JSON");
        assert_eq!(bpftool_val[0]["key"], 0);
        assert_eq!(bpftool_val[0]["value"], 42);

        let status_line = out
            .lines()
            .find(|line| line.starts_with("{\"state\":\"Active\""))
            .expect("status JSON line preserved");
        let status_val: serde_json::Value =
            serde_json::from_str(status_line).expect("status.json line must stay valid JSON");
        assert!(status_val["ssid"].is_null());

        // Zero canary leakage across IPs, MACs, SSID, secrets, URLs, domains, PEM.
        for canary in [
            "203.0.113.42",
            "192.168.1.1",
            "10.20.30.40",
            "2408:8207",
            "aa:bb:cc:dd:ee:11",
            "HomeOffice5G",
            "canary-clash-9981",
            "198.51.100.99",
            "canary-pw-7741",
            "private-provider.invalid",
            "canary-tok-5532",
            "canary-bearer-4410",
            "canaryPemBody",
        ] {
            assert!(
                !out.contains(canary),
                "canary `{canary}` leaked in redacted bugreport:\n{out}"
            );
        }

        assert_eq!(redact(&out), out, "golden redaction must be idempotent");
    }
}
