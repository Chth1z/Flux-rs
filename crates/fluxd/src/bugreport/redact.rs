//! Zero-allocation-fast-path, strictly `O(N)` privacy redaction engine for
//! `fluxd bugreport` (`docs/spec/interaction.md` §27.4).
//!
//! Each per-line pass operates over `Cow<'a, str>` with lazy allocation on
//! first actual modification, stack-only token classifiers, and deterministic
//! byte-visit accounting so algorithmic complexity can be proven without
//! wall-clock timing flakes (`docs/spec/blueprint.md` §15.3).

use std::borrow::Cow;

const SAFE_TAGS: [&str; 15] = [
    "DIRECT", "REJECT", "PROXY", "GLOBAL", "AUTO", "dns-out", "dns-in", "block", "fakeip", "dns",
    "HK", "TW", "JP", "SG", "US",
];

const DIAGNOSTIC_FILENAMES: [&str; 10] = [
    "packages.list",
    "control.sock",
    "daemon.lock",
    "supervisor.lock",
    "sing-box.db",
    "module.prop",
    "settings_global.xml",
    "flux.toml.original",
    "advanced.toml.original",
    "service.log",
];

const DIAGNOSTIC_EXTENSIONS: [&str; 20] = [
    "json", "toml", "log", "txt", "zip", "srs", "rs", "md", "so", "list", "sock", "lock", "db",
    "prop", "xml", "original", "sh", "cfg", "conf", "raw",
];

/// Masks IPv4 (keeping the first octet), MAC-like, IPv6-like and quoted
/// decimal NFLOG-cookie tokens, plus URI payloads/userinfo/paths/queries/fragments,
/// credential headers/assignments, domain-like tokens, and custom node tags.
pub fn redact(text: &str) -> String {
    redact_with_steps(text).0
}

pub(crate) fn redact_with_steps(text: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut steps = 0usize;
    for line in text.split_inclusive('\n') {
        let p1 = redact_uris(line, &mut steps);
        let p2 = redact_assignments(p1.as_ref(), &mut steps);
        let p3 = redact_tags(p2.as_ref(), &mut steps);
        let p4 = redact_line_addrs(p3.as_ref(), &mut steps);
        redact_domains_into(p4.as_ref(), &mut out, &mut steps);
    }
    (out, steps)
}

fn ensure_buf<'a>(buf: &'a mut Option<String>, line: &str, copied_up_to: usize) -> &'a mut String {
    buf.get_or_insert_with(|| {
        let mut s = String::with_capacity(line.len() + 32);
        s.push_str(&line[..copied_up_to]);
        s
    })
}

fn finish_cow<'a>(buf: Option<String>, line: &'a str, copied_up_to: usize) -> Cow<'a, str> {
    match buf {
        Some(mut out) => {
            if copied_up_to < line.len() {
                out.push_str(&line[copied_up_to..]);
            }
            Cow::Owned(out)
        }
        None => Cow::Borrowed(line),
    }
}

fn is_uri_stop_byte(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b')' | b'>' | b',' | b';' | b'}')
}

fn is_json_uri_escape(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && (bytes[..6].eq_ignore_ascii_case(b"\\u0026")
            || bytes[..6].eq_ignore_ascii_case(b"\\u003d"))
}

fn is_known_uri_scheme(s: &str) -> bool {
    s.eq_ignore_ascii_case("http")
        || s.eq_ignore_ascii_case("https")
        || s.eq_ignore_ascii_case("vmess")
        || s.eq_ignore_ascii_case("vless")
        || s.eq_ignore_ascii_case("trojan")
        || s.eq_ignore_ascii_case("ss")
        || s.eq_ignore_ascii_case("ssr")
        || s.eq_ignore_ascii_case("hysteria")
        || s.eq_ignore_ascii_case("hysteria2")
        || s.eq_ignore_ascii_case("hy2")
        || s.eq_ignore_ascii_case("tuic")
        || s.eq_ignore_ascii_case("socks")
        || s.eq_ignore_ascii_case("socks4")
        || s.eq_ignore_ascii_case("socks4a")
        || s.eq_ignore_ascii_case("socks5")
        || s.eq_ignore_ascii_case("socks5h")
        || s.eq_ignore_ascii_case("wireguard")
        || s.eq_ignore_ascii_case("wg")
        || s.eq_ignore_ascii_case("anytls")
        || s.eq_ignore_ascii_case("ws")
        || s.eq_ignore_ascii_case("wss")
}

/// Single-pass `O(N)` URI redactor masking opaque payloads (`vmess://`,
/// `ssr://`, legacy `@`-less `ss://`), authority `userinfo@`, non-`/` paths,
/// `?query` strings, and non-standard `#fragment` node tags without swallowing
/// surrounding JSON/log delimiters.
fn redact_uris<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    if !line.contains("://") {
        *steps += line.len();
        return Cow::Borrowed(line);
    }
    let bytes = line.as_bytes();
    let mut buf: Option<String> = None;
    let mut copied = 0usize;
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
            if bytes[s_end..].starts_with(b"://") {
                let mut scheme_start = i;
                if let Some(dot) = line[i..s_end].rfind("..") {
                    let candidate = i + dot + 2;
                    let candidate = line[candidate..s_end]
                        .find(|c: char| c.is_ascii_alphabetic())
                        .map(|off| candidate + off)
                        .unwrap_or(i);
                    if candidate > i {
                        scheme_start = candidate;
                    }
                }
                if let Some(sep) = line[scheme_start..s_end].rfind(['.', '-', '+']) {
                    let candidate = scheme_start + sep + 1;
                    if candidate < s_end && is_known_uri_scheme(&line[candidate..s_end]) {
                        scheme_start = candidate;
                    }
                }
                let scheme = &line[scheme_start..s_end];
                let tail_scheme = scheme.rsplit(['.', '-', '+']).next().unwrap_or(scheme);
                let body_start = s_end + 3;
                let mut end = body_start;
                let mut bracket_depth = 0usize;
                while end < bytes.len() && !is_uri_stop_byte(bytes[end]) {
                    *steps += 1;
                    if bytes[end] == b'\\' {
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
                let (no_frag, frag) = match body.find('#') {
                    Some(h) => (&body[..h], Some(&body[h + 1..])),
                    None => (body, None),
                };
                let (authority_and_path, query) = match no_frag.find('?') {
                    Some(q) => (&no_frag[..q], Some(&no_frag[q + 1..])),
                    None => (no_frag, None),
                };
                let (authority, path) = match authority_and_path.find('/') {
                    Some(sl) => (&authority_and_path[..sl], Some(&authority_and_path[sl..])),
                    None => (authority_and_path, None),
                };

                let is_opaque = tail_scheme.eq_ignore_ascii_case("vmess")
                    || tail_scheme.eq_ignore_ascii_case("ssr")
                    || (tail_scheme.eq_ignore_ascii_case("ss") && !authority.contains('@'));

                let needs_change = if is_opaque {
                    body != "[payload-redacted]"
                } else {
                    authority
                        .rfind('@')
                        .is_some_and(|at| &authority[..at] != "[userinfo-redacted]")
                        || path.is_some_and(|p| {
                            p.len() > 1
                                && p != "/[path-redacted]"
                                && !tail_scheme.eq_ignore_ascii_case("file")
                        })
                        || query.is_some_and(|q| q != "[query-redacted]")
                        || frag.is_some_and(|f| {
                            !f.is_empty() && f != "[node-redacted]" && !SAFE_TAGS.contains(&f)
                        })
                };

                if needs_change {
                    let out = ensure_buf(&mut buf, line, copied);
                    out.push_str(&line[copied..body_start]);
                    if is_opaque {
                        out.push_str("[payload-redacted]");
                    } else {
                        if let Some(at) = authority.rfind('@') {
                            out.push_str("[userinfo-redacted]@");
                            out.push_str(&authority[at + 1..]);
                        } else {
                            out.push_str(authority);
                        }
                        if let Some(p) = path {
                            if p.len() > 1 && !tail_scheme.eq_ignore_ascii_case("file") {
                                out.push_str("/[path-redacted]");
                            } else {
                                out.push_str(p);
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
                    copied = end;
                }
                i = end;
                continue;
            }
            i = s_end;
            continue;
        }
        i += utf8_len(bytes[i]).min(bytes.len() - i);
    }
    finish_cow(buf, line, copied)
}

fn is_secret_key(raw: &str) -> (bool, bool) {
    let mut norm = [0u8; 40];
    let mut len = 0usize;
    for b in raw.bytes() {
        if b == b'_' || b == b'-' {
            continue;
        }
        if len >= norm.len() {
            return (false, false);
        }
        norm[len] = b.to_ascii_lowercase();
        len += 1;
    }
    let key = &norm[..len];
    let is_auth_header = key.ends_with(b"authorization");
    let matched = is_auth_header
        || matches!(
            key,
            b"password"
                | b"passwd"
                | b"passphrase"
                | b"secret"
                | b"token"
                | b"uuid"
                | b"auth"
                | b"authstr"
                | b"publickey"
                | b"privatekey"
                | b"presharedkey"
                | b"apikey"
                | b"secretkey"
                | b"accesskey"
                | b"authkey"
                | b"clientkey"
                | b"licensekey"
                | b"sessionkey"
                | b"masterkey"
                | b"encryptionkey"
                | b"signingkey"
                | b"hmackey"
                | b"psk"
                | b"pbk"
                | b"shortid"
                | b"sid"
                | b"ssid"
        )
        || key.ends_with(b"password")
        || key.ends_with(b"passphrase")
        || key.ends_with(b"secret")
        || key.ends_with(b"privatekey")
        || key.ends_with(b"publickey")
        || key.ends_with(b"presharedkey")
        || key.ends_with(b"apikey")
        || key.ends_with(b"secretkey")
        || key.ends_with(b"accesskey")
        || key.ends_with(b"authkey")
        || key.ends_with(b"shortid")
        || key.ends_with(b"ssid")
        || key.ends_with(b"authtoken")
        || key.ends_with(b"accesstoken")
        || key.ends_with(b"apitoken")
        || key.ends_with(b"refreshtoken")
        || key.ends_with(b"bearertoken");
    (matched, is_auth_header)
}

fn redact_assignments<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    let bytes = line.as_bytes();
    if !bytes.iter().any(|&b| b == b':' || b == b'=') {
        *steps += bytes.len();
        return Cow::Borrowed(line);
    }
    let mut buf: Option<String> = None;
    let mut copied = 0usize;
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
                let mut j = k_end;
                let mut escaped_key_quote = false;
                if j + 1 < bytes.len() && bytes[j] == b'\\' && matches!(bytes[j + 1], b'"' | b'\'')
                {
                    escaped_key_quote = true;
                    j += 2;
                } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                    j += 1;
                }
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    *steps += 1;
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b':' | b'=') {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        *steps += 1;
                        j += 1;
                    }
                    let val_prefix_end = j;
                    if escaped_key_quote
                        && j + 1 < bytes.len()
                        && bytes[j] == b'\\'
                        && matches!(bytes[j + 1], b'"' | b'\'')
                    {
                        let quote = bytes[j + 1];
                        j += 2;
                        let inner_start = j;
                        let mut closed = false;
                        while j < bytes.len() && bytes[j] != b'\n' {
                            *steps += 1;
                            if bytes[j] == b'\\' {
                                if j + 1 < bytes.len() && bytes[j + 1] == quote {
                                    closed = true;
                                    break;
                                }
                                j += 1;
                                if j < bytes.len() && bytes[j] != b'\n' {
                                    j += 1;
                                }
                                continue;
                            }
                            if bytes[j] == quote {
                                break;
                            }
                            j += 1;
                        }
                        if &line[inner_start..j] != "[credential-redacted]" {
                            let out = ensure_buf(&mut buf, line, copied);
                            out.push_str(&line[copied..val_prefix_end]);
                            out.push('\\');
                            out.push(quote as char);
                            out.push_str("[credential-redacted]");
                            if closed {
                                out.push('\\');
                                out.push(quote as char);
                            }
                            if closed {
                                j += 2;
                            }
                            copied = j;
                        } else if closed {
                            j += 2;
                        }
                    } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                        let quote = bytes[j];
                        j += 1;
                        let inner_start = j;
                        while j < bytes.len() && bytes[j] != b'\n' {
                            *steps += 1;
                            if bytes[j] == b'\\' {
                                j += 1;
                                if j < bytes.len() && bytes[j] != b'\n' {
                                    j += 1;
                                }
                                continue;
                            }
                            if bytes[j] == quote {
                                break;
                            }
                            j += 1;
                        }
                        let has_close = j < bytes.len() && bytes[j] == quote;
                        if &line[inner_start..j] != "[credential-redacted]" {
                            let out = ensure_buf(&mut buf, line, copied);
                            out.push_str(&line[copied..val_prefix_end]);
                            out.push(quote as char);
                            out.push_str("[credential-redacted]");
                            if has_close {
                                out.push(quote as char);
                            }
                            if has_close {
                                j += 1;
                            }
                            copied = j;
                        } else if has_close {
                            j += 1;
                        }
                    } else if is_auth_header {
                        let inner_start = j;
                        while j < bytes.len() && !matches!(bytes[j], b'\r' | b'\n') {
                            *steps += 1;
                            j += 1;
                        }
                        if &line[inner_start..j] != "[credential-redacted]" {
                            let out = ensure_buf(&mut buf, line, copied);
                            out.push_str(&line[copied..val_prefix_end]);
                            out.push_str("[credential-redacted]");
                            copied = j;
                        }
                    } else {
                        let inner_start = j;
                        let mut bracket_depth = 0usize;
                        while j < bytes.len() && !bytes[j].is_ascii_whitespace() {
                            *steps += 1;
                            if bytes[j] == b'[' {
                                bracket_depth += 1;
                                j += 1;
                                continue;
                            }
                            if bytes[j] == b']' {
                                if bracket_depth == 0 {
                                    break;
                                }
                                bracket_depth -= 1;
                                j += 1;
                                continue;
                            }
                            if matches!(bytes[j], b',' | b'}' | b')' | b';' | b'"' | b'\'' | b'\\')
                            {
                                break;
                            }
                            j += 1;
                        }
                        if &line[inner_start..j] != "[credential-redacted]" {
                            let out = ensure_buf(&mut buf, line, copied);
                            out.push_str(&line[copied..val_prefix_end]);
                            out.push_str("[credential-redacted]");
                            copied = j;
                        }
                    }
                    i = j;
                    continue;
                }
            }
            i = k_end;
            continue;
        }
        i += utf8_len(bytes[i]).min(bytes.len() - i);
    }
    finish_cow(buf, line, copied)
}

fn redact_tags<'a>(line: &'a str, steps: &mut usize) -> Cow<'a, str> {
    let bytes = line.as_bytes();
    if bytes.len() < 4 || !bytes.iter().any(|&b| b == b':' || b == b'=') {
        *steps += bytes.len();
        return Cow::Borrowed(line);
    }
    let mut buf: Option<String> = None;
    let mut copied = 0usize;
    let mut i = 0;

    while i < bytes.len() {
        *steps += 1;
        if key_at(bytes, i, b"tag") {
            let mut j = i + 3;
            let mut escaped_key_quote = false;
            if j + 1 < bytes.len() && bytes[j] == b'\\' && matches!(bytes[j + 1], b'"' | b'\'') {
                escaped_key_quote = true;
                j += 2;
            } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                *steps += 1;
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    *steps += 1;
                    j += 1;
                }
                let val_prefix_end = j;
                if escaped_key_quote
                    && j + 1 < bytes.len()
                    && bytes[j] == b'\\'
                    && matches!(bytes[j + 1], b'"' | b'\'')
                {
                    let quote = bytes[j + 1];
                    j += 2;
                    let start = j;
                    let mut closed = false;
                    while j < bytes.len() && bytes[j] != b'\n' {
                        *steps += 1;
                        if bytes[j] == b'\\' {
                            if j + 1 < bytes.len() && bytes[j + 1] == quote {
                                closed = true;
                                break;
                            }
                            j += 1;
                            if j < bytes.len() && bytes[j] != b'\n' {
                                j += 1;
                            }
                            continue;
                        }
                        if bytes[j] == quote {
                            break;
                        }
                        j += 1;
                    }
                    let tag = &line[start..j];
                    if tag != "[node-redacted]" && !SAFE_TAGS.contains(&tag) {
                        let out = ensure_buf(&mut buf, line, copied);
                        out.push_str(&line[copied..val_prefix_end]);
                        out.push('\\');
                        out.push(quote as char);
                        out.push_str("[node-redacted]");
                        if closed {
                            out.push('\\');
                            out.push(quote as char);
                            j += 2;
                        }
                        copied = j;
                    } else if closed {
                        j += 2;
                    }
                    i = j;
                    continue;
                }

                let quoted = j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'');
                let quote = if quoted { Some(bytes[j]) } else { None };
                if quoted {
                    j += 1;
                }
                let start = j;
                let mut bracket_depth = 0usize;
                while j < bytes.len() && bytes[j] != b'\n' {
                    *steps += 1;
                    if let Some(quote) = quote {
                        if bytes[j] == b'\\' {
                            j += 1;
                            if j < bytes.len() && bytes[j] != b'\n' {
                                j += 1;
                            }
                            continue;
                        }
                        if bytes[j] == quote {
                            break;
                        }
                    } else if bytes[j] == b'[' {
                        bracket_depth += 1;
                    } else if bytes[j] == b']' {
                        if bracket_depth == 0 {
                            break;
                        }
                        bracket_depth -= 1;
                    } else if bytes[j].is_ascii_whitespace()
                        || matches!(bytes[j], b',' | b'}' | b')' | b';' | b'"' | b'\'' | b'\\')
                    {
                        break;
                    }
                    j += 1;
                }
                let tag = &line[start..j];
                let has_close = quote.is_some_and(|q| j < bytes.len() && bytes[j] == q);
                if tag != "[node-redacted]" && !SAFE_TAGS.contains(&tag) {
                    let out = ensure_buf(&mut buf, line, copied);
                    out.push_str(&line[copied..val_prefix_end]);
                    if let Some(q) = quote {
                        out.push(q as char);
                    }
                    out.push_str("[node-redacted]");
                    if let Some(q) = quote {
                        if has_close {
                            out.push(q as char);
                            j += 1;
                        }
                    }
                    copied = j;
                } else if has_close {
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        i += utf8_len(bytes[i]).min(bytes.len() - i);
    }
    finish_cow(buf, line, copied)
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
    if i + 17 > bytes.len() {
        return false;
    }
    if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'-') {
        return false;
    }
    if i + 17 < bytes.len() && (bytes[i + 17].is_ascii_alphanumeric() || bytes[i + 17] == b'-') {
        return false;
    }
    for (idx, &byte) in bytes[i..i + 17].iter().enumerate() {
        if idx % 3 == 2 {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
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
    let mut buf: Option<String> = None;
    let mut copied = 0usize;
    let mut i = 0;

    while i < bytes.len() {
        *steps += 1;
        if bytes[i] == b'"' {
            let quote_pos = i;
            i += 1;
            let digits = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                *steps += 1;
                i += 1;
            }
            if i - digits >= 6 && bytes.get(i) == Some(&b':') {
                let out = ensure_buf(&mut buf, line, copied);
                out.push_str(&line[copied..=quote_pos]);
                out.push_str("[cookie-redacted]:");
                i += 1;
                copied = i;
                continue;
            }
            i = digits;
            continue;
        }
        if is_dash_mac_at(bytes, i) {
            let out = ensure_buf(&mut buf, line, copied);
            out.push_str(&line[copied..i]);
            out.push_str("[mac-redacted]");
            i += 17;
            copied = i;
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
        let token = &line[start..i];
        if write_masked_addr(token, &mut buf, line, copied, start) {
            copied = i;
        }
    }
    finish_cow(buf, line, copied)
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

fn write_masked_addr(
    token: &str,
    buf: &mut Option<String>,
    line: &str,
    copied: usize,
    token_start: usize,
) -> bool {
    let (leading_colon, core) = if token.starts_with(':') && !token.starts_with("::") {
        (true, &token[1..])
    } else {
        (false, token)
    };
    let mut trimmed = core.trim_end_matches('.');
    if trimmed.ends_with(":::") || (trimmed.ends_with(':') && !trimmed.ends_with("::")) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    if trimmed.is_empty() {
        return false;
    }
    let trail = &core[trimmed.len()..];

    if let Some(mask) = classify_trimmed_address(trimmed) {
        let out = ensure_buf(buf, line, copied);
        out.push_str(&line[copied..token_start]);
        if leading_colon {
            out.push(':');
        }
        mask.write_into(out);
        out.push_str(trail);
        return true;
    }

    if let Some((prefix, rest)) = trimmed.split_once(':') {
        if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_hexdigit()) && !rest.is_empty() {
            if let Some(mask) = classify_trimmed_address(rest) {
                let out = ensure_buf(buf, line, copied);
                out.push_str(&line[copied..token_start]);
                if leading_colon {
                    out.push(':');
                }
                out.push_str(prefix);
                out.push(':');
                mask.write_into(out);
                out.push_str(trail);
                return true;
            }
        }
    }
    false
}

fn classify_trimmed_address(trimmed: &str) -> Option<AddrMask<'_>> {
    if let Some((first_octet, port)) = parse_ipv4_parts(trimmed) {
        return Some(AddrMask::Ipv4 { first_octet, port });
    }
    if is_mac(trimmed) {
        return Some(AddrMask::Mac);
    }
    if is_ipv6_like(trimmed) {
        return Some(AddrMask::Ipv6);
    }
    None
}

/// Zero-allocation `a.b.c.d[:port]` validator returning `(first_octet, port)`.
fn parse_ipv4_parts(token: &str) -> Option<(&str, Option<&str>)> {
    let (addr, port) = match token.split_once(':') {
        Some((addr, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (addr, Some(port))
        }
        Some(_) => return None,
        None => (token, None),
    };
    let mut octets = addr.split('.');
    let first = octets.next()?;
    let second = octets.next()?;
    let third = octets.next()?;
    let fourth = octets.next()?;
    if octets.next().is_some() {
        return None;
    }
    for octet in [first, second, third, fourth] {
        if octet.is_empty()
            || octet.len() > 3
            || !octet.bytes().all(|b| b.is_ascii_digit())
            || octet.parse::<u32>().ok()? > 255
        {
            return None;
        }
    }
    Some((first, port))
}

/// Zero-allocation six `:`-separated two-hex-digit MAC check.
fn is_mac(token: &str) -> bool {
    if token.len() != 17 {
        return false;
    }
    for (idx, &b) in token.as_bytes().iter().enumerate() {
        if idx % 3 == 2 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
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
        if has_dot && is_domain_like(token) {
            out.push_str("[domain-redacted]");
        } else {
            out.push_str(token);
        }
    }
}

fn is_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

/// Zero-allocation domain/package-name detector.
fn is_domain_like(token: &str) -> bool {
    let token = token.trim_matches(|character| matches!(character, '.' | '-' | '_'));
    if !token.as_bytes().contains(&b'.') {
        return false;
    }
    let mut label_count = 0usize;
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
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 {
        return false;
    }
    if DIAGNOSTIC_FILENAMES
        .iter()
        .any(|known| token.eq_ignore_ascii_case(known))
    {
        return false;
    }
    if DIAGNOSTIC_EXTENSIONS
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
        let input = "peer 192.168.1.5:8443 via fe80::1 mac aa:bb:cc:dd:ee:11 cookie \"123456789: at 12:34:56 host api.example.com package com.example.app template.json\n\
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
        assert!(!out.contains("fe80::"), "{out}");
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
            "template.json",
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
        // must execute within a deterministic linear byte-visit bound (blueprint §15.3 —
        // zero wall-clock VM flake while mathematically rejecting any O(N^2) regression).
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
            let o1 = 11 + (rng.range(200) as u8);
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
}
