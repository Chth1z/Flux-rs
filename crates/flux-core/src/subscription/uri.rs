//! Zero-dependency RFC 3986 URI parser, percent-decoder, form-urlencoded query
//! codec, and sing-box proxy outbound URI decoders.

use std::borrow::Cow;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_json::{Map, Number, Value};

use super::decode_base64_text;

/// Zero-dependency parsed hierarchical URI (`<scheme>://[userinfo@]host[:port][/path][?query][#fragment]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedUri<'a> {
    scheme: String,
    username: &'a str,
    password: Option<&'a str>,
    host: String,
    port: Option<u16>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

impl<'a> ParsedUri<'a> {
    /// Parses and validates a hierarchical URI without external crates.
    pub(crate) fn parse(input: &'a str) -> Result<Self, &'static str> {
        if input.is_empty() {
            return Err("URI is empty");
        }
        if input.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err("URI contains control characters");
        }
        let (raw_scheme, rest) = input
            .split_once("://")
            .ok_or("URI has no scheme separator")?;
        if raw_scheme.is_empty()
            || !raw_scheme.as_bytes()[0].is_ascii_alphabetic()
            || !raw_scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err("invalid URI scheme");
        }
        let scheme = raw_scheme.to_ascii_lowercase();

        let (before_frag, fragment) = match rest.split_once('#') {
            Some((head, frag)) => (head, Some(frag)),
            None => (rest, None),
        };
        if before_frag.as_bytes().contains(&b' ') {
            return Err("URI contains unencoded spaces");
        }
        let (authority_and_path, query) = match before_frag.split_once('?') {
            Some((head, q)) => (head, Some(q)),
            None => (before_frag, None),
        };
        let (authority, path) = match authority_and_path.find('/') {
            Some(slash) => (&authority_and_path[..slash], &authority_and_path[slash..]),
            None => (authority_and_path, ""),
        };
        if authority.as_bytes().contains(&b'\\') {
            return Err("URI authority contains backslash");
        }

        let (username, password, host_port) = match authority.rfind('@') {
            Some(at) => {
                let raw_userinfo = &authority[..at];
                let host_port = &authority[at + 1..];
                match raw_userinfo.split_once(':') {
                    Some(("", "")) => ("", None, host_port),
                    Some((u, p)) => (u, Some(p), host_port),
                    None => (raw_userinfo, None, host_port),
                }
            }
            None => ("", None, authority),
        };

        if host_port.is_empty() {
            return Err("URI has no host");
        }
        let (host, port) = parse_host_port(host_port)?;

        Ok(Self {
            scheme,
            username,
            password,
            host,
            port,
            path,
            query,
            fragment,
        })
    }

    pub(crate) fn scheme(&self) -> &str {
        &self.scheme
    }

    pub(crate) fn username(&self) -> &'a str {
        self.username
    }

    pub(crate) fn password(&self) -> Option<&'a str> {
        self.password
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) fn port(&self) -> Option<u16> {
        self.port
    }

    pub(crate) fn path(&self) -> &'a str {
        self.path
    }

    pub(crate) fn fragment(&self) -> Option<&'a str> {
        self.fragment
    }

    fn raw_query_pairs(&self) -> RawQueryIter<'a> {
        RawQueryIter {
            remaining: self.query.unwrap_or(""),
        }
    }
}

fn parse_host_port(host_port: &str) -> Result<(String, Option<u16>), &'static str> {
    if let Some(after_open) = host_port.strip_prefix('[') {
        let close = after_open.find(']').ok_or("unclosed IPv6 bracket")?;
        let ipv6_str = &after_open[..close];
        let tail = &after_open[close + 1..];
        let addr: Ipv6Addr = ipv6_str.parse().map_err(|_| "invalid IPv6 literal")?;
        let port = parse_port_suffix(tail)?;
        return Ok((addr.to_string(), port));
    }
    if host_port.contains('[') || host_port.contains(']') {
        return Err("malformed bracket in host");
    }
    let (raw_host, port) = match host_port.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return Err("unbracketed IPv6 literal");
            }
            (h, parse_port_str(p)?)
        }
        None => (host_port, None),
    };
    let host = validate_host_name_or_ipv4(raw_host)?;
    Ok((host, port))
}

fn parse_port_suffix(tail: &str) -> Result<Option<u16>, &'static str> {
    if tail.is_empty() {
        return Ok(None);
    }
    let port_str = tail
        .strip_prefix(':')
        .ok_or("unexpected characters after IPv6 literal")?;
    parse_port_str(port_str)
}

fn parse_port_str(port_str: &str) -> Result<Option<u16>, &'static str> {
    if port_str.is_empty() {
        return Ok(None);
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("port is not decimal digits");
    }
    let port: u16 = port_str.parse().map_err(|_| "port out of u16 range")?;
    Ok(Some(port))
}

fn validate_host_name_or_ipv4(raw_host: &str) -> Result<String, &'static str> {
    if raw_host.is_empty() {
        return Err("empty host");
    }
    let decoded = percent_decode_strict_utf8(raw_host)?;
    if decoded.is_empty() {
        return Err("empty host");
    }
    if decoded.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7F
            || matches!(
                b,
                b'#' | b'%'
                    | b'/'
                    | b':'
                    | b'<'
                    | b'>'
                    | b'?'
                    | b'@'
                    | b'['
                    | b'\\'
                    | b']'
                    | b'^'
                    | b'|'
            )
    }) {
        return Err("invalid characters in host");
    }
    let trimmed = decoded.strip_suffix('.').unwrap_or(&decoded);
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
    {
        return Err("malformed domain labels");
    }
    // WHATWG §3.5 / RFC 3986 rule: if the final label is purely decimal digits
    // or a `0x`/`0X` hex number, the host is an IPv4 candidate and must parse
    // as a canonical 4-octet `Ipv4Addr`.
    let last_label = trimmed.rsplit('.').next().unwrap_or(trimmed);
    let is_hex_number = (last_label.starts_with("0x") || last_label.starts_with("0X"))
        && last_label[2..].bytes().all(|b| b.is_ascii_hexdigit());
    if last_label.bytes().all(|b| b.is_ascii_digit()) || is_hex_number {
        let addr: Ipv4Addr = decoded.parse().map_err(|_| "invalid IPv4 address")?;
        return Ok(addr.to_string());
    }
    Ok(decoded.to_ascii_lowercase())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_strict_utf8(raw: &str) -> Result<Cow<'_, str>, &'static str> {
    if !raw.as_bytes().contains(&b'%') {
        return Ok(Cow::Borrowed(raw));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .map(Cow::Owned)
        .map_err(|_| "host percent-encoding is not valid UTF-8")
}

/// Percent-decodes a URI component (preserving literal `+`), replacing invalid
/// UTF-8 sequences with `U+FFFD`.
pub(crate) fn decode_url_component(raw: &str) -> String {
    percent_decode_bytes(raw, false).into_owned()
}

fn percent_decode_bytes(raw: &str, plus_as_space: bool) -> Cow<'_, str> {
    let bytes = raw.as_bytes();
    if !bytes
        .iter()
        .any(|&b| b == b'%' || (plus_as_space && b == b'+'))
    {
        return Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

struct RawQueryIter<'a> {
    remaining: &'a str,
}

impl<'a> Iterator for RawQueryIter<'a> {
    type Item = (&'a str, &'a str);

    fn next(&mut self) -> Option<Self::Item> {
        while !self.remaining.is_empty() {
            let (segment, rest) = match self.remaining.split_once('&') {
                Some((seg, rest)) => (seg, rest),
                None => (self.remaining, ""),
            };
            self.remaining = rest;
            if segment.is_empty() {
                continue;
            }
            return Some(segment.split_once('=').unwrap_or((segment, "")));
        }
        None
    }
}

/// Streaming `application/x-www-form-urlencoded` key-value iterator.
pub(crate) struct FormUrlEncodedIter<'a> {
    raw: RawQueryIter<'a>,
}

impl<'a> Iterator for FormUrlEncodedIter<'a> {
    type Item = (Cow<'a, str>, Cow<'a, str>);

    fn next(&mut self) -> Option<Self::Item> {
        self.raw
            .next()
            .map(|(k, v)| (percent_decode_bytes(k, true), percent_decode_bytes(v, true)))
    }
}

pub(crate) fn parse_form_urlencoded(query: &str) -> FormUrlEncodedIter<'_> {
    FormUrlEncodedIter {
        raw: RawQueryIter { remaining: query },
    }
}

fn encode_form_component(input: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
}

fn serialize_form_pairs(pairs: &[(Cow<'_, str>, Cow<'_, str>)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        encode_form_component(k, &mut out);
        out.push('=');
        encode_form_component(v, &mut out);
    }
    out
}

pub(super) fn parse_uri(line: &str) -> Result<Value, String> {
    parse_uri_with_policy(line, true)
}

pub(super) fn parse_uri_with_policy(
    line: &str,
    allow_unauthenticated_http: bool,
) -> Result<Value, String> {
    let scheme = line
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
        .ok_or_else(|| "URI has no scheme separator".to_string())?;
    match scheme.as_str() {
        "vmess" => parse_vmess(line),
        "ss" => parse_shadowsocks(line),
        "hy2" => parse_url_outbound(line, "hysteria2", allow_unauthenticated_http),
        "socks5" | "socks5h" => parse_url_outbound(line, "socks", allow_unauthenticated_http),
        "vless" | "trojan" | "hysteria" | "hysteria2" | "tuic" | "socks" | "http" | "https" => {
            parse_url_outbound(line, &scheme, allow_unauthenticated_http)
        }
        _ => Err(format!("unsupported URI scheme '{scheme}'")),
    }
}

fn parse_vmess(line: &str) -> Result<Value, String> {
    let encoded = line
        .split_once("://")
        .map(|(_, encoded)| encoded)
        .ok_or_else(|| "invalid vmess scheme".to_string())?;
    let (encoded_payload, fragment) = encoded
        .trim()
        .split_once('#')
        .unwrap_or((encoded.trim(), ""));
    let text = decode_base64_text(encoded_payload.trim(), "vmess payload")?;
    let source: Value =
        serde_json::from_str(&text).map_err(|error| format!("invalid vmess JSON: {error}"))?;
    let source = source
        .as_object()
        .ok_or_else(|| "vmess payload must be a JSON object".to_string())?;

    let server = required_json_string(source, "add", "vmess server")?;
    let port = required_json_port(source, "port")?;
    let uuid = required_json_string(source, "id", "vmess UUID")?;
    let tag = json_string(source, "ps")
        .filter(|tag| !tag.is_empty())
        .or_else(|| {
            (!fragment.is_empty())
                .then(|| decode_url_component(fragment))
                .filter(|tag| !tag.is_empty())
        })
        .unwrap_or_else(|| "VMess".to_string());
    let mut outbound = base_outbound("vmess", tag, server, port);
    outbound.insert("uuid".to_string(), Value::String(uuid));

    let alter_id = json_u64(source, "aid").unwrap_or(0);
    if alter_id != 0 {
        outbound.insert("alter_id".to_string(), Value::Number(alter_id.into()));
    }
    let security = json_string(source, "scy")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "auto".to_string());
    outbound.insert("security".to_string(), Value::String(security));

    let network = json_string(source, "net").unwrap_or_default();
    if let Some(transport) = vmess_transport(source, &network)? {
        outbound.insert("transport".to_string(), Value::Object(transport));
    }
    if parse_vmess_tls_enabled(source.get("tls"))? {
        let mut tls = Map::new();
        tls.insert("enabled".to_string(), Value::Bool(true));
        let server_name = json_string(source, "sni")
            .filter(|name| !name.is_empty())
            .or_else(|| json_string(source, "host").filter(|name| !name.is_empty()));
        if let Some(server_name) = server_name {
            tls.insert("server_name".to_string(), Value::String(server_name));
        }
        if let Some(fingerprint) = json_string(source, "fp").filter(|value| !value.is_empty()) {
            tls.insert("utls".to_string(), utls(fingerprint));
        }
        if let Some(alpn) = json_alpn(source) {
            tls.insert("alpn".to_string(), Value::Array(alpn));
        }
        if let Some(insecure) = json_bool(source, &["allowInsecure", "allow_insecure", "insecure"])
        {
            tls.insert("insecure".to_string(), Value::Bool(insecure));
        }
        outbound.insert("tls".to_string(), Value::Object(tls));
    }
    Ok(Value::Object(outbound))
}

fn parse_vmess_tls_enabled(value: Option<&Value>) -> Result<bool, String> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(flag)) => Ok(*flag),
        Some(Value::Number(n)) if n.as_u64() == Some(0) => Ok(false),
        Some(Value::Number(n)) if n.as_u64() == Some(1) => Ok(true),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "false" | "0" => Ok(false),
            "tls" | "true" | "1" => Ok(true),
            _ => Err("unsupported vmess tls".to_string()),
        },
        Some(_) => Err("unsupported vmess tls".to_string()),
    }
}

fn vmess_transport(
    source: &Map<String, Value>,
    network: &str,
) -> Result<Option<Map<String, Value>>, String> {
    let mut transport = Map::new();
    match network.to_ascii_lowercase().as_str() {
        "ws" => {
            transport.insert("type".to_string(), Value::String("ws".to_string()));
            apply_ws_path_and_early_data(&mut transport, json_string(source, "path"));
            if let Some(host) = json_string(source, "host").filter(|host| !host.is_empty()) {
                transport.insert(
                    "headers".to_string(),
                    Value::Object(Map::from_iter([("Host".to_string(), Value::String(host))])),
                );
            }
        }
        "grpc" => {
            transport.insert("type".to_string(), Value::String("grpc".to_string()));
            if let Some(service_name) = json_string(source, "path").filter(|path| !path.is_empty())
            {
                transport.insert("service_name".to_string(), Value::String(service_name));
            }
        }
        "h2" | "http" => {
            transport.insert("type".to_string(), Value::String("http".to_string()));
            insert_json_string(&mut transport, "path", source, "path");
            if let Some(host) = json_string(source, "host").filter(|host| !host.is_empty()) {
                transport.insert("host".to_string(), Value::Array(vec![Value::String(host)]));
            }
        }
        "httpupgrade" => {
            transport.insert("type".to_string(), Value::String("httpupgrade".to_string()));
            insert_json_string(&mut transport, "path", source, "path");
            insert_json_string(&mut transport, "host", source, "host");
        }
        "quic" => {
            transport.insert("type".to_string(), Value::String("quic".to_string()));
        }
        "" | "tcp" | "none" => return Ok(None),
        _ => return Err("unsupported vmess transport".to_string()),
    }
    Ok(Some(transport))
}

fn parse_url_outbound(
    line: &str,
    scheme: &str,
    allow_unauthenticated_http: bool,
) -> Result<Value, String> {
    let url = ParsedUri::parse(line).map_err(|error| format!("invalid {scheme} URI: {error}"))?;
    let (server, port) = endpoint(&url, scheme)?;
    let tag = uri_tag(&url, scheme);
    let kind = match scheme {
        "ss" => "shadowsocks",
        "https" => "http",
        _ => scheme,
    };
    let mut outbound = base_outbound(kind, tag, server, port);

    match scheme {
        "vless" => {
            if query_value(&url, &["encryption"])
                .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
            {
                return Err("unsupported vless encryption".to_string());
            }
            outbound.insert(
                "uuid".to_string(),
                Value::String(required_username(&url, "vless UUID")?),
            );
            insert_query_string(&mut outbound, "flow", &url, &["flow"]);
            insert_query_string(
                &mut outbound,
                "packet_encoding",
                &url,
                &["packetEncoding", "packet_encoding"],
            );
            apply_transport(&mut outbound, &url)?;
            apply_tls(&mut outbound, &url, false, false)?;
        }
        "trojan" => {
            outbound.insert(
                "password".to_string(),
                Value::String(required_userinfo(&url, "trojan password")?),
            );
            apply_transport(&mut outbound, &url)?;
            apply_tls(&mut outbound, &url, true, false)?;
        }
        "hysteria" => parse_hysteria_fields(&mut outbound, &url)?,
        "hysteria2" => parse_hysteria2_fields(&mut outbound, &url)?,
        "tuic" => parse_tuic_fields(&mut outbound, &url)?,
        "socks" => {
            if !matches!(url.path(), "" | "/") {
                return Err("socks proxy URI must not carry a URL path".to_string());
            }
            if query_value(&url, &["security"])
                .is_some_and(|value| !value.is_empty() && !value.eq_ignore_ascii_case("none"))
            {
                return Err("unsupported socks security".to_string());
            }
            parse_proxy_auth(&mut outbound, &url);
        }
        "http" | "https" => {
            if !matches!(url.path(), "" | "/") {
                return Err(format!("{scheme} proxy URI must not carry a URL path"));
            }
            if !allow_unauthenticated_http
                && url.username().is_empty()
                && url.password().is_none_or(str::is_empty)
            {
                return Err(format!(
                    "unauthenticated {scheme} proxy URI is not allowed in remote subscriptions"
                ));
            }
            parse_proxy_auth(&mut outbound, &url);
            let is_https = scheme == "https";
            apply_tls(&mut outbound, &url, is_https, is_https)?;
        }
        _ => return Err(format!("unsupported URI scheme '{scheme}'")),
    }
    Ok(Value::Object(outbound))
}

fn parse_shadowsocks(line: &str) -> Result<Value, String> {
    let raw = line
        .split_once("://")
        .map(|(_, raw)| raw)
        .ok_or_else(|| "invalid ss scheme".to_string())?;
    let (without_fragment, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let tag = if fragment.is_empty() {
        "shadowsocks".to_string()
    } else {
        decode_url_component(fragment)
    };

    let (authority, query) = without_fragment
        .split_once('?')
        .map_or((without_fragment, ""), |(head, query)| (head, query));
    let (credentials, host_port) = if let Some(at) = authority.rfind('@') {
        let userinfo = decode_url_component(&authority[..at]);
        let credentials = if userinfo.contains(':') {
            userinfo
        } else {
            decode_base64_text(&userinfo, "shadowsocks userinfo")?
        };
        (credentials, authority[at + 1..].to_string())
    } else {
        let legacy = decode_base64_text(
            authority.trim_end_matches('/'),
            "legacy shadowsocks payload",
        )?;
        let (credentials, endpoint) = legacy
            .rsplit_once('@')
            .ok_or_else(|| "legacy shadowsocks payload has no endpoint".to_string())?;
        (credentials.to_string(), endpoint.to_string())
    };
    let endpoint_text = if query.is_empty() {
        host_port
    } else {
        format!("{host_port}?{query}")
    };
    let (method, password) = credentials
        .split_once(':')
        .ok_or_else(|| "shadowsocks credentials have no method separator".to_string())?;
    if method.is_empty() || password.is_empty() {
        return Err("shadowsocks method and password must be non-empty".to_string());
    }

    let synthetic = format!("ss://placeholder@{endpoint_text}");
    let endpoint_url = ParsedUri::parse(&synthetic)
        .map_err(|error| format!("invalid shadowsocks endpoint: {error}"))?;
    if !matches!(endpoint_url.path(), "" | "/") {
        return Err("invalid shadowsocks endpoint: unexpected path".to_string());
    }
    let (server, port) = endpoint(&endpoint_url, "ss")?;
    let mut outbound = base_outbound("shadowsocks", tag, server, port);
    outbound.insert("method".to_string(), Value::String(method.to_string()));
    outbound.insert("password".to_string(), Value::String(password.to_string()));
    if let Some(plugin_spec) = query_value(&endpoint_url, &["plugin"]) {
        let (plugin, options) = plugin_spec.split_once(';').unwrap_or((&plugin_spec, ""));
        if !plugin.is_empty() {
            outbound.insert("plugin".to_string(), Value::String(plugin.to_string()));
        }
        if !options.is_empty() {
            outbound.insert(
                "plugin_opts".to_string(),
                Value::String(options.to_string()),
            );
        }
    }
    Ok(Value::Object(outbound))
}

fn parse_hysteria_fields(
    outbound: &mut Map<String, Value>,
    url: &ParsedUri<'_>,
) -> Result<(), String> {
    let auth = query_value(url, &["auth", "auth_str"])
        .map(Cow::into_owned)
        .or_else(|| userinfo(url))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "hysteria URI has no authentication value".to_string())?;
    outbound.insert("auth_str".to_string(), Value::String(auth));
    insert_query_u64(outbound, "up_mbps", url, &["upmbps", "up_mbps", "up"])?;
    insert_query_u64(
        outbound,
        "down_mbps",
        url,
        &["downmbps", "down_mbps", "down"],
    )?;
    insert_query_string(outbound, "obfs", url, &["obfs", "obfsParam", "obfs_param"]);
    apply_tls(outbound, url, true, true)?;
    Ok(())
}

fn parse_hysteria2_fields(
    outbound: &mut Map<String, Value>,
    url: &ParsedUri<'_>,
) -> Result<(), String> {
    if query_value(url, &["pinSHA256"]).is_some() {
        return Err("unsupported hysteria2 query parameter 'pinSHA256'".to_string());
    }
    let password = userinfo(url)
        .or_else(|| query_value(url, &["password", "auth"]).map(Cow::into_owned))
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "hysteria2 URI has no password".to_string())?;
    outbound.insert("password".to_string(), Value::String(password));
    if let Some(mport) = query_value(url, &["mport"]).filter(|value| !value.is_empty()) {
        let ports = parse_hysteria2_mport(&mport)?;
        outbound.remove("server_port");
        outbound.insert(
            "server_ports".to_string(),
            Value::Array(ports.into_iter().map(Value::String).collect()),
        );
    }
    insert_query_u64(outbound, "up_mbps", url, &["upmbps", "up_mbps", "up"])?;
    insert_query_u64(
        outbound,
        "down_mbps",
        url,
        &["downmbps", "down_mbps", "down"],
    )?;
    if let Some(obfs_type) = query_value(url, &["obfs"]).filter(|value| !value.is_empty()) {
        let mut obfs = Map::new();
        obfs.insert("type".to_string(), Value::String(obfs_type.into_owned()));
        if let Some(password) =
            query_value(url, &["obfs-password", "obfs_password", "obfsPassword"])
        {
            obfs.insert("password".to_string(), Value::String(password.into_owned()));
        }
        outbound.insert("obfs".to_string(), Value::Object(obfs));
    }
    apply_tls(outbound, url, true, true)?;
    Ok(())
}

fn parse_hysteria2_mport(spec: &str) -> Result<Vec<String>, String> {
    let mut ranges = Vec::new();
    for raw in spec.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            return Err("invalid hysteria2 mport".to_string());
        }
        let (start, end) =
            if let Some((a, b)) = token.split_once('-').or_else(|| token.split_once(':')) {
                let start = a
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "invalid hysteria2 mport".to_string())?;
                let end = b
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| "invalid hysteria2 mport".to_string())?;
                (start, end)
            } else {
                let port = token
                    .parse::<u16>()
                    .map_err(|_| "invalid hysteria2 mport".to_string())?;
                (port, port)
            };
        if start == 0 || start > end {
            return Err("invalid hysteria2 mport".to_string());
        }
        ranges.push(format!("{start}:{end}"));
    }
    if ranges.is_empty() {
        return Err("invalid hysteria2 mport".to_string());
    }
    Ok(ranges)
}

fn parse_tuic_fields(outbound: &mut Map<String, Value>, url: &ParsedUri<'_>) -> Result<(), String> {
    outbound.insert(
        "uuid".to_string(),
        Value::String(required_username(url, "tuic UUID")?),
    );
    let password = url
        .password()
        .map(decode_url_component)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            query_value(url, &["password"])
                .filter(|value| !value.is_empty())
                .map(Cow::into_owned)
        })
        .ok_or_else(|| "tuic URI has no password".to_string())?;
    outbound.insert("password".to_string(), Value::String(password));
    insert_query_string(
        outbound,
        "congestion_control",
        url,
        &["congestion_control", "congestion-controller"],
    );
    insert_query_string(
        outbound,
        "udp_relay_mode",
        url,
        &["udp_relay_mode", "udp-relay-mode"],
    );
    insert_query_bool(
        outbound,
        "zero_rtt_handshake",
        url,
        &["zero_rtt_handshake", "zero-rtt-handshake"],
    );
    insert_query_string(outbound, "heartbeat", url, &["heartbeat"]);
    apply_tls(outbound, url, true, true)?;
    Ok(())
}

fn parse_proxy_auth(outbound: &mut Map<String, Value>, url: &ParsedUri<'_>) {
    let username = decode_url_component(url.username());
    if !username.is_empty() {
        outbound.insert("username".to_string(), Value::String(username));
    }
    if let Some(password) = url
        .password()
        .map(decode_url_component)
        .filter(|p| !p.is_empty())
    {
        outbound.insert("password".to_string(), Value::String(password));
    }
}

fn base_outbound(kind: &str, tag: String, server: String, port: u16) -> Map<String, Value> {
    Map::from_iter([
        ("type".to_string(), Value::String(kind.to_string())),
        ("tag".to_string(), Value::String(tag)),
        ("server".to_string(), Value::String(server)),
        ("server_port".to_string(), Value::Number(Number::from(port))),
    ])
}

fn endpoint(url: &ParsedUri<'_>, scheme: &str) -> Result<(String, u16), String> {
    let default_port = match scheme {
        "http" => 80,
        "socks" => 1080,
        _ => 443,
    };
    let port = url.port().unwrap_or(default_port);
    if port == 0 {
        return Err(format!("{scheme} URI port cannot be zero"));
    }
    Ok((url.host().to_string(), port))
}

fn uri_tag(url: &ParsedUri<'_>, fallback: &str) -> String {
    url.fragment()
        .map(decode_url_component)
        .filter(|tag| !tag.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn required_username(url: &ParsedUri<'_>, what: &str) -> Result<String, String> {
    let username = decode_url_component(url.username());
    if username.is_empty() {
        Err(format!("URI has no {what}"))
    } else {
        Ok(username)
    }
}

fn userinfo(url: &ParsedUri<'_>) -> Option<String> {
    let username = decode_url_component(url.username());
    if username.is_empty() && url.password().is_none() {
        return None;
    }
    Some(match url.password() {
        Some(password) => format!("{username}:{}", decode_url_component(password)),
        None => username,
    })
}

fn required_userinfo(url: &ParsedUri<'_>, what: &str) -> Result<String, String> {
    userinfo(url).ok_or_else(|| format!("URI has no {what}"))
}

fn query_value<'a>(url: &ParsedUri<'a>, names: &[&str]) -> Option<Cow<'a, str>> {
    url.raw_query_pairs().find_map(|(raw_k, raw_v)| {
        let key = percent_decode_bytes(raw_k, true);
        names
            .iter()
            .any(|name| key.eq_ignore_ascii_case(name))
            .then(|| percent_decode_bytes(raw_v, true))
    })
}

fn insert_query_string(
    object: &mut Map<String, Value>,
    field: &str,
    url: &ParsedUri<'_>,
    names: &[&str],
) {
    if let Some(value) = query_value(url, names).filter(|value| !value.is_empty()) {
        object.insert(field.to_string(), Value::String(value.into_owned()));
    }
}

fn insert_query_u64(
    object: &mut Map<String, Value>,
    field: &str,
    url: &ParsedUri<'_>,
    names: &[&str],
) -> Result<(), String> {
    let Some(value) = query_value(url, names) else {
        return Ok(());
    };
    let number = value
        .parse::<u64>()
        .map_err(|_| format!("query parameter '{field}' is not an unsigned integer"))?;
    object.insert(field.to_string(), Value::Number(number.into()));
    Ok(())
}

fn insert_query_bool(
    object: &mut Map<String, Value>,
    field: &str,
    url: &ParsedUri<'_>,
    names: &[&str],
) {
    if let Some(value) = query_value(url, names) {
        object.insert(field.to_string(), Value::Bool(query_bool(&value)));
    }
}

fn query_bool(value: &str) -> bool {
    value == "1"
        || value.eq_ignore_ascii_case("true")
        || value.eq_ignore_ascii_case("yes")
        || value.eq_ignore_ascii_case("on")
}

fn apply_transport(outbound: &mut Map<String, Value>, url: &ParsedUri<'_>) -> Result<(), String> {
    let Some(kind) = query_value(url, &["type", "network", "net"])
        .map(|kind| kind.to_ascii_lowercase())
        .filter(|kind| !matches!(kind.as_str(), "" | "tcp" | "none"))
    else {
        return Ok(());
    };
    let mut transport = Map::new();
    match kind.as_str() {
        "ws" => {
            transport.insert("type".to_string(), Value::String("ws".to_string()));
            apply_ws_path_and_early_data(
                &mut transport,
                query_value(url, &["path"]).map(Cow::into_owned),
            );
            if let Some(host) = query_value(url, &["host"]).filter(|host| !host.is_empty()) {
                transport.insert(
                    "headers".to_string(),
                    Value::Object(Map::from_iter([(
                        "Host".to_string(),
                        Value::String(host.into_owned()),
                    )])),
                );
            }
            insert_query_u64_lossless(
                &mut transport,
                "max_early_data",
                url,
                &["ed", "max_early_data"],
            );
            insert_query_string(
                &mut transport,
                "early_data_header_name",
                url,
                &["eh", "early_data_header_name"],
            );
        }
        "grpc" => {
            transport.insert("type".to_string(), Value::String("grpc".to_string()));
            let service_name = query_value(url, &["serviceName", "service_name"])
                .filter(|value| !value.is_empty())
                .map(Cow::into_owned)
                .or_else(|| {
                    query_value(url, &["path"])
                        .map(|path| path.strip_prefix('/').unwrap_or(&path).to_string())
                        .filter(|value| !value.is_empty())
                });
            if let Some(service_name) = service_name {
                transport.insert("service_name".to_string(), Value::String(service_name));
            }
        }
        "http" | "h2" => {
            transport.insert("type".to_string(), Value::String("http".to_string()));
            insert_query_string(&mut transport, "path", url, &["path"]);
            if let Some(host) = query_value(url, &["host"]).filter(|host| !host.is_empty()) {
                transport.insert(
                    "host".to_string(),
                    Value::Array(vec![Value::String(host.into_owned())]),
                );
            }
        }
        "httpupgrade" => {
            transport.insert("type".to_string(), Value::String("httpupgrade".to_string()));
            insert_query_string(&mut transport, "path", url, &["path"]);
            insert_query_string(&mut transport, "host", url, &["host"]);
        }
        "quic" => {
            transport.insert("type".to_string(), Value::String("quic".to_string()));
        }
        _ => return Err("unsupported URI transport".to_string()),
    }
    outbound.insert("transport".to_string(), Value::Object(transport));
    Ok(())
}

fn insert_query_u64_lossless(
    object: &mut Map<String, Value>,
    field: &str,
    url: &ParsedUri<'_>,
    names: &[&str],
) {
    if let Some(number) = query_value(url, names).and_then(|value| value.parse::<u64>().ok()) {
        object.insert(field.to_string(), Value::Number(number.into()));
    }
}

fn apply_ws_path_and_early_data(transport: &mut Map<String, Value>, raw_path: Option<String>) {
    let Some(raw_path) = raw_path.filter(|p| !p.is_empty()) else {
        return;
    };
    if let Some((base_path, raw_query)) = raw_path.split_once('?') {
        let mut extracted_ed: Option<u64> = None;
        let mut kept_pairs = Vec::new();
        for (k, v) in parse_form_urlencoded(raw_query) {
            if extracted_ed.is_none() && k.eq_ignore_ascii_case("ed") {
                if let Ok(ed) = v.trim().parse::<u64>() {
                    if ed > 0 {
                        extracted_ed = Some(ed);
                        continue;
                    }
                }
            }
            kept_pairs.push((k, v));
        }
        if let Some(ed) = extracted_ed {
            let clean_path = if kept_pairs.is_empty() {
                if base_path.is_empty() {
                    "/".to_string()
                } else {
                    base_path.to_string()
                }
            } else {
                let prefix = if base_path.is_empty() { "/" } else { base_path };
                format!("{prefix}?{}", serialize_form_pairs(&kept_pairs))
            };
            transport.insert("path".to_string(), Value::String(clean_path));
            transport.insert("max_early_data".to_string(), Value::Number(ed.into()));
            transport.insert(
                "early_data_header_name".to_string(),
                Value::String("Sec-WebSocket-Protocol".to_string()),
            );
            return;
        }
    }
    transport.insert("path".to_string(), Value::String(raw_path));
}

fn apply_tls(
    outbound: &mut Map<String, Value>,
    url: &ParsedUri<'_>,
    default_enabled: bool,
    tls_mandatory: bool,
) -> Result<(), String> {
    let security = query_value(url, &["security"]).map(|value| value.to_ascii_lowercase());
    let (enabled, is_reality) = match security.as_deref() {
        None | Some("") => (default_enabled, false),
        Some("none") if tls_mandatory => return Err("URI protocol requires TLS".to_string()),
        Some("none") => (false, false),
        Some("tls") => (true, false),
        Some("reality") => (true, true),
        Some(_) => return Err("unsupported URI security".to_string()),
    };
    if !enabled {
        return Ok(());
    }

    let mut tls = Map::new();
    tls.insert("enabled".to_string(), Value::Bool(true));
    if let Some(server_name) =
        query_value(url, &["sni", "peer", "server_name"]).filter(|value| !value.is_empty())
    {
        tls.insert(
            "server_name".to_string(),
            Value::String(server_name.into_owned()),
        );
    }
    if let Some(insecure) = query_value(url, &["allowInsecure", "allow_insecure", "insecure"]) {
        tls.insert("insecure".to_string(), Value::Bool(query_bool(&insecure)));
    }
    if let Some(alpn) = query_value(url, &["alpn"]).filter(|value| !value.is_empty()) {
        tls.insert(
            "alpn".to_string(),
            Value::Array(
                alpn.split(',')
                    .filter(|item| !item.is_empty())
                    .map(|item| Value::String(item.to_string()))
                    .collect(),
            ),
        );
    }
    if let Some(fingerprint) =
        query_value(url, &["fp", "fingerprint"]).filter(|value| !value.is_empty())
    {
        tls.insert("utls".to_string(), utls(fingerprint.into_owned()));
    }
    if is_reality {
        let mut reality = Map::new();
        reality.insert("enabled".to_string(), Value::Bool(true));
        insert_query_string(&mut reality, "public_key", url, &["pbk", "public_key"]);
        insert_query_string(&mut reality, "short_id", url, &["sid", "short_id"]);
        tls.insert("reality".to_string(), Value::Object(reality));
    }
    outbound.insert("tls".to_string(), Value::Object(tls));
    Ok(())
}

fn utls(fingerprint: String) -> Value {
    Value::Object(Map::from_iter([
        ("enabled".to_string(), Value::Bool(true)),
        ("fingerprint".to_string(), Value::String(fingerprint)),
    ]))
}

fn json_string(object: &Map<String, Value>, key: &str) -> Option<String> {
    object.get(key).and_then(|value| match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        _ => None,
    })
}

fn required_json_string(
    object: &Map<String, Value>,
    key: &str,
    what: &str,
) -> Result<String, String> {
    json_string(object, key)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("vmess payload has no {what}"))
}

fn json_u64(object: &Map<String, Value>, key: &str) -> Option<u64> {
    object.get(key).and_then(|value| match value {
        Value::Number(value) => value.as_u64(),
        Value::String(value) => value.parse().ok(),
        _ => None,
    })
}

fn required_json_port(object: &Map<String, Value>, key: &str) -> Result<u16, String> {
    let port =
        json_u64(object, key).ok_or_else(|| "vmess payload has no valid port".to_string())?;
    u16::try_from(port)
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| "vmess port is outside 1..=65535".to_string())
}

fn insert_json_string(
    destination: &mut Map<String, Value>,
    destination_key: &str,
    source: &Map<String, Value>,
    source_key: &str,
) {
    if let Some(value) = json_string(source, source_key).filter(|value| !value.is_empty()) {
        destination.insert(destination_key.to_string(), Value::String(value));
    }
}

fn json_alpn(source: &Map<String, Value>) -> Option<Vec<Value>> {
    match source.get("alpn")? {
        Value::String(text) => {
            let items: Vec<Value> = text
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect();
            (!items.is_empty()).then_some(items)
        }
        Value::Array(array) => {
            let items: Vec<Value> = array
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(item.to_string()))
                .collect();
            (!items.is_empty()).then_some(items)
        }
        _ => None,
    }
}

fn json_bool(source: &Map<String, Value>, keys: &[&str]) -> Option<bool> {
    for key in keys {
        if let Some(value) = source.get(*key) {
            match value {
                Value::Bool(flag) => return Some(*flag),
                Value::Number(n) => return Some(n.as_u64() != Some(0)),
                Value::String(s) if !s.is_empty() => return Some(query_bool(s)),
                _ => {}
            }
        }
    }
    None
}
