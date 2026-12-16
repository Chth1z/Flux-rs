//! `fluxd bugreport`: one self-contained diagnostic zip.
//!
//! Rules from `docs/spec/interaction.md` §27.4:
//!
//! * Default output is REDACTED: IPv4 addresses keep only their first octet;
//!   IPv6-looking strings, MAC addresses and quoted cookie tokens are masked.
//!   `--raw` disables them.
//! * `logcat` is NEVER captured by default — it contains other apps' output.
//!   `--with-logcat` opts in, filtered to Flux-related lines only.
//! * Raw configuration files are never included: `template.json` carries
//!   proxy credentials. The check output and status JSON describe the config
//!   without quoting it.
//!
//! The zip writer is deliberately minimal (stored entries, one central
//! directory, no compression): a bug report is small and does not justify
//! adding an external zip dependency.

use std::fs;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use flux_core::control_wire::{self, Request};

use crate::checks;
use crate::engine_process::EngineSpec;
use crate::layout::Layout;

/// Bytes of the daemon log tail included.
const LOG_TAIL_BYTES: u64 = 256 * 1024;

/// Deadline for each external capture command (`dmesg`, `logcat`).
const CAPTURE_DEADLINE: Duration = Duration::from_secs(10);

/// Options parsed from the CLI.
#[derive(Debug, Default)]
pub struct BugreportOptions {
    /// Include filtered logcat output (opt-in, `docs/spec/interaction.md` §27.4).
    pub with_logcat: bool,
    /// Disable redaction.
    pub raw: bool,
    /// Output directory; `run/` when `None` (§27.4).
    pub output_dir: Option<PathBuf>,
}

/// Collects the report and writes the zip. Returns the written path.
pub fn run(layout: &Layout, options: &BugreportOptions) -> io::Result<PathBuf> {
    let redact_on = !options.raw;
    let mut entries = Vec::new();
    let now = SystemTime::now();

    let commit = option_env!("FLUX_COMMIT").unwrap_or("unknown");
    entries.push(zip_entry("meta.txt", meta_text(commit, now).into_bytes()));

    // Daemon status over the control socket; absence is itself a finding.
    let status = match control_status(layout) {
        Ok(json) => json,
        Err(e) => format!("{{\"error\":\"daemon not reachable: {e}\"}}\n"),
    };
    entries.push(zip_entry(
        "status.json",
        maybe_redact_json(&status, redact_on).into_bytes(),
    ));

    // The full local check, engine subprocess included.
    let spec = EngineSpec::product(layout);
    let report = checks::full_check(layout, &spec);
    let mut check_text = String::new();
    check_text.push_str(if report.ok() {
        "check: ok\n"
    } else {
        "check: FAILED\n"
    });
    for error in &report.errors {
        check_text.push_str(&format!("error: {error}\n"));
    }
    for warning in &report.warnings {
        check_text.push_str(&format!("warning: {warning}\n"));
    }
    entries.push(zip_entry(
        "check.txt",
        maybe_redact(&check_text, redact_on).into_bytes(),
    ));

    // Daemon log tail. The engine's captured output lives here too (§13.3).
    let log_tail = tail_file(&layout.log_file(), LOG_TAIL_BYTES)
        .unwrap_or_else(|e| format!("(log unreadable: {e})\n"));
    entries.push(zip_entry(
        "fluxd.log.txt",
        maybe_redact(&log_tail, redact_on).into_bytes(),
    ));

    // Kernel facts, read-only. Redact custom build hostnames/usernames in default reports.
    let proc_version =
        fs::read_to_string("/proc/version").unwrap_or_else(|e| format!("(unreadable: {e})\n"));
    entries.push(zip_entry(
        "proc-version.txt",
        maybe_redact(&proc_version, redact_on).into_bytes(),
    ));

    // Installed Magisk/KernelSU modules: id/name/version plus flag files.
    // No redaction needed — module.prop carries no addresses.
    entries.push(zip_entry("modules.txt", modules_inventory().into_bytes()));

    // Read-only network observation is collected in-process. The manual Phase
    // 0 probe feeds its output through this binary's same redactor.
    let observe = capture_network_observation();
    entries.push(zip_entry(
        "observe.txt",
        maybe_redact(&observe, redact_on).into_bytes(),
    ));

    match fs::read("/proc/config.gz") {
        Ok(config) => entries.push(zip_entry("proc-config.gz", config)),
        Err(e) => entries.push(zip_entry(
            "proc-config.txt",
            format!("(/proc/config.gz unreadable: {e})\n").into_bytes(),
        )),
    }

    // dmesg needs root on Android; a failure is recorded, not fatal.
    let dmesg = capture_command("dmesg", &[], CAPTURE_DEADLINE)
        .unwrap_or_else(|e| format!("(dmesg failed: {e})\n"));
    // Default reports must not become a device-wide activity transcript.
    // Keep only kernel lines that can diagnose this data plane. `--raw` is an
    // explicit opt-in to the full command output.
    let dmesg = if redact_on {
        filter_kernel_lines(&dmesg)
    } else {
        dmesg
    };
    entries.push(zip_entry(
        "dmesg.txt",
        maybe_redact(&dmesg, redact_on).into_bytes(),
    ));

    if options.with_logcat {
        let logcat = capture_command("logcat", &["-d", "-b", "all"], CAPTURE_DEADLINE)
            .map(|out| filter_flux_lines(&out))
            .unwrap_or_else(|e| format!("(logcat failed: {e})\n"));
        entries.push(zip_entry(
            "logcat.txt",
            maybe_redact(&logcat, redact_on).into_bytes(),
        ));
    }

    entries.push(zip_entry("README.txt", readme_text(options).into_bytes()));

    let stamp = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let name = format!(
        "flux-rs-bugreport-{}-{commit}-{stamp}.zip",
        flux_core::VERSION
    );
    let dir = match &options.output_dir {
        Some(dir) => {
            exclusive_create_dir(dir)?;
            dir.clone()
        }
        None => layout.run_dir(),
    };
    let path = dir.join(name);
    let comment = format!(
        "flux-rs {} commit {commit} {}",
        flux_core::VERSION,
        if redact_on { "redacted" } else { "RAW" }
    );
    let (dos_date, dos_time) = flux_core::zip::dos_datetime(i64::try_from(stamp).unwrap_or(0));
    let archive =
        flux_core::zip::build_with_comment(&entries, dos_date, dos_time, comment.as_bytes());
    write_exclusive_file(&path, &archive)?;
    Ok(path)
}

fn zip_entry(name: &str, data: Vec<u8>) -> flux_core::zip::Entry {
    flux_core::zip::Entry {
        name: name.to_string(),
        mode: 0o600,
        data,
    }
}

fn meta_text(commit: &str, now: SystemTime) -> String {
    let uname = read_uname();
    format!(
        "product: flux-rs\nversion: {}\ncommit: {commit}\n\
         debug_build: {}\ntimestamp: {}\nkernel: {uname}\n",
        flux_core::VERSION,
        cfg!(debug_assertions),
        crate::time::format_utc(now),
    )
}

fn read_uname() -> String {
    // SAFETY: utsname is plain-old-data the kernel fills; zeroing is valid.
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) != 0 {
            return "unknown".to_string();
        }
        let field = |a: &[libc::c_char]| -> String {
            let bytes: Vec<u8> = a
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| c.to_ne_bytes()[0])
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        format!(
            "{} {} {} {}",
            field(&uts.sysname),
            field(&uts.release),
            field(&uts.version),
            field(&uts.machine)
        )
    }
}

fn control_status(layout: &Layout) -> io::Result<String> {
    let response = crate::control::request(
        &layout.control_socket(),
        &Request::Status,
        Duration::from_secs(5),
    )?;
    control_wire::to_line(&response)
        .map(|mut line| {
            line.push('\n');
            line
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

fn modules_inventory() -> String {
    let mut out = String::new();
    let Ok(entries) = fs::read_dir("/data/adb/modules") else {
        out.push_str("(no /data/adb/modules: not a rooted Android device?)\n");
        return out;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        out.push_str(&format!("[{}]\n", entry.file_name().to_string_lossy()));
        if let Ok(prop) = fs::read_to_string(dir.join("module.prop")) {
            for line in prop.lines().take(8) {
                out.push_str(&format!("  {line}\n"));
            }
        }
        for flag in ["disable", "remove", "update"] {
            if dir.join(flag).exists() {
                out.push_str(&format!("  ({flag} flag present)\n"));
            }
        }
    }
    if out.is_empty() {
        out.push_str("(no modules installed)\n");
    }
    out
}

/// Runs an external capture command with a hard deadline; output capped.
fn capture_command(program: &str, args: &[&str], deadline: Duration) -> io::Result<String> {
    use std::process::{Command, Stdio};
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn()?;
    let start = std::time::Instant::now();
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut out = Vec::new();
    // The reader thread lets the deadline hold even when the pipe stalls.
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.by_ref().take(4 * 1024 * 1024).read_to_end(&mut buf);
        buf
    });
    loop {
        match child.try_wait()? {
            Some(_) => break,
            None if start.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    if let Ok(buf) = reader.join() {
        out = buf;
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn capture_network_observation() -> String {
    let mut output = String::new();
    for (heading, program, args) in [
        ("ip-address", "ip", &["-details", "address", "show"][..]),
        ("ip-rule-v4", "ip", &["-4", "rule", "show"][..]),
        ("ip-rule-v6", "ip", &["-6", "rule", "show"][..]),
        (
            "route-table-v4",
            "ip",
            &["-4", "route", "show", "table", "20260"][..],
        ),
        (
            "route-table-v6",
            "ip",
            &["-6", "route", "show", "table", "20260"][..],
        ),
        (
            "lookup-table-v4",
            "ip",
            &["-4", "route", "show", "table", "20261"][..],
        ),
        (
            "lookup-table-v6",
            "ip",
            &["-6", "route", "show", "table", "20261"][..],
        ),
        (
            "link-anchor",
            "ip",
            &["-details", "link", "show", "flux0"][..],
        ),
        // A netns sk_lookup attachment is a link; `bpftool net` does not
        // list it.
        ("bpf-links", "bpftool", &["link", "show"][..]),
    ] {
        output.push_str(&format!("########## {heading}\n"));
        match capture_command(program, args, CAPTURE_DEADLINE) {
            Ok(text) => output.push_str(&text),
            Err(error) => output.push_str(&format!("({program} failed: {error})\n")),
        }
        if !output.ends_with('\n') {
            output.push('\n');
        }
    }
    output
}

fn filter_flux_lines(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.to_ascii_lowercase().contains("flux") {
            out.push_str(line);
            out.push('\n');
        }
    }
    if out.is_empty() {
        out.push_str("(no flux-related lines)\n");
    }
    out
}

fn filter_kernel_lines(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if ["flux", "bpf", "verifier", "sk_lookup"]
            .iter()
            .any(|needle| lower.contains(needle))
        {
            out.push_str(line);
            out.push('\n');
        }
    }
    if out.is_empty() {
        out.push_str("(no Flux/BPF-related kernel lines)\n");
    }
    out
}

fn readme_text(options: &BugreportOptions) -> String {
    let mut text = String::from(
        "flux-rs bug report\n\
         ==================\n\n\
         Contents are read-only diagnostics. Raw configuration files\n\
         (template.json, flux.toml) are NEVER included: they may contain\n\
         proxy server credentials. check.txt describes their validity.\n\n",
    );
    text.push_str(if options.raw {
        "Redaction: OFF (--raw). This report may contain IP and MAC addresses.\n"
    } else {
        "Redaction: ON. IPv4 keeps its first octet; IPv6-like, MAC-like and\n\
         quoted cookie values are masked.\n"
    });
    text.push_str(if options.with_logcat {
        "logcat: included on explicit request, filtered to flux-related lines.\n"
    } else {
        "logcat: NOT included (default). Re-run with --with-logcat to opt in.\n"
    });
    text.push_str(
        "\nobserve.txt includes read-only ip, rule, capture-table, anchor and\n\
         bpftool diagnostics. Missing device tools are recorded as findings.\n",
    );
    text
}

fn tail_file(path: &Path, max: u64) -> io::Result<String> {
    use std::io::Seek;
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let seeked = len > max;
    if seeked {
        file.seek(io::SeekFrom::Start(len - max))?;
    }
    let mut bytes = Vec::new();
    file.take(max).read_to_end(&mut bytes)?;
    // If we seeked into the middle of a multi-byte UTF-8 character, skip the
    // leading continuation bytes (at most 3) instead of discarding the whole log.
    let mut start = 0usize;
    if seeked {
        while start < bytes.len() && start < 3 && (bytes[start] & 0xC0) == 0x80 {
            start += 1;
        }
    }
    Ok(String::from_utf8_lossy(&bytes[start..]).into_owned())
}

fn maybe_redact(text: &str, on: bool) -> String {
    if on {
        redact(text)
    } else {
        text.to_string()
    }
}

/// Redacts only string leaf values inside a JSON document so `status.json`
/// stays guaranteed valid JSON while scrubbing IPs, domains, and credentials.
fn maybe_redact_json(text: &str, on: bool) -> String {
    if !on {
        return text.to_string();
    }
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(mut value) => {
            redact_json_value(&mut value);
            match serde_json::to_string(&value) {
                Ok(mut out) => {
                    out.push('\n');
                    out
                }
                Err(_) => redact(text),
            }
        }
        Err(_) => redact(text),
    }
}

fn redact_json_value(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(s) => {
            *s = redact(s);
        }
        serde_json::Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values_mut() {
                redact_json_value(val);
            }
        }
        _ => {}
    }
}

// ------------------------------------------------------------------ redaction

/// Masks IPv4 (keeping the first octet), MAC-like, IPv6-like and quoted
/// decimal NFLOG-cookie tokens, plus URL userinfo/query, credential headers
/// and node tags that are not the well-known routing names.
/// Hand-rolled scanning: a regex crate is not worth a dependency exception.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        out.push_str(&redact_domains(&redact_line(&redact_credentials(line))));
    }
    out
}

fn exclusive_create_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "bugreport -o directory {} already exists; refuse to reuse it",
                    path.display()
                ),
            )
        } else {
            error
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_exclusive_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(bytes)
}

/// URL opaque payloads, userinfo / path / query / fragment, Authorization,
/// assignment secrets, and node tags.
fn redact_credentials(line: &str) -> String {
    redact_tags(&redact_assignments(&redact_uris(line)))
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
fn redact_uris(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut s_end = i + 1;
            while s_end < bytes.len()
                && (bytes[s_end].is_ascii_alphanumeric()
                    || matches!(bytes[s_end], b'+' | b'-' | b'.'))
            {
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
                        out.push_str(&line[i..candidate]);
                        scheme_start = candidate;
                    }
                }
                if let Some(sep) = line[scheme_start..s_end].rfind(['.', '-', '+']) {
                    let candidate = scheme_start + sep + 1;
                    if candidate < s_end && is_known_uri_scheme(&line[candidate..s_end]) {
                        out.push_str(&line[scheme_start..candidate]);
                        scheme_start = candidate;
                    }
                }
                let scheme = &line[scheme_start..s_end];
                let tail_scheme = scheme.rsplit(['.', '-', '+']).next().unwrap_or(scheme);
                let body_start = s_end + 3;
                let mut end = body_start;
                let mut bracket_depth = 0usize;
                let mut in_authority = true;
                while end < bytes.len() && !is_uri_stop_byte(bytes[end]) {
                    if bytes[end] == b'\\' {
                        if is_json_uri_escape(&bytes[end..]) {
                            end += 6;
                            continue;
                        }
                        break;
                    }
                    match bytes[end] {
                        b'/' | b'?' | b'#' => in_authority = false,
                        b'[' if in_authority => bracket_depth += 1,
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

                out.push_str(scheme);
                out.push_str("://");
                let is_opaque = tail_scheme.eq_ignore_ascii_case("vmess")
                    || tail_scheme.eq_ignore_ascii_case("ssr")
                    || (tail_scheme.eq_ignore_ascii_case("ss") && !authority.contains('@'));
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
                i = end;
                continue;
            }
            out.push_str(&line[i..s_end]);
            i = s_end;
            continue;
        }
        let width = utf8_len(bytes[i]);
        out.push_str(&line[i..(i + width).min(bytes.len())]);
        i += width;
    }
    out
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

fn redact_assignments(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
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
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b':' | b'=') {
                    out.push_str(&line[i..=j]);
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        out.push(bytes[j] as char);
                        j += 1;
                    }
                    if escaped_key_quote
                        && j + 1 < bytes.len()
                        && bytes[j] == b'\\'
                        && matches!(bytes[j + 1], b'"' | b'\'')
                    {
                        let quote = bytes[j + 1];
                        out.push('\\');
                        out.push(quote as char);
                        out.push_str("[credential-redacted]");
                        j += 2;
                        while j < bytes.len() && bytes[j] != b'\n' {
                            if bytes[j] == b'\\' {
                                if j + 1 < bytes.len() && bytes[j + 1] == quote {
                                    out.push('\\');
                                    out.push(quote as char);
                                    j += 2;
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
                    } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                        let quote = bytes[j];
                        out.push(quote as char);
                        out.push_str("[credential-redacted]");
                        j += 1;
                        while j < bytes.len() && bytes[j] != b'\n' {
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
                        if j < bytes.len() && bytes[j] == quote {
                            out.push(quote as char);
                            j += 1;
                        }
                    } else if is_auth_header {
                        out.push_str("[credential-redacted]");
                        while j < bytes.len() && !matches!(bytes[j], b'\r' | b'\n') {
                            j += 1;
                        }
                    } else {
                        out.push_str("[credential-redacted]");
                        while j < bytes.len()
                            && !bytes[j].is_ascii_whitespace()
                            && !matches!(
                                bytes[j],
                                b',' | b'}' | b']' | b')' | b';' | b'"' | b'\'' | b'\\'
                            )
                        {
                            j += 1;
                        }
                    }
                    i = j;
                    continue;
                }
            }
            out.push_str(&line[i..k_end]);
            i = k_end;
            continue;
        }
        let width = utf8_len(bytes[i]);
        out.push_str(&line[i..(i + width).min(bytes.len())]);
        i += width;
    }
    out
}

const SAFE_TAGS: [&str; 15] = [
    "DIRECT", "REJECT", "PROXY", "GLOBAL", "AUTO", "dns-out", "dns-in", "block", "fakeip", "dns",
    "HK", "TW", "JP", "SG", "US",
];

fn redact_tags(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if key_at(bytes, i, b"tag") {
            let after_key = i + 3;
            let mut j = after_key;
            let mut escaped_key_quote = false;
            if j + 1 < bytes.len() && bytes[j] == b'\\' && matches!(bytes[j + 1], b'"' | b'\'') {
                escaped_key_quote = true;
                j += 2;
            } else if j < bytes.len() && matches!(bytes[j], b'"' | b'\'') {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && matches!(bytes[j], b'=' | b':') {
                out.push_str(&line[i..j + 1]);
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    out.push(bytes[j] as char);
                    j += 1;
                }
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
                    out.push('\\');
                    out.push(quote as char);
                    if SAFE_TAGS.contains(&tag) {
                        out.push_str(tag);
                    } else {
                        out.push_str("[node-redacted]");
                    }
                    if closed {
                        out.push('\\');
                        out.push(quote as char);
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
                while j < bytes.len() && bytes[j] != b'\n' {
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
                    } else if bytes[j].is_ascii_whitespace()
                        || matches!(
                            bytes[j],
                            b',' | b'}' | b']' | b')' | b';' | b'"' | b'\'' | b'\\'
                        )
                    {
                        break;
                    }
                    j += 1;
                }
                let tag = &line[start..j];
                if let Some(quote) = quote {
                    out.push(quote as char);
                }
                if SAFE_TAGS.contains(&tag) {
                    out.push_str(tag);
                } else {
                    out.push_str("[node-redacted]");
                }
                if let Some(quote) = quote {
                    if j < bytes.len() && bytes[j] == quote {
                        out.push(quote as char);
                        j += 1;
                    }
                }
                i = j;
                continue;
            }
        }
        let width = utf8_len(bytes[i]);
        out.push_str(&line[i..(i + width).min(bytes.len())]);
        i += width;
    }
    out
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

/// Masks domain/package-like tokens so default engine-log tails cannot reveal
/// browsing habits. Third-party package names are allowed by the Phase 8
/// contract, but masking them too is the safer and simpler privacy boundary.
fn redact_domains(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut index = 0;
    while index < bytes.len() {
        if !is_domain_byte(bytes[index]) {
            let width = utf8_len(bytes[index]);
            out.push_str(&line[index..(index + width).min(bytes.len())]);
            index += width;
            continue;
        }
        let start = index;
        while index < bytes.len() && is_domain_byte(bytes[index]) {
            index += 1;
        }
        let token = &line[start..index];
        if is_domain_like(token) {
            out.push_str("[domain-redacted]");
        } else {
            out.push_str(token);
        }
    }
    out
}

fn is_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn is_domain_like(token: &str) -> bool {
    let token = token.trim_matches(|character| matches!(character, '.' | '-' | '_'));
    let labels = token.split('.').collect::<Vec<_>>();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        })
    {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if [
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
    ]
    .contains(&lower.as_str())
    {
        return false;
    }
    let suffix = labels[labels.len() - 1].to_ascii_lowercase();
    if [
        "json", "toml", "log", "txt", "zip", "srs", "rs", "md", "so", "list", "sock", "lock", "db",
        "prop", "xml", "original", "sh", "cfg", "conf", "raw",
    ]
    .contains(&suffix.as_str())
    {
        return false;
    }
    suffix.len() >= 2 && suffix.bytes().all(|byte| byte.is_ascii_alphabetic())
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

fn redact_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            out.push('"');
            i += 1;
            let digits = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i - digits >= 6 && bytes.get(i) == Some(&b':') {
                out.push_str("[cookie-redacted]:");
                i += 1;
                continue;
            }
            i = digits;
            continue;
        }
        if is_dash_mac_at(bytes, i) {
            out.push_str("[mac-redacted]");
            i += 17;
            continue;
        }
        // An identifier containing any non-hex letter (`g..=z`, `G..=Z`, `_`)
        // can never be an IPv4 octet, IPv6 hextet, or MAC group; emit it whole
        // so words ending in `[a-f]:` (`src:`, `bind:`, `via:`, `node:`) do not
        // glue their trailing hex letter onto an adjacent IP address.
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let mut w_end = i + 1;
            while w_end < bytes.len()
                && (bytes[w_end].is_ascii_alphanumeric() || bytes[w_end] == b'_')
            {
                w_end += 1;
            }
            if !bytes[i..w_end].iter().all(u8::is_ascii_hexdigit) {
                out.push_str(&line[i..w_end]);
                i = w_end;
                continue;
            }
        }
        // Token = maximal run of [0-9a-fA-F.:]. Everything else passes through.
        if !is_addr_byte(bytes[i]) {
            // Advance one UTF-8 scalar, not one byte.
            let ch_len = utf8_len(bytes[i]);
            out.push_str(&line[i..(i + ch_len).min(bytes.len())]);
            i += ch_len;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_addr_byte(bytes[i]) {
            i += 1;
        }
        let token = &line[start..i];
        out.push_str(&classify_and_mask(token));
    }
    out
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

fn classify_and_mask(token: &str) -> String {
    if token.starts_with(':') && !token.starts_with("::") {
        return format!(":{}", classify_and_mask(&token[1..]));
    }
    // Strip trailing sentence dots freely, and strip at most ONE trailing
    // punctuation colon (e.g. `fe80::1:` or `2001:db8:::`), never stripping
    // the compressed `::` suffix of IPv6 prefixes like `240e:390:abcd::/64`.
    let mut trimmed = token.trim_end_matches('.');
    if trimmed.ends_with(":::") || (trimmed.ends_with(':') && !trimmed.ends_with("::")) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let trail = &token[trimmed.len()..];
    if !trimmed.is_empty() {
        if let Some(masked) = classify_trimmed_address(trimmed) {
            return format!("{masked}{trail}");
        }
        // All-hex label glued before `:IP` (e.g. `fd:172.16.5.9`, `fd:fe80::1`).
        if let Some((prefix, rest)) = trimmed.split_once(':') {
            if !prefix.is_empty()
                && prefix.bytes().all(|b| b.is_ascii_hexdigit())
                && !rest.is_empty()
            {
                if let Some(masked) = classify_trimmed_address(rest) {
                    return format!("{prefix}:{masked}{trail}");
                }
            }
        }
    }
    token.to_string()
}

fn classify_trimmed_address(trimmed: &str) -> Option<String> {
    if let Some(masked) = mask_ipv4(trimmed) {
        return Some(masked);
    }
    if is_mac(trimmed) {
        return Some("[mac-redacted]".to_string());
    }
    if is_ipv6_like(trimmed) {
        return Some("[v6-redacted]".to_string());
    }
    None
}

/// `a.b.c.d` (optionally `:port`) with valid octets → `a.x.x.x[:port]`.
fn mask_ipv4(token: &str) -> Option<String> {
    let (addr, port) = match token.split_once(':') {
        Some((addr, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (addr, Some(port))
        }
        Some(_) => return None,
        None => (token, None),
    };
    let octets: Vec<&str> = addr.split('.').collect();
    if octets.len() != 4 {
        return None;
    }
    for octet in &octets {
        if octet.is_empty() || octet.len() > 3 || !octet.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if octet.parse::<u32>().ok()? > 255 {
            return None;
        }
    }
    let mut masked = format!("{}.x.x.x", octets[0]);
    if let Some(port) = port {
        masked.push_str(&format!(":{port}"));
    }
    Some(masked)
}

/// Six `:`-separated two-hex-digit groups.
fn is_mac(token: &str) -> bool {
    let groups: Vec<&str> = token.split(':').collect();
    groups.len() == 6
        && groups
            .iter()
            .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_hextet(group: &str) -> bool {
    !group.is_empty() && group.len() <= 4 && group.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Matches compressed IPv6 (`fe80::1`, `::ffff:203.0.113.9`), full 8-group IPv6
/// including all-digit addresses (`2408:8207:1820:5410:1024:7788:9900:1234`),
/// uncompressed IPv4-mapped IPv6 (`0:0:0:0:0:ffff:203.0.113.9`), and 4+ group
/// hex prefixes while leaving timestamps (`12:34:56`) untouched.
fn is_ipv6_like(token: &str) -> bool {
    let colons = token.bytes().filter(|b| *b == b':').count();
    if colons < 2 {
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
        let right_groups: Vec<&str> = right.split(':').collect();
        let head_ok = right_groups[..right_groups.len() - 1]
            .iter()
            .copied()
            .all(is_hextet);
        let last = right_groups[right_groups.len() - 1];
        if head_ok && (is_hextet(last) || mask_ipv4(last).is_some()) {
            return true;
        }
        // Unbracketed compressed IPv4-mapped IPv6 with `:port` (`::ffff:203.0.113.9:443`).
        return right_groups.len() >= 2
            && right_groups[..right_groups.len() - 2]
                .iter()
                .copied()
                .all(is_hextet)
            && mask_ipv4(right_groups[right_groups.len() - 2]).is_some()
            && !last.is_empty()
            && last.bytes().all(|b| b.is_ascii_digit());
    }
    let groups: Vec<&str> = token.split(':').collect();
    if groups.len() == 8 && groups.iter().copied().all(is_hextet) {
        return true;
    }
    if groups.len() == 8
        && groups[..6].iter().copied().all(is_hextet)
        && mask_ipv4(groups[6]).is_some()
        && !groups[7].is_empty()
        && groups[7].bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if groups.len() == 7
        && groups[..6].iter().copied().all(is_hextet)
        && mask_ipv4(groups[6]).is_some()
    {
        return true;
    }
    let has_hex_letter = token
        .bytes()
        .any(|b| b.is_ascii_hexdigit() && !b.is_ascii_digit());
    has_hex_letter && colons >= 3 && groups.iter().copied().all(is_hextet)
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
    fn w3_5_adversarial_redaction_bypasses_delimiter_preservation_and_linear_perf() {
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
        // must finish in linear time (< 100ms even in debug builds).
        let repeated_http = "http://1.2.3.4/secret;".repeat(2_000);
        let out_http = redact(&repeated_http);
        assert!(
            out_http.matches("/[path-redacted]").count() == 2_000,
            "semicolon-separated URLs collapsed: len={}",
            out_http.len()
        );

        let mut adversarial = "ss://a;".repeat(37_449);
        adversarial.push('@');
        let start = std::time::Instant::now();
        let _ = redact(&adversarial);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(150),
            "256 KiB adversarial ss://...@ redaction took {elapsed:?} (O(N^2) regression)"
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
    fn structured_status_json_redaction_stays_valid_json() {
        let raw = r#"{"ok":true,"state":"Active","warnings":["peer 192.168.1.5 failed on api.example.com"],"last_error":null}"#;
        let redacted = maybe_redact_json(raw, true);
        let parsed: serde_json::Value =
            serde_json::from_str(&redacted).expect("redacted status.json must remain valid JSON");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["state"], "Active");
        let warning = parsed["warnings"][0].as_str().unwrap();
        assert!(!warning.contains("192.168.1.5") && warning.contains("192.x.x.x"));
        assert!(!warning.contains("api.example.com"));
    }

    #[test]
    fn tail_file_handles_mid_utf8_character_boundary() {
        let path = std::env::temp_dir().join(format!("flux-tail-utf8-{}.log", std::process::id()));
        // Each Chinese character is 3 UTF-8 bytes; slicing 5 bytes from the end
        // lands right inside a multi-byte sequence.
        fs::write(&path, "前缀中文日志tail\n").unwrap();
        let tailed = tail_file(&path, 8).unwrap();
        assert!(tailed.ends_with("tail\n"), "{tailed:?}");
        assert!(!tailed.contains("not valid UTF-8"), "{tailed:?}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn user_output_dir_is_created_exclusively() {
        let parent = std::env::temp_dir().join(format!(
            "flux-bugreport-{}-{}",
            std::process::id(),
            "exclusive"
        ));
        let _ = fs::remove_dir_all(&parent);
        fs::create_dir_all(&parent).unwrap();
        let dir = parent.join("out");
        exclusive_create_dir(&dir).unwrap();
        assert!(exclusive_create_dir(&dir).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn default_kernel_filter_excludes_unrelated_activity() {
        let filtered = filter_kernel_lines(
            "audit: unrelated app launch\nBPF: verifier rejected flx_cap_l2\nfluxd denied\n",
        );
        assert!(!filtered.contains("app launch"));
        assert!(filtered.contains("verifier rejected"));
        assert!(filtered.contains("fluxd denied"));
    }

    #[test]
    fn shared_zip_output_is_structurally_valid() {
        let entries = vec![
            zip_entry("a.txt", b"hello".to_vec()),
            zip_entry("dir/b.txt", b"world".to_vec()),
        ];
        let (dos_date, dos_time) = flux_core::zip::dos_datetime(0);
        let bytes =
            flux_core::zip::build_with_comment(&entries, dos_date, dos_time, b"test comment");
        // Local header magic at 0.
        assert_eq!(&bytes[0..4], &0x0403_4b50u32.to_le_bytes());
        // EOCD magic present with the comment at the very end.
        let eocd = bytes.len() - 22 - "test comment".len();
        assert_eq!(&bytes[eocd..eocd + 4], &0x0605_4b50u32.to_le_bytes());
        assert!(bytes.ends_with(b"test comment"));
        // Entry count in the EOCD.
        assert_eq!(bytes[eocd + 10], 2);
    }
}
