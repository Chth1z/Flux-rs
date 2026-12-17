//! `fluxd bugreport`: one self-contained diagnostic zip.
//!
//! Rules from `docs/spec/interaction.md`:
//!
//! * Default output is REDACTED: IPv4 addresses keep only their first octet;
//!   IPv6-looking strings, MAC addresses and quoted cookie tokens are masked.
//!   `--raw` disables them.
//! * `logcat` is NEVER captured by default — it contains other apps' output.
//!   `--with-logcat` opts in, filtered to Flux-related lines only.
//! * Raw configuration files are never included: `sing-box.json` carries
//!   proxy credentials. The check output and status JSON describe the config
//!   without quoting it.
//!
//! The zip writer is deliberately minimal (stored entries, one central
//! directory, no compression): a bug report is small and does not justify
//! adding an external zip dependency.

mod redact;

pub use self::redact::redact;

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use flux_core::control_wire::{self, Request};

use crate::checks;
use crate::engine_process::EngineSpec;
use crate::layout::Layout;

/// Bytes of the daemon log tail included.
const LOG_TAIL_BYTES: u64 = 256 * 1024;

/// Maximum bytes retained from the tail of each external capture command.
const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes read from `/proc/version`.
const MAX_PROC_VERSION_BYTES: usize = 4 * 1024;

/// Maximum bytes read from `/proc/config.gz`.
const MAX_PROC_CONFIG_BYTES: usize = 256 * 1024;

/// Deadline for each external capture command (`dmesg`, `logcat`).
const CAPTURE_DEADLINE: Duration = Duration::from_secs(10);

/// Options parsed from the CLI.
#[derive(Debug, Default)]
pub struct BugreportOptions {
    /// Include filtered logcat output (opt-in, `docs/spec/interaction.md`).
    pub with_logcat: bool,
    /// Disable redaction.
    pub raw: bool,
    /// Output directory; `run/` when `None`.
    pub output_dir: Option<PathBuf>,
}

/// Collects the report and writes the zip. Returns the written path.
pub fn run(layout: &Layout, options: &BugreportOptions) -> io::Result<PathBuf> {
    // Fail fast before running external capture commands if `-o <dir>` exists.
    let output_dir_fd = match &options.output_dir {
        Some(dir) => Some(exclusive_create_dir(dir)?),
        None => None,
    };
    let result = run_into(layout, options, output_dir_fd.as_ref());
    if result.is_err() {
        drop(output_dir_fd);
        if let Some(dir) = &options.output_dir {
            let _ = fs::remove_dir(dir);
        }
    }
    result
}

fn run_into(
    layout: &Layout,
    options: &BugreportOptions,
    output_dir_fd: Option<&fs::File>,
) -> io::Result<PathBuf> {
    let redact_on = !options.raw;
    let mut entries = Vec::new();
    let now = SystemTime::now();

    let commit = option_env!("FLUX_COMMIT").unwrap_or("unknown");
    entries.push(zip_entry("meta.txt", meta_text(commit, now).into_bytes()));

    // Daemon status over the control socket; absence is itself a finding.
    let status = match control_status(layout) {
        Ok(json) => json,
        Err(e) => {
            let mut line =
                serde_json::json!({ "error": format!("daemon not reachable: {e}") }).to_string();
            line.push('\n');
            line
        }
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

    // Daemon log tail. The engine's captured output lives here too.
    let log_tail = match tail_file(&layout.log_file(), LOG_TAIL_BYTES) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => "(absent)\n".to_string(),
        Err(e) => format!("(log unreadable: {e})\n"),
    };
    entries.push(zip_entry(
        "fluxd.log.txt",
        maybe_redact(&log_tail, redact_on).into_bytes(),
    ));

    // Boot wrapper log written by `service.sh`.
    let service_tail = match tail_file(&layout.service_log(), LOG_TAIL_BYTES) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => "(absent)\n".to_string(),
        Err(e) => format!("(log unreadable: {e})\n"),
    };
    entries.push(zip_entry(
        "service.log.txt",
        maybe_redact(&service_tail, redact_on).into_bytes(),
    ));

    // Kernel facts, read-only. Redact custom build hostnames/usernames in default reports.
    let proc_version =
        crate::layout::read_capped(Path::new("/proc/version"), MAX_PROC_VERSION_BYTES)
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_else(|e| format!("(unreadable: {e})\n"));
    entries.push(zip_entry(
        "proc-version.txt",
        maybe_redact(&proc_version, redact_on).into_bytes(),
    ));

    // Installed Magisk/KernelSU modules: id/name/version plus flag files.
    // Redact by default because third-party descriptions may carry URLs or IPs.
    entries.push(zip_entry(
        "modules.txt",
        maybe_redact(&modules_inventory(), redact_on).into_bytes(),
    ));

    // Read-only network observation is collected via external `/system/bin`
    // commands (`ip`, `bpftool`) and passed through the redactor below.
    let observe = capture_network_observation();
    entries.push(zip_entry(
        "observe.txt",
        maybe_redact(&observe, redact_on).into_bytes(),
    ));

    match crate::layout::read_capped(Path::new("/proc/config.gz"), MAX_PROC_CONFIG_BYTES + 1) {
        Ok(config) if config.len() <= MAX_PROC_CONFIG_BYTES => {
            entries.push(zip_entry("proc-config.gz", config));
        }
        Ok(_) => entries.push(zip_entry(
            "proc-config.txt",
            b"(/proc/config.gz exceeds 256 KiB limit)\n".to_vec(),
        )),
        Err(e) => entries.push(zip_entry(
            "proc-config.txt",
            format!("(/proc/config.gz unreadable: {e})\n").into_bytes(),
        )),
    }

    // dmesg needs root on Android; a failure is recorded, not fatal.
    let dmesg = match system_bin("dmesg") {
        Some(bin) => capture_command(bin, &[], CAPTURE_DEADLINE)
            .unwrap_or_else(|e| format!("(dmesg failed: {e})\n")),
        None => "(dmesg unavailable: /system/bin/dmesg not found)\n".to_string(),
    };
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
        let logcat = match system_bin("logcat") {
            Some(bin) => capture_command(bin, &["-d", "-b", "all"], CAPTURE_DEADLINE)
                .map(|out| filter_flux_lines(&out))
                .unwrap_or_else(|e| format!("(logcat failed: {e})\n")),
            None => "(logcat unavailable: /system/bin/logcat not found)\n".to_string(),
        };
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
    let path = match &options.output_dir {
        Some(dir) => dir.join(&name),
        None => layout.run_dir().join(&name),
    };
    let comment = format!(
        "flux-rs {} commit {commit} {}",
        flux_core::VERSION,
        if redact_on { "redacted" } else { "RAW" }
    );
    let (dos_date, dos_time) = flux_core::zip::dos_datetime(i64::try_from(stamp).unwrap_or(0));
    let archive =
        flux_core::zip::build_with_comment(&entries, dos_date, dos_time, comment.as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    match output_dir_fd {
        Some(dir_fd) => write_exclusive_at(dir_fd, &name, &archive)?,
        None => write_exclusive_file(&path, &archive)?,
    }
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
    modules_inventory_from(Path::new("/data/adb/modules"))
}

fn modules_inventory_from(root: &Path) -> String {
    let mut out = String::new();
    let Ok(entries) = fs::read_dir(root) else {
        out.push_str("(no /data/adb/modules: not a rooted Android device?)\n");
        return out;
    };
    let mut dirs: Vec<_> = entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|ft| ft.is_dir()))
        .collect();
    dirs.sort_by_key(fs::DirEntry::file_name);
    for entry in dirs {
        let dir = entry.path();
        out.push_str(&format!("[{}]\n", entry.file_name().to_string_lossy()));
        if let Ok(bytes) = crate::layout::read_capped(
            &dir.join("module.prop"),
            crate::limits::MAX_MODULE_PROP_BYTES,
        ) {
            let prop = String::from_utf8_lossy(&bytes);
            for line in prop.lines().take(8) {
                out.push_str(&format!("  {line}\n"));
            }
        }
        for flag in ["disable", "remove", "update"] {
            if fs::symlink_metadata(dir.join(flag)).is_ok() {
                out.push_str(&format!("  ({flag} flag present)\n"));
            }
        }
    }
    if out.is_empty() {
        out.push_str("(no modules installed)\n");
    }
    out
}

fn system_bin(name: &str) -> Option<&'static str> {
    let path = match name {
        "dmesg" => "/system/bin/dmesg",
        "logcat" => "/system/bin/logcat",
        "ip" => "/system/bin/ip",
        "bpftool" => "/system/bin/bpftool",
        _ => return None,
    };
    Path::new(path).is_file().then_some(path)
}

fn read_tail<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    use std::collections::VecDeque;

    let mut ring: VecDeque<u8> = VecDeque::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if cap == 0 {
                    continue;
                }
                let data = &chunk[..n];
                if data.len() >= cap {
                    ring.clear();
                    ring.extend(&data[data.len() - cap..]);
                } else {
                    let overflow = (ring.len() + data.len()).saturating_sub(cap);
                    if overflow > 0 {
                        ring.drain(..overflow);
                    }
                    ring.extend(data);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    ring.into()
}

fn child_exited_unreaped(pid: libc::id_t) -> io::Result<bool> {
    loop {
        // SAFETY: `siginfo_t` is plain-old-data; zeroing satisfies POSIX
        // `waitid(2)` so `WNOHANG` with no waitable child leaves `si_signo == 0`.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `pid` is our own unreaped child; `WNOWAIT` peeks without
        // reaping so the caller can signal `-pgid` before the PID can be reused.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == 0 {
            return Ok(info.si_signo != 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

struct CaptureGuard {
    child: Option<std::process::Child>,
    reader: Option<std::thread::JoinHandle<Vec<u8>>>,
    pgid: libc::pid_t,
}

impl CaptureGuard {
    fn kill_and_reap(&mut self) {
        if let Some(mut child) = self.child.take() {
            if self.pgid > 1 {
                // SAFETY: `pre_exec` placed `child` in its own session/process
                // group via `setsid(2)` and `child` has not been reaped yet, so
                // `pgid` remains pinned and cannot have been reused.
                unsafe {
                    libc::kill(-self.pgid, libc::SIGKILL);
                }
            } else {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.kill_and_reap();
        self.reader
            .take()
            .and_then(|reader| reader.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

/// Runs an external capture command with a hard deadline, keeping a rolling
/// tail of the last [`MAX_CAPTURE_BYTES`] bytes of stdout.
fn capture_command(program: &str, args: &[&str], deadline: Duration) -> io::Result<String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: `setsid(2)` is async-signal-safe and takes no pointer arguments;
    // giving the child its own session/process group lets us kill grandchildren
    // that inherited stdout so `reader.join()` cannot hang.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let pgid = libc::pid_t::try_from(child.id()).unwrap_or(0);
    let pidfd = (pgid > 0)
        .then(|| crate::epoll::pidfd_open(pgid).ok())
        .flatten();
    let stdout = child.stdout.take().expect("stdout piped");
    let mut guard = CaptureGuard {
        child: Some(child),
        reader: None,
        pgid,
    };
    // The reader thread lets the deadline hold even when the pipe stalls.
    guard.reader =
        Some(std::thread::Builder::new().spawn(move || read_tail(stdout, MAX_CAPTURE_BYTES))?);
    if let Some(pidfd) = pidfd {
        use std::os::fd::AsRawFd;
        // Event-driven wait on `pidfd` leaves the child unreaped until
        // `CaptureGuard::finish` signals `-pgid`, preventing PID reuse while
        // avoiding any polling sleep loop.
        let _ = crate::epoll::poll_readable(pidfd.as_raw_fd(), deadline);
    } else if pgid > 0 {
        let start = std::time::Instant::now();
        let child_id = pgid as libc::id_t;
        loop {
            match child_exited_unreaped(child_id) {
                Ok(true) => break,
                Ok(false) if start.elapsed() >= deadline => break,
                Ok(false) => std::thread::sleep(crate::limits::ENGINE_POLL_INTERVAL),
                Err(err) => {
                    if err.raw_os_error() == Some(libc::ECHILD) {
                        guard.child = None;
                    }
                    return Err(err);
                }
            }
        }
    }
    let out = guard.finish();
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn capture_network_observation() -> String {
    let table = flux_core::admission::TABLE.to_string();
    let lookup_table = flux_core::admission::LOOKUP_TABLE.to_string();
    let anchor = flux_core::admission::ANCHOR;
    let mut output = String::new();
    for (heading, program, args) in [
        ("ip-address", "ip", &["-details", "address", "show"][..]),
        ("ip-rule-v4", "ip", &["-4", "rule", "show"][..]),
        ("ip-rule-v6", "ip", &["-6", "rule", "show"][..]),
        (
            "route-table-v4",
            "ip",
            &["-4", "route", "show", "table", table.as_str()][..],
        ),
        (
            "route-table-v6",
            "ip",
            &["-6", "route", "show", "table", table.as_str()][..],
        ),
        (
            "lookup-table-v4",
            "ip",
            &["-4", "route", "show", "table", lookup_table.as_str()][..],
        ),
        (
            "lookup-table-v6",
            "ip",
            &["-6", "route", "show", "table", lookup_table.as_str()][..],
        ),
        (
            "link-anchor",
            "ip",
            &["-details", "link", "show", anchor][..],
        ),
        // A netns sk_lookup attachment is a link; `bpftool net` does not
        // list it.
        ("bpf-links", "bpftool", &["link", "show"][..]),
    ] {
        output.push_str(&format!("########## {heading}\n"));
        match system_bin(program) {
            Some(bin) => match capture_command(bin, args, CAPTURE_DEADLINE) {
                Ok(text) => output.push_str(&text),
                Err(error) => output.push_str(&format!("({program} failed: {error})\n")),
            },
            None => output.push_str(&format!("({program} unavailable: not in /system/bin)\n")),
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
        let lower = line.to_ascii_lowercase();
        if lower.contains("flux") || lower.contains("sing-box") {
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
        if ["flux", "sing-box", "bpf", "verifier", "sk_lookup"]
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
         (sing-box.json, flux.toml) are NEVER included: they may contain\n\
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
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let len = meta.len();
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

fn exclusive_create_dir(path: &Path) -> io::Result<fs::File> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| {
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
    let dir = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .and_then(|dir| {
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
            Ok(dir)
        }) {
        Ok(dir) => dir,
        Err(error) => {
            let _ = fs::remove_dir(path);
            return Err(error);
        }
    };
    Ok(dir)
}

fn write_exclusive_at(dir: &fs::File, name: &str, bytes: &[u8]) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};

    let c_name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "zip name contains NUL"))?;
    // SAFETY: `dir` is a pinned `O_DIRECTORY` fd owned by the caller, `c_name`
    // is a NUL-terminated entry name, and `0o600` is passed as `c_uint` (matching
    // promoted `mode_t` on Linux/Android) for `O_CREAT`.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just created exclusively by `openat`.
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        // SAFETY: `dir` is our pinned `O_DIRECTORY` fd and `c_name` is the entry
        // just created with `O_EXCL`.
        unsafe {
            libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), 0);
        }
        return Err(err);
    }
    Ok(())
}

fn write_exclusive_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(path)?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let dir_fd = exclusive_create_dir(&dir).unwrap();
        assert!(exclusive_create_dir(&dir).is_err());
        write_exclusive_at(&dir_fd, "report.zip", b"payload").unwrap();
        assert!(write_exclusive_at(&dir_fd, "report.zip", b"dup").is_err());
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
            let file_mode = fs::metadata(dir.join("report.zip"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);
        }
        fs::remove_dir_all(&parent).unwrap();
    }

    #[test]
    fn default_kernel_filter_excludes_unrelated_activity() {
        let filtered = filter_kernel_lines(
            "audit: unrelated app launch\nBPF: verifier rejected flx_cap_l2\nfluxd denied\nOut of memory: Killed process 1234 (sing-box)\n",
        );
        assert!(!filtered.contains("app launch"));
        assert!(filtered.contains("verifier rejected"));
        assert!(filtered.contains("fluxd denied"));
        assert!(filtered.contains("sing-box"));
    }

    #[test]
    fn tail_file_rejects_symlinks_and_missing_is_not_found() {
        let dir = std::env::temp_dir().join(format!("flux-tail-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.log");
        fs::write(&target, "hello\n").unwrap();
        let link = dir.join("link.log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = tail_file(&link, 128).expect_err("symlink must be rejected");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        assert_eq!(
            tail_file(&dir.join("absent.log"), 128).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn capture_command_kills_grandchild_holding_stdout_on_timeout() {
        let started = std::time::Instant::now();
        let _ = capture_command(
            "/bin/sh",
            &["-c", "sleep 30 & sleep 30"],
            Duration::from_millis(80),
        )
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "grandchild holding stdout hung capture_command"
        );
    }

    #[test]
    fn capture_command_kills_grandchild_holding_stdout_after_fast_child_exit() {
        let started = std::time::Instant::now();
        let _ = capture_command("/bin/sh", &["-c", "sleep 30 &"], Duration::from_secs(5)).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "grandchild holding stdout after child exit hung capture_command"
        );
    }

    #[test]
    fn modules_inventory_caps_prop_and_redacts_addresses() {
        let dir = std::env::temp_dir().join(format!("flux-modinv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mod_dir = dir.join("sample");
        fs::create_dir_all(&mod_dir).unwrap();
        let mut prop = String::from("id=sample\ndescription=server 192.168.1.9\n");
        prop.push_str(&"x".repeat(crate::limits::MAX_MODULE_PROP_BYTES * 2));
        fs::write(mod_dir.join("module.prop"), prop).unwrap();
        let outside = dir.join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("module.prop"), "id=outside\n").unwrap();
        let scan_root = dir.join("modules");
        fs::create_dir_all(&scan_root).unwrap();
        fs::rename(&mod_dir, scan_root.join("sample")).unwrap();
        std::os::unix::fs::symlink(&outside, scan_root.join("linked")).unwrap();
        let inv = maybe_redact(&modules_inventory_from(&scan_root), true);
        assert!(inv.len() <= crate::limits::MAX_MODULE_PROP_BYTES + 256);
        assert!(!inv.contains("192.168.1.9") && inv.contains("192.x.x.x"));
        assert!(!inv.contains("outside"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shared_zip_output_is_structurally_valid() {
        let entries = vec![
            zip_entry("a.txt", b"hello".to_vec()),
            zip_entry("dir/b.txt", b"world".to_vec()),
        ];
        let (dos_date, dos_time) = flux_core::zip::dos_datetime(0);
        let bytes =
            flux_core::zip::build_with_comment(&entries, dos_date, dos_time, b"test comment")
                .unwrap();
        assert_eq!(&bytes[0..4], &0x0403_4b50u32.to_le_bytes());
        let eocd = bytes.len() - 22 - "test comment".len();
        assert_eq!(&bytes[eocd..eocd + 4], &0x0605_4b50u32.to_le_bytes());
        assert!(bytes.ends_with(b"test comment"));
        assert_eq!(bytes[eocd + 10], 2);
    }

    #[test]
    fn read_tail_keeps_newest_bytes() {
        assert_eq!(read_tail(&b"abcdef"[..], 0), b"");
        assert_eq!(read_tail(&b"abc"[..], 5), b"abc");
        assert_eq!(read_tail(&b"abcde"[..], 5), b"abcde");
        assert_eq!(read_tail(&b"abcdefghij"[..], 4), b"ghij");
        let big: Vec<u8> = (0u8..=255).cycle().take(20_000).collect();
        assert_eq!(read_tail(&big[..], 100), &big[big.len() - 100..]);
    }

    #[test]
    fn system_bin_never_falls_back_to_bare_name() {
        assert_eq!(system_bin("nonexistent-tool"), None);
        for name in ["dmesg", "logcat", "ip", "bpftool"] {
            if let Some(path) = system_bin(name) {
                assert!(path.starts_with("/system/bin/"), "{path}");
            }
        }
    }

    #[test]
    fn tail_file_rejects_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let dir = std::env::temp_dir().join(format!("flux-tail-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe.log");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_fifo` is a valid NUL-terminated path inside our temp dir.
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let err = tail_file(&fifo, 128).expect_err("FIFO must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn modules_inventory_is_sorted_and_uses_symlink_metadata_for_flags() {
        let dir = std::env::temp_dir().join(format!("flux-modsort-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("zeta")).unwrap();
        fs::create_dir_all(dir.join("alpha")).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), dir.join("alpha/disable")).unwrap();
        let inv = modules_inventory_from(&dir);
        let alpha_pos = inv.find("[alpha]").unwrap();
        let zeta_pos = inv.find("[zeta]").unwrap();
        assert!(alpha_pos < zeta_pos, "{inv}");
        assert!(inv.contains("(disable flag present)"), "{inv}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
