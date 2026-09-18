//! Leftover `bpf(2)` identity: the only daemon module allowed to call `bpf(2)`.
//!
//! Unique capture does not load a classifier. This module queries program
//! id/tag/map names so leftover `flx_` filters can be recognised and deleted
//! (§8.5, PHIL-5). It does not parse ELF, create maps, load BTF, or mmap a
//! ringbuf.

#[cfg(any(target_os = "linux", target_os = "android"))]
mod sys;

#[cfg(any(target_os = "linux", target_os = "android"))]
use std::fmt;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::fd::AsRawFd;

#[cfg(any(target_os = "linux", target_os = "android"))]
use flux_core::abi::PROG_SECTIONS;

/// Stable, user-facing failure from leftover identity syscalls.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    pub code: String,
    pub detail: String,
    pub verifier_log: Option<String>,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl LoadError {
    fn syscall(stage: &str, name: Option<&str>, error: std::io::Error) -> Self {
        let suffix = error_name(&error);
        let code = if is_permission_error(&error) {
            "bpf_denied:check root manager policy".to_string()
        } else if let Some(name) = name {
            format!("{stage}:{name}:{suffix}")
        } else {
            format!("{stage}:{suffix}")
        };
        Self {
            code,
            detail: error.to_string(),
            verifier_log: None,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code, self.detail)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl std::error::Error for LoadError {}

/// Re-opens an attached program and proves that the netlink-reported identity
/// and the complete map-name set still describe one of this build's leftover
/// classifier entries.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn attached_program_owned(id: u32, name: &str, tag: [u8; 8]) -> Result<bool, LoadError> {
    if !PROG_SECTIONS.iter().any(|(expected, _)| *expected == name) {
        return Ok(false);
    }
    let fd = match sys::program_fd_by_id_verified(id) {
        Ok(fd) => fd,
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => return Ok(false),
        Err(error) => return Err(LoadError::syscall("prog_id_recheck", Some(name), error)),
    };
    let info = sys::program_info(fd.as_raw_fd())
        .map_err(|error| LoadError::syscall("prog_info", Some(name), error))?;
    if info.program_type != sys::BPF_PROG_TYPE_SCHED_CLS
        || info.id != id
        || info.name != name
        || info.tag != tag
    {
        return Ok(false);
    }
    let (_, map_names) = program_maps(fd.as_raw_fd())
        .map_err(|error| LoadError::syscall("prog_map_info", Some(name), error))?;
    Ok(map_names.as_slice() == expected_program_maps(name))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn program_maps(fd: i32) -> std::io::Result<(Vec<u32>, Vec<String>)> {
    let mut ids = sys::program_map_ids(fd)?;
    ids.sort_unstable();
    ids.dedup();
    let mut names = Vec::with_capacity(ids.len());
    for id in &ids {
        let map_fd = sys::map_fd_by_id_verified(*id)?;
        names.push(sys::map_info(map_fd.as_raw_fd())?.name);
    }
    names.sort();
    Ok((ids, names))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn expected_program_maps(name: &str) -> &'static [String] {
    use std::sync::OnceLock;

    static CAPTURE: OnceLock<Vec<String>> = OnceLock::new();
    static INGRESS: OnceLock<Vec<String>> = OnceLock::new();
    static VERIFY: OnceLock<Vec<String>> = OnceLock::new();
    match name {
        flux_core::abi::PROG_CAP_L2 | flux_core::abi::PROG_CAP_L3 => CAPTURE.get_or_init(|| {
            sorted_names(&[
                flux_core::abi::MAP_UID_POLICY_0,
                flux_core::abi::MAP_UID_POLICY_1,
                flux_core::abi::MAP_BYPASS_V4_0,
                flux_core::abi::MAP_BYPASS_V4_1,
                flux_core::abi::MAP_BYPASS_V6_0,
                flux_core::abi::MAP_BYPASS_V6_1,
                flux_core::abi::MAP_SELF_ADDR_V4_0,
                flux_core::abi::MAP_SELF_ADDR_V4_1,
                flux_core::abi::MAP_SELF_ADDR_V6_0,
                flux_core::abi::MAP_SELF_ADDR_V6_1,
                flux_core::abi::MAP_UID_STATS,
                flux_core::abi::MAP_TCP_DECISION,
                flux_core::abi::MAP_CONTROL_ROOT,
                flux_core::abi::MAP_FAULT_LATCH,
                flux_core::abi::MAP_FAULT_EVENTS,
                flux_core::abi::MAP_COUNTERS,
            ])
        }),
        flux_core::abi::PROG_IN => INGRESS.get_or_init(|| {
            sorted_names(&[
                flux_core::abi::MAP_CONTROL_ROOT,
                flux_core::abi::MAP_FAULT_LATCH,
                flux_core::abi::MAP_FAULT_EVENTS,
                flux_core::abi::MAP_COUNTERS,
            ])
        }),
        flux_core::abi::PROG_VERIFY => {
            VERIFY.get_or_init(|| sorted_names(&[flux_core::abi::MAP_COUNTERS]))
        }
        _ => &[],
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn sorted_names(names: &[&str]) -> Vec<String> {
    let mut names = names
        .iter()
        .map(|name| (*name).to_string())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn is_permission_error(error: &std::io::Error) -> bool {
    matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn error_name(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::E2BIG) => "E2BIG".to_string(),
        Some(libc::EACCES) => "EACCES".to_string(),
        Some(libc::EAGAIN) => "EAGAIN".to_string(),
        Some(libc::EBADF) => "EBADF".to_string(),
        Some(libc::EEXIST) => "EEXIST".to_string(),
        Some(libc::EINVAL) => "EINVAL".to_string(),
        Some(libc::ENOENT) => "ENOENT".to_string(),
        Some(libc::ENOSPC) => "ENOSPC".to_string(),
        Some(libc::ENOTSUP) => "ENOTSUP".to_string(),
        Some(libc::EPERM) => "EPERM".to_string(),
        Some(errno) => format!("errno_{errno}"),
        None => "unknown".to_string(),
    }
}
