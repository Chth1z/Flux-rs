//! Raw `bpf(2)` identity queries for leftover `flx_` delete.
//!
//! Unique capture does not create maps or load programs. This module re-opens
//! an attached classifier and reads `BPF_OBJ_GET_INFO_BY_FD` so leftover.rs
//! can prove ownership before `RTM_DELTFILTER` (§8.5, PHIL-5).

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
pub const BPF_OBJ_NAME_LEN: usize = 16;

const BPF_PROG_GET_FD_BY_ID: u32 = 13;
const BPF_MAP_GET_FD_BY_ID: u32 = 14;
const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;

// §12.7(1): hard-coded syscall-number fallback. We deliberately do not use
// libc::SYS_bpf, which is missing from some Android NDK UAPI combinations.
#[cfg(target_arch = "aarch64")]
const NR_BPF: libc::c_long = 280;
#[cfg(target_arch = "arm")]
const NR_BPF: libc::c_long = 386;
#[cfg(target_arch = "x86")]
const NR_BPF: libc::c_long = 357;
#[cfg(target_arch = "x86_64")]
const NR_BPF: libc::c_long = 321;

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "x86",
    target_arch = "x86_64"
)))]
compile_error!("Flux has no audited __NR_bpf fallback for this architecture");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapInfo {
    pub id: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramInfo {
    pub program_type: u32,
    pub id: u32,
    pub tag: [u8; 8],
    pub name: String,
}

#[repr(C)]
#[derive(Default)]
struct RawMapInfo {
    map_type: u32,
    id: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    name: [u8; BPF_OBJ_NAME_LEN],
    ifindex: u32,
    btf_vmlinux_value_type_id: u32,
    netns_dev: u64,
    netns_ino: u64,
    btf_id: u32,
    btf_key_type_id: u32,
    btf_value_type_id: u32,
    _pad: u32,
    map_extra: u64,
}

#[repr(C)]
#[derive(Default)]
struct RawProgramInfo {
    program_type: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
    name: [u8; BPF_OBJ_NAME_LEN],
    ifindex: u32,
    gpl_compatible: u32,
}

pub fn map_info(fd: RawFd) -> io::Result<MapInfo> {
    let mut raw = RawMapInfo::default();
    object_info(fd, &mut raw)?;
    Ok(MapInfo {
        id: raw.id,
        name: parse_name(&raw.name),
    })
}

pub fn program_info(fd: RawFd) -> io::Result<ProgramInfo> {
    let mut raw = RawProgramInfo::default();
    object_info(fd, &mut raw)?;
    Ok(ProgramInfo {
        program_type: raw.program_type,
        id: raw.id,
        tag: raw.tag,
        name: parse_name(&raw.name),
    })
}

pub fn program_map_ids(fd: RawFd) -> io::Result<Vec<u32>> {
    let mut raw = RawProgramInfo::default();
    object_info(fd, &mut raw)?;
    let program_id = raw.id;
    let capacity = raw.nr_map_ids as usize;
    if capacity == 0 {
        return Ok(Vec::new());
    }

    let mut ids = vec![0u32; capacity];
    // The first info query also reports translated/JITed instruction lengths.
    // Reusing those non-zero lengths with their still-null pointers makes the
    // kernel attempt a copy_to_user(NULL, len) and return EFAULT. The second
    // pass requests only map IDs, so all unrelated output-buffer lengths must
    // be reset to zero before submitting the struct again.
    raw.jited_prog_len = 0;
    raw.xlated_prog_len = 0;
    raw.nr_map_ids = capacity as u32;
    raw.map_ids = ptr_u64(ids.as_mut_ptr());
    object_info(fd, &mut raw)?;
    if raw.id != program_id {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    let reported = raw.nr_map_ids as usize;
    if reported > capacity {
        return Err(io::Error::from_raw_os_error(libc::E2BIG));
    }
    ids.truncate(reported);
    Ok(ids)
}

pub fn program_fd_by_id_verified(id: u32) -> io::Result<OwnedFd> {
    let fd = fd_by_id(BPF_PROG_GET_FD_BY_ID, id)?;
    if program_info(fd.as_raw_fd())?.id != id {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(fd)
}

pub fn map_fd_by_id_verified(id: u32) -> io::Result<OwnedFd> {
    let fd = fd_by_id(BPF_MAP_GET_FD_BY_ID, id)?;
    if map_info(fd.as_raw_fd())?.id != id {
        return Err(io::Error::from_raw_os_error(libc::ESTALE));
    }
    Ok(fd)
}

fn fd_by_id(command: u32, id: u32) -> io::Result<OwnedFd> {
    let mut attr = [0u8; 16];
    put_u32(&mut attr, 0, id);
    bpf_fd(command, &mut attr)
}

fn object_info<T>(fd: RawFd, info: &mut T) -> io::Result<()> {
    let mut attr = [0u8; 16];
    put_u32(&mut attr, 0, fd_u32(fd)?);
    put_u32(
        &mut attr,
        4,
        checked_u32(size_of::<T>(), "BPF object info")?,
    );
    put_u64(&mut attr, 8, ptr_u64(info as *mut T));
    bpf_zero(BPF_OBJ_GET_INFO_BY_FD, &mut attr)
}

fn bpf_fd(command: u32, attr: &mut [u8]) -> io::Result<OwnedFd> {
    let result = bpf_call(command, attr)?;
    let fd = i32::try_from(result)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bpf returned invalid fd"))?;
    // SAFETY: a successful FD-producing bpf command returns a new owned FD.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn bpf_zero(command: u32, attr: &mut [u8]) -> io::Result<()> {
    let result = bpf_call(command, attr)?;
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bpf command {command} returned {result}, expected zero"),
        ))
    }
}

fn bpf_call(command: u32, attr: &mut [u8]) -> io::Result<libc::c_long> {
    loop {
        // SAFETY: attr is writable and valid for attr.len(); command-specific
        // encoders above populate only documented bpf_attr fields.
        let result = unsafe {
            libc::syscall(
                NR_BPF,
                command as libc::c_uint,
                attr.as_mut_ptr().cast::<c_void>(),
                attr.len() as libc::c_uint,
            )
        };
        if result >= 0 {
            return Ok(result);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn parse_name(bytes: &[u8; BPF_OBJ_NAME_LEN]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn checked_u32(value: usize, label: &str) -> io::Result<u32> {
    u32::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label} does not fit u32"),
        )
    })
}

fn fd_u32(fd: RawFd) -> io::Result<u32> {
    u32::try_from(fd).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "negative fd"))
}

fn ptr_u64<T>(pointer: *const T) -> u64 {
    pointer as usize as u64
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_info_layout_matches_linux_uapi_prefixes() {
        assert_eq!(std::mem::offset_of!(RawMapInfo, name), 24);
        assert_eq!(std::mem::offset_of!(RawMapInfo, btf_id), 64);
        assert_eq!(std::mem::offset_of!(RawProgramInfo, name), 64);
        assert_eq!(std::mem::offset_of!(RawProgramInfo, xlated_prog_len), 20);
    }

    #[test]
    fn names_stop_at_the_first_nul() {
        let mut raw = [0u8; BPF_OBJ_NAME_LEN];
        raw[..6].copy_from_slice(b"flx_in");
        assert_eq!(parse_name(&raw), "flx_in");
        assert_eq!(BPF_OBJ_NAME_LEN, 16);
    }
}
