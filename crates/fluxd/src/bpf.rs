//! Raw `bpf(2)`: the only module that issues the syscall.
//!
//! Flux needs four maps, one program and one link, all described in
//! `flux_core::steer`. Nothing is pinned: every object lives exactly as long
//! as the descriptor returned here, so the daemon's death is the teardown.

use std::ffi::c_void;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use flux_core::bpf::Insn;
use flux_core::steer::{MapKind, MapSpec};

// `enum bpf_cmd`.
const BPF_MAP_CREATE: u32 = 0;
const BPF_MAP_LOOKUP_ELEM: u32 = 1;
const BPF_MAP_UPDATE_ELEM: u32 = 2;
const BPF_MAP_DELETE_ELEM: u32 = 3;
const BPF_PROG_LOAD: u32 = 5;
const BPF_LINK_CREATE: u32 = 28;

const BPF_PROG_TYPE_SK_LOOKUP: u32 = 30;
/// `enum bpf_attach_type`.
const BPF_SK_LOOKUP: u32 = 36;
const BPF_OBJ_NAME_LEN: usize = 16;

/// How much verifier output to keep when a load is refused.
const VERIFIER_LOG_BYTES: usize = 64 * 1024;

// The syscall number is spelled out: `libc::SYS_bpf` is missing from some
// Android NDK UAPI combinations.
#[cfg(target_arch = "aarch64")]
const NR_BPF: libc::c_long = 280;
#[cfg(target_arch = "x86_64")]
const NR_BPF: libc::c_long = 321;
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
compile_error!("Flux has no audited __NR_bpf for this architecture");

/// `union bpf_attr` as `BPF_MAP_CREATE` reads it, through `map_name`.
#[repr(C)]
#[derive(Default)]
struct MapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; BPF_OBJ_NAME_LEN],
}

/// `union bpf_attr` for the element commands.
#[repr(C)]
#[derive(Default)]
struct MapElem {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// `union bpf_attr` as `BPF_PROG_LOAD` reads it, through
/// `expected_attach_type`.
#[repr(C)]
#[derive(Default)]
struct ProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; BPF_OBJ_NAME_LEN],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

/// `union bpf_attr` for `BPF_LINK_CREATE`.
#[repr(C)]
#[derive(Default)]
struct LinkCreate {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
}

fn bpf<T>(command: u32, attr: &mut T) -> io::Result<libc::c_long> {
    loop {
        // SAFETY: `attr` is a live, fully initialised `repr(C)` prefix of
        // `union bpf_attr`; the kernel reads `size_of::<T>()` bytes of it and
        // treats the rest of the union as zero.
        let result = unsafe {
            libc::syscall(
                NR_BPF,
                command as libc::c_uint,
                (attr as *mut T).cast::<c_void>(),
                std::mem::size_of::<T>() as libc::c_uint,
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

fn owned(result: libc::c_long) -> OwnedFd {
    // SAFETY: a successful descriptor-producing bpf command returns a new
    // descriptor that nothing else owns.
    unsafe { OwnedFd::from_raw_fd(result as RawFd) }
}

fn object_name(name: &str) -> [u8; BPF_OBJ_NAME_LEN] {
    let mut bytes = [0u8; BPF_OBJ_NAME_LEN];
    let len = name.len().min(BPF_OBJ_NAME_LEN - 1);
    bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
    bytes
}

/// One map, alive while this value is.
pub struct Map {
    fd: OwnedFd,
    spec: MapSpec,
    expected_lookup_len: usize,
}

impl Map {
    pub fn create(spec: MapSpec) -> io::Result<Self> {
        let expected_lookup_len = match spec.kind {
            MapKind::PercpuArray => {
                let stride = (spec.value_size as usize).div_ceil(8).checked_mul(8);
                let cpus = possible_cpus()?;
                stride.and_then(|s| s.checked_mul(cpus)).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "per-CPU map value size overflow",
                    )
                })?
            }
            MapKind::Hash | MapKind::Sockmap => spec.value_size as usize,
        };
        let mut attr = MapCreate {
            map_type: spec.kind as u32,
            key_size: spec.key_size,
            value_size: spec.value_size,
            max_entries: spec.max_entries,
            map_name: object_name(spec.name),
            ..MapCreate::default()
        };
        let fd = owned(bpf(BPF_MAP_CREATE, &mut attr)?);
        Ok(Self {
            fd,
            spec,
            expected_lookup_len,
        })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Required byte length of the output buffer passed to [`Self::lookup`].
    pub fn lookup_len(&self) -> usize {
        self.expected_lookup_len
    }

    fn elem(&self, key: &[u8], value: u64) -> MapElem {
        assert_eq!(key.len(), self.spec.key_size as usize, "{}", self.spec.name);
        MapElem {
            map_fd: self.fd.as_raw_fd() as u32,
            key: key.as_ptr() as usize as u64,
            value,
            ..MapElem::default()
        }
    }

    /// Creates or replaces one entry.
    pub fn update(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        assert_eq!(
            value.len(),
            self.spec.value_size as usize,
            "{}",
            self.spec.name
        );
        let mut attr = self.elem(key, value.as_ptr() as usize as u64);
        bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(drop)
    }

    /// Removes one entry. An entry that is already gone is not an error.
    pub fn delete(&self, key: &[u8]) -> io::Result<()> {
        let mut attr = self.elem(key, 0);
        match bpf(BPF_MAP_DELETE_ELEM, &mut attr) {
            Ok(_) => Ok(()),
            // A SOCKMAP slot reports EINVAL once its socket has already
            // removed itself; a hash reports ENOENT.
            Err(error)
                if error.raw_os_error() == Some(libc::ENOENT)
                    || (matches!(self.spec.kind, MapKind::Sockmap)
                        && error.raw_os_error() == Some(libc::EINVAL)) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Reads one entry into `value`. `Ok(false)` means the key is absent.
    /// For a per-CPU map `value` holds one slot per possible CPU.
    pub fn lookup(&self, key: &[u8], value: &mut [u8]) -> io::Result<bool> {
        assert!(
            value.len() >= self.expected_lookup_len,
            "{}: lookup buffer too small ({} < {})",
            self.spec.name,
            value.len(),
            self.expected_lookup_len
        );
        let mut attr = self.elem(key, value.as_mut_ptr() as usize as u64);
        match bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) {
            Ok(_) => Ok(true),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            Err(error) => Err(error),
        }
    }
}

/// Why a program was refused.
#[derive(Debug)]
pub struct LoadError {
    pub error: io::Error,
    /// The tail of the verifier's log, which names the rejected instruction.
    pub verifier_log: String,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)?;
        if !self.verifier_log.is_empty() {
            write!(f, "\nverifier log:\n{}", self.verifier_log)?;
        }
        Ok(())
    }
}

/// Loads `program` as a socket-lookup program.
///
/// The first attempt asks for no log, so a healthy load pays nothing for one;
/// only a refusal is repeated with the verifier's output captured.
pub fn load_sk_lookup(name: &str, program: &[Insn]) -> Result<OwnedFd, LoadError> {
    let bytes = flux_core::bpf::encode(program);
    let license = b"GPL\0";
    let attr = |log: Option<&mut Vec<u8>>| {
        let mut attr = ProgLoad {
            prog_type: BPF_PROG_TYPE_SK_LOOKUP,
            insn_cnt: program.len() as u32,
            insns: bytes.as_ptr() as usize as u64,
            license: license.as_ptr() as usize as u64,
            prog_name: object_name(name),
            expected_attach_type: BPF_SK_LOOKUP,
            ..ProgLoad::default()
        };
        if let Some(log) = log {
            attr.log_level = 1;
            attr.log_size = log.len() as u32;
            attr.log_buf = log.as_mut_ptr() as usize as u64;
        }
        attr
    };

    let error = match bpf(BPF_PROG_LOAD, &mut attr(None)) {
        Ok(fd) => return Ok(owned(fd)),
        Err(error) => error,
    };
    let mut log = vec![0u8; VERIFIER_LOG_BYTES];
    let retry = bpf(BPF_PROG_LOAD, &mut attr(Some(&mut log)));
    if let Ok(fd) = retry {
        return Ok(owned(fd));
    }
    let end = log.iter().position(|byte| *byte == 0).unwrap_or(log.len());
    let text = String::from_utf8_lossy(&log[..end]);
    let tail_from = text.len().saturating_sub(4 * 1024);
    let tail_from = (tail_from..text.len())
        .find(|index| text.is_char_boundary(*index))
        .unwrap_or(text.len());
    Err(LoadError {
        error,
        verifier_log: text[tail_from..].to_string(),
    })
}

/// Attaches a socket-lookup program to the calling thread's network namespace.
/// The attachment lasts as long as the returned descriptor.
///
/// Opens `/proc/thread-self/ns/net` rather than `/proc/self/ns/net` so a
/// worker thread that called `unshare(CLONE_NEWNET)` attaches to its isolated
/// namespace rather than the thread-group leader's `init_net`.
pub fn attach_netns(program: &OwnedFd) -> io::Result<OwnedFd> {
    let netns = std::fs::File::open("/proc/thread-self/ns/net")?;
    let mut attr = LinkCreate {
        prog_fd: program.as_raw_fd() as u32,
        target_fd: netns.as_raw_fd() as u32,
        attach_type: BPF_SK_LOOKUP,
        flags: 0,
    };
    bpf(BPF_LINK_CREATE, &mut attr).map(owned)
}

/// Number of possible CPUs: how many slots a per-CPU lookup returns.
fn possible_cpus() -> io::Result<usize> {
    let text = std::fs::read_to_string("/sys/devices/system/cpu/possible")?;
    parse_cpu_list(text.trim()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unreadable possible-CPU list `{}`", text.trim()),
        )
    })
}

/// Counts the CPUs in a kernel list such as `0-7` or `0-3,8-11`. The kernel
/// sizes per-CPU values by the highest possible id, so that is what matters.
fn parse_cpu_list(text: &str) -> Option<usize> {
    let mut highest: Option<usize> = None;
    for part in text.split(',') {
        let last = part.rsplit('-').next()?.trim().parse::<usize>().ok()?;
        highest = Some(highest.map_or(last, |seen| seen.max(last)));
    }
    highest.map(|last| last + 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn attr_layouts_match_the_kernel_union() {
        // Offsets printed by a C program over <linux/bpf.h>.
        assert_eq!(offset_of!(MapCreate, map_name), 28);
        assert_eq!(size_of::<MapCreate>(), 44);
        assert_eq!(offset_of!(MapElem, key), 8);
        assert_eq!(offset_of!(MapElem, value), 16);
        assert_eq!(offset_of!(MapElem, flags), 24);
        assert_eq!(offset_of!(ProgLoad, insns), 8);
        assert_eq!(offset_of!(ProgLoad, license), 16);
        assert_eq!(offset_of!(ProgLoad, log_level), 24);
        assert_eq!(offset_of!(ProgLoad, log_size), 28);
        assert_eq!(offset_of!(ProgLoad, log_buf), 32);
        assert_eq!(offset_of!(ProgLoad, prog_name), 48);
        assert_eq!(offset_of!(ProgLoad, expected_attach_type), 68);
        assert_eq!(offset_of!(LinkCreate, target_fd), 4);
        assert_eq!(offset_of!(LinkCreate, attach_type), 8);
        assert_eq!(size_of::<LinkCreate>(), 16);
    }

    #[test]
    fn object_names_are_nul_terminated_and_bounded() {
        assert_eq!(&object_name("flux_steer")[..11], b"flux_steer\0");
        let long = object_name("a_name_longer_than_the_kernel_allows");
        assert_eq!(long[BPF_OBJ_NAME_LEN - 1], 0);
        assert_eq!(&long[..15], b"a_name_longer_t");
    }

    #[test]
    fn cpu_lists_count_to_the_highest_possible_id() {
        assert_eq!(parse_cpu_list("0"), Some(1));
        assert_eq!(parse_cpu_list("0-7"), Some(8));
        assert_eq!(parse_cpu_list("0-3,8-11"), Some(12));
        assert_eq!(parse_cpu_list("0,2-3"), Some(4));
        assert_eq!(parse_cpu_list(""), None);
        assert_eq!(parse_cpu_list("a-b"), None);
    }
}
