//! Pure-Rust ELF64 `PT_LOAD` alignment and page-size compatibility inspection.
//!
//! Shared by both `xtask` (packaging evidence) and `fluxd` (runtime check
//! against `bin/sing-box`, Decision 6A / `docs/spec/contract.md`). Checks BOTH
//! `p_align >= page_size` AND `(p_offset % page_size) == (p_vaddr % page_size)`
//! congruence so a 16 KiB kernel cannot be handed a binary `execve()` will
//! reject with `EINVAL`.

const PT_LOAD: u32 = 1;

/// One `PT_LOAD` program header's alignment-relevant fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    /// File offset (`p_offset`).
    pub offset: u64,
    /// Virtual address (`p_vaddr`).
    pub vaddr: u64,
    /// Segment alignment (`p_align`).
    pub align: u64,
}

impl LoadSegment {
    /// Whether this segment satisfies `page_size` mapping constraints:
    /// `p_align` is a non-zero multiple of `page_size`, and `p_offset` is
    /// congruent to `p_vaddr` modulo `page_size`.
    pub const fn supports_page_size(self, page_size: u64) -> bool {
        if page_size == 0 || !page_size.is_power_of_two() {
            return false;
        }
        let mask = page_size - 1;
        self.align >= page_size
            && self.align.is_power_of_two()
            && (self.offset & mask) == (self.vaddr & mask)
    }
}

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(
        b[off..off + 4]
            .try_into()
            .expect("bounds checked by caller"),
    )
}

fn u64le(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(
        b[off..off + 8]
            .try_into()
            .expect("bounds checked by caller"),
    )
}

/// Parses every `PT_LOAD` program header from a 64-bit little-endian ELF image.
pub fn load_segments(elf: &[u8]) -> Result<Vec<LoadSegment>, String> {
    if elf.len() < 64 {
        return Err("file too short to be an ELF".into());
    }
    if &elf[0..4] != b"\x7fELF" {
        return Err("bad ELF magic".into());
    }
    if elf[4] != 2 {
        return Err("not a 64-bit ELF".into());
    }
    if elf[5] != 1 {
        return Err("not a little-endian ELF".into());
    }

    let phoff = usize::try_from(u64le(elf, 0x20)).map_err(|_| "e_phoff overflows usize")?;
    let phentsize = u16le(elf, 0x36) as usize;
    let phnum = u16le(elf, 0x38) as usize;
    if phentsize < 0x38 {
        return Err(format!("implausible e_phentsize {phentsize}"));
    }

    let mut segments = Vec::new();
    for i in 0..phnum {
        let offset_in_table = i
            .checked_mul(phentsize)
            .ok_or_else(|| format!("program header {i} offset overflow"))?;
        let base = phoff
            .checked_add(offset_in_table)
            .ok_or_else(|| format!("program header {i} offset overflow"))?;
        let end = base
            .checked_add(phentsize)
            .ok_or_else(|| format!("program header {i} size overflow"))?;
        let Some(ph) = elf.get(base..end) else {
            return Err(format!("program header {i} out of bounds"));
        };
        if u32le(ph, 0x00) == PT_LOAD {
            segments.push(LoadSegment {
                offset: u64le(ph, 0x08),
                vaddr: u64le(ph, 0x10),
                align: u64le(ph, 0x30),
            });
        }
    }
    if segments.is_empty() {
        return Err("no PT_LOAD segments".into());
    }
    Ok(segments)
}

/// `p_align` of every `PT_LOAD` program header, in file order.
pub fn load_aligns(elf: &[u8]) -> Result<Vec<u64>, String> {
    Ok(load_segments(elf)?.into_iter().map(|s| s.align).collect())
}

/// Whether every `PT_LOAD` segment in `elf` satisfies both alignment and
/// file-offset / virtual-address congruence for `page_size`.
pub fn supports_page_size(elf: &[u8], page_size: u64) -> Result<bool, String> {
    if page_size == 0 || !page_size.is_power_of_two() {
        return Err(format!("page size {page_size} is not a power of two"));
    }
    let segments = load_segments(elf)?;
    Ok(segments
        .iter()
        .all(|segment| segment.supports_page_size(page_size)))
}

/// Highest standard Linux/Android base page size (`65536`, `16384`, `4096`)
/// supported by all `PT_LOAD` segments in `elf`, or `0` if none are supported.
pub fn max_supported_page_size(elf: &[u8]) -> Result<u64, String> {
    let segments = load_segments(elf)?;
    for page_size in [65_536u64, 16_384, 4_096] {
        if segments
            .iter()
            .all(|segment| segment.supports_page_size(page_size))
        {
            return Ok(page_size);
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(segments: &[LoadSegment]) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + segments.len() * 0x38];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes()); // e_phentsize
        elf[0x38..0x3a].copy_from_slice(&(segments.len() as u16).to_le_bytes()); // e_phnum
        for (i, seg) in segments.iter().enumerate() {
            let base = 64 + i * 0x38;
            elf[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            elf[base + 0x08..base + 0x10].copy_from_slice(&seg.offset.to_le_bytes());
            elf[base + 0x10..base + 0x18].copy_from_slice(&seg.vaddr.to_le_bytes());
            elf[base + 0x30..base + 0x38].copy_from_slice(&seg.align.to_le_bytes());
        }
        elf
    }

    #[test]
    fn reads_load_aligns_and_congruence() {
        let elf_4k = sample(&[
            LoadSegment {
                offset: 0x0,
                vaddr: 0x0,
                align: 0x1000,
            },
            LoadSegment {
                offset: 0x27a_8b90,
                vaddr: 0x27a_9b90,
                align: 0x1000,
            },
        ]);
        assert_eq!(load_aligns(&elf_4k).unwrap(), vec![0x1000, 0x1000]);
        assert!(supports_page_size(&elf_4k, 4096).unwrap());
        assert!(!supports_page_size(&elf_4k, 16384).unwrap());
        assert_eq!(max_supported_page_size(&elf_4k).unwrap(), 4096);

        let elf_16k = sample(&[
            LoadSegment {
                offset: 0x0,
                vaddr: 0x0,
                align: 0x4000,
            },
            LoadSegment {
                offset: 0x4000,
                vaddr: 0x14000,
                align: 0x10000,
            },
        ]);
        assert!(supports_page_size(&elf_16k, 4096).unwrap());
        assert!(supports_page_size(&elf_16k, 16384).unwrap());
        assert!(!supports_page_size(&elf_16k, 65536).unwrap());
        assert_eq!(max_supported_page_size(&elf_16k).unwrap(), 16384);
    }

    #[test]
    fn rejects_broken_congruence_even_when_p_align_is_large() {
        let elf = sample(&[LoadSegment {
            offset: 0x1000,
            vaddr: 0x2000,
            align: 0x4000,
        }]);
        assert!(supports_page_size(&elf, 4096).unwrap());
        assert!(!supports_page_size(&elf, 16384).unwrap());
        assert_eq!(max_supported_page_size(&elf).unwrap(), 4096);
    }

    #[test]
    fn rejects_non_elf_and_invalid_page_sizes() {
        assert!(load_segments(b"not an elf").is_err());
        let valid = sample(&[LoadSegment {
            offset: 0,
            vaddr: 0,
            align: 0x4000,
        }]);
        assert!(supports_page_size(&valid, 0).is_err());
        assert!(supports_page_size(&valid, 12_288).is_err());

        let non_pow2 = sample(&[LoadSegment {
            offset: 0,
            vaddr: 0,
            align: 3 * 0x4000,
        }]);
        assert!(!supports_page_size(&non_pow2, 16_384).unwrap());
    }
}
