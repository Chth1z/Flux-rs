//! ELF64 `PT_LOAD` inspection for packaging and engine evidence.
//!
//! Delegates to [`flux_core::elf`] so build-time checks (`cargo xtask package`)
//! and activation-time checks (`fluxd`, Decision 6A / blueprint §3.8, §13.4)
//! enforce the exact same alignment and `(p_offset % page_size) == (p_vaddr %
//! page_size)` congruence predicate.

pub use flux_core::elf::{load_aligns, load_segments, max_supported_page_size, supports_page_size};

#[cfg(test)]
mod tests {
    use super::*;
    use flux_core::elf::LoadSegment;

    const PT_LOAD: u32 = 1;

    fn sample(segments: &[LoadSegment]) -> Vec<u8> {
        let mut elf = vec![0u8; 64 + segments.len() * 0x38];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        elf[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes());
        elf[0x38..0x3a].copy_from_slice(&(segments.len() as u16).to_le_bytes());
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
    fn delegates_alignment_and_16k_congruence_to_flux_core() {
        let valid_16k = sample(&[
            LoadSegment {
                offset: 0,
                vaddr: 0,
                align: 0x4000,
            },
            LoadSegment {
                offset: 0x4000,
                vaddr: 0x14000,
                align: 0x4000,
            },
        ]);
        assert_eq!(load_aligns(&valid_16k).unwrap(), vec![0x4000, 0x4000]);
        assert!(supports_page_size(&valid_16k, 0x4000).unwrap());
        assert_eq!(max_supported_page_size(&valid_16k).unwrap(), 0x4000);

        let incongruent_16k = sample(&[LoadSegment {
            offset: 0x1000,
            vaddr: 0x2000,
            align: 0x4000,
        }]);
        assert!(supports_page_size(&incongruent_16k, 0x1000).unwrap());
        assert!(!supports_page_size(&incongruent_16k, 0x4000).unwrap());
        assert_eq!(max_supported_page_size(&incongruent_16k).unwrap(), 0x1000);
    }
}
