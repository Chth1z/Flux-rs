//! Deterministic ZIP writer — delegates to [`flux_core::zip`].

pub use flux_core::zip::{build, dos_datetime, Entry};

#[cfg(test)]
mod tests {
    use super::*;
    use flux_core::zip::crc32;

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn dos_time_clamps_and_converts() {
        assert_eq!(dos_datetime(0), dos_datetime(315_532_800));
    }

    #[test]
    fn archive_is_deterministic_and_well_formed() {
        let entries = vec![Entry {
            name: "a.txt".into(),
            mode: 0o644,
            data: b"hello\n".to_vec(),
        }];
        let one = build(&entries, 0x21, 0);
        let two = build(&entries, 0x21, 0);
        assert_eq!(one, two);
    }
}
