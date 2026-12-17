//! Pure deterministic ZIP writer (STORE / optional DEFLATE), IEEE CRC-32,
//! and DOS UTC timestamps.
//!
//! Shared by both `xtask` (reproducible module ZIPs, `docs/spec/engine.md`)
//! and `fluxd` (`fluxd bugreport`, `docs/spec/interaction.md`).
//!
//! Entries are written strictly in caller order with no extra fields or data
//! descriptors, so identical inputs always produce byte-identical archives.

use std::fmt;

/// General-purpose bit flag 11: filename and comment are UTF-8 encoded
/// (PKWARE APPNOTE Appendix D). Set only on non-ASCII entry names so ASCII
/// archives keep flags `0` byte-for-byte.
const FLAG_UTF8: u16 = 1 << 11;

/// Why a ZIP archive could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZipError {
    /// An entry name was empty, started with `/` or `\`, contained `\` or NUL,
    /// or contained a `.` / `..` path segment.
    InvalidEntryName(String),
    /// An entry name exceeded the ZIP32 `u16::MAX` byte limit.
    EntryNameTooLong {
        /// Offending entry name.
        name: String,
        /// Byte length of `name`.
        len: usize,
    },
    /// The archive contained more than `u16::MAX` entries.
    TooManyEntries(usize),
    /// The EOCD archive comment exceeded `u16::MAX` bytes.
    CommentTooLong(usize),
    /// An entry's uncompressed or compressed size exceeded `u32::MAX` bytes.
    EntryTooLarge {
        /// Offending entry name.
        name: String,
        /// Observed byte size.
        size: usize,
    },
    /// The central directory or a local header offset exceeded `u32::MAX` bytes.
    ArchiveTooLarge(usize),
}

impl fmt::Display for ZipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEntryName(name) => write!(f, "invalid ZIP entry name `{name}`"),
            Self::EntryNameTooLong { name, len } => {
                write!(
                    f,
                    "ZIP entry name `{name}` is {len} bytes (max {})",
                    u16::MAX
                )
            }
            Self::TooManyEntries(count) => {
                write!(f, "ZIP archive has {count} entries (max {})", u16::MAX)
            }
            Self::CommentTooLong(len) => {
                write!(f, "ZIP archive comment is {len} bytes (max {})", u16::MAX)
            }
            Self::EntryTooLarge { name, size } => {
                write!(f, "ZIP entry `{name}` is {size} bytes (max {})", u32::MAX)
            }
            Self::ArchiveTooLarge(size) => {
                write!(f, "ZIP archive offset/size {size} exceeds ZIP32 limit")
            }
        }
    }
}

impl std::error::Error for ZipError {}

fn is_valid_entry_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('/')
        && !name.starts_with('\\')
        && !name.contains(['\\', '\0'])
        && name.split('/').all(|seg| !matches!(seg, "" | "." | ".."))
}

/// One file to archive. Directories are not stored: every extractor creates
/// parents, and omitting them removes an ordering degree of freedom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Forward-slash path inside the archive.
    pub name: String,
    /// Unix permission bits, e.g. `0o755` or `0o600`.
    pub mode: u32,
    /// Raw file contents.
    pub data: Vec<u8>,
}

/// Builds a deterministic STORE ZIP archive in memory with no archive comment.
pub fn build(entries: &[Entry], dos_date: u16, dos_time: u16) -> Result<Vec<u8>, ZipError> {
    build_with_comment(entries, dos_date, dos_time, &[])
}

/// Builds a deterministic STORE ZIP archive in memory with an optional EOCD
/// comment (used by `fluxd bugreport` for build-identity provenance).
pub fn build_with_comment(
    entries: &[Entry],
    dos_date: u16,
    dos_time: u16,
    comment: &[u8],
) -> Result<Vec<u8>, ZipError> {
    build_with_compressor(entries, dos_date, dos_time, comment, |_| None)
}

/// Builds a deterministic ZIP archive in memory, storing each entry with method
/// `8` (raw DEFLATE) whenever `compress(&entry.data)` returns `Some(bytes)`
/// strictly shorter than `entry.data`, and falling back to method `0` (STORE)
/// otherwise.
pub fn build_with_compressor<F>(
    entries: &[Entry],
    dos_date: u16,
    dos_time: u16,
    comment: &[u8],
    mut compress: F,
) -> Result<Vec<u8>, ZipError>
where
    F: FnMut(&[u8]) -> Option<Vec<u8>>,
{
    let entry_count =
        u16::try_from(entries.len()).map_err(|_| ZipError::TooManyEntries(entries.len()))?;
    let comment_len =
        u16::try_from(comment.len()).map_err(|_| ZipError::CommentTooLong(comment.len()))?;
    let mut out = Vec::new();
    let mut central = Vec::new();

    for entry in entries {
        if !is_valid_entry_name(&entry.name) {
            return Err(ZipError::InvalidEntryName(entry.name.clone()));
        }
        let name = entry.name.as_bytes();
        let name_len = u16::try_from(name.len()).map_err(|_| ZipError::EntryNameTooLong {
            name: entry.name.clone(),
            len: name.len(),
        })?;
        let uncompressed_size =
            u32::try_from(entry.data.len()).map_err(|_| ZipError::EntryTooLarge {
                name: entry.name.clone(),
                size: entry.data.len(),
            })?;
        let crc = crc32(&entry.data);
        let compressed = compress(&entry.data).filter(|c| c.len() < entry.data.len());
        let (method, payload): (u16, &[u8]) = match compressed.as_deref() {
            Some(bytes) => (8, bytes),
            None => (0, &entry.data),
        };
        let compressed_size =
            u32::try_from(payload.len()).map_err(|_| ZipError::EntryTooLarge {
                name: entry.name.clone(),
                size: payload.len(),
            })?;
        let offset = u32::try_from(out.len()).map_err(|_| ZipError::ArchiveTooLarge(out.len()))?;
        let flags = if entry.name.is_ascii() { 0 } else { FLAG_UTF8 };

        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&compressed_size.to_le_bytes());
        out.extend_from_slice(&uncompressed_size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(payload);

        // Central directory record.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&((3u16 << 8) | 20).to_le_bytes()); // made by: unix
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&compressed_size.to_le_bytes());
        central.extend_from_slice(&uncompressed_size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        let external = (0o100_000u32 | (entry.mode & 0o7777)) << 16;
        central.extend_from_slice(&external.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| ZipError::ArchiveTooLarge(out.len()))?;
    let cd_size =
        u32::try_from(central.len()).map_err(|_| ZipError::ArchiveTooLarge(central.len()))?;
    out.extend_from_slice(&central);

    // End of central directory.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // this disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&entry_count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&comment_len.to_le_bytes());
    out.extend_from_slice(comment);

    Ok(out)
}

/// Converts Unix epoch seconds (UTC) into DOS `(date, time)`.
///
/// DOS timestamps cover 1980-01-01 through 2107-12-31; values outside that
/// range clamp deterministically.
pub fn dos_datetime(epoch_secs: i64) -> (u16, u16) {
    const DOS_EPOCH: i64 = 315_532_800; // 1980-01-01T00:00:00Z
    const DOS_MAX: i64 = 4_354_819_199; // 2107-12-31T23:59:59Z
    let secs = epoch_secs.clamp(DOS_EPOCH, DOS_MAX);

    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);

    let date = (((year - 1980) as u16) << 9) | ((month as u16) << 5) | day as u16;
    let time =
        (((tod / 3600) as u16) << 11) | ((((tod / 60) % 60) as u16) << 5) | ((tod % 60) / 2) as u16;
    (date, time)
}

/// Days since 1970-01-01 -> `(year, month, day)`. Howard Hinnant's algorithm.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe as i64 + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

const CRC32_TABLE: [u32; 256] = make_crc32_table();

const fn make_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut bit = 0;
        while bit < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// CRC-32 (IEEE 802.3), the standard ZIP checksum.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = CRC32_TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn dos_time_clamps_and_converts() {
        assert_eq!(dos_datetime(0), dos_datetime(315_532_800));
        let (date, time) = dos_datetime(0);
        assert_eq!(date, (1 << 5) | 1);
        assert_eq!(time, 0);

        let (date, time) = dos_datetime(1_786_960_026);
        assert_eq!(date, ((2026 - 1980) << 9) | (8 << 5) | 17);
        assert_eq!(time, (9 << 11) | (47 << 5) | (6 / 2));
    }

    #[test]
    fn archive_is_deterministic_and_supports_comment_and_unix_mode() {
        let entries = vec![
            Entry {
                name: "a.txt".into(),
                mode: 0o600,
                data: b"hello\n".to_vec(),
            },
            Entry {
                name: "bin/b".into(),
                mode: 0o755,
                data: vec![0u8; 100],
            },
        ];
        let one = build(&entries, 0x21, 0).unwrap();
        let two = build(&entries, 0x21, 0).unwrap();
        assert_eq!(one, two);
        assert_eq!(&one[0..4], &0x0403_4b50u32.to_le_bytes());
        assert_eq!(
            &one[one.len() - 22..one.len() - 18],
            &0x0605_4b50u32.to_le_bytes()
        );

        let with_comment = build_with_comment(&entries, 0x21, 0, b"test comment").unwrap();
        let eocd = with_comment.len() - 22 - "test comment".len();
        assert_eq!(&with_comment[eocd..eocd + 4], &0x0605_4b50u32.to_le_bytes());
        assert!(with_comment.ends_with(b"test comment"));
        assert_eq!(with_comment[eocd + 10], 2);
    }

    #[test]
    fn compressor_selects_deflate_only_when_strictly_smaller_and_is_deterministic() {
        let entries = vec![
            Entry {
                name: "shrink".into(),
                mode: 0o644,
                data: b"aaaaaaaaaa".to_vec(),
            },
            Entry {
                name: "same".into(),
                mode: 0o644,
                data: b"abcd".to_vec(),
            },
            Entry {
                name: "none".into(),
                mode: 0o644,
                data: b"xyz".to_vec(),
            },
        ];
        let mut fake = |data: &[u8]| match data.len() {
            10 => Some(vec![0x11, 0x22]),
            4 => Some(vec![1, 2, 3, 4]), // equal length -> STORE fallback
            _ => None,
        };
        let a = build_with_compressor(&entries, 0x21, 0, b"", &mut fake).unwrap();
        let b = build_with_compressor(&entries, 0x21, 0, b"", |data| match data.len() {
            10 => Some(vec![0x11, 0x22]),
            4 => Some(vec![1, 2, 3, 4]),
            _ => None,
        })
        .unwrap();
        assert_eq!(a, b);
        // Entry 0 ("shrink"): method 8, compressed 2, uncompressed 10.
        assert_eq!(u16::from_le_bytes([a[8], a[9]]), 8);
        assert_eq!(u32::from_le_bytes([a[18], a[19], a[20], a[21]]), 2);
        assert_eq!(u32::from_le_bytes([a[22], a[23], a[24], a[25]]), 10);
        assert_eq!(&a[30 + 6..30 + 6 + 2], &[0x11, 0x22]);
        // Entry 1 ("same"): equal size -> STORE (0), sizes 4/4.
        let e1 = 30 + 6 + 2;
        assert_eq!(u16::from_le_bytes([a[e1 + 8], a[e1 + 9]]), 0);
        assert_eq!(
            u32::from_le_bytes([a[e1 + 18], a[e1 + 19], a[e1 + 20], a[e1 + 21]]),
            4
        );
        assert_eq!(&a[e1 + 30 + 4..e1 + 30 + 4 + 4], b"abcd");
        // Entry 2 ("none"): STORE (0).
        let e2 = e1 + 30 + 4 + 4;
        assert_eq!(u16::from_le_bytes([a[e2 + 8], a[e2 + 9]]), 0);
        assert_eq!(&a[e2 + 30 + 4..e2 + 30 + 4 + 3], b"xyz");
    }

    #[test]
    fn dos_time_clamps_monotonically_at_upper_bound() {
        let max = dos_datetime(4_354_819_199); // 2107-12-31T23:59:59Z
        assert_eq!(max.0, ((2107 - 1980) << 9) | (12 << 5) | 31);
        assert_eq!(max.1, (23 << 11) | (59 << 5) | (59 / 2));
        // 2108-02-29 must clamp to 2107-12-31, never invalid 2107-02-29.
        assert_eq!(dos_datetime(4_359_916_800), max);
        assert_eq!(dos_datetime(i64::MAX), max);
    }

    #[test]
    fn utf8_flag_and_path_and_limit_validation() {
        let ascii = build(
            &[Entry {
                name: "ok.txt".into(),
                mode: 0o644,
                data: b"x".to_vec(),
            }],
            0x21,
            0,
        )
        .unwrap();
        assert_eq!(u16::from_le_bytes([ascii[6], ascii[7]]), 0);

        let utf8 = build(
            &[Entry {
                name: "说明.txt".into(),
                mode: 0o644,
                data: b"x".to_vec(),
            }],
            0x21,
            0,
        )
        .unwrap();
        assert_eq!(u16::from_le_bytes([utf8[6], utf8[7]]), FLAG_UTF8);
        let cd_off = 30 + "说明.txt".len() + 1;
        assert_eq!(
            u16::from_le_bytes([utf8[cd_off + 8], utf8[cd_off + 9]]),
            FLAG_UTF8
        );

        for bad in [
            "", "/abs", "a/../b", "../esc", "./rel", "a\\b", "a//b", "a\0b",
        ] {
            assert_eq!(
                build(
                    &[Entry {
                        name: bad.into(),
                        mode: 0o644,
                        data: Vec::new(),
                    }],
                    0x21,
                    0,
                ),
                Err(ZipError::InvalidEntryName(bad.into()))
            );
        }
        assert_eq!(
            build_with_comment(&[], 0x21, 0, &vec![b'a'; u16::MAX as usize + 1]),
            Err(ZipError::CommentTooLong(u16::MAX as usize + 1))
        );
        assert!(matches!(
            build(
                &[Entry {
                    name: "a".repeat(u16::MAX as usize + 1),
                    mode: 0o644,
                    data: Vec::new(),
                }],
                0x21,
                0,
            ),
            Err(ZipError::EntryNameTooLong { .. })
        ));
    }
}
