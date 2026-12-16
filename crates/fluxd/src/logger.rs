//! Daemon log ownership: append, accounting and retention happen at the write
//! boundary, so a long-lived process needs no rotation timer (§11.2.4).
//!
//! Log lines go ONLY to `run/fluxd.log` (with stderr fallback only if the file
//! write itself fails) so `service.sh`'s `>>service.log` redirect never grows
//! unboundedly. External deletion or replacement of `fluxd.log` is detected by
//! `(dev, ino)` so writes never get stranded on an unlinked inode.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::SystemTime;

use flux_core::config::LogConfig;

use crate::{layout::Layout, time::format_utc};

pub struct Logger {
    path: PathBuf,
    file: Option<File>,
    inode: Option<(u64, u64)>,
    bytes: u64,
    policy: LogConfig,
}

impl Logger {
    pub fn open(layout: &Layout) -> Self {
        let mut logger = Self {
            path: layout.log_file(),
            file: None,
            inode: None,
            bytes: 0,
            policy: LogConfig::default(),
        };
        let _ = logger.reopen();
        logger
    }

    /// Apply only the policy of an accepted configuration candidate.
    pub fn configure(&mut self, policy: LogConfig) {
        self.policy = policy;
    }

    pub fn log(&mut self, line: &str) {
        let full = format!("[{}] {line}\n", format_utc(SystemTime::now()));
        if let Err(error) = self.append(full.as_bytes()) {
            // Fall back to stderr only when the rotated file cannot be written,
            // so `service.log` never accumulates unbounded steady-state output.
            eprint!("{full}");
            eprintln!("fluxd log: {error}");
        }
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.ensure_current_file()?;
        if self.bytes >= self.policy.max_bytes {
            self.rotate()?;
        }
        let file = self.file.as_mut().expect("opened above");
        match file.write_all(bytes) {
            Ok(()) => self.bytes = self.bytes.saturating_add(bytes.len() as u64),
            Err(error) => {
                self.file = None; // next write re-observes a possibly partial write
                self.inode = None;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Reopens `self.path` if it was never opened, deleted externally, or
    /// replaced with a different inode.
    fn ensure_current_file(&mut self) -> io::Result<()> {
        if self.file.is_none() {
            return self.reopen();
        }
        let needs_reopen = match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if self.inode != Some((meta.dev(), meta.ino())) {
                    true
                } else {
                    // Keep `self.bytes` synchronized with actual file size so
                    // external truncation (`: > fluxd.log`) does not trigger
                    // premature rotation of a tiny file.
                    self.bytes = meta.len();
                    false
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Err(_) => false,
        };
        if needs_reopen {
            self.reopen()?;
        }
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<()> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&self.path)?;
        let meta = file.metadata()?;
        self.bytes = meta.len();
        self.inode = Some((meta.dev(), meta.ino()));
        self.file = Some(file);
        Ok(())
    }

    fn rotated(&self, index: u32) -> PathBuf {
        self.path.with_file_name(format!("fluxd.log.{index}"))
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        self.inode = None;
        // Enumerate existing files instead of doing `retain` syscalls: large
        // user limits should not make a sparse directory expensive to rotate.
        let mut indices = Vec::new();
        if let Some(parent) = self.path.parent() {
            for entry in fs::read_dir(parent)? {
                let entry = entry?;
                let name = entry.file_name();
                let Some(suffix) = name
                    .to_str()
                    .and_then(|name| name.strip_prefix("fluxd.log."))
                else {
                    continue;
                };
                let Ok(index) = suffix.parse::<u32>() else {
                    continue;
                };
                if index == 0 || suffix != index.to_string() || !entry.file_type()?.is_file() {
                    continue;
                }
                indices.push(index);
            }
        }
        indices.sort_unstable_by(|a, b| b.cmp(a));
        for index in indices {
            if index >= self.policy.retain {
                ignore_not_found(fs::remove_file(self.rotated(index)))?;
            } else {
                ignore_not_found(fs::rename(self.rotated(index), self.rotated(index + 1)))?;
            }
        }
        if self.policy.retain == 0 {
            ignore_not_found(fs::remove_file(&self.path))?;
        } else {
            ignore_not_found(fs::rename(&self.path, self.rotated(1)))?;
        }
        self.reopen()
    }
}

fn ignore_not_found(result: io::Result<()>) -> io::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lived_writes_rotate_and_reduced_retention_removes_old_files() {
        let root = std::env::temp_dir().join(format!("flux-logger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();
        let mut logger = Logger::open(&layout);
        logger.configure(LogConfig {
            max_bytes: 4,
            retain: 2,
        });
        logger.append(b"first").unwrap();
        logger.append(b"next").unwrap();
        logger.append(b"last").unwrap();
        assert_eq!(fs::read(layout.log_file()).unwrap(), b"last");
        assert_eq!(fs::read(logger.rotated(1)).unwrap(), b"next");
        assert_eq!(fs::read(logger.rotated(2)).unwrap(), b"first");
        logger.configure(LogConfig {
            max_bytes: 4,
            retain: 0,
        });
        logger.append(b"now").unwrap();
        assert_eq!(fs::read(layout.log_file()).unwrap(), b"now");
        assert!(!logger.rotated(1).exists());
        assert!(!logger.rotated(2).exists());
        drop(logger);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn external_unlink_reopens_fresh_file_instead_of_writing_to_unlinked_inode() {
        let root = std::env::temp_dir().join(format!("flux-logger-unlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();
        let mut logger = Logger::open(&layout);
        logger.append(b"before").unwrap();
        assert_eq!(fs::read(layout.log_file()).unwrap(), b"before");

        // External cleanup unlinks fluxd.log while daemon is alive.
        fs::remove_file(layout.log_file()).unwrap();
        logger.append(b"after").unwrap();
        assert_eq!(fs::read(layout.log_file()).unwrap(), b"after");

        drop(logger);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn external_truncation_syncs_byte_count_and_avoids_premature_rotation() {
        let root = std::env::temp_dir().join(format!("flux-logger-trunc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let layout = Layout::at(root.clone());
        layout.ensure().unwrap();
        let mut logger = Logger::open(&layout);
        logger.configure(LogConfig {
            max_bytes: 10,
            retain: 2,
        });
        logger.append(b"1234567890").unwrap();
        assert_eq!(fs::read(layout.log_file()).unwrap(), b"1234567890");

        // External operator truncates `fluxd.log` in place (same dev/ino).
        fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(layout.log_file())
            .unwrap();
        logger.append(b"tiny").unwrap();
        assert_eq!(fs::read(layout.log_file()).unwrap(), b"tiny");
        assert!(
            !logger.rotated(1).exists(),
            "truncating fluxd.log in place must sync self.bytes and not prematurely rotate"
        );

        drop(logger);
        fs::remove_dir_all(root).unwrap();
    }
}
