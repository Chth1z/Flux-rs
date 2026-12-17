//! One-shot offline installation without disturbing a running daemon (`docs/spec/engine.md`).

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use flux_core::config::MAX_CONFIG_BYTES;

use crate::layout::{read_capped, Layout};

/// Ensures private `0700` runtime directories exist, validates any existing
/// `flux.toml` read-only (without following symlinks), and atomically seeds a
/// missing default `flux.toml` without ever overwriting user files. Never stops
/// a running daemon or sweeps kernel state so staged upgrades keep fail-closed
/// policy intact until reboot. `sing-box.json` is intentionally never seeded on
/// install (`docs/spec/engine.md`).
pub fn run(layout: &Layout, defaults: &Path) -> Result<(), String> {
    layout.ensure().map_err(|error| error.to_string())?;
    let dest = layout.flux_toml();
    if let Some(existing) = read_optional(&dest, MAX_CONFIG_BYTES)? {
        return validate(layout, &existing);
    }
    let default_bytes = read_optional(&defaults.join("default-flux.toml"), MAX_CONFIG_BYTES)?
        .ok_or_else(|| "missing installation default: default-flux.toml".to_string())?;
    validate(layout, &default_bytes)?;
    if !seed_if_absent(&dest, &default_bytes)
        .map_err(|error| format!("install flux.toml: {error}"))?
    {
        let existing = read_optional(&dest, MAX_CONFIG_BYTES)?
            .ok_or_else(|| format!("{}: vanished after concurrent creation", dest.display()))?;
        validate(layout, &existing)?;
    }
    Ok(())
}

fn validate(layout: &Layout, bytes: &[u8]) -> Result<(), String> {
    crate::configuration::parse(layout, bytes)
        .map(|_| ())
        .map_err(|error| {
            format!(
                "installation candidate: {}",
                crate::configuration::describe_flux_error(&error)
            )
        })
}

fn read_optional(path: &Path, cap: usize) -> Result<Option<Vec<u8>>, String> {
    let bytes = match read_capped(path, cap + 1) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    if bytes.len() > cap {
        return Err(format!("{}: exceeds {cap} bytes", path.display()));
    }
    Ok(Some(bytes))
}

/// Atomically publishes `data` at `path` (`0600`, `fsync`ed file and parent dir)
/// via a same-directory temp file and `hard_link`. Returns `Ok(true)` if seeded
/// or `Ok(false)` if `path` already existed; never overwrites an existing entry.
fn seed_if_absent(path: &Path, data: &[u8]) -> io::Result<bool> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("flux.toml");
    let pid = std::process::id();
    let (tmp, mut file) = loop {
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        // Matches `layout::clean_stale_atomic_temps` (`rsplit_once(".flux.")`).
        let candidate = dir.join(format!(".{name}.{seq}.flux.{pid}.tmp"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = (|| -> io::Result<bool> {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        match fs::hard_link(&tmp, path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        }
    })();
    let _ = fs::remove_file(&tmp);
    if matches!(result, Ok(true)) {
        fs::File::open(dir)?.sync_all()?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Fixture {
        base: PathBuf,
        layout: Layout,
        defaults: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base = std::env::temp_dir().join(format!(
                "flux-install-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&base).unwrap();
            let defaults = base.join("defaults");
            fs::create_dir(&defaults).unwrap();
            fs::write(
                defaults.join("default-flux.toml"),
                b"[apps]\nmode = 'blacklist'\n",
            )
            .unwrap();
            let layout = Layout::at(base.join("runtime"));
            layout.ensure().unwrap();
            Self {
                base,
                layout,
                defaults,
            }
        }
        fn install(&self) -> Result<(), String> {
            run(&self.layout, &self.defaults)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    #[test]
    fn fresh_install_seeds_only_flux_toml() {
        let f = Fixture::new();
        f.install().unwrap();
        let dest = f.layout.flux_toml();
        assert_eq!(fs::read(&dest).unwrap(), b"[apps]\nmode = 'blacklist'\n");
        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(!f.layout.sing_box_json().exists());
        let leftovers: Vec<_> = fs::read_dir(f.layout.config_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            leftovers.len(),
            1,
            "unexpected config entries: {leftovers:?}"
        );
    }

    #[test]
    fn upgrade_preserves_existing_user_bytes() {
        let f = Fixture::new();
        let main = b"# user formatting\n[apps]\nmode=\"blacklist\"\n";
        let engine = b"// user bytes\n{}\n";
        fs::write(f.layout.flux_toml(), main).unwrap();
        fs::write(f.layout.sing_box_json(), engine).unwrap();
        f.install().unwrap();
        assert_eq!(fs::read(f.layout.flux_toml()).unwrap(), main);
        assert_eq!(fs::read(f.layout.sing_box_json()).unwrap(), engine);
    }

    #[test]
    fn invalid_existing_flux_toml_is_rejected_without_touching_files() {
        let f = Fixture::new();
        let bad = b"[nodes]\nlist = []\n";
        fs::write(f.layout.flux_toml(), bad).unwrap();
        assert!(f.install().is_err());
        assert_eq!(fs::read(f.layout.flux_toml()).unwrap(), bad);
        assert!(!f.layout.sing_box_json().exists());
    }

    #[test]
    fn symlink_flux_toml_is_refused() {
        let f = Fixture::new();
        let outside = f.base.join("outside.toml");
        fs::write(&outside, b"[apps]\nmode = 'blacklist'\n").unwrap();
        std::os::unix::fs::symlink(&outside, f.layout.flux_toml()).unwrap();
        assert!(f.install().is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"[apps]\nmode = 'blacklist'\n");
    }

    #[test]
    fn install_succeeds_with_both_locks_held_without_touching_control_socket() {
        use crate::layout::InstanceLock;
        let f = Fixture::new();
        let main = b"[apps]\nmode = 'blacklist'\n";
        fs::write(f.layout.flux_toml(), main).unwrap();
        let _sup = InstanceLock::acquire_supervisor(&f.layout).unwrap();
        let _daemon = InstanceLock::acquire(&f.layout).unwrap();
        let server = crate::control::ControlServer::bind(&f.layout.control_socket()).unwrap();

        f.install().unwrap();
        assert!(
            server.accept().unwrap().is_none(),
            "install must not contact the running daemon's control socket"
        );
        assert_eq!(fs::read(f.layout.flux_toml()).unwrap(), main);
        assert!(!f.layout.sing_box_json().exists());
        assert!(f.layout.control_socket().exists());
        assert!(f.layout.lock_path().exists());
        assert!(f.layout.supervisor_lock_path().exists());
    }
}
