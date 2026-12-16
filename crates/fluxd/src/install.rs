//! One-shot installation with the daemon stopped (blueprint §13.2.3).

use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use flux_core::config::MAX_CONFIG_BYTES;
use flux_core::control_wire::Request;
use flux_core::engine_config::MAX_ENGINE_CONFIG_BYTES;

use crate::layout::{read_capped, write_private_replace, InstanceLock, Layout, LockError};

/// Stops this runtime's daemon, holds its lock, sweeps any leftover kernel
/// state, validates any existing `flux.toml`, and seeds missing default
/// configuration files without ever overwriting existing user files.
pub fn run(layout: &Layout, defaults: &Path) -> Result<(), String> {
    layout.ensure().map_err(|error| error.to_string())?;
    let _lock = stop_and_lock(layout)?;
    // Installation runs with Flux stopped, and stopped means out of the
    // kernel. A daemon that stopped on request took its policy with it; one
    // that had been killed earlier left its floor in force. Failing to
    // remove that is reported and does not fail the installation: the files
    // are what this command is for, and a reboot clears the kernel.
    if let Err(error) = crate::dataplane::sweep() {
        eprintln!("fluxd install: cannot remove what was left in force: {error}");
    }
    install_locked(layout, defaults)
}

fn stop_and_lock(layout: &Layout) -> Result<(InstanceLock, InstanceLock), String> {
    if let Ok(sup_lock) = InstanceLock::acquire_supervisor(layout) {
        if let Ok(daemon_lock) = InstanceLock::acquire(layout) {
            return Ok((sup_lock, daemon_lock));
        }
        drop(sup_lock);
    }
    let response = crate::control::request(
        &layout.control_socket(),
        &Request::Stop,
        Duration::from_secs(10),
    );
    if response.is_err() {
        // The reactor may be dead while its supervisor is sleeping in backoff;
        // terminate that verified supervisor so it cannot resurrect mid-install.
        layout.stop_backoff_supervisor(Duration::from_secs(5));
    }
    // A daemon can exit between observing its lock and contacting its socket.
    // Acquiring both locks is the authority in both cases.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match InstanceLock::acquire_supervisor(layout) {
            Ok(sup_lock) => match InstanceLock::acquire(layout) {
                Ok(daemon_lock) => return Ok((sup_lock, daemon_lock)),
                Err(LockError::Io(error)) => return Err(format!("installation lock: {error}")),
                Err(LockError::Held(_)) => {}
            },
            Err(LockError::Io(error)) => return Err(format!("installation lock: {error}")),
            Err(LockError::Held(_)) => {}
        }
        if response.as_ref().is_ok_and(|reply| !reply.ok) {
            return Err("daemon refused the installation stop request".into());
        }
        if Instant::now() >= deadline {
            return Err("daemon still holds its lock after installation stop request; no configuration was changed".into());
        }
        // Deadline-bounded shutdown wait, not a runtime polling mechanism.
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn optional(path: &Path, cap: usize) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{}: {error}", path.display())),
        Ok(metadata) if !metadata.is_file() => {
            return Err(format!("{}: expected a regular file", path.display()));
        }
        Ok(_) => {}
    }
    let bytes =
        read_capped(path, cap + 1).map_err(|error| format!("{}: {error}", path.display()))?;
    if bytes.len() > cap {
        return Err(format!("{}: exceeds {cap} bytes", path.display()));
    }
    Ok(Some(bytes))
}

fn required_default(defaults: &Path, name: &str) -> Result<Vec<u8>, String> {
    let cap = if name == "default-template.json" {
        MAX_ENGINE_CONFIG_BYTES
    } else {
        MAX_CONFIG_BYTES
    };
    optional(&defaults.join(name), cap)?
        .ok_or_else(|| format!("missing installation default: {name}"))
}

fn install_locked(layout: &Layout, defaults: &Path) -> Result<(), String> {
    let old_main = optional(&layout.flux_toml(), MAX_CONFIG_BYTES)?;
    let old_template = optional(&layout.template_json(), MAX_ENGINE_CONFIG_BYTES)?;
    let main = match &old_main {
        Some(bytes) => bytes.clone(),
        None => required_default(defaults, "default-flux.toml")?,
    };
    let template = match &old_template {
        Some(bytes) => bytes.clone(),
        None => required_default(defaults, "default-template.json")?,
    };
    let _config = crate::configuration::parse(layout, &main).map_err(|error| {
        format!(
            "installation candidate: {}",
            crate::configuration::describe_flux_error(&error)
        )
    })?;

    if old_main.is_none() {
        write_private_replace(&layout.flux_toml(), &main)
            .map_err(|error| format!("install flux.toml: {error}"))?;
    }
    if old_template.is_none() {
        write_private_replace(&layout.template_json(), &template)
            .map_err(|error| format!("install template.json: {error}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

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
                b"[apps]\nmode = 'blacklist'\n[nodes]\nsubscriptions = []\nlist = []\n",
            )
            .unwrap();
            fs::write(
                defaults.join("default-template.json"),
                b"{ /* bootstrap */ }\n",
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
    fn fresh_install_seeds_both_config_files() {
        let f = Fixture::new();
        f.install().unwrap();
        assert_eq!(
            fs::read(f.layout.flux_toml()).unwrap(),
            b"[apps]\nmode = 'blacklist'\n[nodes]\nsubscriptions = []\nlist = []\n"
        );
        assert_eq!(
            fs::read(f.layout.template_json()).unwrap(),
            b"{ /* bootstrap */ }\n"
        );
    }

    #[test]
    fn upgrade_preserves_existing_user_bytes() {
        let f = Fixture::new();
        let main = b"# user formatting\n[apps]\nmode=\"blacklist\"\n[nodes]\nlist=[]\n";
        let template = b"// user bytes\n{}\n";
        fs::write(f.layout.flux_toml(), main).unwrap();
        fs::write(f.layout.template_json(), template).unwrap();
        f.install().unwrap();
        assert_eq!(fs::read(f.layout.flux_toml()).unwrap(), main);
        assert_eq!(fs::read(f.layout.template_json()).unwrap(), template);
    }

    #[test]
    fn invalid_existing_flux_toml_is_rejected_without_touching_files() {
        let f = Fixture::new();
        let bad = b"[subscription]\ninterval=10\n";
        fs::write(f.layout.flux_toml(), bad).unwrap();
        assert!(f.install().is_err());
        assert_eq!(fs::read(f.layout.flux_toml()).unwrap(), bad);
        assert!(!f.layout.template_json().exists());
    }

    #[test]
    fn held_lock_stop_refusal_leaves_configuration_and_socket_intact() {
        use flux_core::control_wire::{
            Counters, EngineStatus, PolicyCounts, Response, RootManagerStatus, State,
        };
        let f = Fixture::new();
        let main = b"[nodes]\nlist=[]\n";
        fs::write(f.layout.flux_toml(), main).unwrap();
        let _held = InstanceLock::acquire(&f.layout).unwrap();
        let server = crate::control::ControlServer::bind(&f.layout.control_socket()).unwrap();
        let root = f.layout.root().to_path_buf();
        let defaults = f.defaults.clone();
        let installer = std::thread::spawn(move || run(&Layout::at(root), &defaults));
        let deadline = Instant::now() + Duration::from_secs(5);
        let connection = loop {
            if let Some(connection) = server.accept().unwrap() {
                break connection;
            }
            assert!(
                Instant::now() < deadline,
                "installer did not contact its control socket"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(connection.recv_request().unwrap(), Request::Stop);
        connection
            .send_response(&Response {
                ok: false,
                version: flux_core::VERSION.into(),
                state: State::Inactive,
                traffic: flux_core::control_wire::Traffic::Direct,
                generation: 0,
                backoff_seconds: 0,
                root_manager: RootManagerStatus::default(),
                engine: EngineStatus {
                    running: false,
                    pid: None,
                    sockets_verified: 0,
                    effective_config: None,
                },
                policy: PolicyCounts::default(),
                ssid: None,
                capture: Default::default(),
                uplinks: vec![],
                counters: Counters::default(),
                warnings: vec![],
                hints: vec![],
                last_error: Some("stop_refused".into()),
            })
            .unwrap();
        assert!(installer.join().unwrap().unwrap_err().contains("refused"));
        assert_eq!(fs::read(f.layout.flux_toml()).unwrap(), main);
        assert!(!f.layout.template_json().exists());
        assert!(f.layout.control_socket().exists());
        assert!(f.layout.lock_path().exists());
    }
}
