//! Shared daemon timeouts, polling intervals, and defensive byte caps.
//!
//! Centralising these constants prevents cross-layer timeout drift (for example
//! keeping `MAX_FETCH_BATCH < CONTROL_SUBSCRIBE_TIMEOUT < CLI_SUBSCRIBE_TIMEOUT`)
//! and removes scattered inline literals across `fluxd`.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

use std::time::Duration;

/// Whole-batch wall-clock limit for one subscription fetch worker run.
pub const MAX_FETCH_BATCH: Duration = Duration::from_secs(60);

/// Daemon-side control-socket deadline for a parked `subscribe` request.
pub const CONTROL_SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(75);

/// CLI-side control-socket deadline when waiting for `fluxd subscribe`.
pub const CLI_SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(80);

/// CLI-side control-socket deadline for ordinary control requests.
pub const CLI_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum wait after sending `SIGTERM` to an engine child before `SIGKILL`.
pub const ENGINE_KILL_WAIT: Duration = Duration::from_secs(2);

/// General short poll interval used while waiting on engine child transitions.
pub const ENGINE_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Poll interval used while waiting for a signalled engine child to be reaped.
pub const ENGINE_REAP_POLL: Duration = Duration::from_millis(20);

/// Poll interval used while `fluxd install` waits for daemon locks to clear.
pub const INSTALL_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Poll interval used while `fluxd bugreport` waits on external capture commands.
pub const BUGREPORT_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Poll interval used while `fluxd check` waits on the advisory `cmd package` query.
pub const VPN_QUERY_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Delay before retrying `nl80211` SSID inspection after a transient failure.
pub const SSID_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Delay before retrying an incomplete kernel policy withdrawal.
pub const WITHDRAW_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Maximum time sustained `rtnetlink` churn may defer an armed debounce timer.
pub const DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(3);

/// Maximum bytes read from any single Android CA certificate file.
pub const MAX_ANDROID_CERT_BYTES: usize = 64 * 1024;

/// Maximum aggregate bytes read across all Android CA certificate directories.
pub const MAX_ANDROID_CERTS_TOTAL: usize = 2 * 1024 * 1024;

/// Maximum bytes read from a third-party `module.prop` during `bugreport`.
pub const MAX_MODULE_PROP_BYTES: usize = 16 * 1024;
