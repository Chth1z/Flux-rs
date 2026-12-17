//! Shared daemon timeouts, polling intervals, and defensive byte caps.
//!
//! Centralising these constants prevents cross-layer timeout drift and removes
//! scattered inline literals across `fluxd`.

#![cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]

use std::time::Duration;

/// CLI-side control-socket deadline for ordinary control requests.
pub const CLI_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum wait after sending `SIGKILL` to an engine child for `pidfd` exit confirmation.
pub const ENGINE_KILL_WAIT: Duration = Duration::from_secs(2);

/// General short poll interval used only when `pidfd` or epoll supervision is unavailable.
pub const ENGINE_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Capped exponential backoff steps for transient `nl80211` SSID retry attempts.
pub const SSID_RETRY_STEPS: &[Duration] = &[
    Duration::from_secs(5),
    Duration::from_secs(10),
    Duration::from_secs(20),
    Duration::from_secs(40),
    Duration::from_secs(60),
];

/// Capped exponential backoff steps for failed `inotify` watch-set rebuilds.
pub const WATCH_REBUILD_STEPS: &[Duration] = &[
    Duration::from_millis(1_500),
    Duration::from_millis(3_000),
    Duration::from_millis(6_000),
    Duration::from_millis(12_000),
    Duration::from_millis(30_000),
];

/// Capped exponential backoff steps for retrying vanished-uplink kernel table pruning.
pub const PRUNE_RETRY_STEPS: &[Duration] = &[
    Duration::from_millis(250),
    Duration::from_millis(1_000),
    Duration::from_millis(5_000),
    Duration::from_secs(30),
];

/// Delay before retrying an incomplete kernel policy withdrawal.
pub const WITHDRAW_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Maximum time sustained `inotify`, Wi-Fi, or policy churn may defer an armed debounce timer.
pub const DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(3);

/// Maximum bytes read from a third-party `module.prop` during `bugreport`.
pub const MAX_MODULE_PROP_BYTES: usize = 16 * 1024;
