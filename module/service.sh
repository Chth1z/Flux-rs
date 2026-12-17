#!/system/bin/sh
# Flux-rs boot entry.
#
# Invoked either directly by the root manager (when enabled) or by the thin
# launcher at /data/adb/service.d/flux-rs.sh (so disabled boots still watch the
# manager toggle via inotify). Because both may fire concurrently on an enabled
# boot, this script appends to run/service.log instead of truncating it; fluxd's
# supervisor.lock guarantees a single live instance and caps the log size.
#
# service.sh / service.d is the ONLY boot stage that runs on all three managers
# (docs/spec/engine.md):
#   - post-fs-data.sh is skipped entirely by KernelSU in late-load mode
#   - boot-completed.sh does not exist on Magisk
#
# We never depend on sys.boot_completed: fluxd is event-driven and converges
# when rtnetlink tells it the network exists.

MODDIR=${0%/*}

# Manager detection. MAGISK_VER_CODE is NOT usable for this: KernelSU reports
# 25200 and APatch reports 27000, and KernelSU's own documentation says not to
# use it. Use the positive markers instead.
if [ "$KSU" = "true" ]; then
	MANAGER=kernelsu
	MANAGER_VER="${KSU_VER:-unknown}"
	# built-in / lkm / late-load. Worth recording: lkm and late-load run on
	# stock vendor kernels, which is the first thing to know about a report.
	MANAGER_MODE="${KSU_RUNTIME_MODE:-unknown}"
elif [ "$APATCH" = "true" ]; then
	MANAGER=apatch
	MANAGER_VER="${APATCH_VER:-unknown}"
	MANAGER_MODE=n/a
else
	MANAGER=magisk
	MANAGER_VER="${MAGISK_VER:-unknown}"
	MANAGER_MODE=n/a
fi

# Pass the positively identified manager into the daemon's structured status.
# These variables are process-local metadata; they are not another state file.
export FLUX_ROOT_MANAGER="$MANAGER"
export FLUX_ROOT_MANAGER_VERSION="$MANAGER_VER"
export FLUX_ROOT_MANAGER_MODE="$MANAGER_MODE"

# FLUX_RUNTIME_ROOT is the daemon's existing integration-test seam. Root
# managers never set it; production therefore always uses the fixed path.
RUNTIME_ROOT=${FLUX_RUNTIME_ROOT:-/data/adb/flux-rs}
RUN_DIR="$RUNTIME_ROOT/run"
LOG="$RUN_DIR/service.log"

# The state root and its mode belong to fluxd, which restores root:0700 on
# every start. The script only needs run/ to exist so it can append
# this boot's header before the daemon takes over.
umask 077
[ -d "$RUNTIME_ROOT" ] || mkdir -m 0700 "$RUNTIME_ROOT" || exit 1
[ -d "$RUN_DIR" ] || mkdir -m 0700 "$RUN_DIR" || exit 1
if [ -L "$LOG" ]; then
	echo "service.sh: refusing to follow symlink at $LOG" >&2
	exit 1
fi

{
	echo "--- $(date '+%Y-%m-%d %H:%M:%S') boot"
	echo "manager=$MANAGER version=$MANAGER_VER mode=$MANAGER_MODE"
	echo "kernel=$(uname -r)"
} >>"$LOG" 2>&1
if [ "$(id -u)" -eq 0 ]; then
	chown 0:0 "$LOG"
fi
chmod 0600 "$LOG"

exec "$MODDIR/bin/fluxd" daemon >>"$LOG" 2>&1
