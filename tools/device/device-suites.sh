#!/system/bin/sh
# Flux-rs device suites. CHANGES STATE: read the blast radius before running.
#
# Runs, in order:
#   plane          the data plane against this kernel, for a UID nobody holds
#   daemon_device  the daemon with the installed official engine, for one
#                  installed app's UID
#
# Blast radius:
#   * A running Flux daemon is stopped for the duration and started again on
#     every exit path, INT and TERM included. In between, selected apps are
#     direct. The module switch (the `disable` file) is never touched.
#   * Created and removed: Flux's own rules (pref 8990..8996), tables
#     (20260 and 20261), anchor (flux0) and steering link. Nothing of netd's
#     is touched; no sysctl, iptables or SELinux state changes.
#   * One scenario kills a daemon with a policy in force, on purpose, and
#     then removes what it left. If the run is cut short in between, the
#     probe UIDs have no route until `fluxd stop` or the restored daemon's
#     first reconciliation removes it; no installed app is affected.
#   * Traffic: documentation prefixes only, from UID 19990 / 19991 and from
#     sockets given one installed app's UID.
#   * Files: only under /data/local/tmp.
#
# A passing run prints no address of this device. A failing one may, inside
# an assertion message, so a failure goes through the shared redactor unless
# FLUX_PROBE_RAW=1. The device serial is never read.
#
# Keep the device awake / out of Android Doze while running (Light/Deep Doze
# FIREWALL_CHAIN_DOZABLE returns EPERM for probe UID 19990 before sk_lookup).
#
# Usage, after cargo xtask build-device (e.g. FLUX_DEVICE_OUT=/tmp/flux-device):
#   adb shell mkdir -p /data/local/tmp/flux-suites
#   adb push /tmp/flux-device/fluxd /tmp/flux-device/plane /tmp/flux-device/daemon_device \
#       tools/device/device-suites.sh /data/local/tmp/flux-suites/
#   adb shell su -c 'sh /data/local/tmp/flux-suites/device-suites.sh'

case "$0" in
*/*) DIR=${0%/*} ;;
*) DIR=. ;;
esac
MOD=/data/adb/modules/flux-rs
PRODUCT="$MOD/bin/fluxd"
ENGINE="$MOD/bin/sing-box"
LOG=/data/adb/flux-rs/run/service.log
umask 077
ENVFILE="$DIR/.product-env"
OUT="$DIR/.suite-output"

# A push from a Windows host does not carry the executable bit.
chmod 755 "$DIR/fluxd" "$DIR/plane" "$DIR/daemon_device" 2>/dev/null

for needed in "$DIR/fluxd" "$DIR/plane" "$DIR/daemon_device" "$ENGINE"; do
	if [ ! -x "$needed" ]; then
		echo "missing or not executable: $needed"
		exit 1
	fi
done

was_running=0
restored=0

# The daemon is started the way service.sh starts it, with the manager
# identity the stopped one had: that identity is only known at boot.
restore() {
	rm -f "$OUT"
	if [ "$was_running" -eq 0 ] || [ "$restored" -eq 1 ]; then
		rm -f "$ENVFILE"
		return
	fi
	restored=1
	while IFS='=' read -r name value; do
		[ -n "$name" ] && export "$name=$value"
	done <"$ENVFILE"
	rm -f "$ENVFILE"
	echo "--- $(date '+%Y-%m-%d %H:%M:%S') device-suites restore" >>"$LOG"
	setsid "$PRODUCT" daemon >>"$LOG" 2>&1 </dev/null &
	echo "product daemon started again"
}
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

product_pids() {
	for p in $(pidof fluxd 2>/dev/null); do
		exe=$(readlink "/proc/$p/exe" 2>/dev/null || true)
		case "$exe" in
		"$PRODUCT"|"$PRODUCT (deleted)") printf '%s\n' "$p" ;;
		esac
	done
}

pid=$(product_pids | head -n 1)
if [ -n "$pid" ]; then
	was_running=1
	tr '\0' '\n' <"/proc/$pid/environ" | grep '^FLUX_ROOT_MANAGER' >"$ENVFILE"
	"$PRODUCT" stop >/dev/null 2>&1
	waited=0
	while [ -n "$(product_pids)" ]; do
		waited=$((waited + 1))
		if [ "$waited" -gt 20 ]; then
			echo "the product daemon did not stop"
			exit 1
		fi
		sleep 1
	done
	echo "product daemon stopped"
fi

echo "kernel: $(uname -r)"
echo "sdk: $(getprop ro.build.version.sdk)"
echo "selinux: $(getenforce 2>/dev/null)"
echo "fluxd: $("$DIR/fluxd" version)"
echo "engine: $("$ENGINE" version 2>/dev/null | head -n 1)"

run() {
	name=$1
	shift
	echo "=== $name"
	if "$@" >"$OUT" 2>&1; then
		cat "$OUT"
		return 0
	fi
	if [ "${FLUX_PROBE_RAW:-}" = "1" ]; then
		cat "$OUT"
	else
		"$DIR/fluxd" __redact-stdin <"$OUT"
	fi
	echo "$name FAILED"
	exit 1
}

run plane env RUST_BACKTRACE=1 FLUX_PLANE_TEST=device "$DIR/plane"
run daemon_device env RUST_BACKTRACE=1 FLUX_DAEMON_DEVICE_TEST=1 \
	FLUX_DEVICE_FLUXD="$DIR/fluxd" FLUX_DEVICE_ENGINE_BIN="$ENGINE" "$DIR/daemon_device"

echo DEVICE_SUITES_OK
