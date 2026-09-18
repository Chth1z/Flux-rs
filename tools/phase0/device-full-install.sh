#!/system/bin/sh
# Install pushed fluxd + GKI-line .ko into the live KernelSU module and
# start the daemon. Does not nsenter, does not setenforce.
set -e

MOD=/data/adb/modules/Flux-rs
TMP=/data/local/tmp
LOG=/data/adb/flux-rs/service.log
KO_SRC=$TMP/fluxrs-android13-5.15.ko
FD_SRC=$TMP/fluxd.new

if [ ! -s "$KO_SRC" ] || [ ! -s "$FD_SRC" ]; then
	echo missing_artifacts
	exit 1
fi
if [ ! -d "$MOD" ] || [ ! -x "$MOD/bin/sing-box" ]; then
	echo missing_module
	exit 1
fi

for p in $(pidof fluxd); do
	kill "$p" 2>/dev/null || true
done
sleep 1
if pidof fluxd >/dev/null; then
	echo STILL_FLUXD
	exit 1
fi
rmmod fluxrs 2>/dev/null || true

mkdir -p "$MOD/kmod"
cp "$KO_SRC" "$MOD/kmod/fluxrs-android13-5.15.ko"
chmod 0644 "$MOD/kmod/fluxrs-android13-5.15.ko"
cp "$FD_SRC" "$MOD/bin/fluxd"
chmod 0755 "$MOD/bin/fluxd"
chown 0:0 "$MOD/bin/fluxd" "$MOD/kmod/fluxrs-android13-5.15.ko"

rm -f "$MOD/disable"
rm -f "$MOD/remove"

mkdir -p /data/adb/flux-rs
chmod 0700 /data/adb/flux-rs

export FLUX_ROOT_MANAGER=kernelsu
export FLUX_ROOT_MANAGER_VERSION="${KSU_VER:-unknown}"
export FLUX_ROOT_MANAGER_MODE="${KSU_RUNTIME_MODE:-unknown}"

{
	echo "--- $(date '+%Y-%m-%d %H:%M:%S') adb-install"
	echo "kernel=$(uname -r)"
} >>"$LOG"
chown 0:0 "$LOG"
chmod 0600 "$LOG"

trap '' HUP
if command -v setsid >/dev/null; then
	setsid "$MOD/bin/fluxd" daemon >>"$LOG" 2>&1 </dev/null &
else
	"$MOD/bin/fluxd" daemon >>"$LOG" 2>&1 </dev/null &
fi
echo STARTED
sleep 3
echo PIDS $(pidof fluxd)
ls -l "$MOD/bin/fluxd" "$MOD/kmod/fluxrs-android13-5.15.ko"
lsmod | grep fluxrs || echo NO_FLUXRS_YET
ls -l /dev/fluxrs 2>/dev/null || echo NO_DEV_YET
echo INSTALL_OK
