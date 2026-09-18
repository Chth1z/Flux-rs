#!/system/bin/sh
# Run unique-path Phase 3/5/6/7 binaries. Conflicts with a live fluxd:
# disable, wait, run, enable. Does not nsenter, does not setenforce.
set -e

MOD=/data/adb/modules/Flux-rs
TMP=/data/local/tmp
LOG=/data/adb/flux-rs/service.log
FD="$MOD/bin/fluxd"
ENGINE="$MOD/bin/sing-box"

stop_product() {
	if [ -x "$FD" ]; then
		"$FD" disable 2>/dev/null || true
		"$FD" stop 2>/dev/null || true
	fi
	i=0
	while [ $i -lt 20 ]; do
		if ! pidof fluxd >/dev/null 2>&1; then
			break
		fi
		kill "$(pidof fluxd)" 2>/dev/null || true
		sleep 1
		i=$((i + 1))
	done
	if pidof fluxd >/dev/null 2>&1; then
		echo STILL_FLUXD
		exit 1
	fi
	rmmod fluxrs 2>/dev/null || true
}

start_product() {
	rm -f "$MOD/disable"
	export FLUX_ROOT_MANAGER=kernelsu
	export FLUX_ROOT_MANAGER_VERSION="${KSU_VER:-unknown}"
	export FLUX_ROOT_MANAGER_MODE="${KSU_RUNTIME_MODE:-unknown}"
	{
		echo "--- $(date '+%Y-%m-%d %H:%M:%S') phase-suites-restore"
	} >>"$LOG"
	if command -v setsid >/dev/null; then
		setsid "$FD" daemon >>"$LOG" 2>&1 </dev/null &
	else
		"$FD" daemon >>"$LOG" 2>&1 </dev/null &
	fi
}

run_one() {
	name=$1
	bin=$TMP/$name
	if [ ! -x "$bin" ]; then
		echo "missing $bin"
		exit 1
	fi
	echo "=== $name ==="
	case "$name" in
	phase3_device)
		RUST_BACKTRACE=1 FLUX_PHASE3_DEVICE_TEST=1 "$bin"
		;;
	phase5_device)
		RUST_BACKTRACE=1 FLUX_PHASE5_DEVICE_TEST=1 "$bin"
		;;
	phase6_device)
		RUST_BACKTRACE=1 FLUX_PHASE6_DEVICE_TEST=1 FLUX_PHASE6_ENGINE_BIN="$ENGINE" "$bin"
		;;
	phase7_device)
		RUST_BACKTRACE=1 FLUX_PHASE7_DEVICE_TEST=1 FLUX_PHASE7_FLUXD="$FD" FLUX_PHASE7_ENGINE_BIN="$ENGINE" "$bin"
		;;
	esac
}

if [ ! -x "$FD" ] || [ ! -x "$ENGINE" ]; then
	echo missing_module
	exit 1
fi

started=0
start_once() {
	if [ "$started" -eq 0 ]; then
		start_product
		started=1
	fi
}

stop_product
# Restore even if a suite panics. Product fluxd and /dev/fluxrs are exclusive.
trap start_once EXIT
if [ -s "$TMP/fluxd.new" ]; then
	cp "$TMP/fluxd.new" "$FD"
	chmod 0755 "$FD"
	chown 0:0 "$FD"
	echo replaced_fluxd
fi
if [ -s "$TMP/fluxrs-android13-5.15.ko" ]; then
	mkdir -p "$MOD/kmod"
	cp "$TMP/fluxrs-android13-5.15.ko" "$MOD/kmod/fluxrs-android13-5.15.ko"
	chmod 0644 "$MOD/kmod/fluxrs-android13-5.15.ko"
	chown 0:0 "$MOD/kmod/fluxrs-android13-5.15.ko"
	echo replaced_kmod
fi
run_one phase3_device
run_one phase5_device
run_one phase6_device
run_one phase7_device
start_once
echo PHASE_SUITES_OK
sleep 3
echo PIDS $(pidof fluxd)
"$FD" status || true
