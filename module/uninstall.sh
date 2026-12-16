#!/system/bin/sh
# Flux-rs uninstaller.
#
# The manager removes the module directory. This script removes the thin
# service.d boot launcher, synchronously stops the daemon (which takes its own
# rules and routes out of the kernel on the way), and deletes only Flux's
# external state root (blueprint §13.2). It deliberately does not flush anything
# itself: what is Flux's is known to the daemon by its tag, not to a script by
# its looks (§8.3).

MODDIR=${0%/*}
FLUXD="$MODDIR/bin/fluxd"
RUNTIME_ROOT=${FLUX_RUNTIME_ROOT:-/data/adb/flux-rs}
SERVICE_D=${FLUX_SERVICE_D:-/data/adb/service.d}

rm -f "$SERVICE_D/flux-rs.sh"

if [ -x "$FLUXD" ]; then
	"$FLUXD" stop >/dev/null 2>&1 || true
fi

rm -rf "$RUNTIME_ROOT"

exit 0
