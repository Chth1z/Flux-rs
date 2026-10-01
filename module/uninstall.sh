#!/system/bin/sh
# Flux-rs uninstaller.
#
# The manager removes the module directory. This script synchronously stops
# the daemon, which takes its own rules and routes out of the kernel on the
# way, then deletes only Flux's external state root (blueprint §13.2). It
# deliberately does not flush anything itself: what is Flux's is known to the
# daemon by its tag, not to a script by its looks (§8.3).

MODDIR=${0%/*}
FLUXD="$MODDIR/bin/fluxd"
RUNTIME_ROOT=/data/adb/flux-rs

# `stop` withdraws capture, terminates the engine and exits the daemon
# cleanly (§8.7). It deliberately does not call `disable` first: the switch
# lives in this module directory, which the manager is about to delete, so
# writing it would be a no-op with a chance of leaving a stray file behind if
# removal is interrupted.
if [ -x "$FLUXD" ]; then
	"$FLUXD" stop >/dev/null 2>&1
fi

rm -rf "$RUNTIME_ROOT"

exit 0
