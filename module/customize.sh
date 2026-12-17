#!/system/bin/sh
# Flux-rs install-time checks.
#
# Refuses obviously unsupported devices at install time rather than failing
# mysteriously at boot. Anything that needs a live kernel probe is deliberately
# NOT checked here -- capability verification happens at activation by actually
# performing the operation, never by parsing version strings
# (docs/spec/contract.md, docs/spec/dataplane.md).

# Read by the manager's installer after it sources this script, not by us.
# shellcheck disable=SC2034
SKIPUNZIP=1

# No system/ overlay, so skip the mount entirely. Belt and braces with the
# skip_mount file the ZIP ships (docs/spec/engine.md).
# shellcheck disable=SC2034
SKIPMOUNT=true

# Extract module.prop first so version reporting and architecture rejection
# happen before unpacking the full sing-box binary.
unzip -o "$ZIPFILE" module.prop -d "$MODPATH" >/dev/null || abort "! Cannot extract module.prop."
[ -s "$MODPATH/module.prop" ] || abort "! Incomplete module payload: module.prop is missing or empty."
ui_print "- Flux-rs $(grep_prop version "$MODPATH/module.prop")"

# Architecture. The shipped binaries are aarch64-only.
if [ "$ARCH" != "arm64" ]; then
	ui_print "! Unsupported architecture: $ARCH"
	ui_print "! Flux-rs requires arm64."
	abort "! Aborting."
fi

# Report the running kernel string only; real kernel capability verification
# happens at activation by actually performing the operations.
ui_print "- Kernel $(uname -r)"

# Manager. MAGISK_VER_CODE is not trustworthy here.
if [ "$KSU" = "true" ]; then
	ui_print "- Manager: KernelSU ${KSU_VER:-} (${KSU_RUNTIME_MODE:-unknown})"
elif [ "$APATCH" = "true" ]; then
	ui_print "- Manager: APatch ${APATCH_VER:-}"
else
	ui_print "- Manager: Magisk ${MAGISK_VER:-}"
fi

# The archive is built from an allowlist, but interrupted extraction or a
# third-party repack can still leave a partial module. Refuse before touching
# persistent state; booting a half-installed control plane is worse than a
# loud install failure.
for payload in \
	customize.sh \
	service.sh \
	uninstall.sh \
	webroot/index.html \
	bin/fluxd \
	bin/sing-box \
	etc/sing-box.example.json \
	etc/update-subscription.sh \
	build-info.toml \
	LICENSE \
	THIRD_PARTY_NOTICES.md \
	licenses/sing-box-LICENSE \
	licenses/DEPENDENCIES.md; do
	unzip -o "$ZIPFILE" "$payload" -d "$MODPATH" >/dev/null || abort "! Cannot extract $payload."
	if [ ! -s "$MODPATH/$payload" ]; then
		abort "! Incomplete module payload: $payload is missing or empty."
	fi
done
unzip -o "$ZIPFILE" skip_mount -d "$MODPATH" >/dev/null || abort "! Cannot extract skip_mount."
if [ ! -e "$MODPATH/skip_mount" ]; then
	abort "! Incomplete module payload: skip_mount is missing."
fi

set_perm_recursive "$MODPATH" 0 0 0755 0644
[ -d "$MODPATH/bin" ] && set_perm_recursive "$MODPATH/bin" 0 0 0755 0755
chmod 0755 "$MODPATH/service.sh" "$MODPATH/uninstall.sh"

# Test seams shared with service.sh and uninstall.sh. Root managers never set
# these, so production always installs to the fixed paths under /data/adb.
RUNTIME_ROOT=${FLUX_RUNTIME_ROOT:-/data/adb/flux-rs}
MODULES_ROOT=${FLUX_MODULES_ROOT:-/data/adb/modules}
SERVICE_D=${FLUX_SERVICE_D:-/data/adb/service.d}
CURRENT_MODULE="$MODULES_ROOT/flux-rs"

FRESH_INSTALL=1
if [ -f "$RUNTIME_ROOT/config/flux.toml" ] || \
	[ -f "$RUNTIME_ROOT/config/sing-box.json" ] || \
	[ -d "$CURRENT_MODULE" ]; then
	FRESH_INSTALL=0
fi

# The Rust installer keeps any running daemon untouched (preserving fail-closed
# state until reboot), validates existing user config without overwriting it,
# and atomically seeds a missing flux.toml default.
DEFAULTS="$MODPATH/.install-defaults"
mkdir -p "$DEFAULTS" || abort "! Cannot prepare installation defaults."
unzip -jo "$ZIPFILE" "etc/default-flux.toml" -d "$DEFAULTS" >/dev/null || abort "! Cannot extract default-flux.toml."
[ -s "$DEFAULTS/default-flux.toml" ] || abort "! Missing installation default: default-flux.toml."
INSTALL_RC=0
INSTALL_OUT=$("$MODPATH/bin/fluxd" install --root "$RUNTIME_ROOT" --defaults "$DEFAULTS" 2>&1) || INSTALL_RC=$?
if [ -n "$INSTALL_OUT" ]; then
	PREFIX='-'
	[ "$INSTALL_RC" -ne 0 ] && PREFIX='!'
	printf '%s\n' "$INSTALL_OUT" | while IFS= read -r line; do
		ui_print "$PREFIX $line"
	done
fi
[ "$INSTALL_RC" -eq 0 ] || abort "! Configuration installation failed."
rm -f "$DEFAULTS/default-flux.toml"
rmdir "$DEFAULTS"

# On a fresh install, ArmGate keeps an unconfigured Flux-rs Direct with zero
# kernel policy while watching config/ via inotify, so one reboot after flashing
# is enough. Always preserve an existing disable marker (even if flux.toml was
# removed before flashing).
if [ -e "$CURRENT_MODULE/disable" ] || [ -L "$CURRENT_MODULE/disable" ]; then
	: >"$MODPATH/disable"
fi

# Install a thin launcher in /data/adb/service.d so booting while disabled still
# starts fluxd in its passive Disabled state to watch the manager toggle via
# inotify (re-enabling never requires a second reboot). Canonical boot logic
# stays inside the module's service.sh so upgrades never leave a stale script.
mkdir -p "$SERVICE_D" || abort "! Cannot prepare $SERVICE_D."
LAUNCHER="$SERVICE_D/flux-rs.sh"
LAUNCHER_TMP="$LAUNCHER.tmp.$$"
cat >"$LAUNCHER_TMP" <<'EOF' || { rm -f "$LAUNCHER_TMP"; abort "! Cannot install boot launcher."; }
#!/system/bin/sh
# Flux-rs boot launcher (delegates to /data/adb/modules/flux-rs/service.sh).
MODDIR=${FLUX_MODULES_ROOT:-/data/adb/modules}/flux-rs
[ -e "$MODDIR/remove" ] && exit 0
if [ ! -d "$MODDIR" ]; then
	rm -f "$0"
	exit 0
fi
[ -f "$MODDIR/service.sh" ] || exit 0
exec sh "$MODDIR/service.sh"
EOF
chmod 0755 "$LAUNCHER_TMP" || { rm -f "$LAUNCHER_TMP"; abort "! Cannot set permissions on boot launcher."; }
[ "$(id -u)" -eq 0 ] && chown 0:0 "$LAUNCHER_TMP"
mv -f "$LAUNCHER_TMP" "$LAUNCHER" || { rm -f "$LAUNCHER_TMP"; abort "! Cannot publish boot launcher."; }

ui_print "- Runtime files initialized."
if [ "$FRESH_INSTALL" = 1 ]; then
	ui_print "- Flux-rs is installed; traffic stays direct until /data/adb/flux-rs/config/sing-box.json is placed."
	ui_print "- 1. Reboot once so fluxd starts and watches /data/adb/flux-rs/config/."
	ui_print "- 2. Place a complete sing-box config (without \"inbounds\") at /data/adb/flux-rs/config/sing-box.json (stage via sing-box.json.draft before moving when copying the example)."
	ui_print "-    Reference example: /data/adb/modules/flux-rs/etc/sing-box.example.json"
	ui_print "-    Optional helper: /data/adb/modules/flux-rs/etc/update-subscription.sh"
	ui_print "-    fluxd validates and activates automatically on save; no second reboot needed."
	ui_print "- 3. Check live status in your manager, or run /data/adb/modules/flux-rs/bin/fluxd status."
else
	ui_print "- Upgrade staged; any running daemon continues unchanged until reboot."
	ui_print "- Reboot to activate the new version."
fi
