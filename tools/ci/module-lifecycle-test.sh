#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
WORK=$(mktemp -d)
LOCK_PID=""
cleanup() {
	if [ -n "$LOCK_PID" ]; then
		kill "$LOCK_PID" 2>/dev/null || true
		wait "$LOCK_PID" 2>/dev/null || true
	fi
	rm -rf "$WORK"
}
trap cleanup EXIT HUP INT TERM

fail() {
	echo "module lifecycle test: $*" >&2
	exit 1
}

# service.sh must positively identify all three managers, log to run/service.log
# (appending, never truncating), and export the result to fluxd.
mkdir -p "$WORK/module/bin"
cp "$ROOT/module/service.sh" "$WORK/module/service.sh"
cat >"$WORK/module/bin/fluxd" <<'EOF'
#!/bin/sh
printf '%s|%s|%s\n' \
	"$FLUX_ROOT_MANAGER" \
	"$FLUX_ROOT_MANAGER_VERSION" \
	"$FLUX_ROOT_MANAGER_MODE" >"$FLUX_RUNTIME_ROOT/identity"
exit 0
EOF
chmod 0755 "$WORK/module/bin/fluxd"

run_service() {
	name=$1
	expected=$2
	shift 2
	runtime="$WORK/service-$name"
	env FLUX_RUNTIME_ROOT="$runtime" "$@" sh "$WORK/module/service.sh"
	actual=$(cat "$runtime/identity")
	[ "$actual" = "$expected" ] || fail "$name identity: $actual != $expected"
	[ -f "$runtime/run/service.log" ] || fail "$name did not create run/service.log"
	[ ! -e "$runtime/service.log" ] || fail "$name created root service.log"
}

run_service kernelsu 'kernelsu|1.0.5|late-load' \
	KSU=true KSU_VER=1.0.5 KSU_RUNTIME_MODE=late-load
run_service apatch 'apatch|10800|n/a' \
	APATCH=true APATCH_VER=10800
run_service magisk 'magisk|28.1|n/a' \
	MAGISK_VER=28.1

# service.log must be 0600, appended across boots (never truncated), and never follow a symlink.
svc_log="$WORK/service-magisk/run/service.log"
svc_mode=$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' "$svc_log")
[ "$svc_mode" = '600' ] || fail "service.log mode: $svc_mode != 600"
env FLUX_RUNTIME_ROOT="$WORK/service-magisk" MAGISK_VER=28.1 sh "$WORK/module/service.sh"
boot_headers=$(grep -c '^--- ' "$svc_log")
[ "$boot_headers" -eq 2 ] || fail "service.sh truncated service.log (expected 2 headers, got $boot_headers)"

mkdir -p "$WORK/service-symlink/run"
ln -s "$WORK/decoy-service.log" "$WORK/service-symlink/run/service.log"
if env FLUX_RUNTIME_ROOT="$WORK/service-symlink" MAGISK_VER=28.1 sh "$WORK/module/service.sh" 2>/dev/null; then
	fail 'service.sh followed symlinked service.log'
fi
[ ! -e "$WORK/decoy-service.log" ] || fail 'service.sh wrote through symlinked service.log'

# Runtime supervision belongs to the Rust binary (docs/engineering.md), never this script.
service_body=$(sed '/^[[:space:]]*#/d' "$ROOT/module/service.sh")
printf '%s\n' "$service_body" | grep -Eq '(^|[[:space:]])(while|sleep)([[:space:]]|$)' && \
	fail 'service.sh contains a shell supervision loop'

# There is no action.sh: the manager's own module toggle is the switch, and
# fluxd reacts to it through inotify.
[ ! -e "$ROOT/module/action.sh" ] || fail 'action.sh is forbidden; the switch is the manager toggle'
[ ! -e "$ROOT/module/advanced.toml" ] || fail 'module/advanced.toml was retired into single-file flux.toml'
[ ! -e "$ROOT/module/template.json" ] || fail 'module/template.json was retired; use sing-box.example.json'

# Exercise selective extraction and the real Rust install operation.
# Installation never arms capture and never starts an engine.
if [ -n "${FLUX_TEST_FLUXD:-}" ]; then
	HOST_FLUXD=$FLUX_TEST_FLUXD
else
	TARGET_DIR=${CARGO_TARGET_DIR:-$WORK/target}
	case "$TARGET_DIR" in
	/*) ;;
	*) TARGET_DIR="$ROOT/$TARGET_DIR" ;;
	esac
	HOST_FLUXD="$TARGET_DIR/debug/fluxd"
	(
		cd "$ROOT"
		cargo build --locked -p fluxd --bin fluxd --target-dir "$TARGET_DIR"
	)
fi
[ -x "$HOST_FLUXD" ] || fail "host fluxd is not executable: $HOST_FLUXD"

ZIPFILE="$WORK/flux-rs-host-test.zip"
REPACKED_ZIP="$WORK/flux-rs-repacked-test.zip"
MODULES_ROOT="$WORK/installed-modules"
SERVICE_D="$WORK/service.d"
mkdir -p "$MODULES_ROOT" "$SERVICE_D"
python3 - "$ROOT" "$HOST_FLUXD" "$ZIPFILE" "$REPACKED_ZIP" <<'PY'
import pathlib
import shutil
import sys
import zipfile

root, binary, target, repacked = map(pathlib.Path, sys.argv[1:])
allowlist = [
    line.strip()
    for line in (root / "xtask" / "package-allowlist.txt")
    .read_text(encoding="utf-8")
    .splitlines()
    if line.strip()
]
sources = {
    "customize.sh": root / "module" / "customize.sh",
    "service.sh": root / "module" / "service.sh",
    "uninstall.sh": root / "module" / "uninstall.sh",
    "webroot/index.html": root / "module" / "webroot/index.html",
    "bin/fluxd": binary,
    "etc/default-flux.toml": root / "module" / "flux.toml",
    "etc/sing-box.example.json": root / "module" / "sing-box.example.json",
    "etc/update-subscription.sh": root / "module" / "update-subscription.sh",
}
generated = {
    "module.prop": ("id=flux-rs\nname=Flux-rs\nversion=host-test\n", zipfile.ZIP_DEFLATED),
    "skip_mount": ("", zipfile.ZIP_STORED),
    # An attempted engine invocation fails; install must not use it.
    "bin/sing-box": ("#!/bin/sh\nexit 97\n", zipfile.ZIP_DEFLATED),
    "build-info.toml": ('kind = "host lifecycle fixture"\n', zipfile.ZIP_DEFLATED),
    "LICENSE": ("host fixture licence\n", zipfile.ZIP_DEFLATED),
    "THIRD_PARTY_NOTICES.md": ("host fixture notices\n", zipfile.ZIP_DEFLATED),
    "licenses/sing-box-LICENSE": ("host fixture engine licence\n", zipfile.ZIP_DEFLATED),
    "licenses/DEPENDENCIES.md": ("host fixture inventory\n", zipfile.ZIP_DEFLATED),
}
assert set(allowlist) == set(sources) | set(generated), (
    f"lifecycle fixture mapping drifted from xtask/package-allowlist.txt: {allowlist}"
)
with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    for name in allowlist:
        if name in sources:
            archive.write(sources[name], name)
        else:
            body, method = generated[name]
            archive.writestr(name, body, compress_type=method)
    assert archive.namelist() == allowlist

# A repacked archive may carry anything. Only what the installer names is
# extracted; foreign entries must never land on the device.
shutil.copyfile(target, repacked)
with zipfile.ZipFile(repacked, "a") as archive:
    archive.writestr("kmod/fluxrs-android13-5.15.ko", b"foreign payload\n")
    archive.writestr("etc/default-advanced.toml", b"[log]\nlevel = 'debug'\n")
PY

# Optional BusyBox unzip smoke check (matches Magisk/KernelSU/APatch applet).
if command -v busybox >/dev/null 2>&1 && busybox --list 2>/dev/null | grep -qx unzip; then
	mkdir -p "$WORK/bb-extract"
	busybox unzip -o "$ZIPFILE" module.prop skip_mount bin/fluxd webroot/index.html -d "$WORK/bb-extract" >/dev/null || \
		fail 'busybox unzip failed to extract module archive'
	[ -f "$WORK/bb-extract/module.prop" ] && [ -f "$WORK/bb-extract/skip_mount" ] && [ -f "$WORK/bb-extract/webroot/index.html" ] || \
		fail 'busybox unzip missed expected archive entries'
fi

# Stub only root-manager helpers. No unzip, installer, or filesystem writes
# performed by fluxd are mocked. All products live in this test's temp directory.
install_module() {
	dest=$1
	runtime=$2
	mode=${3:-enabled}
	archive=${4:-$ZIPFILE}
	arch=${5:-arm64}
	mkdir -p "$dest"
	if [ "$mode" = disabled ]; then
		: >"$dest/disable"
	fi
	cp "$ROOT/module/customize.sh" "$dest/customize.sh"

	env FLUX_RUNTIME_ROOT="$runtime" FLUX_MODULES_ROOT="$MODULES_ROOT" FLUX_SERVICE_D="$SERVICE_D" \
		FLUX_UI_LOG="${FLUX_UI_LOG:-}" \
		MODPATH="$dest" ZIPFILE="$archive" ARCH="$arch" MAGISK_VER=28.1 \
		sh -c '
			ui_print() {
				if [ -n "${FLUX_UI_LOG:-}" ]; then
					printf "%s\n" "$*" >>"$FLUX_UI_LOG"
				fi
			}
			abort() { echo "abort: $*" >&2; exit 1; }
			grep_prop() {
				case "$2" in "$MODPATH"/*|"$FLUX_MODULES_ROOT"/*) ;; *) return 0 ;; esac
				[ -f "$2" ] && sed -n "s/^$1=//p" "$2"
			}
			set_perm_recursive() {
				find "$1" -type d -exec chmod "$4" {} +
				find "$1" -type f -exec chmod "$5" {} +
			}
			. "$MODPATH/customize.sh"
		' || return $?
	for present in \
		skip_mount \
		etc/sing-box.example.json \
		etc/update-subscription.sh \
		LICENSE \
		THIRD_PARTY_NOTICES.md \
		licenses/sing-box-LICENSE \
		licenses/DEPENDENCIES.md; do
		[ -e "$dest/$present" ] || fail "missing installed payload: $present"
	done
	for ref_file in etc/sing-box.example.json etc/update-subscription.sh; do
		mode_str=$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' "$dest/$ref_file")
		[ "$mode_str" = '644' ] || fail "$ref_file mode: $mode_str != 644"
	done
	[ -x "$dest/service.sh" ] || fail 'service.sh is not executable'
	[ -x "$dest/uninstall.sh" ] || fail 'uninstall.sh is not executable'
	for absent in etc/default-flux.toml etc/default-advanced.toml kmod .install-defaults; do
		[ ! -e "$dest/$absent" ] || fail "unexpected installed payload: $absent"
	done
}

# Non-arm64 is rejected before unpacking bin/sing-box.
WRONG_ARCH="$WORK/wrong-arch"
if install_module "$WRONG_ARCH" "$WORK/wrong-arch-rt" enabled "$ZIPFILE" armeabi-v7a; then
	fail 'non-arm64 install unexpectedly succeeded'
fi
[ ! -e "$WRONG_ARCH/bin/sing-box" ] || fail 'non-arm64 unpacked bin/sing-box before aborting'
[ ! -e "$WORK/wrong-arch-rt" ] || fail 'non-arm64 touched runtime root'

FRESH="$WORK/fresh"
FRESH_RUNTIME="$WORK/fresh-runtime"
install_module "$FRESH" "$FRESH_RUNTIME"
[ ! -e "$FRESH/disable" ] || fail 'fresh install should stay enabled (ArmGate stays Direct until sing-box.json is placed)'
[ ! -e "$FRESH_RUNTIME/disable" ] || fail 'the runtime root must not hold a second switch'
[ -f "$FRESH_RUNTIME/config/flux.toml" ] || fail 'fresh install did not seed flux.toml'
[ ! -e "$FRESH_RUNTIME/config/sing-box.json" ] || fail 'fresh install must not seed sing-box.json'
[ -d "$FRESH_RUNTIME/cache" ] || fail 'fresh install did not create cache/'
[ ! -e "$FRESH_RUNTIME/run/cache" ] || fail 'fresh install created legacy run/cache/'
[ ! -e "$FRESH_RUNTIME/backups" ] || fail 'fresh install unexpectedly pre-created backups/'
[ -x "$SERVICE_D/flux-rs.sh" ] || fail 'fresh install did not install executable service.d/flux-rs.sh'
grep -Fq 'MODDIR=${FLUX_MODULES_ROOT:-/data/adb/modules}/flux-rs' "$SERVICE_D/flux-rs.sh" || \
	fail 'service.d launcher targets wrong module dir'
grep -q 'exec sh "$MODDIR/service.sh"' "$SERVICE_D/flux-rs.sh" || fail 'service.d launcher does not exec service.sh'
for leftover_tmp in "$SERVICE_D"/flux-rs.sh.tmp.*; do
	[ ! -e "$leftover_tmp" ] || fail "atomic launcher left temporary file: $leftover_tmp"
done
cmp "$ROOT/module/flux.toml" "$FRESH_RUNTIME/config/flux.toml" || fail 'flux.toml bootstrap bytes changed'

# Selective extraction ignores foreign repacked entries.
install_module "$WORK/repacked" "$WORK/repacked-runtime" enabled "$REPACKED_ZIP"
[ ! -e "$WORK/repacked-runtime/config/advanced.toml" ] || fail 'repacked default-advanced.toml landed in runtime'

# An upgrade must never re-disable a module the user turned on, and must never
# replace either user-owned configuration file.
printf '# user formatting\n[apps]\nmode="whitelist"\nlist=[]\n[log]\nlevel="warn"\n' >"$FRESH_RUNTIME/config/flux.toml"
echo '{ "user": "sing-box" }' >"$FRESH_RUNTIME/config/sing-box.json"
cp "$FRESH_RUNTIME/config/flux.toml" "$WORK/expected-flux.toml"
UPGRADE="$WORK/upgrade"
install_module "$UPGRADE" "$FRESH_RUNTIME"
[ ! -e "$UPGRADE/disable" ] || fail 'upgrade must preserve the user switch, not force disable'
cmp "$WORK/expected-flux.toml" "$FRESH_RUNTIME/config/flux.toml" || fail 'upgrade overwrote flux.toml'
[ "$(cat "$FRESH_RUNTIME/config/sing-box.json")" = '{ "user": "sing-box" }' ] || \
	fail 'upgrade overwrote sing-box.json'

# A disable marker carried by the manager or currently installed module survives upgrade.
install_module "$WORK/disabled-upgrade" "$FRESH_RUNTIME" disabled
[ -f "$WORK/disabled-upgrade/disable" ] || fail 'upgrade removed the manager disable marker'
mkdir -p "$MODULES_ROOT/flux-rs"
: >"$MODULES_ROOT/flux-rs/disable"
install_module "$WORK/disabled-current-upgrade" "$FRESH_RUNTIME"
[ -f "$WORK/disabled-current-upgrade/disable" ] || fail 'upgrade lost existing flux-rs disable marker'
rm -rf "$MODULES_ROOT/flux-rs"

# Repair install (missing flux.toml) preserves disable even when it is a dangling symlink.
REPAIR_RT="$WORK/repair-runtime"
mkdir -p "$MODULES_ROOT/flux-rs"
ln -s /nonexistent/disable-target "$MODULES_ROOT/flux-rs/disable"
install_module "$WORK/dangling-disable-repair" "$REPAIR_RT"
[ -f "$WORK/dangling-disable-repair/disable" ] || fail 'repair install lost dangling disable symlink'
[ ! -L "$WORK/dangling-disable-repair/disable" ] || fail 'repair install copied symlink instead of regular disable file'
[ -f "$REPAIR_RT/config/flux.toml" ] || fail 'repair install did not seed missing flux.toml'
rm -rf "$MODULES_ROOT/flux-rs"

# D1: upgrade install succeeds while supervisor.lock and daemon.lock are held and control.sock is absent.
LIVE_RT="$WORK/live-runtime"
install_module "$WORK/live-base" "$LIVE_RT"
[ ! -e "$LIVE_RT/run/control.sock" ] || fail 'unexpected control.sock before D1 upgrade test'
LOCK_READY="$WORK/lock-ready"
LOCK_STOP="$WORK/lock-stop"
mkfifo "$LOCK_READY" "$LOCK_STOP"
python3 - "$LIVE_RT/run/supervisor.lock" "$LIVE_RT/run/daemon.lock" "$LOCK_READY" "$LOCK_STOP" <<'PY' &
import fcntl, sys
sup_path, dmn_path, ready_path, stop_path = sys.argv[1:5]
f_sup = open(sup_path, "wb")
f_dmn = open(dmn_path, "wb")
fcntl.flock(f_sup.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
fcntl.flock(f_dmn.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
with open(ready_path, "w") as ready:
    ready.write("ready\n")
with open(stop_path, "r") as stop:
    stop.read()
PY
LOCK_PID=$!
read -r lock_state <"$LOCK_READY"
[ "$lock_state" = 'ready' ] || fail "lock holder did not acquire locks: $lock_state"
LIVE_UI_LOG="$WORK/live-ui.log"
FLUX_UI_LOG="$LIVE_UI_LOG" install_module "$WORK/live-upgrade" "$LIVE_RT"
[ ! -e "$LIVE_RT/run/control.sock" ] || fail 'D1 upgrade created control.sock'
grep -Fq 'continues unchanged until reboot' "$LIVE_UI_LOG" || fail 'D1 upgrade did not report unchanged daemon'
: >"$LOCK_STOP"
wait "$LOCK_PID" || fail 'lock holder exited abnormally'
LOCK_PID=""

# A config-only installation preserves flux.toml and leaves sing-box.json absent.
CONFIG_ONLY="$WORK/config-only-runtime"
mkdir -p "$CONFIG_ONLY/config"
cp "$WORK/expected-flux.toml" "$CONFIG_ONLY/config/flux.toml"
install_module "$WORK/config-only-module" "$CONFIG_ONLY"
[ ! -e "$WORK/config-only-module/disable" ] || fail 'config-only upgrade was treated as fresh'
[ ! -e "$CONFIG_ONLY/config/sing-box.json" ] || fail 'config-only upgrade unexpectedly seeded sing-box.json'
cmp "$WORK/expected-flux.toml" "$CONFIG_ONLY/config/flux.toml" || fail 'config-only upgrade rewrote main'

# Invalid user input aborts without replacing it, surfacing fluxd install stderr via ui_print.
INVALID="$WORK/invalid-runtime"
INVALID_UI_LOG="$WORK/invalid-ui.log"
mkdir -p "$INVALID/config"
printf 'not valid TOML\n' >"$INVALID/config/flux.toml"
if FLUX_UI_LOG="$INVALID_UI_LOG" install_module "$WORK/invalid-module" "$INVALID"; then
	fail 'invalid user configuration unexpectedly installed'
fi
grep -q '^! fluxd install:' "$INVALID_UI_LOG" || fail 'fluxd install stderr was not surfaced via ui_print'
[ "$(cat "$INVALID/config/flux.toml")" = 'not valid TOML' ] || fail 'invalid input was replaced'
[ ! -e "$INVALID/config/sing-box.json" ] || fail 'failed preparation published sing-box.json'

# Uninstalling removes service.d launcher and runtime root even if `fluxd stop`
# returns non-zero (managers delete $MODDIR regardless of exit code, so
# credentials in $RUNTIME_ROOT must never be orphaned on disk), as well as on
# a normal `fluxd stop`.
UNINST_FAIL_MOD="$WORK/uninst-fail-mod"
UNINST_FAIL_RT="$WORK/uninst-fail-rt"
install_module "$UNINST_FAIL_MOD" "$UNINST_FAIL_RT"
[ -f "$SERVICE_D/flux-rs.sh" ] || fail 'launcher missing before failing-stop uninstall'
cat >"$UNINST_FAIL_MOD/bin/fluxd" <<'EOF'
#!/bin/sh
exit 1
EOF
chmod 0755 "$UNINST_FAIL_MOD/bin/fluxd"
env FLUX_RUNTIME_ROOT="$UNINST_FAIL_RT" FLUX_SERVICE_D="$SERVICE_D" sh "$UNINST_FAIL_MOD/uninstall.sh"
[ ! -e "$SERVICE_D/flux-rs.sh" ] || fail 'failing-stop uninstall left service.d/flux-rs.sh behind'
[ ! -e "$UNINST_FAIL_RT" ] || fail 'failing-stop uninstall orphaned runtime root credentials'

UNINST_MOD="$WORK/uninst-mod"
UNINST_RT="$WORK/uninst-rt"
install_module "$UNINST_MOD" "$UNINST_RT"
[ -f "$SERVICE_D/flux-rs.sh" ] || fail 'launcher missing before uninstall'
env FLUX_RUNTIME_ROOT="$UNINST_RT" FLUX_SERVICE_D="$SERVICE_D" sh "$UNINST_MOD/uninstall.sh"
[ ! -e "$SERVICE_D/flux-rs.sh" ] || fail 'uninstall left service.d/flux-rs.sh behind'
[ ! -e "$UNINST_RT" ] || fail 'uninstall left runtime root behind'

# Product scripts keep narrow lifecycle boundaries (docs/spec/engine.md).
body=$(sed '/^[[:space:]]*#/d' "$ROOT/module/uninstall.sh")
printf '%s\n' "$body" | grep -q 'rm -rf "$RUNTIME_ROOT"' || fail 'uninstall root changed'
printf '%s\n' "$body" | grep -Eq '(^|[[:space:]])(ip|tc|bpftool)([[:space:]]|$)' && \
	fail 'uninstall contains a forbidden network flush command'
printf '%s\n' "$body" | grep -q '/data/adb/modules' && fail 'uninstall scans module roots'

[ ! -e "$ROOT/module/post-fs-data.sh" ] || fail 'post-fs-data.sh is forbidden'
[ ! -e "$ROOT/module/boot-completed.sh" ] || fail 'boot-completed.sh is forbidden'
WEBROOT="$ROOT/module/webroot"
[ -d "$WEBROOT" ] || fail 'webroot directory is missing'
[ -f "$WEBROOT/index.html" ] || fail 'webroot/index.html is missing'
WEBROOT_ENTRY_COUNT=$(find "$WEBROOT" -mindepth 1 -maxdepth 1 -print | wc -l)
[ "$WEBROOT_ENTRY_COUNT" -eq 1 ] || fail 'webroot must contain only index.html'
grep -q 'open-ui' "$WEBROOT/index.html" || fail 'webroot/index.html does not invoke fluxd open-ui'
if grep -q 'window.location.replace' "$WEBROOT/index.html"; then
	fail 'webroot/index.html must not auto-redirect WebView to external UI URL'
fi

# Verify webroot/index.html JS syntax (via node when available) and wire-schema
# parity against flux-core::control_wire / selector / config Rust definitions.
WEBROOT_JS="$WORK/webroot.js"
python3 - "$ROOT" "$WEBROOT/index.html" "$WEBROOT_JS" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
html = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
js_out = pathlib.Path(sys.argv[3])

scripts = re.findall(r"<script>(.*?)</script>", html, flags=re.S)
assert len(scripts) == 1, f"expected exactly 1 <script> block in webroot/index.html, got {len(scripts)}"
js = scripts[0]
js_out.write_text(js, encoding="utf-8")

def extract_block(text, marker):
    idx = text.find(marker)
    assert idx >= 0, f"missing Rust definition: {marker}"
    brace = text.find("{", idx)
    assert brace >= 0, f"missing opening brace for: {marker}"
    depth = 0
    for pos in range(brace, len(text)):
        ch = text[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[brace + 1 : pos]
    raise AssertionError(f"unterminated block for: {marker}")

def struct_fields(text, name):
    body = extract_block(text, f"pub struct {name}")
    return set(re.findall(r"\bpub\s+([a-z_][a-z0-9_]*)\s*:", body))

def enum_fields(text, name, tag):
    body = extract_block(text, f"pub enum {name}")
    fields = {tag}
    for m in re.finditer(r"\{([^{}]*)\}", body):
        fields.update(re.findall(r"\b([a-z_][a-z0-9_]*)\s*:", m.group(1)))
    return fields

cw = (root / "crates/flux-core/src/control_wire.rs").read_text(encoding="utf-8")
sel_src = (root / "crates/flux-core/src/selector.rs").read_text(encoding="utf-8")
cfg_src = (root / "crates/flux-core/src/config.rs").read_text(encoding="utf-8")

schemas = {
    "status": struct_fields(cw, "Response"),
    "eng": enum_fields(cw, "EngineStatus", "state"),
    "policy": struct_fields(cw, "PolicyCounts"),
    "sel": enum_fields(sel_src, "AppSelectionSummary", "mode"),
    "ssid": struct_fields(cw, "SsidStatus"),
    "net": struct_fields(cfg_src, "NetworkPolicy"),
    "counters": struct_fields(cw, "Counters"),
    "slots": struct_fields(cw, "SlotCounts"),
    "u": struct_fields(cw, "UplinkStatus"),
}

assert "ui_available" in schemas["status"], "Response missing ui_available field"
assert re.search(r"openUiBtn\.hidden\s*=\s*!Boolean\(status\.ui_available\)", js), (
    "webroot/index.html must gate openUiBtn.hidden on status.ui_available"
)
assert not re.search(r"openUiBtn\.hidden\s*=\s*!running\b", js), (
    "webroot/index.html must not gate openUiBtn.hidden on !running"
)

def check_props(var_pattern, allowed, label):
    used = set(re.findall(var_pattern, js))
    assert used, f"webroot/index.html had zero matches for {label}"
    unknown = sorted(used - allowed)
    assert not unknown, f"webroot/index.html references unknown {label} fields: {unknown} (allowed: {sorted(allowed)})"

check_props(r"\bstatus\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["status"], "Response")
check_props(r"\beng\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["eng"], "EngineStatus")
check_props(r"\bpolicy\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["policy"], "PolicyCounts")
check_props(r"\bsel\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["sel"], "AppSelectionSummary")
check_props(r"\bssid\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["ssid"], "SsidStatus")
check_props(r"\bnet\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["net"], "NetworkPolicy")
check_props(r"\bstatus\.counters\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["counters"], "Counters")
check_props(r"\bslots\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["slots"], "SlotCounts")
check_props(r"\bu\.([a-zA-Z_][a-zA-Z0-9_]*)", schemas["u"], "UplinkStatus")
PY
if command -v node >/dev/null 2>&1; then
	node --check "$WEBROOT_JS" || fail 'webroot/index.html script failed node --check'
fi

# Optional update-subscription.sh helper with mock curl/sing-box/fluxd on PATH.
SUB_BIN="$WORK/sub-bin"
SUB_NOJQ_BIN="$WORK/sub-nojq-bin"
SUB_RT="$WORK/sub-runtime"
SUB_FALLBACK_RT="$WORK/sub-fallback-runtime"
SUB_MODS="$WORK/sub-modules"
mkdir -p "$SUB_BIN" "$SUB_NOJQ_BIN" "$SUB_RT/config" "$SUB_MODS/flux-rs/bin"
cp "$ROOT/module/flux.toml" "$SUB_RT/config/flux.toml"
cat >"$SUB_BIN/curl" <<'EOF'
#!/bin/sh
cfg=""
prev=""
for arg in "$@"; do
	case "$arg" in
	http://*|https://*)
		echo "mock curl: URL leaked in argv" >&2
		exit 91
		;;
	esac
	if [ "$prev" = "--config" ]; then
		cfg=$arg
		prev=""
		continue
	fi
	prev=$arg
done
[ -n "$cfg" ] || { echo "mock curl: missing --config" >&2; exit 92; }
url=$(sed -n 's/^url = "\(.*\)"$/\1/p' "$cfg")
case "$url" in
https://ok.example/v1) printf '{"inbounds":[{"type":"mixed"}],"outbounds":[{"type":"direct","tag":"v1"}]}\n' ;;
https://ok.example/v2) printf '{"outbounds":[{"type":"direct","tag":"v2"}]}\n' ;;
https://ok.example/v3) printf '{"outbounds":[{"type":"direct","tag":"v3"}]}\n' ;;
https://fail.example/err) exit 22 ;;
*) echo "mock curl: unexpected url $url" >&2; exit 93 ;;
esac
EOF
cat >"$SUB_MODS/flux-rs/bin/sing-box" <<'EOF'
#!/bin/sh
if [ -n "${MOCK_SINGBOX_LOG:-}" ]; then
	printf '%s\n' "$*" >"$MOCK_SINGBOX_LOG"
fi
[ "${MOCK_SINGBOX_FAIL:-0}" = "0" ]
EOF
cat >"$SUB_MODS/flux-rs/bin/fluxd" <<'EOF'
#!/bin/sh
if [ "${1:-}" = "check" ]; then
	if [ -n "${MOCK_FLUXD_CHECK_LOG:-}" ]; then
		printf '%s\n' "$*" >"$MOCK_FLUXD_CHECK_LOG"
	fi
	[ "${MOCK_FLUXD_FAIL:-0}" = "0" ] || exit 1
	cand=""
	prev=""
	for arg in "$@"; do
		if [ "$prev" = "--sing-box" ]; then
			cand=$arg
			prev=""
			continue
		fi
		prev=$arg
	done
	[ -n "$cand" ] && [ -f "$cand" ] || { echo "mock fluxd check: missing --sing-box file" >&2; exit 94; }
	if grep -q '"inbounds"' "$cand"; then
		echo "mock fluxd check: rejected top-level inbounds" >&2
		exit 1
	fi
	exit 0
fi
printf '%s\n' "$*" >"${MOCK_FLUXD_LOG:?}"
[ "${MOCK_FLUXD_FAIL:-0}" = "0" ]
EOF
chmod 0755 "$SUB_BIN/curl" "$SUB_MODS/flux-rs/bin/sing-box" "$SUB_MODS/flux-rs/bin/fluxd"

# Build a clean PATH without jq so we can prove fluxd check --sing-box rejects
# raw provider JSON containing top-level "inbounds" even on stock Android.
ln -s "$SUB_BIN/curl" "$SUB_NOJQ_BIN/curl"
for tool in cat chmod chown cp grep head id mkdir mktemp mv rm sed sh tr wc; do
	tool_path=$(command -v "$tool") || fail "missing POSIX tool for no-jq PATH: $tool"
	ln -s "$tool_path" "$SUB_NOJQ_BIN/$tool"
done
if PATH="$SUB_NOJQ_BIN" command -v jq >/dev/null 2>&1; then
	fail 'no-jq PATH unexpectedly resolved jq'
fi

run_sub() {
	env PATH="${SUB_PATH_OVERRIDE:-$SUB_BIN:$PATH}" \
		FLUX_RUNTIME_ROOT="${SUB_RT_OVERRIDE:-$SUB_RT}" \
		FLUX_MODULES_ROOT="$SUB_MODS" \
		TMPDIR="$WORK" \
		MOCK_FLUXD_LOG="$WORK/mock-fluxd.log" \
		MOCK_FLUXD_CHECK_LOG="$WORK/mock-fluxd-check.log" \
		MOCK_SINGBOX_LOG="$WORK/mock-singbox.log" \
		MOCK_SINGBOX_FAIL="${MOCK_SINGBOX_FAIL:-0}" \
		MOCK_FLUXD_FAIL="${MOCK_FLUXD_FAIL:-0}" \
		sh "$ROOT/module/update-subscription.sh" "$@"
}

# Path 1: fluxd + flux.toml present -> uses `fluxd check --root ... --sing-box ...`
# and rejects top-level "inbounds" BEFORE writing sing-box.json even without jq.
rm -f "$WORK/mock-fluxd-check.log" "$WORK/mock-singbox.log"
if SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" run_sub 'https://ok.example/v1' >/dev/null 2>&1; then
	fail 'update-subscription accepted inbounds payload without jq when fluxd check was available'
fi
[ ! -e "$SUB_RT/config/sing-box.json" ] || fail 'failed no-jq update-subscription created sing-box.json'
case "$(cat "$WORK/mock-fluxd-check.log" 2>/dev/null || true)" in
"check --root $SUB_RT --sing-box "*) ;;
*) fail "update-subscription did not invoke fluxd check --root --sing-box" ;;
esac
[ ! -e "$WORK/mock-singbox.log" ] || fail 'update-subscription fell back to sing-box check when fluxd + flux.toml existed'

# Clean payload (v2) succeeds without jq via fluxd check --sing-box.
rm -f "$WORK/mock-fluxd-check.log" "$WORK/mock-singbox.log"
SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" run_sub 'https://ok.example/v2' >/dev/null 2>&1
[ -f "$SUB_RT/config/sing-box.json" ] || fail 'update-subscription did not write sing-box.json'
sub_mode=$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' "$SUB_RT/config/sing-box.json")
[ "$sub_mode" = '600' ] || fail "update-subscription sing-box.json mode: $sub_mode != 600"
grep -q '"v2"' "$SUB_RT/config/sing-box.json" || fail 'update-subscription missing v2 payload'
case "$(cat "$WORK/mock-fluxd-check.log" 2>/dev/null || true)" in
"check --root $SUB_RT --sing-box "*) ;;
*) fail 'update-subscription did not validate v2 with fluxd check --sing-box' ;;
esac
[ ! -e "$WORK/mock-singbox.log" ] || fail 'update-subscription invoked sing-box check instead of fluxd check'

# Backup + --reload path (always exercised regardless of whether host has jq).
cp "$SUB_RT/config/sing-box.json" "$WORK/sub-v2-expected"
SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" run_sub --reload 'https://ok.example/v3' >/dev/null 2>&1
grep -q '"v3"' "$SUB_RT/config/sing-box.json" || fail 'update-subscription did not update to v3'
cmp "$WORK/sub-v2-expected" "$SUB_RT/config/sing-box.json.bak" || fail 'update-subscription backup mismatch'
bak_mode=$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' "$SUB_RT/config/sing-box.json.bak")
[ "$bak_mode" = '600' ] || fail "update-subscription backup mode: $bak_mode != 600"
[ "$(cat "$WORK/mock-fluxd.log")" = 'reload' ] || fail 'update-subscription --reload did not invoke fluxd reload'

# When jq is available, top-level "inbounds" is stripped before fluxd check.
if command -v jq >/dev/null 2>&1; then
	run_sub 'https://ok.example/v1' >/dev/null 2>&1
	grep -q '"v1"' "$SUB_RT/config/sing-box.json" || fail 'update-subscription with jq missing v1 payload'
	grep -q '"inbounds"' "$SUB_RT/config/sing-box.json" && fail 'update-subscription did not strip top-level inbounds with jq'
	run_sub 'https://ok.example/v3' >/dev/null 2>&1
fi

if run_sub 'ftp://bad.example/sub' 2>/dev/null; then
	fail 'update-subscription accepted ftp:// URL'
fi
if run_sub 'https://fail.example/err' 2>/dev/null; then
	fail 'update-subscription succeeded on curl failure'
fi
if MOCK_FLUXD_FAIL=1 SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" run_sub 'https://ok.example/v2' 2>/dev/null; then
	fail 'update-subscription succeeded when fluxd check failed'
fi
grep -q '"v3"' "$SUB_RT/config/sing-box.json" || fail 'failed update-subscription altered existing sing-box.json'

# Path 2: flux.toml absent -> falls back to `sing-box check`.
rm -f "$WORK/mock-fluxd-check.log" "$WORK/mock-singbox.log"
SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" SUB_RT_OVERRIDE="$SUB_FALLBACK_RT" run_sub 'https://ok.example/v2' >/dev/null 2>&1
[ -f "$SUB_FALLBACK_RT/config/sing-box.json" ] || fail 'fallback update-subscription did not write sing-box.json'
fb_mode=$(python3 -c 'import os,sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' "$SUB_FALLBACK_RT/config/sing-box.json")
[ "$fb_mode" = '600' ] || fail "fallback update-subscription sing-box.json mode: $fb_mode != 600"
grep -q '"v2"' "$SUB_FALLBACK_RT/config/sing-box.json" || fail 'fallback update-subscription missing v2 payload'
[ ! -e "$WORK/mock-fluxd-check.log" ] || fail 'fallback update-subscription unexpectedly ran fluxd check without flux.toml'
grep -q '^check ' "$WORK/mock-singbox.log" || fail 'fallback update-subscription did not invoke sing-box check'
if MOCK_SINGBOX_FAIL=1 SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" SUB_RT_OVERRIDE="$SUB_FALLBACK_RT" run_sub 'https://ok.example/v3' 2>/dev/null; then
	fail 'fallback update-subscription succeeded when sing-box check failed'
fi
grep -q '"v2"' "$SUB_FALLBACK_RT/config/sing-box.json" || fail 'failed fallback update-subscription altered existing sing-box.json'

SUB_SYM_RT="$WORK/sub-sym-runtime"
mkdir -p "$SUB_SYM_RT/config"
ln -s "$WORK/sub-sym-target" "$SUB_SYM_RT/config/sing-box.json"
if SUB_RT_OVERRIDE="$SUB_SYM_RT" SUB_PATH_OVERRIDE="$SUB_NOJQ_BIN" run_sub 'https://ok.example/v2' >/dev/null 2>&1; then
	fail 'update-subscription overwrote symlinked sing-box.json'
fi
[ ! -e "$WORK/sub-sym-target" ] || fail 'update-subscription wrote through symlink'

echo 'module lifecycle test: OK'
