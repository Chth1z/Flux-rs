#!/bin/sh
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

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

# Runtime supervision belongs to the Rust binary (docs/engineering.md), never this script.
service_body=$(sed '/^[[:space:]]*#/d' "$ROOT/module/service.sh")
printf '%s\n' "$service_body" | grep -Eq '(^|[[:space:]])(while|sleep)([[:space:]]|$)' && \
	fail 'service.sh contains a shell supervision loop'

# There is no action.sh: the manager's own module toggle is the switch, and
# fluxd reacts to it through inotify (C9).
[ ! -e "$ROOT/module/action.sh" ] || fail 'action.sh is forbidden; the switch is the manager toggle'
[ ! -e "$ROOT/module/advanced.toml" ] || fail 'module/advanced.toml was retired into single-file flux.toml'
[ ! -e "$ROOT/module/template.json" ] || fail 'module/template.json was retired; use sing-box.example.json'

# Exercise selective extraction and the real Rust install operation.
# Installation never arms capture and never starts an engine.
if [ -n "${FLUX_TEST_FLUXD:-}" ]; then
	HOST_FLUXD=$FLUX_TEST_FLUXD
else
	TARGET_DIR=$(cd "$ROOT" && cargo metadata --no-deps --format-version 1 | \
		python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
	HOST_FLUXD="$TARGET_DIR/debug/fluxd"
	(cd "$ROOT" && cargo build -p fluxd --bin fluxd --target-dir "$TARGET_DIR")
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
with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("module.prop", "id=flux-rs\nname=Flux-rs\nversion=host-test\n")
    archive.writestr("skip_mount", "", compress_type=zipfile.ZIP_STORED)
    for path in ("customize.sh", "service.sh", "uninstall.sh", "webroot/index.html"):
        archive.write(root / "module" / path, path)
    archive.write(binary, "bin/fluxd")
    # An attempted engine invocation fails; install must not use it.
    archive.writestr("bin/sing-box", "#!/bin/sh\nexit 97\n")
    for source, destination in (
        ("flux.toml", "default-flux.toml"),
        ("sing-box.example.json", "sing-box.example.json"),
        ("update-subscription.sh", "update-subscription.sh"),
    ):
        archive.write(root / "module" / source, "etc/" + destination)
    archive.writestr("build-info.toml", 'kind = "host lifecycle fixture"\n')
    archive.writestr("LICENSE", "host fixture licence\n")
    archive.writestr("THIRD_PARTY_NOTICES.md", "host fixture notices\n")
    archive.writestr("licenses/sing-box-LICENSE", "host fixture engine licence\n")
    archive.writestr("licenses/DEPENDENCIES.md", "host fixture inventory\n")
    names = archive.namelist()
    assert len(names) == 16, f"expected 16 allowlisted ZIP items, got {len(names)}: {names}"

# A repacked archive may carry anything. Only what the installer names is
# extracted; foreign entries must never land on the device.
shutil.copyfile(target, repacked)
with zipfile.ZipFile(repacked, "a") as archive:
    archive.writestr("kmod/fluxrs-android13-5.15.ko", b"foreign payload\n")
    archive.writestr("etc/default-advanced.toml", b"[log]\nlevel = 'debug'\n")
PY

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
		MODPATH="$dest" ZIPFILE="$archive" ARCH="$arch" MAGISK_VER=28.1 \
		sh -c '
			ui_print() { :; }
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

# A config-only installation preserves flux.toml and leaves sing-box.json absent.
CONFIG_ONLY="$WORK/config-only-runtime"
mkdir -p "$CONFIG_ONLY/config"
cp "$WORK/expected-flux.toml" "$CONFIG_ONLY/config/flux.toml"
install_module "$WORK/config-only-module" "$CONFIG_ONLY"
[ ! -e "$WORK/config-only-module/disable" ] || fail 'config-only upgrade was treated as fresh'
[ ! -e "$CONFIG_ONLY/config/sing-box.json" ] || fail 'config-only upgrade unexpectedly seeded sing-box.json'
cmp "$WORK/expected-flux.toml" "$CONFIG_ONLY/config/flux.toml" || fail 'config-only upgrade rewrote main'

# Invalid user input aborts without replacing it or seeding sibling files.
INVALID="$WORK/invalid-runtime"
mkdir -p "$INVALID/config"
printf 'not valid TOML\n' >"$INVALID/config/flux.toml"
if install_module "$WORK/invalid-module" "$INVALID"; then
	fail 'invalid user configuration unexpectedly installed'
fi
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

# Product scripts keep the narrow lifecycle boundaries from blueprint §13.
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

echo 'module lifecycle test: OK'
