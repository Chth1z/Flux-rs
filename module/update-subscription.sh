#!/bin/sh
# Optional, standalone, user-run reference script to fetch a sing-box JSON
# subscription into Flux-rs's config/sing-box.json.
#
# NOT run, scheduled, or managed by fluxd. Copy and edit it or invoke it
# directly (prefer SUB_URL over a positional argument to keep tokens out of
# shell history), e.g.:
#   SUB_URL="https://..." sh /data/adb/modules/flux-rs/etc/update-subscription.sh
#   SUB_URL="https://..." sh update-subscription.sh --reload
#
# Designed for complete sing-box JSON subscription URLs (from providers,
# sub-store, or converters). Requires `curl`; `jq` is optional (recommended,
# e.g. from Termux or a desktop environment) to validate JSON object syntax
# and strip any top-level "inbounds" array before Flux injects its own.
#
# Environment overrides (optional):
#   SUB_URL            Subscription URL (overridden by positional argument)
#   FLUX_RUNTIME_ROOT  Default: /data/adb/flux-rs
#   FLUX_MODULES_ROOT  Default: /data/adb/modules

set -eu
umask 077

MAX_BYTES=8388608
RUNTIME_ROOT=${FLUX_RUNTIME_ROOT:-/data/adb/flux-rs}
MODDIR=${FLUX_MODULES_ROOT:-/data/adb/modules}/flux-rs
DEST_DIR="$RUNTIME_ROOT/config"
DEST="$DEST_DIR/sing-box.json"
SING_BOX="$MODDIR/bin/sing-box"
FLUXD="$MODDIR/bin/fluxd"

usage() {
	cat <<'EOF'
Usage: update-subscription.sh [--reload] [SUB_URL]

Downloads a sing-box JSON subscription (max 8 MiB), strips top-level "inbounds"
when jq is installed, validates it with fluxd check --sing-box (falling back to
sing-box check if flux.toml or fluxd is absent), backs up the previous
sing-box.json to sing-box.json.bak (0600), and atomically replaces
/data/adb/flux-rs/config/sing-box.json (0600).

Options:
  --reload   Run `fluxd reload` after replacing sing-box.json.
  -h, --help Show this message.
EOF
}

die() {
	printf 'update-subscription: %s\n' "$*" >&2
	exit 1
}

URL=${SUB_URL:-}
DO_RELOAD=0
SEEN_URL=0

for arg in "$@"; do
	case "$arg" in
	-h|--help)
		usage
		exit 0
		;;
	--reload)
		DO_RELOAD=1
		;;
	-*)
		die "unknown option: $arg (use --help)"
		;;
	*)
		if [ "$SEEN_URL" -ne 0 ]; then
			die "unexpected extra argument: $arg"
		fi
		URL=$arg
		SEEN_URL=1
		;;
	esac
done

[ -n "$URL" ] || die "missing subscription URL (pass SUB_URL or \$1; use --help)"
case "$URL" in
*[[:cntrl:][:space:]]*|*\"*|*\\*)
	die "subscription URL must not contain whitespace, control characters, quotes, or backslashes"
	;;
esac
case "$URL" in
https://*)
	PROTO_REDIR='=https'
	;;
http://*)
	PROTO_REDIR='=http,https'
	printf 'update-subscription: warning: fetching over plain HTTP\n' >&2
	;;
*)
	die "subscription URL must start with https:// or http://"
	;;
esac

command -v curl >/dev/null 2>&1 || \
	die "curl is required but was not found on PATH (stock Android has no curl; e.g. install via Termux \`pkg install curl jq\` and include Termux's bin dir in PATH under \`su -c\`)"

WORK_DIR=''
STAGE_TMP=''
BAK_TMP=''
cleanup() {
	if [ -n "$STAGE_TMP" ]; then
		rm -f "$STAGE_TMP"
	fi
	if [ -n "$BAK_TMP" ]; then
		rm -f "$BAK_TMP"
	fi
	if [ -n "$WORK_DIR" ]; then
		rm -rf "$WORK_DIR"
	fi
}
trap cleanup EXIT
trap 'cleanup; trap - HUP; kill -HUP $$' HUP
trap 'cleanup; trap - INT; kill -INT $$' INT
trap 'cleanup; trap - TERM; kill -TERM $$' TERM

if [ -n "${TMPDIR:-}" ] && [ -d "$TMPDIR" ]; then
	WORK_BASE=$TMPDIR
elif [ -d /data/local/tmp ]; then
	WORK_BASE=/data/local/tmp
else
	WORK_BASE=/tmp
fi
[ -d "$WORK_BASE" ] || die "no usable temporary directory (set TMPDIR)"

WORK_DIR=$(mktemp -d "$WORK_BASE/flux-sub.XXXXXX") || die "cannot create temp directory"
chmod 0700 "$WORK_DIR"
RAW="$WORK_DIR/raw.json"
TMP="$WORK_DIR/sing-box.json"
CURL_CFG="$WORK_DIR/curl.cfg"
CURL_RC_FILE="$WORK_DIR/curl.rc"
LIMIT_BYTES=$((MAX_BYTES + 1))

# Pass the URL via a 0600 config file so tokens never appear in curl's argv.
printf 'url = "%s"\n' "$URL" >"$CURL_CFG"
chmod 0600 "$CURL_CFG"

# Cap stdout at MAX_BYTES + 1 because curl --max-filesize only checks
# Content-Length and does not bound chunked transfer-encoding responses.
(
	rc=0
	curl --fail --silent --show-error --globoff --location --max-redirs 5 \
		--proto "$PROTO_REDIR" --proto-redir "$PROTO_REDIR" \
		--tlsv1.2 \
		--connect-timeout 15 --max-time 60 \
		--max-filesize "$MAX_BYTES" \
		--config "$CURL_CFG" || rc=$?
	printf '%s\n' "$rc" >"$CURL_RC_FILE"
) | head -c "$LIMIT_BYTES" >"$RAW" || die "failed to buffer download"
rm -f "$CURL_CFG"
CURL_RC=$(cat "$CURL_RC_FILE" 2>/dev/null || printf '1')
case "$CURL_RC" in
''|*[!0-9]*)
	CURL_RC=1
	;;
esac

SIZE=$(wc -c <"$RAW" | tr -d '[:space:]')
case "$SIZE" in
''|*[!0-9]*)
	die "could not determine downloaded size"
	;;
esac
[ "$SIZE" -le "$MAX_BYTES" ] || die "downloaded subscription exceeds $MAX_BYTES bytes"
[ "$CURL_RC" -eq 0 ] || die "download failed (curl exit $CURL_RC)"
[ "$SIZE" -gt 0 ] || die "downloaded subscription is empty"

if command -v jq >/dev/null 2>&1; then
	jq -e 'type == "object"' "$RAW" >/dev/null 2>&1 || \
		die "downloaded payload is not a JSON object (expected sing-box JSON)"
	jq 'del(.inbounds)' "$RAW" >"$TMP" || die "failed to strip top-level inbounds with jq"
else
	cp "$RAW" "$TMP" || die "failed to stage downloaded payload"
	if grep -q '"inbounds"[[:space:]]*:' "$TMP"; then
		printf 'update-subscription: warning: jq not found and "inbounds" appears; remove top-level "inbounds" before Flux loads it\n' >&2
	fi
fi
chmod 0600 "$TMP"

OUT_SIZE=$(wc -c <"$TMP" | tr -d '[:space:]')
case "$OUT_SIZE" in
''|*[!0-9]*)
	die "could not determine processed config size"
	;;
esac
[ "$OUT_SIZE" -le "$MAX_BYTES" ] || die "processed config exceeds $MAX_BYTES bytes ($OUT_SIZE)"

if [ -x "$FLUXD" ] && [ -f "$RUNTIME_ROOT/config/flux.toml" ]; then
	"$FLUXD" check --root "$RUNTIME_ROOT" --sing-box "$TMP" || \
		die "fluxd check failed; existing config left untouched"
elif [ -x "$SING_BOX" ]; then
	if [ -d "$RUNTIME_ROOT" ]; then
		"$SING_BOX" check -D "$RUNTIME_ROOT" -c "$TMP" || die "sing-box check failed; existing config left untouched"
	else
		"$SING_BOX" check -c "$TMP" || die "sing-box check failed; existing config left untouched"
	fi
else
	printf 'update-subscription: warning: neither %s (with flux.toml) nor %s is runnable; skipping config check\n' "$FLUXD" "$SING_BOX" >&2
fi

mkdir -p "$DEST_DIR" || die "cannot create $DEST_DIR"
[ ! -L "$DEST" ] || die "refusing to overwrite symlink: $DEST"
[ ! -L "$DEST.bak" ] || die "refusing to overwrite symlink: $DEST.bak"

if [ -f "$DEST" ]; then
	BAK_TMP=$(mktemp "$DEST_DIR/.sing-box.json.bak.tmp.XXXXXX") || die "cannot create backup temp file"
	cp "$DEST" "$BAK_TMP" || die "cannot stage backup"
	chmod 0600 "$BAK_TMP"
	if [ "$(id -u)" -eq 0 ]; then
		chown 0:0 "$BAK_TMP"
	fi
	mv -f "$BAK_TMP" "$DEST.bak" || die "cannot write backup $DEST.bak"
	BAK_TMP=''
fi

STAGE_TMP=$(mktemp "$DEST_DIR/.sing-box.json.tmp.XXXXXX") || die "cannot create staging temp file"
cp "$TMP" "$STAGE_TMP" || die "cannot stage $DEST"
chmod 0600 "$STAGE_TMP"
if [ "$(id -u)" -eq 0 ]; then
	chown 0:0 "$STAGE_TMP"
fi
mv -f "$STAGE_TMP" "$DEST" || die "cannot replace $DEST"
STAGE_TMP=''

printf 'update-subscription: updated %s (%s bytes)\n' "$DEST" "$OUT_SIZE"
if [ "$DO_RELOAD" -eq 1 ]; then
	[ -x "$FLUXD" ] || die "--reload requested but $FLUXD is not executable"
	if ! "$FLUXD" reload; then
		if [ -f "$DEST.bak" ]; then
			die "fluxd reload failed (previous config kept at $DEST.bak)"
		fi
		die "fluxd reload failed"
	fi
else
	printf 'update-subscription: fluxd reloads automatically on save (or pass --reload)\n'
fi
