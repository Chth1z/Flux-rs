#!/bin/sh
# Resolve an NDK installation. A freeze list may name the revision; otherwise
# follow the current stable SDK channel.
set -eu

sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
[ -n "$sdk" ] || { echo "ANDROID_HOME is not set: there is no Android SDK to resolve an NDK in" >&2; exit 1; }

# A hosted runner carries the SDK's command-line tools without putting them on
# PATH. Calling `sdkmanager` by its bare name is how every run of this script
# ended, from the day it replaced a pinned action, with "sdkmanager: not found".
sdkmanager=$(command -v sdkmanager || true)
if [ -z "$sdkmanager" ]; then
  for candidate in "$sdk"/cmdline-tools/latest/bin/sdkmanager "$sdk"/cmdline-tools/*/bin/sdkmanager; do
    if [ -x "$candidate" ]; then
      sdkmanager=$candidate
      break
    fi
  done
fi
need_sdkmanager() {
  [ -n "$sdkmanager" ] || { echo "sdkmanager is neither on PATH nor under $sdk/cmdline-tools" >&2; exit 1; }
}

validate_revision() {
  case "$1" in
    ""|"."|".."|*..*|*[!A-Za-z0-9._-]*)
      printf 'Invalid NDK revision: %s\n' "$1" >&2
      exit 1
      ;;
  esac
}

if [ -n "${FLUX_NDK_REVISION:-}" ]; then
  validate_revision "$FLUX_NDK_REVISION"
  package="ndk;$FLUX_NDK_REVISION"
else
  need_sdkmanager
  packages=$("$sdkmanager" --list --channel=0)
  package=$(printf '%s\n' "$packages" | awk '
    /^Available Packages:/ { available = 1; next }
    /^[^[:space:]].*:/ { available = 0 }
    available && /^[[:space:]]*ndk;[0-9]/ { print $1 }
    ' | sort -Vu | tail -n 1)
fi
[ -n "$package" ] || { echo "No stable NDK package in the official SDK channel" >&2; exit 1; }
revision=${package#ndk;}
validate_revision "$revision"
ndk_path="$sdk/ndk/$revision"
ndk_bin="$ndk_path/toolchains/llvm/prebuilt/linux-x86_64/bin"
clang="$ndk_bin/aarch64-linux-android31-clang"

# A revision the image already carries needs no download, and a frozen one
# then needs no sdkmanager at all.
if [ ! -x "$clang" ]; then
  need_sdkmanager
  yes | "$sdkmanager" --channel=0 "$package"
fi
test -x "$clang"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'ndk-path=%s\n' "$ndk_path" >> "$GITHUB_OUTPUT"
  printf 'ndk-bin=%s\n' "$ndk_bin" >> "$GITHUB_OUTPUT"
fi
printf 'NDK: %s\n' "$revision"
