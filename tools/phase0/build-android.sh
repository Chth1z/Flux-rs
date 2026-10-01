#!/bin/bash
# Cross-build what a device run needs: fluxd and the two device suites.
# Run in WSL or on Linux with an NDK. ASCII only.
#
# Output: scratch/device/{fluxd,plane,daemon_device}. scratch/ is gitignored
# and holds real credentials next to these binaries; never stage it.
set -euo pipefail

ROOT="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/27.3.13750724}"
NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
# Not target/: that one belongs to the Windows host (AGENTS.md).
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/flux-android}"
export PATH="$HOME/.cargo/bin:$NDK_BIN:$PATH"
# The link flags packaging uses (blueprint 13.4): 16 KiB LOAD alignment.
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"

cd "$ROOT"
command -v aarch64-linux-android31-clang >/dev/null || {
  echo "no NDK clang under $NDK_BIN; set ANDROID_NDK_HOME" >&2
  exit 1
}
rustup target add aarch64-linux-android >/dev/null

# What `fluxd version` and a bug report will say this binary is.
commit=$(git rev-parse --short=12 HEAD)
git diff --quiet HEAD -- || commit="$commit-dirty"
export FLUX_COMMIT="$commit"

OUT="$ROOT/scratch/device"
mkdir -p "$OUT"

cargo build --release -p fluxd --target aarch64-linux-android
cp "$CARGO_TARGET_DIR/aarch64-linux-android/release/fluxd" "$OUT/fluxd"

for suite in plane daemon_device; do
  log=$(mktemp)
  cargo test --release -p fluxd --target aarch64-linux-android --test "$suite" --no-run 2>&1 | tee "$log"
  bin=$(sed -n "s/.*Executable tests\/${suite}.rs (\(.*\))$/\1/p" "$log" | tail -n 1)
  rm -f "$log"
  if [[ -z "$bin" || ! -f "$bin" ]]; then
    echo "cargo did not name the $suite binary" >&2
    exit 1
  fi
  cp "$bin" "$OUT/$suite"
done

chmod 0755 "$OUT/fluxd" "$OUT/plane" "$OUT/daemon_device"
ls -l "$OUT/fluxd" "$OUT/plane" "$OUT/daemon_device"
echo "built $commit into $OUT"
