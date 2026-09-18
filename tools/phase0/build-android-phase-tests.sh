#!/bin/bash
# Cross-build Phase 3/5/6/7 device test binaries. ASCII only.
set -euo pipefail
ROOT="${1:-/mnt/d/Github/Flux-rs}"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/27.3.13750724}"
NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/flux-android}"
export PATH="$HOME/.cargo/bin:$NDK_BIN:$PATH"
export FLUX_BUILD_BPF=1
if [[ -z "${CLANG:-}" ]]; then
  if [[ -x /usr/bin/clang ]]; then
    export CLANG=/usr/bin/clang
  else
    export CLANG=$(command -v clang)
  fi
fi
export RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
cd "$ROOT"
rustup target add aarch64-linux-android >/dev/null
OUT="$ROOT/scratch/kmod-test"
mkdir -p "$OUT"
for test in phase3_device phase5_device phase6_device phase7_device; do
  log=$(mktemp)
  cargo test --release -p fluxd --target aarch64-linux-android --test "$test" --no-run 2>&1 | tee "$log"
  bin=$(sed -n "s/.*Executable tests\/${test}.rs (\(.*\))$/\1/p" "$log" | tail -n 1)
  if [[ -z "$bin" ]]; then
    bin=$(find "$CARGO_TARGET_DIR/aarch64-linux-android/release/deps" -maxdepth 1 -type f -name "${test}-*" ! -name '*.d' | sort | tail -n 1)
  fi
  rm -f "$log"
  if [[ -z "$bin" || ! -f "$bin" ]]; then
    echo "missing $test binary"
    exit 1
  fi
  cp "$bin" "$OUT/$test"
  chmod 0755 "$OUT/$test"
  ls -l "$OUT/$test"
done
echo COPIED_PHASE_TESTS
