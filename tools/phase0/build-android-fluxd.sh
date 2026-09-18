#!/bin/bash
# Cross-build production-like fluxd for the device. ASCII only.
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
echo "CLANG=$CLANG"
echo "NDK_BIN=$NDK_BIN"
cargo build --release -p fluxd --target aarch64-linux-android
BIN="$CARGO_TARGET_DIR/aarch64-linux-android/release/fluxd"
ls -l "$BIN"
mkdir -p "$ROOT/scratch/kmod-test"
cp "$BIN" "$ROOT/scratch/kmod-test/fluxd"
echo COPIED "$ROOT/scratch/kmod-test/fluxd"
