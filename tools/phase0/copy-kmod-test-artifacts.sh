#!/bin/bash
set -euo pipefail
ROOT=/mnt/d/Github/Flux-rs
NDK="$HOME/Android/Sdk/ndk/27.3.13750724/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang"
"$NDK" -O2 -Wall -Werror -o /tmp/fluxrs-bypass-prove "$ROOT/tools/phase0/local-out-bypass-prove.c"
mkdir -p "$ROOT/scratch/kmod-test"
cp /tmp/fluxrs-android13-5.15.ko /tmp/fluxrs-finit /tmp/fluxrs-stage-prove /tmp/fluxrs-bypass-prove "$ROOT/scratch/kmod-test/"
ls -l "$ROOT/scratch/kmod-test"
