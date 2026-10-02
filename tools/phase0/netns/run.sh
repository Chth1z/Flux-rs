#!/bin/bash
# Reproduces a results file of the "netns" kind: the two kernel-table
# experiments, each in a namespace of its own, then the plane suite if its
# test binary is given.
#
#     cargo test -p fluxd --test plane --no-run      # as yourself; note the path it prints
#     sudo bash tools/phase0/netns/run.sh [path-to-plane-test-binary] > results.txt
#
# BLAST RADIUS: none outside the namespaces the three parts create for
# themselves. Root is needed to create them.
#
# Nothing here knows a device, an address of yours or a credential, so the
# output needs no redaction (GOV-2.3).
set -uo pipefail
# One stream: when the caller redirects both to one file through separate
# handles, two writers overwrite each other.
exec 2>&1
HERE=$(cd "$(dirname "$0")" && pwd)

echo "kernel: $(uname -r)"
echo "iproute2: $(ip -V 2>&1)"
echo
echo "=================== floor.sh"
unshare -n -m bash "$HERE/floor.sh"
echo
echo "=================== inbound.sh"
unshare -n -m bash "$HERE/inbound.sh"
echo
echo "=================== plane (FLUX_PLANE_TEST=netns)"
if [ -n "${1:-}" ] && [ -x "$1" ]; then
    echo "commit: ${FLUX_COMMIT:-not stated}"
    RUST_BACKTRACE=1 FLUX_PLANE_TEST=netns "$1"
    echo "plane-exit: $?"
else
    echo "skipped: no plane test binary given"
fi
