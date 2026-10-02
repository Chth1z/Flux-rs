#!/bin/bash
# Falsification of the floor, against the kernel's own tables and before any
# product code relied on the answers (blueprint 2.2.2, 8.3; review-log
# 0.6.84).
#
#  A. A `local P` route and an `unreachable P` route of a worse metric in one
#     table: is the flow delivered locally while the device of the first
#     exists, and refused -- not sent out -- once that device is gone?
#  B. A rule that selects on the incoming interface: is a packet a neighbour
#     wants forwarded delivered to a local transparent listener, with a reply
#     that reaches the neighbour, and refused when only the floor is left?
#     (The hotspot sketch of plan/rc7.md 3.1. No tether offload is involved
#     here, so this says nothing about a real downstream interface.)
#
# BLAST RADIUS: none outside the namespaces it is run in. Everything is
# created in a network and mount namespace of its own and disappears with
# the last process in it:
#
#     sudo unshare -n -m bash tools/phase0/netns/floor.sh
#
# How to read "no answer": the uplink here is a dummy device. A flow that is
# routed out of it goes nowhere, so "no answer" means the flow LEFT this
# namespace -- which is what direct looks like in this experiment.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
mount -t tmpfs none /run 2>/dev/null
mkdir -p /run/netns
T=20260
T2=20261
say() { echo; echo "## $*"; }
probe() { python3 "$HERE/probe.py" "$@"; }

ip link set lo up
ip link add up0 type dummy
ip link set up0 up
ip addr add 192.0.2.10/24 dev up0
ip route add default via 192.0.2.1 dev up0
ip -6 addr add 2001:db8:1::10/64 dev up0 nodad
ip -6 route add default via 2001:db8:1::1 dev up0
ip tuntap add dev fx0 mode tap
ip link set fx0 up
sysctl -qw net.ipv6.conf.fx0.addr_gen_mode=1 2>/dev/null

python3 "$HERE/listener.py" &
LISTENER=$!
sleep 0.5

say "A. output path, uid 19990, metric 1 local + metric 2 unreachable"
ip route add throw 203.0.113.128/25 table $T proto 202 metric 1
ip route add local default dev fx0 src 192.0.2.10 table $T proto 202 metric 1
ip route add unreachable default table $T proto 202 metric 2
ip -6 route add local default dev fx0 src 2001:db8:1::10 table $T proto 202 metric 1
ip -6 route add unreachable default table $T proto 202 metric 2
ip rule add pref 9000 uidrange 19990-19990 ipproto tcp lookup $T proto 202
ip -6 rule add pref 9000 uidrange 19990-19990 ipproto tcp lookup $T proto 202
ip route show table $T | sed 's/^/  v4 /'
ip -6 route show table $T | sed 's/^/  v6 /'
echo "with the device (selected uid, thrown destination, selected uid v6, other uid):"
probe 19990 203.0.113.9 443
probe 19990 203.0.113.200 443
probe 19990 2001:db8:ffff::9 443
probe 19991 203.0.113.9 443

say "A2. the device of the local routes goes away"
ip link del fx0
ip route show table $T | sed 's/^/  v4 /'
ip -6 route show table $T | sed 's/^/  v6 /'
probe 19990 203.0.113.9 443
probe 19990 203.0.113.200 443
probe 19990 2001:db8:ffff::9 443

say "A3. without the floor either: this is what direct looks like here"
ip route del unreachable default table $T metric 2
ip -6 route del unreachable default table $T metric 2
probe 19990 203.0.113.9 443
probe 19990 2001:db8:ffff::9 443

say "B. a neighbour that wants its packets forwarded"
ip tuntap add dev fx0 mode tap
ip link set fx0 up
ip netns add cli
ip link add ds0 type veth peer name c0 netns cli
ip addr add 192.168.43.1/24 dev ds0
ip -6 addr add 2001:db8:43::1/64 dev ds0 nodad
ip link set ds0 up
ip -n cli link set lo up
ip -n cli link set c0 up
ip -n cli addr add 192.168.43.57/24 dev c0
ip -n cli -6 addr add 2001:db8:43::57/64 dev c0 nodad
ip -n cli route add default via 192.168.43.1
ip -n cli -6 route add default via 2001:db8:43::1
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip route add local default dev fx0 table $T2 proto 202 metric 1
ip route add unreachable default table $T2 proto 202 metric 2
ip -6 route add local default dev fx0 table $T2 proto 202 metric 1
ip -6 route add unreachable default table $T2 proto 202 metric 2
ip rule add pref 9000 iif ds0 ipproto tcp lookup $T2 proto 202
ip -6 rule add pref 9000 iif ds0 ipproto tcp lookup $T2 proto 202
sleep 1
echo "with the device, from the neighbour:"
ip netns exec cli python3 "$HERE/probe.py" 0 203.0.113.9 443
ip netns exec cli python3 "$HERE/probe.py" 0 2001:db8:ffff::9 443
echo "the neighbour to this device's own address is nobody's to capture:"
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 443

say "B2. the device goes away: only the floor is left for the neighbour"
ip link del fx0
ip netns exec cli python3 "$HERE/probe.py" 0 203.0.113.9 443
ip netns exec cli python3 "$HERE/probe.py" 0 2001:db8:ffff::9 443

kill $LISTENER 2>/dev/null
echo
echo FLOOR_EXPERIMENT_DONE
