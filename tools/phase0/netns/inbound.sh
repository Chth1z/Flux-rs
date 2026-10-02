#!/bin/bash
# Falsification: can a neighbour connect INTO a selected app when the
# neighbour's address is a destination Flux's table delivers locally?
#
# The reply to an accepted connection is routed for the listener's UID like
# any other flow of that UID, so the answer decides whether private address
# space may be sent to the proxy by default (blueprint 2.2.3 item 10, 11.2.3;
# review-log 0.6.86; rejected-and-deferred 22.2.3).
#
# BLAST RADIUS: none outside the namespaces it is run in. The sysctl and the
# packet-mark rule of step 3 are per network namespace:
#
#     sudo unshare -n -m bash tools/phase0/netns/inbound.sh
#
# How to read "no answer": the neighbour's SYN arrived and the server's
# SYN-ACK did not come back to it.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
mount -t tmpfs none /run 2>/dev/null
mkdir -p /run/netns
T=20260
say() { echo; echo "## $*"; }

ip link set lo up
ip tuntap add dev fx0 mode tap
ip link set fx0 up
ip netns add cli
ip link add lan0 type veth peer name c0 netns cli
ip addr add 192.168.43.1/24 dev lan0
ip link set lan0 up
ip -n cli link set lo up
ip -n cli link set c0 up
ip -n cli addr add 192.168.43.57/24 dev c0

python3 "$HERE/server.py" 19990 8080 &
SELECTED=$!
python3 "$HERE/server.py" 19991 8081 &
OTHER=$!
python3 "$HERE/listener.py" &
ENGINE=$!
sleep 0.5

say "0. no Flux objects: the neighbour reaches both servers (uid 19990 on 8080, uid 19991 on 8081)"
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8080
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8081

say "1. uid 19990 selected, default delivered locally, 192.168/16 thrown (listed direct, as shipped)"
ip route add throw 192.168.0.0/16 table $T proto 202 metric 1
ip route add local default dev fx0 src 192.168.43.1 table $T proto 202 metric 1
ip route add unreachable default table $T proto 202 metric 2
ip rule add pref 9000 uidrange 19990-19990 ipproto tcp lookup $T proto 202
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8080
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8081

say "2. the throw is removed: the neighbour's address is now a destination sent to the proxy"
ip route del throw 192.168.0.0/16 table $T
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8080
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8081
echo "what the kernel says about the reply of uid 19990 to the neighbour:"
ip route get 192.168.43.57 uid 19990 ipproto tcp sport 8080 dport 40000 from 192.168.43.1 2>&1 | sed 's/^/  /'

say "3. the same, with the reply carrying a mark a rule can exempt"
# What Android does for every network: mark what comes in, and let the
# accepted connection inherit the mark (tcp_fwmark_accept). 0x20000 is the
# bit netd calls protectedFromVpn.
sysctl -qw net.ipv4.tcp_fwmark_accept=1
iptables -t mangle -A INPUT -i lan0 -j MARK --set-mark 0x30064 2>/dev/null \
  || nft -f - <<'NFT'
table ip fluxexp { chain input { type filter hook input priority mangle; iifname "lan0" meta mark set 0x30064; } }
NFT
ip rule del pref 9000
ip rule add pref 9000 uidrange 19990-19990 ipproto tcp fwmark 0x0/0x20000 lookup $T proto 202
ip netns exec cli python3 "$HERE/probe.py" 0 192.168.43.1 8080
echo "and an ordinary outbound flow of uid 19990 is still delivered locally:"
python3 "$HERE/probe.py" 19990 192.168.43.57 443

kill $SELECTED $OTHER $ENGINE 2>/dev/null
echo
echo INBOUND_EXPERIMENT_DONE
