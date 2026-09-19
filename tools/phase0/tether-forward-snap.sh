#!/system/bin/sh
# Read-only counter snapshot for rc.7 batch 1 increment. No dumpsys.
# Usage: su -c sh /data/local/tmp/tether-forward-snap.sh

echo "stamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
echo "ip6_forward: $(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)"

for n in swlan0 ap0 wlan1 wlan0 rmnet_ipa0 rmnet_data0 rmnet_data2 rmnet_data8 rndis0; do
	d=/sys/class/net/$n
	[ -d "$d" ] || continue
	oper=$(cat "$d/operstate" 2>/dev/null)
	rxp=$(cat "$d/statistics/rx_packets" 2>/dev/null)
	txp=$(cat "$d/statistics/tx_packets" 2>/dev/null)
	rxb=$(cat "$d/statistics/rx_bytes" 2>/dev/null)
	txb=$(cat "$d/statistics/tx_bytes" 2>/dev/null)
	echo "iface $n oper=$oper rx_pkt=$rxp tx_pkt=$txp rx_b=$rxb tx_b=$txb"
done

if command -v iptables >/dev/null 2>&1; then
	# First line is the chain header with policy counters.
	echo "iptables_FORWARD: $(iptables -L FORWARD -n -v -x 2>/dev/null | sed -n '1p')"
	echo "tetherctrl_FORWARD: $(iptables -L FORWARD -n -v -x 2>/dev/null | grep tetherctrl_FORWARD | sed -n '1p')"
fi
if command -v ip6tables >/dev/null 2>&1; then
	echo "ip6tables_FORWARD: $(ip6tables -L FORWARD -n -v -x 2>/dev/null | sed -n '1p')"
fi

if [ -r /proc/net/nf_conntrack ]; then
	echo "nf_conntrack_lines: $(wc -l </proc/net/nf_conntrack)"
fi

if [ -d /sys/fs/bpf/tethering ]; then
	echo "bpf_tethering: present"
	ls /sys/fs/bpf/tethering 2>/dev/null | wc -l | awk '{print "bpf_tethering_ents: "$1}'
else
	echo "bpf_tethering: ABSENT"
fi
echo "SNAP_OK"
