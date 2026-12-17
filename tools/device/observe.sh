#!/system/bin/sh
# Flux-rs observation probe. STRICTLY READ ONLY.
#
# Answers "what is this device actually like" for every assumption the design
# makes about Android. Writes nothing, loads nothing, attaches nothing: every
# command either reads a file or asks the kernel to describe existing state.
#
# Usage:
#   adb push tools/device/observe.sh /tmp/flux-device/fluxd /data/local/tmp/
#   adb shell 'su -c "FLUX_REDACTOR=/data/local/tmp/fluxd sh /data/local/tmp/observe.sh"' > result.txt
#
# Output is REDACTED by default: host portions of addresses, MAC addresses and
# NFLOG cookies are masked, because the analytical value is in whether an
# address exists and what scope it has, never in its value. Set
# FLUX_PROBE_RAW=1 to disable redaction; never commit unredacted output.
#
# Each section inspects one concrete platform assumption from docs/spec/. Keep
# that mapping current: a probe whose findings cannot be traced to a design
# claim is just noise.

sec() { echo; echo "########## $1"; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------- output
# Redaction is owned by fluxd so the manual probe and bugreport cannot drift.
# The probe refuses to emit default-mode output when that shared implementation
# is unavailable; FLUX_PROBE_RAW=1 remains the explicit escape hatch.
REDACTOR=${FLUX_REDACTOR:-/data/local/tmp/fluxd}
if [ "${FLUX_PROBE_RAW:-}" != "1" ] && [ ! -x "$REDACTOR" ]; then
	echo "observe.sh: shared fluxd redactor missing at $REDACTOR" >&2
	exit 78
fi

redact() {
	if [ "${FLUX_PROBE_RAW:-}" = "1" ]; then
		cat
		return
	fi
	"$REDACTOR" __redact-stdin
}

main() {

	sec "0. context"
	echo "probe_version: 2"
	echo "date: $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)"
	echo "uptime_s: $(cut -d' ' -f1 /proc/uptime 2>/dev/null)"
	echo "id: $(id)"
	echo "selinux: $(getenforce 2>/dev/null)"
	echo "kernel: $(uname -r)"
	echo "pagesize: $(getconf PAGESIZE)"
	# Serial is deliberately never read.
	for p in ro.build.version.release ro.build.version.sdk \
		ro.build.version.security_patch ro.product.cpu.abi \
		ro.soc.manufacturer ro.soc.model ro.board.platform ro.product.model; do
		echo "$p: $(getprop "$p")"
	done
	root_manager=""
	lock_pid=$(cat /data/adb/flux-rs/run/daemon.lock 2>/dev/null || true)
	case "$lock_pid" in
	''|*[!0-9]*) lock_pid="" ;;
	esac
	if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null && [ -r "/proc/$lock_pid/environ" ]; then
		if [ "$(cat "/proc/$lock_pid/comm" 2>/dev/null || true)" = "fluxd" ]; then
			mgr=$(tr '\0' '\n' <"/proc/$lock_pid/environ" 2>/dev/null | sed -n 's/^FLUX_ROOT_MANAGER=//p' | head -n 1)
			[ -n "$mgr" ] && root_manager="$mgr"
		fi
	fi
	if [ -z "$root_manager" ]; then
		if [ "${KSU:-}" = true ]; then
			root_manager=kernelsu
		elif [ "${APATCH:-}" = true ]; then
			root_manager=apatch
		else
			root_manager=magisk-or-unknown
		fi
	fi
	echo "root_manager: $root_manager"
	doze_light=$(dumpsys deviceidle get light 2>/dev/null | tr -d '\r\n')
	doze_deep=$(dumpsys deviceidle get deep 2>/dev/null | tr -d '\r\n')
	echo "doze_light: ${doze_light:-unknown}  doze_deep: ${doze_deep:-unknown}"

	# ------------------------------------------------------- kernel config
	sec "1. kernel config and device nodes"
	CFG=""
	if [ -f /proc/config.gz ]; then
		CFG=$(zcat /proc/config.gz 2>/dev/null)
		echo "source: /proc/config.gz"
	elif [ -f /proc/config ]; then
		CFG=$(cat /proc/config)
		echo "source: /proc/config"
	else
		echo "source: ABSENT"
	fi
	if [ -n "$CFG" ]; then
		for k in CONFIG_TUN CONFIG_BPF_SYSCALL CONFIG_BPF_JIT CONFIG_BPF_JIT_ALWAYS_ON \
			CONFIG_BPF_STREAM_PARSER CONFIG_CGROUP_BPF \
			CONFIG_IP_ADVANCED_ROUTER CONFIG_IP_MULTIPLE_TABLES CONFIG_IPV6_MULTIPLE_TABLES \
			CONFIG_INET_DIAG CONFIG_INET_UDP_DIAG CONFIG_INET_DIAG_DESTROY \
			CONFIG_NET_NS CONFIG_CFG80211; do
			v=$(echo "$CFG" | grep -E "^$k=" | head -1)
			[ -z "$v" ] && v=$(echo "$CFG" | grep -E "^# $k is not set" | head -1)
			[ -z "$v" ] && v="$k ABSENT"
			echo "  $v"
		done
	fi
	echo "--- the anchor needs one of these"
	for node in /dev/tun /dev/net/tun; do
		[ -c "$node" ] && echo "  present: $node" || echo "  absent:  $node"
	done

	# ------------------------------------------------------ policy routing
	sec "2. policy routing -- is the window below netd free?"
	echo "--- lowest non-zero priority, v4 and v6"
	ip -4 rule show 2>/dev/null | grep -vE "^0:" | head -1
	ip -6 rule show 2>/dev/null | grep -vE "^0:" | head -1
	echo "--- any rule below 10000 (other than the kernel's local at 0)?"
	ip -4 rule show 2>/dev/null | awk -F: '$1+0>0 && $1+0<10000'
	ip -6 rule show 2>/dev/null | awk -F: '$1+0>0 && $1+0<10000'
	echo "  (nothing listed means 1..9999 is entirely free)"
	echo "--- Flux's priorities, 8990..8996 (FR_ACT_GOTO dispatcher)"
	echo "  v4 rules: $(ip -4 rule show 2>/dev/null | grep -cE '^899[0-6]:')"
	echo "  v6 rules: $(ip -6 rule show 2>/dev/null | grep -cE '^899[0-6]:')"
	echo "--- Flux's tables, 20260 (traffic) and 20261 (name lookups)"
	echo "  v4 routes: $(ip -4 route show table 20260 2>/dev/null | wc -l) and $(ip -4 route show table 20261 2>/dev/null | wc -l)"
	echo "  v6 routes: $(ip -6 route show table 20260 2>/dev/null | wc -l) and $(ip -6 route show table 20261 2>/dev/null | wc -l)"
	echo "--- rules at priority 0 other than the local table (they would precede everything)"
	ip -4 rule show 2>/dev/null | grep -E "^0:" | grep -v "lookup local"
	ip -6 rule show 2>/dev/null | grep -E "^0:" | grep -v "lookup local"
	echo "--- full v4 ladder (for the record)"
	ip -4 rule show 2>/dev/null | sed 's/^/  /'

	# -------------------------------------------------------------- fwmark
	sec "3. fwmark bits actually in use"
	echo "--- distinct masks in iptables mangle"
	{ iptables -t mangle -S 2>/dev/null; ip6tables -t mangle -S 2>/dev/null; } |
		grep -oE "0x[0-9a-f]+/0x[0-9a-f]+" | sort -u | sed 's/^/  /'

	# ----------------------------------------------------------- netfilter
	sec "4. netfilter on the loopback hop a captured flow takes"
	echo "--- filter OUTPUT and INPUT, top level (v4)"
	iptables -t filter -S OUTPUT 2>/dev/null | sed 's/^/  /'
	iptables -t filter -S INPUT 2>/dev/null | sed 's/^/  /'
	echo "--- filter OUTPUT and INPUT, top level (v6)"
	ip6tables -t filter -S OUTPUT 2>/dev/null | sed 's/^/  /'
	ip6tables -t filter -S INPUT 2>/dev/null | sed 's/^/  /'
	echo "--- anything that names lo"
	{ iptables-save 2>/dev/null; ip6tables-save 2>/dev/null; } |
		grep -E -- "-[io] lo( |$)" | sort | uniq -c | sed 's/^/  /' | head -40

	# --------------------------------------------------------------- links
	sec "5. links -- what an uplink can be on this device"
	printf "  %-16s %-20s %-8s %s\n" NAME TYPE FLAGS MTU
	for i in /sys/class/net/*/; do
		n=$(basename "$i")
		t=$(cat "$i/type" 2>/dev/null)
		case "$t" in
		1) tn="ARPHRD_ETHER" ;;
		519) tn="ARPHRD_RAWIP" ;;
		65534) tn="ARPHRD_NONE/tun" ;;
		772) tn="ARPHRD_LOOPBACK" ;;
		*) tn="type=$t" ;;
		esac
		printf "  %-16s %-20s %-8s %s\n" "$n" "$tn" "$(cat "$i/flags" 2>/dev/null)" "$(cat "$i/mtu" 2>/dev/null)"
	done
	echo "--- interfaces carrying a global address"
	ip -o addr show scope global 2>/dev/null | awk '{print "  "$2"  "$4}'
	echo "--- what uid 0 would egress on (the question the daemon asks)"
	ip -4 route get 192.0.2.1 uid 0 ipproto icmp 2>&1 | sed 's/^/  /'
	ip -6 route get 2001:db8:ffff::1 uid 0 ipproto icmpv6 2>&1 | sed 's/^/  /'
	echo "--- uid 0 route get (default proto, for comparison)"
	ip -4 route get 192.0.2.1 uid 0 2>&1 | sed 's/^/  /'
	ip -6 route get 2001:db8:ffff::1 uid 0 2>&1 | sed 's/^/  /'

	# ----------------------------------------------------------------- BPF
	sec "6. BPF already on the path"
	if have bpftool; then
		echo "--- loaded programs by type (loaded is not the same as attached)"
		bpftool prog show 2>/dev/null | grep -oE "^[0-9]+: [a-z_]+" |
			awk '{print $2}' | sort | uniq -c | sort -rn | sed 's/^/  /'
		echo "--- links (a netns sk_lookup attachment is one of these)"
		bpftool link show 2>&1 | sed 's/^/  /' | head -40
		echo "--- cgroup attachments at the v2 root (netd's egress program runs on lo too)"
		echo "  cgroup2 mount: $(grep cgroup2 /proc/mounts 2>/dev/null | head -1)"
		bpftool cgroup show /sys/fs/cgroup 2>&1 | sed 's/^/  /'
		echo "--- netd's loopback access check"
		for pin in /sys/fs/bpf/netd_shared/map_netd_loopback_access_metrics_enabled_map \
			/sys/fs/bpf/netd_shared/map_netd_loopback_permission_enabled_map; do
			if [ -e "$pin" ]; then
				echo "  $pin"
				bpftool map dump pinned "$pin" 2>&1 | head -5 | sed 's/^/    /'
			else
				echo "  absent: $pin"
			fi
		done
		echo "--- vendor BPF families present (prefix before the first underscore group)"
		for pin in /sys/fs/bpf/map_* /sys/fs/bpf/prog_*; do
			[ -e "$pin" ] || continue
			printf '%s\n' "${pin##*/}"
		done | sed -E 's/^(map|prog)_([A-Za-z]+).*/  \2/' | sort -u
	else
		echo "bpftool ABSENT -- cannot list what is attached"
	fi

	sec "7. sysctls a reader will ask about"
	for f in /proc/sys/net/ipv4/ip_local_port_range \
		/proc/sys/net/ipv4/ip_forward \
		/proc/sys/net/ipv6/conf/all/forwarding \
		/proc/sys/net/ipv4/conf/all/rp_filter \
		/proc/sys/net/ipv4/conf/all/route_localnet \
		/proc/sys/net/ipv4/fwmark_reflect \
		/proc/sys/net/ipv4/tcp_fwmark_accept \
		/proc/sys/net/core/bpf_jit_enable \
		/proc/sys/net/core/bpf_jit_harden \
		/proc/sys/kernel/unprivileged_bpf_disabled; do
		[ -r "$f" ] && echo "  $f = $(cat "$f" 2>/dev/null)" || echo "  $f = UNREADABLE"
	done

	# --------------------------------------------------------- DNS posture
	sec "8. DNS posture"
	echo "private_dns_mode: $(settings get global private_dns_mode 2>/dev/null)"
	echo "private_dns_specifier: $(settings get global private_dns_specifier 2>/dev/null)"

	# ------------------------------------------------------- packages.list
	sec "9. packages.list shape"
	if [ -r /data/system/packages.list ]; then
		echo "readable, lines=$(wc -l </data/system/packages.list)"
		echo "fields on first line: $(head -1 /data/system/packages.list | awk '{print NF}')"
		echo "uid column min/max: $(awk '{print $2}' /data/system/packages.list | sort -n | sed -n '1p;$p' | tr '\n' ' ')"
		echo "count inside the app range 10000..19999: $(awk '$2>=10000 && $2<=19999' /data/system/packages.list | wc -l)"
	else
		echo "UNREADABLE"
	fi

	# ----------------------------------------------- leftover / conflict check
	sec "10. conflicting or leftover state"
	[ -e /data/adb/flux-rs ] && echo "  PRESENT: /data/adb/flux-rs" || echo "  absent:  /data/adb/flux-rs"
	echo "--- installed root modules"
	ls /data/adb/modules/ 2>/dev/null | sed 's/^/  /'
	echo "--- other proxies running?"
	ps -A -o NAME 2>/dev/null | grep -iE "sing|clash|xray|v2ray|tun2socks|hysteria" | sort -u | sed 's/^/  /'
	echo "--- a system VPN up? (a selected app does not ride it)"
	ip -o link show 2>/dev/null | grep -E "tun[0-9]+|ppp[0-9]+|wg[0-9]+" | awk '{print "  "$2}'
	echo "--- the anchor's name"
	ip link show flux0 >/dev/null 2>&1 && echo "  PRESENT: flux0" || echo "  free: flux0"

	sec "11. limits relevant to BPF"
	# Android's /system/bin/sh exposes the memlock extension as `ulimit -l`.
	# shellcheck disable=SC3045
	echo "memlock_rlimit_kb: $(ulimit -l 2>/dev/null)"
	echo "note: kernel >= 5.11 accounts BPF memory to memcg, so memlock should not bind"
	echo "nr_open: $(cat /proc/sys/fs/nr_open 2>/dev/null)"
	echo "nproc: $(nproc 2>/dev/null)"

	sec "done"
}

main 2>&1 | redact
