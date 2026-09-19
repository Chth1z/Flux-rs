#!/system/bin/sh
# Flux-rs rc.7 batch 1 -- tether FORWARD observation. STRICTLY READ ONLY.
#
# Blast radius: none. Does not start or stop SoftAP, does not change
# SSID/password, does not insmod, does not NF_STOLEN, does not disable
# tether offload, does not write sysctl, does not setenforce, does not
# dumpsys or binder. Every command reads a file or asks the kernel to
# describe existing state.
#
# Answers: is a downstream (AP/rndis/usb/bt-pan) already up, are AOSP
# tethering BPF objects pinned, does ip_forward look on, and are there
# client-looking conntrack tuples. A later counting-only FORWARD hook
# (no STOLEN) is a different script, used only when this inventory cannot
# tell whether packets hit NF_INET_FORWARD.
#
# Usage:
#   adb push tools/phase0/tether-forward-observe.sh /data/local/tmp/
#   adb shell 'su -c "FLUX_REDACTOR=/data/adb/modules/Flux-rs/bin/fluxd sh /data/local/tmp/tether-forward-observe.sh"'
#
# Output is redacted by default via fluxd __redact-stdin. FLUX_PROBE_RAW=1
# disables redaction; never commit unredacted output.

sec() { echo; echo "########## $1"; }
have() { command -v "$1" >/dev/null 2>&1; }

redact() {
	if [ "$FLUX_PROBE_RAW" = "1" ]; then
		cat
		return
	fi
	redactor=${FLUX_REDACTOR:-/data/adb/modules/Flux-rs/bin/fluxd}
	if [ ! -x "$redactor" ]; then
		echo "tether-forward-observe.sh: shared fluxd redactor missing at $redactor" >&2
		return 78
	fi
	"$redactor" __redact-stdin
}

is_downstream_name() {
	case "$1" in
	ap0|ap[0-9]|swlan0|swlan[0-9]|wlan1|wlan2|rndis0|rndis[0-9]|usb0|bt-pan|bt-pan[0-9])
		return 0
		;;
	esac
	return 1
}

main() {
	sec "0. context (rc.7 batch 1 observe)"
	echo "probe_version: 1"
	echo "date: $(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)"
	echo "kernel: $(uname -r)"
	echo "selinux: $(getenforce 2>/dev/null)"
	echo "model: $(getprop ro.product.model)"
	echo "sdk: $(getprop ro.build.version.sdk)"
	echo "id: $(id)"
	echo "ip_forward: $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)"
	echo "ip6_forward: $(cat /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null)"

	sec "1. links (name/flags/kind only; MAC redacted downstream)"
	if have ip; then
		ip -o link show 2>/dev/null || ip link show
	else
		echo "ip: ABSENT"
	fi
	echo "--- downstream_name_hits ---"
	found=0
	for n in ap0 ap1 swlan0 wlan1 wlan2 rndis0 usb0 bt-pan; do
		if [ -d "/sys/class/net/$n" ]; then
			echo "present: $n operstate=$(cat /sys/class/net/$n/operstate 2>/dev/null)"
			found=1
		fi
	done
	if [ "$found" = 0 ]; then
		echo "present: none (hotspot/USB/BT downstream not up, or uses an unlisted name)"
	fi

	sec "2. IFLA kind samples"
	if have ip; then
		ip -d -o link show 2>/dev/null | awk '{
			# kind sits after "link/ether" noise; print the whole line,
			# redactor strips MAC/addr.
			print
		}'
	fi

	sec "3. /sys/fs/bpf/tethering (AOSP offload pins)"
	if [ -d /sys/fs/bpf/tethering ]; then
		echo "dir: present"
		ls -l /sys/fs/bpf/tethering 2>/dev/null
	else
		echo "dir: ABSENT"
	fi
	if [ -d /sys/fs/bpf ]; then
		echo "--- bpf_root_names ---"
		ls /sys/fs/bpf 2>/dev/null
	fi

	sec "4. xtables FORWARD counters (AOSP observation only, not the pass criterion)"
	if have iptables; then
		iptables -L FORWARD -n -v -x 2>/dev/null || echo "iptables FORWARD: FAIL"
	else
		echo "iptables: ABSENT"
	fi
	if have ip6tables; then
		ip6tables -L FORWARD -n -v -x 2>/dev/null || echo "ip6tables FORWARD: FAIL"
	else
		echo "ip6tables: ABSENT"
	fi

	sec "5. nf_conntrack tuple count (addresses redacted)"
	if [ -r /proc/net/nf_conntrack ]; then
		echo "nf_conntrack_lines: $(wc -l </proc/net/nf_conntrack)"
		# Print a short sample. Redactor masks hosts; we still avoid
		# dumping the whole table.
		head -n 8 /proc/net/nf_conntrack 2>/dev/null
	elif [ -r /proc/net/ip_conntrack ]; then
		echo "ip_conntrack_lines: $(wc -l </proc/net/ip_conntrack)"
		head -n 8 /proc/net/ip_conntrack 2>/dev/null
	else
		echo "conntrack: ABSENT"
	fi

	sec "6. ip -s link (byte/packet counters on every iface)"
	if have ip; then
		ip -s link 2>/dev/null
	fi

	sec "7. verdict sketch (not a batch-3 decision)"
	echo "note: without a live downstream AND a client flow, this script cannot"
	echo "note: prove packets hit NF_INET_FORWARD. Inventory only."
	echo "OBS_OK"
}

main | redact
