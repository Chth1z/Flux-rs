#!/system/bin/sh
# Flux-rs measurements on a device that runs the installed daemon.
#
# Each subcommand answers one question the blueprint makes a claim about,
# so that the claim can be checked again on another device:
#
#   idle [SECONDS]      is the daemon ever scheduled while nothing happens,
#                       and if so, by what?            (blueprint 14.2, 11.3)
#   watches             which inodes does its inotify instance watch, and
#                       what does this filesystem report when a file is
#                       renamed over a watched one?           (11.3 rule 5)
#   account UID         netd's own accounting rows for an app UID and for
#                       root. Run it before and after a transfer of a few
#                       hundred kilobytes by that UID.          (2.2.3(4))
#   dns                 the class of each network's resolver addresses.
#                                                               (1.3.3)
#   switch              CHANGES STATE. Disables and enables through the
#                       module switch and lists Flux's kernel objects at
#                       each step.                              (8.7)
#   hold                CHANGES STATE. Kills the engine and follows what the
#                       kernel holds and what a selected flow is answered
#                       until the next generation is up.        (2.2.2, 9.4)
#   orphan              CHANGES STATE. Kills the daemon's reactor and shows
#                       what it leaves in force until its supervisor has
#                       started another.                        (2.2.2, 8.7)
#
# Blast radius:
#   * `switch` stops and restarts the proxy for a few seconds and leaves the
#     switch as it found it. It refuses to run if the module is disabled.
#   * `hold` and `orphan` each cost the selected apps their network for a few
#     seconds, which is what they measure, and leave the daemon running.
#     Both refuse to run unless the daemon is Active.
#   * `watches` creates and removes two scratch files next to this script.
#   * Everything else only reads. `dns` asks ConnectivityService through
#     `dumpsys`; the daemon itself never does (blueprint 29.2).
#
# Output carries no address. Resolver addresses are reduced to a class; file
# names of /data/system are printed, file contents never; no line of the
# daemon's log is printed, only how many were written. The one UID printed is
# the first selected one. The device serial is never read.
#
# Usage:
#   adb push tools/phase0/device-measure.sh /data/local/tmp/flux-suites/
#   adb shell su -c 'sh /data/local/tmp/flux-suites/device-measure.sh idle 300'

DIR=${0%/*}
MOD=/data/adb/modules/flux-rs
F="$MOD/bin/fluxd"
RUN=/data/adb/flux-rs/run
NETD=/sys/fs/bpf/netd_shared

reactor() {
	pid=$(cat "$RUN/daemon.lock" 2>/dev/null)
	if [ -z "$pid" ] || [ ! -d "/proc/$pid" ]; then
		echo "no running daemon" >&2
		exit 1
	fi
	echo "$pid"
}

switches() { awk '/^voluntary_ctxt/{v=$2} /^nonvoluntary_ctxt/{n=$2} END{print v, n}' "/proc/$1/status"; }

# What carries Flux's tag: rules in its 8990..8996 dispatcher (plus legacy
# 8999/9000), the routes in its two tables by kind, the anchor, the steering
# link, the engine.
objects() {
	r4=$(ip -4 rule | grep -cE '^(899[0-69]|9000):')
	r6=$(ip -6 rule | grep -cE '^(899[0-69]|9000):')
	t4=$( (
		ip -4 route show table 20260
		ip -4 route show table 20261
	) 2>/dev/null)
	t6=$( (
		ip -6 route show table 20260
		ip -6 route show table 20261
	) 2>/dev/null)
	kinds() { echo "$1" | awk '/^throw/{t++} /^local/{l++} /^unreachable/{u++} END{printf "%d throw, %d local, %d unreachable", t, l, u}'; }
	echo "  rules v4/v6: $r4/$r6"
	echo "  routes v4: $(kinds "$t4")"
	echo "  routes v6: $(kinds "$t6")"
	echo "  anchor: $(ip link show flux0 >/dev/null 2>&1 && echo present || echo absent)  sk_lookup links: $(bpftool link show 2>/dev/null | grep -c sk_lookup)  engine: $(pidof sing-box >/dev/null 2>&1 && echo running || echo gone)"
}

state() { "$F" status 2>/dev/null | grep -E '^(state|traffic|generation|last error)' | tr -s ' ' | tr '\n' ' '; }

# The first UID a rule of Flux's selects.
selected_uid() {
	ip -4 rule | grep -E '^(8990:|.*lookup 20260)' | grep -oE 'uidrange [0-9]+' | head -n 1 | cut -d' ' -f2
}

# What the kernel answers a TCP flow of that UID to a public test address:
# where it would be delivered, or why not. The source address is cut off.
answer() {
	uid=$1
	ip route get 192.0.2.1 uid "$uid" ipproto tcp dport 443 2>&1 | head -n 1 |
		sed -E 's/ src [0-9a-f.:]+//; s/^192\.0\.2\.1 //; s/ uid [0-9]+//'
}

require_active() {
	if ! "$F" status 2>/dev/null | grep -q '^state:      Active'; then
		echo "the daemon is not Active; not touching it"
		exit 1
	fi
}

idle() {
	seconds=${1:-60}
	pid=$(reactor)
	lines_before=$(wc -l <"$RUN/fluxd.log")
	# shellcheck disable=SC2046
	set -- $(switches "$pid")
	voluntary=$1
	nonvoluntary=$2
	ticks=$(cut -d' ' -f14,15 "/proc/$pid/stat")
	(timeout "$seconds" ip monitor route rule address link 2>/dev/null | wc -l >"$DIR/.events") &
	# The mask a watch on this directory would have: closed after a write,
	# created, deleted, moved in, moved out.
	(timeout "$seconds" inotifyd - /data/system:wndym >"$DIR/.files" 2>/dev/null) &
	sleep $((seconds + 1))
	# shellcheck disable=SC2046
	set -- $(switches "$pid")
	echo "build: $("$F" version)"
	echo "window: ${seconds}s"
	echo "reactor voluntary switches: +$(($1 - voluntary))  nonvoluntary: +$(($2 - nonvoluntary))"
	echo "reactor utime,stime ticks: $ticks -> $(cut -d' ' -f14,15 "/proc/$pid/stat")"
	echo "rtnetlink events: $(cat "$DIR/.events")"
	echo "daemon log lines written: $(($(wc -l <"$RUN/fluxd.log") - lines_before))"
	echo "file events in /data/system: $(wc -l <"$DIR/.files")"
	awk '{print $3}' "$DIR/.files" | sort | uniq -c | sort -rn | head -12 | sed 's/^/  /'
	rm -f "$DIR/.events" "$DIR/.files"
}

watches() {
	pid=$(reactor)
	hex() { printf '%x' "$(stat -c %i "$1")"; }
	echo "packages.list inode: $(hex /data/system/packages.list)"
	echo "/data/system inode:  $(hex /data/system)"
	echo "module dir inode:    $(hex "$MOD")"
	echo "config dir inode:    $(hex /data/adb/flux-rs/config)"
	echo "the daemon's watches:"
	for info in /proc/"$pid"/fdinfo/*; do
		grep '^inotify' "$info" 2>/dev/null |
			sed -E 's/^inotify wd:([0-9a-f]+) ino:([0-9a-f]+) sdev:[0-9a-f]+ mask:([0-9a-f]+).*/  wd \1 ino \2 mask \3/'
	done

	echo "a file renamed over a watched one, on $(stat -f -c %T "$DIR" 2>/dev/null):"
	rm -f "$DIR/.victim" "$DIR/.newcomer" "$DIR/.files"
	echo old >"$DIR/.victim"
	# e attributes changed, D deleted, x watch removed, w closed after a
	# write, M moved.
	(timeout 3 inotifyd - "$DIR/.victim:eDxwM" >"$DIR/.files" 2>/dev/null) &
	sleep 1
	echo new >"$DIR/.newcomer"
	mv "$DIR/.newcomer" "$DIR/.victim"
	sleep 3
	awk '{print "  event: " $1}' "$DIR/.files"
	rm -f "$DIR/.victim" "$DIR/.newcomer" "$DIR/.files"
}

account() {
	uid=${1:?account needs a UID}
	echo "active map: $(bpftool map dump pinned "$NETD/map_netd_configuration_map" 2>/dev/null | tr -d '\n ')"
	echo "interfaces: $(ip -o link show | awk -F': ' '{printf "%s=%s ", $1, $2}')"
	for map in A B; do
		bpftool map dump pinned "$NETD/map_netd_stats_map_$map" 2>/dev/null | tr -d '\n ' |
			sed 's/},{"key"/}\n{"key"/g' |
			grep -E "\"uid\":($uid|0)," |
			sed -E "s/^\[?\{\"key\":\{\"uid\":([0-9]+),\"tag\":([0-9]+),\"counterSet\":([0-9]+),\"ifaceIndex\":([0-9]+)\},\"value\":\{\"rxPackets\":([0-9]+),\"rxBytes\":([0-9]+),\"txPackets\":([0-9]+),\"txBytes\":([0-9]+)\}.*/$map uid=\1 tag=\2 set=\3 if=\4 rx=\6 tx=\8/"
	done
}

dns() {
	dumpsys connectivity 2>/dev/null |
		grep -oE 'InterfaceName: [a-z0-9_]+ .*DnsAddresses: \[[^]]*\]' |
		sed -E 's/InterfaceName: ([a-z0-9_]+) .*DnsAddresses: \[([^]]*)\]/\1 \2/' | sort -u |
		while read -r ifname servers; do
			classes=""
			for server in $(echo "$servers" | tr -d ' /' | tr ',' ' '); do
				# Private space enters the engine when asked a name;
				# link-local and loopback cannot be delivered to it.
				case "$server" in
				10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) class=private-v4 ;;
				169.254.* | 127.*) class=undeliverable-v4 ;;
				fe80:*) class=undeliverable-v6 ;;
				fc* | fd*) class=private-v6 ;;
				*:*) class=public-v6 ;;
				*) class=public-v4 ;;
				esac
				classes="$classes $class"
			done
			echo "$ifname:$classes"
		done
	echo "private_dns_mode: $(settings get global private_dns_mode)"
}

switch() {
	if [ -e "$MOD/disable" ]; then
		echo "the module is disabled already; not touching it"
		exit 1
	fi
	echo "build: $("$F" version)"
	echo "before:   $(state)"
	objects
	"$F" disable >/dev/null 2>&1
	echo "disable exit: $?"
	sleep 3
	echo "disabled: $(state)"
	objects
	"$F" enable >/dev/null 2>&1
	echo "enable exit: $?"
	waited=0
	while [ "$waited" -lt 20 ]; do
		"$F" status | grep -q '^state:      Active' && break
		sleep 1
		waited=$((waited + 1))
	done
	echo "enabled, Active after ${waited}s: $(state)"
	objects
	if [ -e "$MOD/disable" ]; then
		echo "THE SWITCH WAS LEFT DISABLED"
		exit 1
	fi
	echo "switch restored: enabled"
}

# Samples the state and the kernel's answer every quarter second until the
# daemon is Active again, at most twenty seconds.
follow() {
	uid=$1
	ticks=0
	while [ "$ticks" -lt 80 ]; do
		line=$(state)
		echo "  +$((ticks * 250))ms  ${line:-daemon not answering}| answer: $(answer "$uid")"
		case "$line" in *"state: Active"*) return 0 ;; esac
		sleep 0.25
		ticks=$((ticks + 1))
	done
	echo "NOT ACTIVE AFTER 20 s"
	return 1
}

hold() {
	require_active
	uid=$(selected_uid)
	engine=$(pidof -s sing-box)
	if [ -z "$uid" ] || [ -z "$engine" ]; then
		echo "no selected UID or no engine; nothing to measure"
		exit 1
	fi
	echo "build: $("$F" version)"
	echo "before: $(state)| answer for uid $uid: $(answer "$uid")"
	objects
	kill -9 "$engine"
	echo "engine killed"
	sleep 0.1
	objects
	follow "$uid"
	objects
}

orphan() {
	require_active
	uid=$(selected_uid)
	pid=$(reactor)
	if [ -z "$uid" ]; then
		echo "no selected UID; nothing to measure"
		exit 1
	fi
	echo "build: $("$F" version)"
	echo "before: $(state)| answer for uid $uid: $(answer "$uid")"
	objects
	kill -9 "$pid"
	echo "reactor killed"
	sleep 0.2
	echo "what it left, before the supervisor has started another:"
	objects
	echo "  answer for uid $uid: $(answer "$uid")"
	follow "$uid"
	objects
}

case "$1" in
idle) idle "$2" ;;
watches) watches ;;
account) account "$2" ;;
dns) dns ;;
switch) switch ;;
hold) hold ;;
orphan) orphan ;;
*)
	echo "usage: $0 idle [SECONDS] | watches | account UID | dns | switch | hold | orphan" >&2
	exit 2
	;;
esac
