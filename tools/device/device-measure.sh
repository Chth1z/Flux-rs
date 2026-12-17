#!/system/bin/sh
# Flux-rs measurements on a device that runs the installed daemon.
#
# Each subcommand checks one runtime claim of the specification (docs/spec/),
# so that the claim can be verified again on another device:
#
#   idle [SECONDS]      is the daemon ever scheduled while nothing happens,
#                       and if so, by what?
#   watches             which inodes does its inotify instance watch, and
#                       what does this filesystem report when a file is
#                       renamed over a watched one?
#   account UID         netd's own accounting rows for an app UID and for
#                       root. Run it before and after a transfer of a few
#                       hundred kilobytes by that UID.
#   dns                 the class of each network's resolver addresses.
#   switch              CHANGES STATE. Disables and enables through the
#                       module switch and lists Flux's kernel objects at
#                       each step.
#   hold                CHANGES STATE. Kills the engine and follows what the
#                       kernel holds and what a selected flow is answered
#                       until the next generation is up.
#   orphan              CHANGES STATE. Kills the daemon's reactor and shows
#                       what it leaves in force until its supervisor has
#                       started another.
#
# Blast radius:
#   * `switch` stops and restarts the proxy for a few seconds and leaves the
#     switch as it found it. It refuses to run if the module is disabled.
#   * `hold` and `orphan` each cost the selected apps their network for a few
#     seconds, which is what they measure, and leave the daemon running.
#     Both refuse to run unless the daemon is Active.
#   * `idle` and `watches` create private scratch files (umask 077) next to
#     this script and remove them on exit or INT/TERM.
#   * Everything else only reads. `dns` asks ConnectivityService through
#     `dumpsys`; the daemon itself never does.
#
# Output carries no address. Resolver addresses are reduced to a class; file
# names of /data/system are printed, file contents never; no line of the
# daemon's log is printed, only how many were written. The one UID printed is
# the first selected one. The device serial is never read.
#
# Usage:
#   adb push tools/device/device-measure.sh /data/local/tmp/flux-suites/
#   adb shell su -c 'sh /data/local/tmp/flux-suites/device-measure.sh idle 300'

case "$0" in
*/*) DIR=${0%/*} ;;
*) DIR=. ;;
esac
MOD=/data/adb/modules/flux-rs
F="$MOD/bin/fluxd"
RUN=/data/adb/flux-rs/run
NETD=/sys/fs/bpf/netd_shared
umask 077

TMP_EVENTS="$DIR/.events.$$"
TMP_FILES="$DIR/.files.$$"
TMP_USER_FILES="$DIR/.user-files.$$"
TMP_VICTIM="$DIR/.victim.$$"
TMP_NEWCOMER="$DIR/.newcomer.$$"
BG_PIDS=""
RESTORE_SWITCH=0

cleanup() {
	for p in $BG_PIDS; do
		kill "$p" 2>/dev/null || true
	done
	if [ -n "$BG_PIDS" ]; then
		# shellcheck disable=SC2086
		wait $BG_PIDS 2>/dev/null || true
	fi
	rm -f "$TMP_EVENTS" "$TMP_FILES" "$TMP_USER_FILES" "$TMP_VICTIM" "$TMP_NEWCOMER"
	if [ "$RESTORE_SWITCH" -eq 1 ]; then
		RESTORE_SWITCH=0
		"$F" enable >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

reactor() {
	pid=$(cat "$RUN/daemon.lock" 2>/dev/null || true)
	case "$pid" in
	''|*[!0-9]*) pid="" ;;
	esac
	if [ -z "$pid" ] || [ ! -d "/proc/$pid" ]; then
		echo "no running daemon" >&2
		exit 1
	fi
	exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
	if [ -n "$exe" ]; then
		case "$exe" in
		"$F"|"$F (deleted)") ;;
		*)
			echo "daemon.lock pid $pid is not $F ($exe)" >&2
			exit 1
			;;
		esac
	fi
	echo "$pid"
}

engine_pid() {
	for p in $(pidof sing-box 2>/dev/null); do
		exe=$(readlink "/proc/$p/exe" 2>/dev/null || true)
		case "$exe" in
		"$MOD/bin/sing-box"|"$MOD/bin/sing-box (deleted)")
			echo "$p"
			return 0
			;;
		esac
	done
	return 1
}

switches() { awk '/^voluntary_ctxt/{v=$2} /^nonvoluntary_ctxt/{n=$2} END{print v, n}' "/proc/$1/status"; }

# Split after the last `) ` so spaces or `)` in comm never shift field indices.
stat_ticks() { awk -F') ' '{ split($NF, f, " "); print f[12], f[13] }' "/proc/$1/stat"; }

# What carries Flux's tag: rules in its 8990..8996 dispatcher, the routes in
# its two tables by kind, the anchor, the steering link, the engine.
objects() {
	r4=$(ip -4 rule | grep -cE '^899[0-6]:')
	r6=$(ip -6 rule | grep -cE '^899[0-6]:')
	t4=$( (
		ip -4 route show table 20260
		ip -4 route show table 20261
	) 2>/dev/null)
	t6=$( (
		ip -6 route show table 20260
		ip -6 route show table 20261
	) 2>/dev/null)
	kinds() { echo "$1" | awk '/^throw/{t++} /^local/{l++} /^unreachable/{u++} END{printf "%d throw, %d local, %d unreachable", t+0, l+0, u+0}'; }
	if command -v bpftool >/dev/null 2>&1; then
		links=$(bpftool link show 2>/dev/null | grep -c sk_lookup || true)
	else
		links=bpftool-absent
	fi
	echo "  rules v4/v6: $r4/$r6"
	echo "  routes v4: $(kinds "$t4")"
	echo "  routes v6: $(kinds "$t6")"
	echo "  anchor: $(ip link show flux0 >/dev/null 2>&1 && echo present || echo absent)  sk_lookup links: $links  engine: $(engine_pid >/dev/null 2>&1 && echo running || echo gone)"
}

state() { "$F" status 2>/dev/null | grep -E '^(state|traffic|generation|last error)' | tr -s ' ' | tr '\n' ' '; }

# The first UID a rule of Flux's selects.
selected_uid() {
	ip -4 rule | grep -E '^8990:' | grep -oE 'uidrange [0-9]+' | head -n 1 | cut -d' ' -f2
}

# What the kernel answers a flow of that UID to a public test address:
# where it would be delivered, or why not. Android's /system/bin/ip
# (iproute2-ss171113) rejects `ipproto`/`dport`, and default proto (UDP)
# exercises Flux's table 20260 capture path. Strip source/gateway addresses
# and pass through fluxd's shared redactor.
answer() {
	uid=$1
	ip route get 192.0.2.1 uid "$uid" 2>&1 | head -n 1 |
		sed -E 's/ (src|via) [0-9a-fA-F.:]+//g; s/(^| )192\.0\.2\.1 /\1/; s/ uid [0-9]+//' |
		"$F" __redact-stdin
}

require_active() {
	if ! "$F" status 2>/dev/null | grep -qE '^state:[[:space:]]+Active'; then
		echo "the daemon is not Active; not touching it"
		exit 1
	fi
}

log_lines() {
	if [ -r "$RUN/fluxd.log" ]; then
		wc -l <"$RUN/fluxd.log" | tr -d '[:space:]'
	else
		echo 0
	fi
}

idle() {
	seconds=${1:-60}
	case "$seconds" in
	''|*[!0-9]*)
		echo "idle: SECONDS must be numeric: $seconds" >&2
		exit 2
		;;
	esac
	pid=$(reactor) || exit 1
	lines_before=$(log_lines)
	# shellcheck disable=SC2046
	set -- $(switches "$pid")
	voluntary=$1
	nonvoluntary=$2
	ticks=$(stat_ticks "$pid")
	timeout "$seconds" ip monitor route rule address link >"$TMP_EVENTS" 2>/dev/null &
	BG_PIDS="$!"
	# The mask a watch on these directories would have: closed after a write,
	# created, deleted, moved in, moved out.
	timeout "$seconds" inotifyd - /data/system:wndym >"$TMP_FILES" 2>/dev/null &
	BG_PIDS="$BG_PIDS $!"
	if [ -d /data/system/users/0 ]; then
		timeout "$seconds" inotifyd - /data/system/users/0:wndym >"$TMP_USER_FILES" 2>/dev/null &
		BG_PIDS="$BG_PIDS $!"
	fi
	# shellcheck disable=SC2086
	wait $BG_PIDS 2>/dev/null || true
	BG_PIDS=""
	# shellcheck disable=SC2046
	set -- $(switches "$pid")
	echo "build: $("$F" version)"
	echo "window: ${seconds}s"
	echo "reactor voluntary switches: +$(($1 - voluntary))  nonvoluntary: +$(($2 - nonvoluntary))"
	echo "reactor utime,stime ticks: $ticks -> $(stat_ticks "$pid")"
	if [ -r "$TMP_EVENTS" ]; then
		ev_count=$(wc -l <"$TMP_EVENTS" | tr -d '[:space:]')
	else
		ev_count=0
	fi
	echo "rtnetlink events: $ev_count"
	if [ -r "$RUN/fluxd.log" ]; then
		lines_after=$(log_lines)
		delta=$((lines_after - lines_before))
		if [ "$delta" -lt 0 ]; then
			echo "daemon log lines written: rotated ($lines_before -> $lines_after)"
		else
			echo "daemon log lines written: $delta"
		fi
	else
		echo "daemon log lines written: 0 (log absent)"
	fi
	echo "file events in /data/system: $(wc -l <"$TMP_FILES" 2>/dev/null || echo 0)"
	awk '{print $3}' "$TMP_FILES" 2>/dev/null | sort | uniq -c | sort -rn | head -12 | sed 's/^/  /'
	if [ -f "$TMP_USER_FILES" ]; then
		echo "file events in /data/system/users/0: $(wc -l <"$TMP_USER_FILES")"
		awk '{print $3}' "$TMP_USER_FILES" | sort | uniq -c | sort -rn | head -12 | sed 's/^/  /'
	fi
}

watches() {
	pid=$(reactor) || exit 1
	hex() {
		if [ ! -e "$1" ]; then
			echo "absent"
			return
		fi
		ino=$(stat -c %i "$1" 2>/dev/null || true)
		case "$ino" in
		''|*[!0-9]*) echo "unreadable" ;;
		*) printf '%x' "$ino" ;;
		esac
	}
	echo "packages.list inode:        $(hex /data/system/packages.list)"
	echo "/data/system inode:         $(hex /data/system)"
	echo "/data/system/users inode:   $(hex /data/system/users)"
	echo "/data/system/users/0 inode: $(hex /data/system/users/0)"
	echo "settings_global.xml inode:  $(hex /data/system/users/0/settings_global.xml)"
	echo "/data/user inode:           $(hex /data/user)"
	echo "/data/user_de inode:        $(hex /data/user_de)"
	echo "module dir inode:           $(hex "$MOD")"
	echo "config dir inode:           $(hex /data/adb/flux-rs/config)"
	echo "the daemon's watches:"
	for info in /proc/"$pid"/fdinfo/*; do
		grep '^inotify' "$info" 2>/dev/null |
			sed -E 's/^inotify wd:([0-9a-f]+) ino:([0-9a-f]+) sdev:[0-9a-f]+ mask:([0-9a-f]+).*/  wd \1 ino \2 mask \3/'
	done

	echo "a file renamed over a watched one, on $(stat -f -c %T "$DIR" 2>/dev/null):"
	rm -f "$TMP_VICTIM" "$TMP_NEWCOMER" "$TMP_FILES"
	echo old >"$TMP_VICTIM"
	# e attributes changed, D deleted, x watch removed, w closed after a
	# write, M moved.
	timeout 3 inotifyd - "$TMP_VICTIM:eDxwM" >"$TMP_FILES" 2>/dev/null &
	BG_PIDS="$!"
	sleep 1
	echo new >"$TMP_NEWCOMER"
	mv "$TMP_NEWCOMER" "$TMP_VICTIM"
	# shellcheck disable=SC2086
	wait $BG_PIDS 2>/dev/null || true
	BG_PIDS=""
	awk '{print "  event: " $1}' "$TMP_FILES" 2>/dev/null
}

bpf_dump_json() {
	bpftool -j map dump pinned "$1" 2>/dev/null || bpftool map dump pinned "$1" 2>/dev/null
}

account() {
	uid=${1:?account needs a UID}
	case "$uid" in
	''|*[!0-9]*)
		echo "account: UID must be numeric: $uid" >&2
		exit 2
		;;
	esac
	echo "active map: $(bpf_dump_json "$NETD/map_netd_configuration_map" | tr -d '\n ')"
	echo "interfaces: $(ip -o link show | awk -F': ' '{printf "%s=%s ", $1, $2}')"
	for map in A B; do
		# Handles both `bpftool -j` (`{"key":[...],"formatted":{"key":{"uid":...},"value":{...}}}`)
		# and plain BTF output (`{"key":{"uid":...},"value":{...}}`).
		bpf_dump_json "$NETD/map_netd_stats_map_$map" | tr -d '\n ' |
			awk -v map="$map" -v uid="$uid" '
			{
				s = $0
				while (match(s, /"key":\{"uid":[0-9]+,"tag":[0-9]+,"counterSet":[0-9]+,"ifaceIndex":[0-9]+\},"value":\{"rxPackets":[0-9]+,"rxBytes":[0-9]+,"txPackets":[0-9]+,"txBytes":[0-9]+\}/)) {
					rec = substr(s, RSTART, RLENGTH)
					s = substr(s, RSTART + RLENGTH)
					gsub(/[^0-9]+/, " ", rec)
					split(rec, a)
					if (a[1] == uid || a[1] == 0) {
						printf "%s uid=%s tag=%s set=%s if=%s rx=%s tx=%s\n", map, a[1], a[2], a[3], a[4], a[6], a[8]
					}
				}
			}'
	done
}

dns() {
	dumpsys connectivity 2>/dev/null |
		grep -oE 'InterfaceName: [A-Za-z0-9_.-]+ [^{}]*DnsAddresses: \[[^]]*\]' |
		sed -E 's/InterfaceName: ([A-Za-z0-9_.-]+) [^{}]*DnsAddresses: \[([^]]*)\]/\1 \2/' | sort -u |
		while read -r ifname servers; do
			classes=""
			for server in $(echo "$servers" | tr -d ' /' | tr ',' ' '); do
				server=$(printf '%s' "$server" | tr 'A-Z' 'a-z')
				# Private space enters the engine when asked a name;
				# link-local and loopback cannot be delivered to it.
				case "$server" in
				'') continue ;;
				10.* | 192.168.* | 172.1[6-9].* | 172.2[0-9].* | 172.3[01].*) class=private-v4 ;;
				169.254.* | 127.*) class=undeliverable-v4 ;;
				::1 | 0:0:0:0:0:0:0:1 | fe[89ab][0-9a-f]:*) class=undeliverable-v6 ;;
				fc[0-9a-f][0-9a-f]:* | fd[0-9a-f][0-9a-f]:*) class=private-v6 ;;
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
	RESTORE_SWITCH=1
	"$F" disable >/dev/null 2>&1
	echo "disable exit: $?"
	sleep 3
	echo "disabled: $(state)"
	objects
	"$F" enable >/dev/null 2>&1
	echo "enable exit: $?"
	waited=0
	while [ "$waited" -lt 20 ]; do
		"$F" status 2>/dev/null | grep -qE '^state:[[:space:]]+Active' && break
		sleep 1
		waited=$((waited + 1))
	done
	echo "enabled, Active after ${waited}s: $(state)"
	objects
	if [ -e "$MOD/disable" ]; then
		echo "THE SWITCH WAS LEFT DISABLED"
		exit 1
	fi
	RESTORE_SWITCH=0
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
	engine=$(engine_pid || true)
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
	pid=$(reactor) || exit 1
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

case "${1:-}" in
idle) idle "${2:-}" ;;
watches) watches ;;
account) account "${2:-}" ;;
dns) dns ;;
switch) switch ;;
hold) hold ;;
orphan) orphan ;;
*)
	echo "usage: $0 idle [SECONDS] | watches | account UID | dns | switch | hold | orphan" >&2
	exit 2
	;;
esac
