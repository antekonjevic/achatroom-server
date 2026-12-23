#!/usr/bin/env bash
#
# Checks this relay server and reports the result to a heartbeat monitor. install.sh
# --heartbeat-url installs it with a systemd timer that runs it every 5 minutes.
#
#   monitor.sh           check, then ping the heartbeat URL (or its /fail with the reason)
#   monitor.sh --check   check and print the result; ping nothing
#
# The heartbeat URL comes from HEARTBEAT_URL in /etc/achatroom/.env. A success is a GET
# of the URL; a failure is a POST to the URL followed by /fail, whose plain-text body is
# one line naming what failed. The line is built from the relay's aggregate counters and
# the host's own state, which carry no address, token or message. If the server dies,
# the pings stop, and the monitor raises the alarm for that itself.
#
# What it checks:
#   - the relay's container is running and its local /health answers "ok";
#   - the relay wrote its counter line in the last 3 minutes (it writes one a minute);
#   - open connections are under 80 % of RELAY_MAX_CONNECTIONS (install.sh sets 2,000;
#     the relay's own default is 5,000);
#   - held ciphertext is under 80 % of the relay's 256 MB limit;
#   - pushes are not mostly failing, and none were dropped, in the last 15 minutes;
#   - the kernel's connection table is under 80 % full (when it is full, new
#     connections are dropped before they reach the relay);
#   - each disk is under 80 % full;
#   - no security update has been waiting more than 26 hours for its reboot.

set -uo pipefail

ENV_FILE=${MONITOR_ENV_FILE:-/etc/achatroom/.env}
CONTAINER=${MONITOR_CONTAINER:-relay}
HEALTH_URL=${MONITOR_HEALTH_URL:-http://127.0.0.1:8081/health}
DISK_PATHS=${MONITOR_DISK_PATHS:-/ /var/lib/docker}
DISK_LIMIT=${MONITOR_DISK_LIMIT:-80}          # percent
CONNTRACK_COUNT=${MONITOR_CONNTRACK_COUNT:-/proc/sys/net/netfilter/nf_conntrack_count}
CONNTRACK_MAX=${MONITOR_CONNTRACK_MAX:-/proc/sys/net/netfilter/nf_conntrack_max}
CONNTRACK_LIMIT=${MONITOR_CONNTRACK_LIMIT:-80} # percent
REBOOT_FILE=${MONITOR_REBOOT_FILE:-/var/run/reboot-required}
REBOOT_HOURS=${MONITOR_REBOOT_HOURS:-26}
HELD_LIMIT=$((256 * 1024 * 1024))             # the relay's limit on held ciphertext
PUSH_WINDOW=${MONITOR_PUSH_WINDOW:-16m}       # counter lines compared for pushes
PUSH_MIN_FAILED=${MONITOR_PUSH_MIN_FAILED:-10}

FAILS=()
fail() { FAILS+=("$*"); }

# saved KEY prints the value install.sh stored in the .env file, or nothing. The file
# is read, never sourced.
saved() {
	[ -r "$ENV_FILE" ] || return 0
	awk -v key="$1" 'index($0, key "=") == 1 && !found { print substr($0, length(key) + 2); found = 1 }' "$ENV_FILE"
}

# counter NAME LINE prints NAME's value in a counter line, or nothing.
counter() {
	sed -n "s/.* $1=\([0-9][0-9]*\).*/\1/p" <<<" $2"
}

mtime_of() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1"; }

counter_lines() { # counter_lines SINCE: the relay's counter lines in that window
	docker logs --since "$1" "$CONTAINER" 2>&1 | grep ' connections=' || true
}

check_container() {
	local running
	running=$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null) || running=""
	[ "$running" = true ] || fail "relay container not running"
}

check_health() {
	local answer
	answer=$(curl -fsS -m 5 "$HEALTH_URL" 2>/dev/null) || answer=""
	[ "$answer" = ok ] || fail "relay /health does not answer ok"
}

check_counters() {
	local latest max conns held
	latest=$(counter_lines 3m | tail -n 1)
	if [ -z "$latest" ]; then
		fail "no counter line from the relay in 3 minutes"
		return
	fi
	max=$(saved RELAY_MAX_CONNECTIONS)
	max=${max:-5000}
	conns=$(counter connections "$latest")
	held=$(counter held_bytes "$latest")
	[ -z "$conns" ] || [ $((conns * 100)) -lt $((max * 80)) ] ||
		fail "connections at $((conns * 100 / max)) % of $max"
	[ -z "$held" ] || [ $((held * 100)) -lt $((HELD_LIMIT * 80)) ] ||
		fail "held ciphertext at $((held * 100 / HELD_LIMIT)) % of 256 MB"
}

# The push counters are totals since the relay started, so the first and the last line
# of the window are compared. A restart inside the window starts them from zero again.
check_pushes() {
	local lines first last sent failed dropped
	lines=$(counter_lines "$PUSH_WINDOW")
	first=$(head -n 1 <<<"$lines")
	last=$(tail -n 1 <<<"$lines")
	[ -n "$(counter pushes_sent "$last")" ] || return 0 # push is off
	sent=$(delta pushes_sent "$first" "$last")
	failed=$(delta pushes_failed "$first" "$last")
	dropped=$(delta pushes_dropped "$first" "$last")
	if [ "$failed" -ge "$PUSH_MIN_FAILED" ] && [ $((failed * 2)) -ge $((sent + failed)) ]; then
		fail "$failed of $((sent + failed)) pushes failed in the last 15 minutes"
	fi
	[ "$dropped" -eq 0 ] || fail "$dropped pushes dropped in the last 15 minutes (queue full)"
}

# delta NAME FIRST LAST: how much a running total grew between two counter lines.
delta() {
	local a b
	a=$(counter "$1" "$2")
	b=$(counter "$1" "$3")
	a=${a:-0} b=${b:-0}
	if [ "$b" -ge "$a" ]; then echo $((b - a)); else echo "$b"; fi
}

# The kernel's table of tracked connections. While it is full the kernel drops new
# connections before they reach the relay, which stays healthy and sees nothing of it.
# A host that tracks no connections has no such files and nothing to check.
check_conntrack() {
	[ -r "$CONNTRACK_COUNT" ] && [ -r "$CONNTRACK_MAX" ] || return 0
	local count max
	count=$(<"$CONNTRACK_COUNT")
	max=$(<"$CONNTRACK_MAX")
	case "$count" in "" | *[!0-9]*) return 0 ;; esac
	case "$max" in "" | 0 | *[!0-9]*) return 0 ;; esac
	[ $((count * 100)) -lt $((max * CONNTRACK_LIMIT)) ] ||
		fail "connection table at $((count * 100 / max)) % of $max"
}

check_disks() {
	local path line use mount seen=" "
	for path in $DISK_PATHS; do
		[ -e "$path" ] || continue
		line=$(df -P "$path" 2>/dev/null | awk 'NR == 2 { sub(/%/, "", $5); print $5, $6 }')
		[ -n "$line" ] || continue
		use=${line%% *}
		mount=${line#* }
		case "$seen" in *" $mount "*) continue ;; esac
		seen="$seen$mount "
		[ "$use" -lt "$DISK_LIMIT" ] || fail "disk $mount at $use %"
	done
}

check_reboot() {
	[ -e "$REBOOT_FILE" ] || return 0
	local hours=$((($(date +%s) - $(mtime_of "$REBOOT_FILE")) / 3600))
	[ "$hours" -lt "$REBOOT_HOURS" ] || fail "reboot pending for $hours hours"
}

# ping URL [REASON]: the URL goes to curl on its standard input, not on its command
# line, so that other processes cannot read the secret token from the process list.
ping() {
	if [ $# -eq 1 ]; then
		printf 'url = "%s"\n' "$1" | curl -fsS -m 10 --retry 2 --retry-delay 3 -o /dev/null -K -
	else
		printf 'url = "%s/fail"\n' "$1" | curl -fsS -m 10 --retry 2 --retry-delay 3 -o /dev/null \
			-H 'Content-Type: text/plain; charset=utf-8' --data-binary "$2" -K -
	fi
}

main() {
	local only_check=0
	case "${1:-}" in
	--check) only_check=1 ;;
	"") ;;
	-h | --help) sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//' && return 0 ;;
	*) echo "unknown option: $1" >&2 && return 2 ;;
	esac

	check_container
	check_health
	check_counters
	check_pushes
	check_conntrack
	check_disks
	check_reboot

	local reason=""
	if [ ${#FAILS[@]} -gt 0 ]; then
		reason="relay: $(printf '%s; ' "${FAILS[@]}")"
		reason=${reason%; }
		reason=${reason:0:450}
	fi
	if [ "$only_check" = 1 ]; then
		echo "${reason:-relay: ok}"
		return 0
	fi

	local url
	url=$(saved HEARTBEAT_URL)
	if [ -z "$url" ]; then
		echo "no HEARTBEAT_URL in $ENV_FILE; set it with install.sh --heartbeat-url" >&2
		return 2
	fi
	if [ -z "$reason" ]; then
		ping "$url" || { echo "relay: ok, but the heartbeat ping failed" >&2 && return 1; }
		echo "relay: ok"
	else
		ping "$url" "$reason" || { echo "$reason (and the failure ping failed)" >&2 && return 1; }
		echo "$reason"
	fi
}

main "$@"
