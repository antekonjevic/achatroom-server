#!/usr/bin/env bash
#
# Installs, reconfigures or upgrades the A Chat Room relay on a fresh Debian or Ubuntu
# server (x86-64). Run it as root; run it again to change anything. docs/deploy.md
# explains each step and how to do the same by hand.
#
#   install.sh --domain relay.example.org --version v1.2.3
#
# It prepares the host (no swap, no core dumps, a larger connection table, SSH with
# keys only, automatic security updates), installs Docker if it is missing, pins the
# release image by digest, writes the configuration to /etc/achatroom and starts the
# relay. It refuses to start the relay while DNS does not point at this server, so that
# Let's Encrypt is never asked for a certificate it cannot issue.

set -euo pipefail

CONFIG_DIR=/etc/achatroom
ENV_FILE=$CONFIG_DIR/.env
COMPOSE_FILE=$CONFIG_DIR/compose.yaml
SECRETS_DIR=$CONFIG_DIR/secrets
APNS_KEY_DEST=$SECRETS_DIR/apns.p8
RELAY_UID=65532 # the image's "nonroot" user
MONITOR_BIN=/usr/local/sbin/achatroom-monitor
MONITOR_UNIT=/etc/systemd/system/achatroom-monitor
LOG=/var/log/achatroom-install.log # what the package manager printed; nothing else
DEFAULT_IMAGE_REPO=ghcr.io/antekonjevic/achatroom-relay
MAX_CONNECTIONS=2000 # what fits in the container's mem_limit with every inbox full

usage() {
	cat <<'EOF'
Usage: install.sh [options]

Required on the first run:
  --domain HOST          the relay's public host name; DNS must already point here
  --version vX.Y.Z       the release to run (resolved to its image digest and pinned)

Optional:
  --image REF            run exactly this image, REPO@sha256:..., instead of --version
  --image-repo REPO      where --version is pulled from
                         (default ghcr.io/antekonjevic/achatroom-relay)
  --email ADDR           contact address given to Let's Encrypt

Push notifications (all four the first time; later runs keep them):
  --apns-key FILE        the .p8 key from the Apple Developer portal
  --apns-key-id ID       the key's ID
  --apns-team-id ID      the Apple Developer team ID
  --apns-topic BUNDLE    the app's bundle identifier
  --no-push              turn push off and delete the stored key

Monitoring (needs monitor.sh next to this script):
  --heartbeat-url URL    every 5 minutes, check this server and report to this
                         heartbeat URL (https://.../ping/<token>); see monitor.sh
  --no-heartbeat         stop the checks and forget the URLs

Host:
  --reboot-time HH:MM    reboot at this time, in the server's time zone, after a
                         security update that needs it (default 04:00)
  --no-auto-reboot       never reboot automatically (--reboot-time turns it back on)
  --skip-dns-check       do not compare DNS with this server's addresses
                         (for servers behind NAT)

A later run keeps every setting it is not given, so an upgrade is:
  install.sh --version vX.Y.Z
EOF
}

say() { printf '\n==> %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die() {
	printf '\nerror: %s\n' "$1" >&2
	shift
	for line in "$@"; do printf '       %s\n' "$line" >&2; done
	exit 1
}

# saved KEY prints the value a previous run stored, or nothing.
saved() {
	[ -f "$ENV_FILE" ] || return 0
	awk -v key="$1" 'index($0, key "=") == 1 && !found { print substr($0, length(key) + 2); found = 1 }' "$ENV_FILE"
}

# ---------------------------------------------------------------- arguments

parse_args() {
	DOMAIN="" VERSION="" IMAGE="" IMAGE_REPO="" EMAIL=""
	APNS_KEY_SRC="" APNS_KEY_ID="" APNS_TEAM_ID="" APNS_TOPIC="" NO_PUSH=0
	REBOOT_TIME="" AUTO_REBOOT="" SKIP_DNS_CHECK=0
	HEARTBEAT_URL="" MODERATION_URL="" NO_HEARTBEAT=0

	while [ $# -gt 0 ]; do
		case "$1" in
		--domain | --version | --image | --image-repo | --email | --apns-key | \
			--apns-key-id | --apns-team-id | --apns-topic | --reboot-time | --heartbeat-url)
			[ $# -ge 2 ] || die "$1 needs a value"
			case "$1" in
			--domain) DOMAIN=$2 ;;
			--version) VERSION=$2 ;;
			--image) IMAGE=$2 ;;
			--image-repo) IMAGE_REPO=$2 ;;
			--email) EMAIL=$2 ;;
			--apns-key) APNS_KEY_SRC=$2 ;;
			--apns-key-id) APNS_KEY_ID=$2 ;;
			--apns-team-id) APNS_TEAM_ID=$2 ;;
			--apns-topic) APNS_TOPIC=$2 ;;
			--reboot-time) REBOOT_TIME=$2 ;;
			--heartbeat-url) HEARTBEAT_URL=$2 ;;
			esac
			shift 2
			;;
		--no-push) NO_PUSH=1 && shift ;;
		--no-auto-reboot) AUTO_REBOOT=no && shift ;;
		--skip-dns-check) SKIP_DNS_CHECK=1 && shift ;;
		--no-heartbeat) NO_HEARTBEAT=1 && shift ;;
		-h | --help) usage && exit 0 ;;
		*) die "unknown option: $1" "Run install.sh --help for the options." ;;
		esac
	done
}

# Every value ends up in a file that Docker Compose reads, so each is held to the
# characters its kind can contain; nothing needs quoting or escaping afterwards.
matches() {
	case "$1" in *$'\n'*) return 1 ;; esac # grep reads line by line
	grep -Eq "$2" <<<"$1"
}

settle_config() {
	[ "$NO_PUSH" = 0 ] || [ -z "$APNS_KEY_SRC$APNS_KEY_ID$APNS_TEAM_ID$APNS_TOPIC" ] ||
		die "--no-push cannot be combined with the --apns-* options"
	[ -z "$IMAGE" ] || [ -z "$VERSION" ] || die "give --version or --image, not both"
	[ -z "$REBOOT_TIME" ] || [ -z "$AUTO_REBOOT" ] || die "give --reboot-time or --no-auto-reboot, not both"
	[ -z "$REBOOT_TIME" ] || AUTO_REBOOT=yes
	[ "$NO_HEARTBEAT" = 0 ] || [ -z "$HEARTBEAT_URL$MODERATION_URL" ] ||
		die "give --heartbeat-url (or --moderation-url) or --no-heartbeat, not both"

	# What this run was not given comes from the previous run.
	DOMAIN=$(printf '%s' "${DOMAIN:-$(saved RELAY_DOMAIN)}" | tr '[:upper:]' '[:lower:]')
	EMAIL=${EMAIL:-$(saved RELAY_ACME_EMAIL)}
	IMAGE_REPO=${IMAGE_REPO:-$(saved RELAY_IMAGE_REPO)}
	IMAGE_REPO=${IMAGE_REPO:-$DEFAULT_IMAGE_REPO}
	REBOOT_TIME=${REBOOT_TIME:-$(saved HOST_REBOOT_TIME)}
	REBOOT_TIME=${REBOOT_TIME:-04:00}
	AUTO_REBOOT=${AUTO_REBOOT:-$(saved HOST_AUTO_REBOOT)}
	AUTO_REBOOT=${AUTO_REBOOT:-yes}
	if [ "$NO_HEARTBEAT" = 0 ]; then
		HEARTBEAT_URL=${HEARTBEAT_URL:-$(saved HEARTBEAT_URL)}
		MODERATION_URL=${MODERATION_URL:-$(saved MODERATION_URL)}
	fi
	if [ "$NO_PUSH" = 0 ]; then
		APNS_KEY_ID=${APNS_KEY_ID:-$(saved APNS_KEY_ID)}
		APNS_TEAM_ID=${APNS_TEAM_ID:-$(saved APNS_TEAM_ID)}
		APNS_TOPIC=${APNS_TOPIC:-$(saved APNS_TOPIC)}
	fi
	[ -n "$DOMAIN" ] || die "which host name? Give --domain relay.example.org" \
		"Run install.sh --help for the options."
	matches "$DOMAIN" '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$' ||
		die "--domain must be a host name such as relay.example.org, got: $DOMAIN"

	# Which image: the one named, the digest already pinned for this release, or (with
	# IMAGE left empty) the digest that pin_image is about to resolve the release to.
	if [ -n "$IMAGE" ]; then
		matches "$IMAGE" '^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+@sha256:[0-9a-f]{64}$' ||
			die "--image must be pinned by digest: REPO@sha256:<64 hex digits>, got: $IMAGE"
		IMAGE_REPO=${IMAGE%@*}
	elif [ -z "$VERSION" ]; then
		IMAGE=$(saved RELAY_IMAGE)
		VERSION=$(saved RELAY_VERSION)
		[ -n "$IMAGE" ] || die "which release? Give --version vX.Y.Z (or --image REPO@sha256:...)"
	elif [ "$VERSION" = "$(saved RELAY_VERSION)" ] && [ "$IMAGE_REPO" = "$(saved RELAY_IMAGE_REPO)" ]; then
		IMAGE=$(saved RELAY_IMAGE)
	fi

	[ -z "$VERSION" ] || matches "$VERSION" '^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.-]+)?$' ||
		die "--version must look like v1.2.3, got: $VERSION"
	matches "$IMAGE_REPO" '^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9._-]+)+$' ||
		die "--image-repo must look like ghcr.io/owner/name, got: $IMAGE_REPO"
	[ -z "$EMAIL" ] || matches "$EMAIL" '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$' ||
		die "--email does not look like an address: $EMAIL"
	matches "$REBOOT_TIME" '^([01][0-9]|2[0-3]):[0-5][0-9]$' ||
		die "--reboot-time must be HH:MM (24-hour), got: $REBOOT_TIME"
	local url
	for url in "$HEARTBEAT_URL" "$MODERATION_URL"; do
		[ -z "$url" ] || matches "$url" '^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]+)+$' ||
			die "a heartbeat URL must be https://, such as https://status.example.org/ping/<token>; got: $url"
	done
	[ -z "$MODERATION_URL" ] || [ -n "$HEARTBEAT_URL" ] || die "--moderation-url needs --heartbeat-url too"
	MONITOR_SRC=$(dirname "${BASH_SOURCE[0]}")/monitor.sh
	[ -z "$HEARTBEAT_URL" ] || [ -f "$MONITOR_SRC" ] ||
		die "--heartbeat-url needs monitor.sh next to install.sh; download it from the same place."

	PUSH=no
	if [ -n "$APNS_KEY_SRC$APNS_KEY_ID$APNS_TEAM_ID$APNS_TOPIC" ]; then
		PUSH=yes
		[ -n "$APNS_KEY_ID" ] && [ -n "$APNS_TEAM_ID" ] && [ -n "$APNS_TOPIC" ] ||
			die "push needs --apns-key-id, --apns-team-id and --apns-topic"
		[ -n "$APNS_KEY_SRC" ] || [ -f "$APNS_KEY_DEST" ] ||
			die "push needs --apns-key FILE (the .p8 from the Apple Developer portal)"
		matches "$APNS_KEY_ID" '^[A-Z0-9]{10}$' ||
			die "--apns-key-id is 10 letters and digits, got: $APNS_KEY_ID"
		matches "$APNS_TEAM_ID" '^[A-Z0-9]{10}$' ||
			die "--apns-team-id is 10 letters and digits, got: $APNS_TEAM_ID"
		matches "$APNS_TOPIC" '^[A-Za-z0-9.-]+$' ||
			die "--apns-topic is the app's bundle identifier, got: $APNS_TOPIC"
		if [ -n "$APNS_KEY_SRC" ]; then
			[ -f "$APNS_KEY_SRC" ] || die "--apns-key: no such file: $APNS_KEY_SRC"
			grep -q 'BEGIN PRIVATE KEY' "$APNS_KEY_SRC" ||
				die "--apns-key: $APNS_KEY_SRC is not a .p8 key (no BEGIN PRIVATE KEY line)"
		fi
	fi
}

# ---------------------------------------------------------------- the host

# os_release FIELD prints that field of /etc/os-release, or nothing.
os_release() {
	# shellcheck source=/dev/null
	(. /etc/os-release 2>/dev/null && printf '%s' "${!1:-}") || true
}

check_host() {
	[ "$(id -u)" = 0 ] || die "run this as root"
	[ "$(uname -m)" = x86_64 ] ||
		die "this server is $(uname -m); the relay image is built for x86-64 only"
	case " $(os_release ID) $(os_release ID_LIKE) " in
	*" debian "* | *" ubuntu "*) ;;
	*) die "this script supports Debian and Ubuntu; for other systems follow docs/deploy.md" ;;
	esac
	command -v systemctl >/dev/null || die "this script needs systemd"
}

apt_get() {
	DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt-get -y -q "$@" </dev/null >>"$LOG" 2>&1 ||
		die "apt-get $1 failed; its output is in $LOG"
}

install_packages() {
	say "Installing packages"
	apt_get update
	apt_get install --no-install-recommends ca-certificates curl unattended-upgrades
	note "ca-certificates, curl, unattended-upgrades"
}

# Public addresses this server holds itself. A server behind NAT holds none.
own_addresses() {
	ip -o addr show scope global | awk '{ sub(/\/.*/, "", $4); print $4 }'
}

resolve() { # resolve 4|6 HOST: one address per line, IPv4-mapped answers left out
	getent "ahostsv$1" "$2" 2>/dev/null | awk '{ print $1 }' | grep -v '^::ffff:' | sort -u || true
}

# Let's Encrypt connects to the host name on port 443, and prefers IPv6 when the name
# has an AAAA record. Every address the name resolves to must therefore be this server.
check_dns() {
	if [ "$SKIP_DNS_CHECK" = 1 ]; then
		say "Skipping the DNS check, as asked"
		return
	fi
	say "Checking that $DOMAIN points at this server"
	if ! command -v ip >/dev/null || ! command -v getent >/dev/null; then
		die "the DNS check needs the 'ip' and 'getent' commands." \
			"Install iproute2, or pass --skip-dns-check once you have checked DNS yourself."
	fi
	local own addrs addr
	own=$(own_addresses)
	addrs=$(
		resolve 4 "$DOMAIN"
		resolve 6 "$DOMAIN"
	)
	[ -n "$addrs" ] || die "$DOMAIN does not resolve yet." \
		"Create an A record for it that points at this server, wait until" \
		"'getent hosts $DOMAIN' answers here, then run this again." \
		"Nothing on this server was changed."
	for addr in $addrs; do
		grep -qxF "$addr" <<<"$own" || die "$DOMAIN resolves to $addr, which is not this server." \
			"This server's addresses: $(printf '%s' "$own" | tr '\n' ' ')" \
			"Fix the DNS record (or remove a stale AAAA record), wait for the old one to" \
			"expire, then run this again. Nothing on this server was changed." \
			"Behind NAT, where the server does not hold its public address: --skip-dns-check."
		note "$addr"
	done
}

harden_host() {
	say "Turning swap off"
	# Ciphertext held in RAM must never be paged to disk.
	swapoff -a 2>/dev/null || true
	if grep -Eq '^[^#].*[[:space:]]swap[[:space:]]' /etc/fstab 2>/dev/null; then
		sed -i -E '/^[^#].*[[:space:]]swap[[:space:]]/s/^/# disabled by achatroom install.sh: /' /etc/fstab
	fi
	[ -z "$(swapon --show --noheadings 2>/dev/null)" ] ||
		die "swap is still on (see 'swapon --show'); turn it off and run this again"
	note "no swap"

	say "Turning core dumps off"
	# Ubuntu's crash reporter resets core_pattern each time it starts.
	if systemctl cat apport.service >/dev/null 2>&1; then
		systemctl mask --now apport.service >/dev/null 2>&1 || true
	fi
	# 99-: after systemd-coredump's own 50-coredump.conf, where that is installed.
	cat >/etc/sysctl.d/99-achatroom-no-core.conf <<'EOF'
# Written by the A Chat Room relay's install.sh: no process leaves a core file.
kernel.core_pattern=|/bin/false
fs.suid_dumpable=0
EOF
	sysctl -q -p /etc/sysctl.d/99-achatroom-no-core.conf
	# root needs its own line: a line naming root wins over "*", and systemd's
	# 10-coredump-debian.conf gives root an unlimited hard limit.
	cat >/etc/security/limits.d/99-achatroom-no-core.conf <<'EOF'
# Written by the A Chat Room relay's install.sh.
*    hard core 0
root hard core 0
EOF

	say "Making room in the kernel's connection table"
	# The kernel tracks every connection that reaches a port Docker publishes, and drops
	# new ones while its table is full. It sizes the table by the server's memory: 7,680
	# connections on 1 GB. A closed connection keeps its place for 120 seconds, so 64
	# short connections a second fill that table and nobody reaches the relay, however
	# healthy it is.
	install -d -m 0755 /etc/modules-load.d
	cat >/etc/modules-load.d/achatroom-conntrack.conf <<'EOF'
# Written by the A Chat Room relay's install.sh: connection tracking is loaded at boot
# before /etc/sysctl.d/99-achatroom-conntrack.conf is applied. Without this, those
# settings can be skipped, because they do not exist until the module is loaded.
nf_conntrack
EOF
	cat >/etc/sysctl.d/99-achatroom-conntrack.conf <<'EOF'
# Written by the A Chat Room relay's install.sh: room for 65,536 tracked connections
# (about 16 MB when full), and a closed connection leaves after 30 seconds, not 120.
net.netfilter.nf_conntrack_buckets=65536
net.netfilter.nf_conntrack_max=65536
net.netfilter.nf_conntrack_tcp_timeout_time_wait=30
EOF
	modprobe nf_conntrack >>"$LOG" 2>&1 ||
		die "could not load the kernel's connection tracking (modprobe nf_conntrack); see $LOG"
	sysctl -q -p /etc/sysctl.d/99-achatroom-conntrack.conf
	note "65,536 connections, and a closed one leaves after 30 seconds"

	say "Turning automatic security updates on"
	cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
	if [ "$AUTO_REBOOT" = yes ]; then
		cat >/etc/apt/apt.conf.d/52achatroom-reboot <<EOF
// Written by the A Chat Room relay's install.sh. A kernel update only takes effect
// after a reboot; open rooms end when the relay stops.
Unattended-Upgrade::Automatic-Reboot "true";
Unattended-Upgrade::Automatic-Reboot-Time "$REBOOT_TIME";
EOF
		note "reboots, when an update needs one, at $REBOOT_TIME $(date +%Z)"
	else
		cat >/etc/apt/apt.conf.d/52achatroom-reboot <<'EOF'
// Written by the A Chat Room relay's install.sh.
Unattended-Upgrade::Automatic-Reboot "false";
EOF
		note "no automatic reboots: reboot by hand when /var/run/reboot-required appears"
	fi
}

# Prints the accounts that can log in over SSH with a password and have no key there.
password_only_accounts() {
	local user hash home root_login
	root_login=$(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" { print $2 }')
	while IFS=: read -r user hash _; do
		case "$hash" in "" | '!'* | '*'*) continue ;; esac # no password to log in with
		[ "$user" != root ] || [ "$root_login" = yes ] || continue
		home=$(getent passwd "$user" | cut -d: -f6)
		grep -Eqs '^[^#[:space:]]' "$home/.ssh/authorized_keys" || printf '%s\n' "$user"
	done </etc/shadow
}

close_ssh_passwords() {
	say "Turning SSH password logins off"
	local conf=/etc/ssh/sshd_config.d/10-achatroom-no-passwords.conf old="" accounts now
	if ! command -v sshd >/dev/null 2>&1; then
		note "no SSH server here"
		return
	fi
	# sshd refuses to check its settings without this folder, which is missing until the
	# first connection where systemd starts sshd on demand.
	install -d -m 0755 /run/sshd
	accounts=$(password_only_accounts | tr '\n' ' ')
	if [ -n "$accounts" ]; then
		note "left as it is: without a password, these accounts could not log in: $accounts"
		note "give them an SSH key (ssh-copy-id), then run this again"
		return
	fi
	# 10-: sshd keeps the first value it reads, and cloud images set theirs in 50-.
	install -d -m 0755 "${conf%/*}"
	[ ! -f "$conf" ] || old=$(<"$conf")
	cat >"$conf" <<'EOF'
# Written by the A Chat Room relay's install.sh: SSH takes keys only.
PasswordAuthentication no
KbdInteractiveAuthentication no
EOF
	chmod 0644 "$conf"
	if ! sshd -t >>"$LOG" 2>&1; then
		if [ -n "$old" ]; then printf '%s\n' "$old" >"$conf"; else rm -f "$conf"; fi
		note "left as it is: sshd does not accept the change; see $LOG"
		return
	fi
	systemctl try-reload-or-restart ssh >>"$LOG" 2>&1 || true
	now=$(sshd -T 2>/dev/null || true)
	if grep -qx 'passwordauthentication no' <<<"$now" && grep -qx 'kbdinteractiveauthentication no' <<<"$now"; then
		note "keys only; sessions that are open stay open"
	else
		note "still on, at least in part: a setting in /etc/ssh/sshd_config comes before" "$conf"
	fi
}

install_docker() {
	if docker compose version >/dev/null 2>&1; then
		say "Docker is installed ($(docker --version | sed 's/,.*//'))"
	else
		say "Installing Docker from Docker's package repository"
		local id codename
		id=$(os_release ID)
		codename=$(os_release VERSION_CODENAME)
		case "$id" in debian | ubuntu) ;; *)
			die "install Docker Engine and its compose plugin for this system, then run this again" ;;
		esac
		[ -n "$codename" ] || die "cannot tell this system's release name; install Docker by hand, then run this again"
		install -m 0755 -d /etc/apt/keyrings
		curl -fsSL "https://download.docker.com/linux/$id/gpg" -o /etc/apt/keyrings/docker.asc
		chmod a+r /etc/apt/keyrings/docker.asc
		printf 'deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/%s %s stable\n' \
			"$id" "$codename" >/etc/apt/sources.list.d/docker.list
		apt_get update
		apt_get install --no-install-recommends docker-ce docker-ce-cli containerd.io docker-compose-plugin
		note "$(docker --version | sed 's/,.*//')"
	fi
	systemctl enable --now docker >>"$LOG" 2>&1 || true
	docker info >/dev/null 2>&1 ||
		die "Docker is installed but its service is not running." \
			"See 'systemctl status docker' and 'journalctl -u docker', then run this again."
}

# ---------------------------------------------------------------- the relay

# A tag can be moved; a digest cannot. A release's tag is resolved once, here, and the
# server runs that digest until this script is given another release.
pin_image() {
	if [ -z "$IMAGE" ]; then
		say "Resolving $IMAGE_REPO:$VERSION to its digest"
		docker pull -q "$IMAGE_REPO:$VERSION" >/dev/null || die "could not pull $IMAGE_REPO:$VERSION." \
			"Check that the release exists and that its package is public on the registry" \
			"(or run 'docker login' for a private one), then run this again."
		IMAGE=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMAGE_REPO:$VERSION" |
			awk -v want="$IMAGE_REPO@sha256:" 'index($0, want) == 1 && !found { print; found = 1 }')
		[ -n "$IMAGE" ] || die "could not read the digest of $IMAGE_REPO:$VERSION"
	else
		say "Pulling the pinned image"
		docker pull -q "$IMAGE" >/dev/null || die "could not pull $IMAGE." \
			"Check that its package is public on the registry (or run 'docker login')."
	fi
	note "$IMAGE"
	note "compare the digest with the one published in the release's summary"
}

write_config() {
	say "Writing the configuration to $CONFIG_DIR"
	install -d -m 0755 "$CONFIG_DIR"
	# The relay runs as an unprivileged user with every capability dropped, so it can
	# read the key only if that user owns it.
	install -d -m 0500 -o "$RELAY_UID" -g "$RELAY_UID" "$SECRETS_DIR"

	KEY_CHANGED=0
	local key_file_setting=""
	if [ "$PUSH" = yes ]; then
		if [ -n "$APNS_KEY_SRC" ] && ! cmp -s "$APNS_KEY_SRC" "$APNS_KEY_DEST"; then
			install -m 0400 -o "$RELAY_UID" -g "$RELAY_UID" "$APNS_KEY_SRC" "$APNS_KEY_DEST"
			KEY_CHANGED=1
			note "APNs key stored at $APNS_KEY_DEST; delete your copy ($APNS_KEY_SRC)"
		fi
		if [ "$(stat -c '%u:%g %a' "$APNS_KEY_DEST")" != "$RELAY_UID:$RELAY_UID 400" ]; then
			chown "$RELAY_UID:$RELAY_UID" "$APNS_KEY_DEST"
			chmod 0400 "$APNS_KEY_DEST"
			KEY_CHANGED=1
		fi
		key_file_setting=/run/secrets/apns.p8
	else
		rm -f "$APNS_KEY_DEST"
		APNS_KEY_ID="" APNS_TEAM_ID="" APNS_TOPIC=""
	fi

	local tmp
	tmp=$(mktemp "$CONFIG_DIR/.env.XXXXXX")
	cat >"$tmp" <<EOF
# Written by install.sh; run it again to change anything (install.sh --help).
RELAY_IMAGE=$IMAGE
RELAY_IMAGE_REPO=$IMAGE_REPO
RELAY_VERSION=$VERSION
RELAY_DOMAIN=$DOMAIN
RELAY_ACME_EMAIL=$EMAIL
RELAY_MAX_CONNECTIONS=$MAX_CONNECTIONS
APNS_KEY_FILE=$key_file_setting
APNS_KEY_ID=$APNS_KEY_ID
APNS_TEAM_ID=$APNS_TEAM_ID
APNS_TOPIC=$APNS_TOPIC
HOST_AUTO_REBOOT=$AUTO_REBOOT
HOST_REBOOT_TIME=$REBOOT_TIME
HEARTBEAT_URL=$HEARTBEAT_URL
EOF
	chmod 0600 "$tmp"
	mv "$tmp" "$ENV_FILE"

	cat >"$COMPOSE_FILE" <<'EOF'
# Written by install.sh; the settings are in .env beside this file.
#   cd /etc/achatroom && docker compose ps        # is it running?
#   cd /etc/achatroom && docker compose logs -f   # a start line, then counters each minute
name: achatroom
services:
  relay:
    image: ${RELAY_IMAGE:?}
    container_name: relay
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 512m # for a server with 1 GB; docs/deploy.md, "Memory"
    memswap_limit: 512m # equal to mem_limit: the container gets no swap
    ulimits:
      core: 0
    sysctls:
      net.ipv4.ip_unprivileged_port_start: "443"
    logging:
      driver: local
      options:
        max-size: 10m
    ports:
      - "443:443"
      - "127.0.0.1:8081:8081" # health, reachable from this host only
    volumes:
      - certs:/var/lib/achatroom/certs # the relay's own TLS certificate; no user data
      - /etc/achatroom/secrets:/run/secrets:ro
    environment:
      RELAY_DOMAIN: ${RELAY_DOMAIN:?}
      RELAY_ACME_EMAIL: ${RELAY_ACME_EMAIL:-}
      RELAY_HEALTH_LISTEN: ":8081"
      # More are refused until one closes; docs/deploy.md, "Memory".
      RELAY_MAX_CONNECTIONS: ${RELAY_MAX_CONNECTIONS:?}
      # Go's own memory limit, below mem_limit: the relay gives memory back before the
      # container reaches its limit, where it would be killed.
      GOMEMLIMIT: 448MiB
      APNS_KEY_FILE: ${APNS_KEY_FILE:-}
      APNS_KEY_ID: ${APNS_KEY_ID:-}
      APNS_TEAM_ID: ${APNS_TEAM_ID:-}
      APNS_TOPIC: ${APNS_TOPIC:-}
volumes:
  certs:
    name: achatroom-certs
EOF
	chmod 0644 "$COMPOSE_FILE"
}

compose() { docker compose --project-directory "$CONFIG_DIR" -f "$COMPOSE_FILE" "$@"; }

show_logs() {
	printf '\nThe relay'"'"'s last lines:\n' >&2
	compose logs --no-log-prefix --tail 20 relay >&2 2>&1 || true
}

start_relay() {
	say "Starting the relay"
	# Compose replaces the container only when its image or settings changed, so a run
	# that changes nothing leaves open rooms alone. A new key file needs the push.
	if [ "$KEY_CHANGED" = 1 ]; then
		compose up -d --force-recreate --remove-orphans
	else
		compose up -d --remove-orphans
	fi

	for _ in $(seq 1 30); do
		if curl -fsS -m 2 http://127.0.0.1:8081/health >/dev/null 2>&1; then
			note "the relay is running"
			return
		fi
		sleep 1
	done
	show_logs
	die "the relay did not come up within 30 seconds; its output is above"
}

# The first connection makes the relay fetch its certificate, which takes a few
# seconds. Any HTTP answer over verified TLS 1.3 means the certificate is in place.
# Phones arrive over IPv4 and IPv6, so each family the name resolves to is tried.
verify_tls() {
	say "Waiting for the certificate from Let's Encrypt"
	local family err="" deadline=$((SECONDS + 120)) checked=0
	for family in 4 6; do
		[ -n "$(resolve "$family" "$DOMAIN")" ] || continue
		checked=1
		until err=$(curl -sS "-$family" -m 15 --tlsv1.3 -o /dev/null "https://$DOMAIN/v1" 2>&1); do
			if [ "$SECONDS" -ge "$deadline" ]; then
				show_logs
				die "no valid certificate answer from $DOMAIN over IPv$family within two minutes." \
					"Last attempt: $err" \
					"The relay keeps running and tries again on each new connection. Check that:" \
					"  - port 443 is open to the world in the provider's firewall;" \
					"  - no CAA record of the domain excludes letsencrypt.org" \
					"    (dig CAA <the domain and each parent domain>);" \
					"  - Let's Encrypt's limit of failed attempts was not reached (wait an hour)." \
					"Then run this again, or test with: curl -v https://$DOMAIN/v1"
			fi
			sleep 5
		done
		note "wss://$DOMAIN/v1 answers over IPv$family with a valid certificate"
	done
	[ "$checked" = 1 ] || die "$DOMAIN does not resolve from this server, so its certificate was not checked." \
		"The relay is running. Once DNS points at it, check with: curl -v https://$DOMAIN/v1"
}

# Checks this server every 5 minutes and reports to the heartbeat URL (monitor.sh).
setup_monitor() {
	if [ -z "$HEARTBEAT_URL" ]; then
		if [ -e "$MONITOR_UNIT.timer" ]; then
			say "Stopping the monitor"
			systemctl disable --now achatroom-monitor.timer >>"$LOG" 2>&1 || true
			rm -f "$MONITOR_UNIT.timer" "$MONITOR_UNIT.service" "$MONITOR_BIN"
			systemctl daemon-reload
			note "no checks are sent any more"
		fi
		return
	fi
	say "Setting up the monitor"
	install -m 0755 "$MONITOR_SRC" "$MONITOR_BIN"
	cat >"$MONITOR_UNIT.service" <<EOF
# Written by the A Chat Room relay's install.sh.
[Unit]
Description=A Chat Room relay: check this server and report to the heartbeat URL
After=docker.service

[Service]
Type=oneshot
ExecStart=$MONITOR_BIN
EOF
	cat >"$MONITOR_UNIT.timer" <<'EOF'
# Written by the A Chat Room relay's install.sh.
[Unit]
Description=A Chat Room relay: run the monitor every 5 minutes

[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
	systemctl daemon-reload
	systemctl enable achatroom-monitor.timer >>"$LOG" 2>&1
	systemctl restart achatroom-monitor.timer
	# The relay has just (re)started: let its first counter line appear.
	note "first check in a minute and a half..."
	sleep 90
	local result
	result=$("$MONITOR_BIN" 2>&1) || true
	note "first check: $result"
	note "it runs every 5 minutes; its output: journalctl -u achatroom-monitor"
}

summary() {
	cat <<EOF

The relay is up.

  Address    wss://$DOMAIN/v1
  Release    ${VERSION:-(pinned by digest)}
  Image      $IMAGE
  Push       $([ "$PUSH" = yes ] && printf 'on (topic %s)' "$APNS_TOPIC" || printf 'off; add it with the --apns-* options')
  Monitor    $([ -n "$HEARTBEAT_URL" ] && printf 'every 5 minutes, to the heartbeat URL' || printf 'off; add it with --heartbeat-url')
  Settings   $CONFIG_DIR (.env, compose.yaml)
  Output     cd $CONFIG_DIR && docker compose logs -f
  Upgrade    run this script again with --version vX.Y.Z (open rooms end)

Still yours to do, outside this server: in the provider's firewall, open only
port 443 to the world and SSH to your own address. A firewall on this host would
not cover the relay's port, because Docker publishes ports past it.
EOF
}

main() {
	parse_args "$@"
	check_host
	settle_config
	check_dns
	install_packages
	harden_host
	close_ssh_passwords
	install_docker
	pin_image
	write_config
	start_relay
	verify_tls
	setup_monitor
	summary
}

# Everything above is read before anything runs, so a download cut short does nothing.
main "$@"
