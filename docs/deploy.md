# Running the relay

The relay keeps every room, undelivered message and notice in RAM and writes nothing about users
anywhere. The host has to keep that promise too: no swap, no core dumps, no access logs.

`scripts/install.sh` sets up a fresh server that way and starts the relay. The sections
after "Install" explain what it does, for anyone who wants to check it or do it by hand.

## Before you start

- **A server.** One small EU VPS is enough at launch; the script sizes the relay for a
  server with 1 GB of RAM ("Memory" below). It must be x86-64, because the release
  image is built for that only, and run Debian or Ubuntu.
- **A DNS record.** An A record for the relay's host name that points at the server
  (and an AAAA record if you want IPv6). Create it first: the script refuses to start
  the relay while the name resolves anywhere else, so that Let's Encrypt is never
  asked for a certificate it cannot issue. If the domain has CAA records, they must
  allow `letsencrypt.org`.
- **A firewall at the provider.** Only 443 open to the world; SSH from your own
  address only. Use the provider's firewall, not one on the host: Docker publishes
  ports past `ufw` and similar tools.

Do not put a proxy, load balancer or CDN in front of the relay: it would see client
IP addresses and could log them. The relay terminates TLS itself (Let's Encrypt via
TLS-ALPN-01 on port 443, so port 80 stays closed).

## Install

As root on the server, with the release you want to run:

```sh
curl -fsSLO https://raw.githubusercontent.com/antekonjevic/achatroom-server/vX.Y.Z/scripts/install.sh
bash install.sh --domain relay.example.org --version vX.Y.Z
```

The script, in order:

1. checks that the host name resolves to this server, and changes nothing if it does not;
2. turns swap and core dumps off, makes room in the kernel's connection table ("The
   connection table" below), turns automatic security updates on, with a reboot at
   04:00 server time when an update needs one (`--reboot-time`, `--no-auto-reboot`), and
   turns SSH password logins off ("SSH logins" below);
3. installs Docker from Docker's package repository, if it is missing;
4. resolves the release tag to its image digest, prints it, and pins it: compare it
   with the digest in the release's summary;
5. writes `/etc/achatroom/.env` and `/etc/achatroom/compose.yaml` and starts the relay;
6. waits until `https://<host name>/v1` answers with a valid certificate.

Run it again to change anything; it keeps every setting it is not given. A run that
changes nothing leaves the running relay, and its open rooms, alone.

```sh
bash install.sh --version vX.Y.Z      # upgrade (open rooms end)
bash install.sh --help                # every option
```

Less common options: `--email` gives Let's Encrypt a contact address, `--image` runs
one exact image digest instead of resolving a release tag, and `--skip-dns-check` is
for a server behind NAT, which does not hold its public address itself.

### Monitoring

`scripts/monitor.sh` checks the server every 5 minutes and reports to a heartbeat
monitor: any service that gives each server a secret ping URL, takes a GET when all is
well and a POST to the URL followed by `/fail`, with a one-line reason, when it is not,
and raises the alarm when the pings stop. It checks:

- the relay's container is running and `/health` answers `ok`;
- a counter line in the last 3 minutes;
- connections under 80 % of `RELAY_MAX_CONNECTIONS` and held ciphertext under 80 % of
  256 MB;
- over 15 minutes, pushes not mostly failing and none dropped;
- the kernel's connection table under 80 % of its size;
- disks under 80 %, and no security update waiting more than 26 hours for its reboot.

The reason it sends is built from the aggregate counters and the host's state, never an
address or a token. Download it next to `install.sh`, then:

```sh
curl -fsSLO https://raw.githubusercontent.com/antekonjevic/achatroom-server/main/scripts/monitor.sh
bash install.sh --heartbeat-url https://status.example.org/ping/<token>
```

The script installs it as `/usr/local/sbin/achatroom-monitor` with a systemd timer,
`achatroom-monitor.timer`, runs it once and prints the result. If the run changes nothing
else, the relay keeps running and its open rooms stay. `achatroom-monitor --check` prints
what it would report without sending it; `journalctl -u achatroom-monitor` shows each run;
`--no-heartbeat` removes it.

For the outside view, point an uptime check at `https://<host name>/v1` expecting HTTP 426
(a plain GET to a WebSocket endpoint) with `WebSocket` in the body.

### The connection table

The kernel tracks every connection that reaches a port Docker publishes, and drops new
ones while its table is full. The relay sees none of this: it stays healthy, `/health`
answers `ok`, and nobody can connect. The kernel sizes the table by the server's memory,
7,680 connections on 1 GB, and a closed connection keeps its place for 120 seconds, so
about 64 short connections a second are enough to fill it.

The script sets the table to 65,536 connections, which uses about 16 MB when full, and
lets a closed connection leave after 30 seconds. It also has the connection-tracking
module loaded at boot, before the settings are applied; otherwise a restart can skip
them. To check, also after a reboot:

```sh
sysctl net.netfilter.nf_conntrack_max      # 65536
journalctl -k | grep 'table full'          # each time the kernel dropped connections
```

To undo it, delete `/etc/modules-load.d/achatroom-conntrack.conf` and
`/etc/sysctl.d/99-achatroom-conntrack.conf`, then reboot.

It now takes about 2,200 new connections a second to fill the table, where 64 did. It
is not a limit per address: that would have to sit in Docker's `DOCKER-USER` chain,
because `ufw` rules do not cover ports that Docker publishes.

### SSH logins

The script turns password logins over SSH off, so that only keys are accepted; sessions
that are open stay open. If an account has a password and no key, it changes nothing and
names the account, because that account could no longer log in. To allow passwords again,
delete `/etc/ssh/sshd_config.d/10-achatroom-no-passwords.conf` and run
`systemctl reload ssh`; the next run of the script turns them off again.

### Memory

The script limits the container to 512 MB, with no swap. That suits a server with 1 GB:
the relay can never take the memory the host itself needs. A container that reaches its
limit is killed and starts again empty, which ends every room, so the script also sets
Go's own limit (`GOMEMLIMIT`) to 448 MB: the relay then gives memory back before the
container's limit is reached. It sets `RELAY_MAX_CONNECTIONS` to 2,000, the number of
sockets that fits with every inbox full.

What fills the relay's memory is sockets and held messages: about 90 KB a socket, and
held messages stop at 256 MB. Measured under this limit, each while 100 more
connections a second came and went for three minutes:

| Load | Memory used | Result |
|---|---|---|
| 200 sockets, 12 MB held | 62 MB | fine |
| 5,000 sockets (the relay's own default), nothing held | 449 MB | fine |
| 2,000 sockets (what the script sets), held messages at their 256 MB limit | 471 MB | fine |
| 5,000 sockets and 256 MB held together | over 512 MB | killed at about 3,400 sockets and 220 MB held |

The figures include about 20 MB that the kernel holds for 5,000 sockets. It holds more
while data arrives faster than the relay reads it, and that counts against the same
limit.

To serve 5,000 sockets, use a server with 2 GB or more and start the container by hand
("By hand") with `--memory 1g --memory-swap 1g`, `GOMEMLIMIT=896MiB` and
`RELAY_MAX_CONNECTIONS=5000`: measured the same way, 5,000 sockets and 256 MB held
together then use 863 MB.

### Push notifications

Push needs an APNs key (`.p8`) from the Apple Developer portal, its key ID, the team
ID and the app's bundle identifier. Copy the key to the server, then:

```sh
bash install.sh --apns-key AuthKey_ABCDE12345.p8 --apns-key-id ABCDE12345 \
  --apns-team-id TEAM123456 --apns-topic org.example.app
```

The script stores the key as `/etc/achatroom/secrets/apns.p8`, readable only by the
relay's user; delete your copy afterwards. `--no-push` turns push off and deletes
the stored key.

### Day to day

```sh
cd /etc/achatroom
docker compose ps          # is it running?
docker compose logs -f     # a start line, then one line of counters a minute
curl -s 127.0.0.1:8081/health
```

The relay's output is a start line and one line of aggregate counters a minute
(connections, rooms, bytes forwarded, pushes); it never contains an address or a
token. Its HTTP server's own error log is discarded for that reason.

Docker itself is not upgraded automatically, because that restarts the relay:
`apt-get update && apt-get install --only-upgrade docker-ce` at a quiet hour.

## By hand

What the script does to the host:

```sh
# No swap: held ciphertext must never be paged to disk.
swapoff -a && sed -i '/\sswap\s/d' /etc/fstab

# No core dumps from any process. (On Ubuntu also: systemctl mask --now apport.service,
# which otherwise resets core_pattern.)
printf 'kernel.core_pattern=|/bin/false\nfs.suid_dumpable=0\n' > /etc/sysctl.d/99-no-core.conf && sysctl --system
printf '*    hard core 0\nroot hard core 0\n' > /etc/security/limits.d/99-no-core.conf

# Room in the kernel's connection table ("The connection table" above). The first file
# loads the module at boot, before the settings in the second are applied.
echo nf_conntrack > /etc/modules-load.d/achatroom-conntrack.conf
printf 'net.netfilter.nf_conntrack_buckets=65536\nnet.netfilter.nf_conntrack_max=65536\nnet.netfilter.nf_conntrack_tcp_timeout_time_wait=30\n' > /etc/sysctl.d/99-achatroom-conntrack.conf
modprobe nf_conntrack && sysctl -p /etc/sysctl.d/99-achatroom-conntrack.conf

# SSH with keys only. First check that you can log in with a key.
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/10-achatroom-no-passwords.conf
sshd -t && systemctl reload ssh
```

And the container it starts, as one command. Use the digest from the release, never a
tag alone:

```sh
# The relay runs as user 65532 with every capability dropped, so that user must own the key.
install -d -m 0500 -o 65532 -g 65532 /etc/achatroom/secrets
install -m 0400 -o 65532 -g 65532 AuthKey.p8 /etc/achatroom/secrets/apns.p8

docker volume create achatroom-certs
docker run -d --name relay --restart unless-stopped \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 512m --memory-swap 512m \
  --ulimit core=0 \
  --sysctl net.ipv4.ip_unprivileged_port_start=443 \
  --log-driver local --log-opt max-size=10m \
  -p 443:443 -p 127.0.0.1:8081:8081 \
  -v achatroom-certs:/var/lib/achatroom/certs \
  -v /etc/achatroom/secrets:/run/secrets:ro \
  -e RELAY_DOMAIN=relay.example.org \
  -e RELAY_ACME_EMAIL=ops@example.org \
  -e RELAY_HEALTH_LISTEN=:8081 \
  -e GOMEMLIMIT=448MiB \
  -e RELAY_MAX_CONNECTIONS=2000 \
  -e APNS_KEY_FILE=/run/secrets/apns.p8 \
  -e APNS_KEY_ID=… -e APNS_TEAM_ID=… -e APNS_TOPIC=… \
  ghcr.io/antekonjevic/achatroom-relay@sha256:…
```

- `--memory-swap` equal to `--memory` gives the container no swap even if the host has some.
  `GOMEMLIMIT` goes about an eighth below `--memory`; "Memory" above says what fits.
- `RELAY_HEALTH_LISTEN=:8081` listens inside the container; `-p 127.0.0.1:8081:8081`
  makes it reachable only from the host.
- Leave out all four `APNS_*` settings to run without push.
- `RELAY_MAX_CONNECTIONS` (5,000 if left out) is the number of sockets served at once; more
  are refused with HTTP 503 until one closes. Raise it with the machine and its memory
  limit: a socket costs the relay about 90 KB.
- `achatroom-certs` holds the relay's own TLS certificate and nothing about users.

## Check that the image is the published source

Each release's summary lists the image digest and the `SOURCE_DATE_EPOCH` it was
built with. To rebuild it yourself:

```sh
git clone https://github.com/antekonjevic/achatroom-server && cd achatroom-server
git checkout vX.Y.Z
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) docker buildx build --no-cache \
  --platform linux/amd64 --provenance=false --build-arg VERSION=vX.Y.Z \
  --output type=oci,dest=relay.tar,rewrite-timestamp=true .
tar -xOf relay.tar index.json | jq -r '.manifests[0].digest'
```

The digest printed must equal the published one. The image is a static Go binary on
distroless `static-debian12:nonroot`; both base images are pinned by digest in the
`Dockerfile`, and the binary carries no paths, build IDs or VCS stamps: only the
release's version, which it prints when it starts.

The release also carries a signed (Sigstore) build-provenance attestation, listed on
the repository's Attestations page.

## Upgrade

`bash install.sh --version vX.Y.Z`, or by hand: pull the new digest and replace the
container. Open rooms end when the process stops: the relay keeps nothing to restore
them from. Upgrade at a quiet hour, and announce protocol changes in the release
notes first.

## Development

```sh
RELAY_DEV_LISTEN=127.0.0.1:8080 go run ./cmd/relay   # plain ws://, refused with RELAY_DOMAIN
go test -race ./...                                  # everything, including the end-to-end rooms
go test ./internal/relay -run '^$' -fuzz '^FuzzHub$'  # fuzz the room logic
```
