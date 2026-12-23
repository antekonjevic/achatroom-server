# Changes

Releases are git tags `vX.Y.Z`. Each is built reproducibly into a Docker image whose digest
is printed in the release run; `docs/deploy.md` explains how to rebuild one and compare.
The protocol version (section 7 of `spec/protocol.md`, HELLO) is separate from the relay
version and is 1 throughout.

## v1.0.3

Safer defaults in `scripts/install.sh`. The relay's code and the wire are unchanged:

- The relay serves 2,000 sockets at once (was 5,000), which fits in the container's 512 MB
  with every inbox full; 5,000 did not. More are refused with HTTP 503 until one closes.
  The monitor reports at 80 % of the new number.
- SSH password logins are turned off, so that only keys are accepted. Nothing changes if an
  account has a password and no key; the script names it instead.

Run `install.sh --version v1.0.3` to apply it; open rooms end.

## v1.0.2

A flood of short connections no longer takes the relay offline. The relay's code and
the wire are unchanged:

- `scripts/install.sh` sets the kernel's connection table to 65,536 connections and
  lets a closed connection leave it after 30 seconds. The kernel sizes the table by the
  server's memory, 7,680 connections on 1 GB, and keeps a closed connection for 120
  seconds, so about 64 new connections a second filled it; the kernel then dropped
  every new connection while the relay stayed healthy behind it. The connection-tracking
  module is loaded at boot, so the settings hold after a restart.
- `scripts/monitor.sh` reports when the table is 80 % full.
- The container's memory limit is 512 MB (was 2 GB, more than a small server has), and
  `GOMEMLIMIT` is 448 MB, so that the relay gives memory back before the container
  reaches its limit. `docs/deploy.md`, "Memory", has what was measured under it.

Run `install.sh --version v1.0.2` to apply it; open rooms end.

## v1.0.1

Monitoring, with no change to the relay itself:

- `scripts/monitor.sh` checks the server every 5 minutes and reports to a heartbeat
  monitor: the container and `/health`, a recent counter line, connections and held
  ciphertext under 80 % of their limits, pushes not mostly failing and none dropped, disks
  under 80 %, no reboot pending for more than 26 hours. A failure is one line built from
  aggregate counters.
- `install.sh --heartbeat-url URL` installs it with a systemd timer; `--no-heartbeat`
  removes it. A run that changes nothing else leaves the running relay alone.

## v1.0.0

The first release the published app is built against. Protocol version 1 is final; the
documentation says so and where the project's own security assessment is (`README.md`,
`SECURITY.md`, `spec/protocol.md` sections 10 and 11). Hardening, with no change on the
wire:

- The reconnecting MEET is refused from a socket subscribed to the Meet's token, so the
  invited phone can no longer replay the MEET it was sent and take the initiator's place.
- Limits that hold for everyone together, so that memory is bounded however many sockets
  an attacker opens: 5,000 sockets served at once (`RELAY_MAX_CONNECTIONS`; more get
  HTTP 503), 256 MB of held DATA in all inboxes (ERROR 5 beyond, like a full inbox), and
  a send queue bounded at 16 MB as well as 1,024 frames.
- The push-registration store holds 100,000 entries (was 1,000,000) and drops the entry
  last made longest ago instead of refusing new ones; a phone registers again on every
  connection, so an honest entry that was pushed out comes back. Expiry walks only the
  entries that are due.
- The status line reports `held_bytes`.

## v0.2.0 — 2026-12-12

- A Meet that ends unanswered (its 300 s ran out, or the initiator took it back) is kept
  for up to 7,200 s after it was sent and reported to the invited phone with the new frame
  MEET_ENDED_IN (0x88), at once and on every later SUBSCRIBE, until that phone drops it with
  CLOSE. A decline or an opened room leaves nothing. At most 100,000 such records.
- Meets are addressed to the next hour's presence token, so the invited phone stays
  subscribed through the wait, across the hour boundary and for 55 to 115 minutes after.
- Push alerts follow requests: one per Meet that finds nobody subscribed, one per room
  member per absence, none for an ended Meet, at most 60 per push tag per hour. The one-per-
  5-minutes limit is gone.
- `scripts/install.sh`: root's own core-dump limit is set too (Ubuntu 26.04 gives root an
  unlimited one), and a host name that does not resolve is a clear error instead of a
  reported success.
- Phones built before app 0.2 (4) drop the connection on frame 0x88, so the app was
  updated before this relay.

## v0.1.0 — 2026-12-09

First release: the ACR1 protocol with two reference implementations and test vectors, the
relay (rooms, subscriptions, Meet routing, lossless DATA with STORED and RECEIVED, slot
takeover on reconnect, Forget notices, push registrations, rate limits), content-free APNs
alerts, the reproducible image build and `scripts/install.sh`.
