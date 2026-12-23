# Relay design

The relay matches connections by routing token and forwards opaque ciphertext between two
phones. It holds everything in RAM, writes no user data to disk and logs nothing about a
user. This document describes how it does that; the wire format and the cryptography are
in `spec/protocol.md`, and what the design does and does not protect against is in
`spec/threat-model.md`. Where this document and the spec disagree, the spec decides.

## 1. Overview

Two phones that paired in person share a secret the relay never sees. From it each derives
short-lived presence tokens. A phone subscribes to the tokens of its contacts; to start a
room, one phone sends a Meet addressed to the other's token for the next hour, which that
phone already listens on. The relay delivers the Meet, both phones join a room named by a
random room token `R`, and from then on the relay forwards their ciphertext in both
directions until the room is closed or an hour has passed.

The relay therefore sees connections, tokens that change every hour, the timing and
padded size of ciphertext, and (with push on) push tags. It never sees a key, a name, a
contact list or a message.

Abuse reports and the ban list do not pass through the relay. The app sends a report,
which holds the messages the reporter chose, to a separate report service on its own
server, and downloads the signed ban list from there. The relay has no part in either and
holds nothing that would tie a report to a room.

| Package | What it holds |
|---|---|
| `cmd/relay` | Configuration from the environment, TLS with its own certificate, the health endpoint, the once-a-second ticker |
| `internal/server` | One WebSocket per client: HELLO, timeouts, a bounded send queue per socket |
| `internal/relay` | The Hub: rooms, subscriptions, held ciphertext, ended Meets, notices, push registrations, rate limits. One lock, no I/O |
| `internal/frame` | The wire format: a strict codec that accepts only canonical frames |
| `internal/push` | Content-free APNs alerts over a bounded queue |

## 2. Endpoint

- `wss://<host>/v1` is the only public endpoint. TLS 1.3 only, with a certificate the
  relay obtains itself from Let's Encrypt over TLS-ALPN-01 on port 443, so port 80 stays
  closed and no proxy stands in front of it.
- `GET /health` on a separate, local-only port answers `ok` and nothing else.
- There is no HTTP access log and no request ID, and a client's IP address exists nowhere
  in memory beyond its live socket. The Go HTTP server's own error log is discarded too,
  because it would print client addresses.

## 3. State in memory

| Structure | Key | Value | Lifetime |
|---|---|---|---|
| Subscriptions | presence token | set of live connections | Until the connection closes or resubscribes |
| Rooms | `R` | two member slots (connection, push tag, last stored seq, inbox), state, expiry, creation time, the waiting Meet's presence token and `meet_mac` | Until closed or expired |
| Waiting index | presence token of a waiting Meet | waiting rooms, to deliver MEET_IN to late subscribers | Until joined, closed or 300 s |
| Ended Meets | `R`, and the Meet's presence token | the token, `R` and `meet_mac` of a Meet nobody answered, to send MEET_ENDED_IN to the invited phone | 7,200 s from the MEET, or until the invited phone drops it with CLOSE |
| Member inbox | `R` + member slot | the peer's DATA (seq, ciphertext), in order | Until the member confirms it with RECEIVED, or the room closes or expires (then zeroed) |
| Pending notices | presence token | one notice (kind, mac, its distinct tokens), filed under each token | 30 days or until delivered |
| Push registrations | push tag | APNs token, environment, expiry, kept in the order last registered | 30 days, until unregistered, or until the store is full and this is the oldest |
| Push counts | push tag | pushes in the hour that began with the first of them | That hour |
| Rate buckets | connection + frame type | tokens left, last refill | Until the connection closes |

Nothing here survives a restart: stopping the process ends every room.

## 4. Limits

| Limit | Value | On breach |
|---|---|---|
| Frame size | 64 KB | ERROR 6, close connection |
| Presence tokens per SUBSCRIBE | 2,000 (1,000 contacts × 2 windows) | ERROR 6, close connection |
| Tokens per NOTICE | 720 | ERROR 6, close connection |
| DATA ciphertext | at least 16 bytes | ERROR 6, close connection |
| DATA seq | from 1; only the member's next seq (last stored + 1) is accepted | seq 0: ERROR 6, close connection; a repeat: STORED (last), dropped; a gap: ERROR 5 with `R` |
| APNs device token | up to 100 bytes | ERROR 6, close connection |
| HELLO | first frame, within 10 s, version 1 | ERROR 6 or ERROR 1, close connection |
| Connections served at once | 5,000 (`RELAY_MAX_CONNECTIONS`; `scripts/install.sh` sets 2,000) | HTTP 503 before the WebSocket upgrade |
| Open rooms per connection | 50 | ERROR 4 |
| DATA per connection | 20 per second | ERROR 4, frame dropped (ciphertext zeroed), connection stays open |
| RECEIVED per connection | 20 per second | ERROR 4 with `R`, frame dropped |
| MEET, JOIN, CLOSE per connection | 30 per minute each | ERROR 4 |
| NOTICE, SUBSCRIBE per connection | 10 per minute each | ERROR 4 |
| PUSH_REGISTER, PUSH_UNREGISTER per connection | 2,000 per hour each | ERROR 4 |
| PING per connection | 10 per 10 s | ERROR 4 |
| Forget notices stored on the relay | 5,000 | ERROR 4 |
| Push registrations stored on the relay | 100,000 | the registration last made longest ago is dropped |
| Ended Meets stored on the relay | 100,000 | the Meet ends without being kept |
| Pushes per push tag | 60 in an hour that starts with the first of them | later pushes skipped; the Meet or DATA is delivered all the same |
| Held DATA per member (stored, not yet confirmed) | 500 frames or 2 MB | ERROR 5 with `R` to the sender, frame dropped; the sender keeps it and resends later |
| Held DATA for every member together | 256 MB | ERROR 5 with `R` to the sender, as above |
| Room lifetime | 3,600 s from creation | ROOM_STATE closed |
| Waiting timeout | 300 s | ROOM_STATE closed |
| Reconnect grace | 10 s | ROOM_STATE peer paused |
| Idle connection | 60 s without a frame (PING keeps it open) | Close socket |
| Slow reader | 1,024 frames or 16 MB queued, or a write blocked for 10 s | Close socket |

Rate limits are token buckets per connection and frame type. They cannot bound memory on
their own, because an attacker can open more connections and the relay counts nothing per
address. The caps that hold for everyone together do: connections, held DATA, notices,
push registrations and ended Meets. Each turns a flood into refused frames or a dropped
registration instead of a crash that would end every room.

One limit belongs to the host. The kernel tracks every connection that reaches the
published port and drops new ones while its table is full; the relay sees nothing of it
and stays healthy while nobody can reach it. Sized by the kernel, the table of a 1 GB
server holds 7,680 connections and keeps a closed one for 120 seconds, so about 64 short
connections a second fill it. `scripts/install.sh` sets it to 65,536 connections and 30
seconds, and the monitor reports when it passes 80 %. That raises the size of the flood
it takes; it is still not a limit per address.

## 5. Behaviour

- HELLO must be the first frame; an unknown version gets ERROR 1 and the socket closes. A
  text message, a frame that does not parse exactly, a relay frame from a client or a
  second HELLO gets ERROR 6 and the socket closes.
- MEET for an unknown `R` creates the room with the sender as member 1 and stores its push
  tag and the Meet itself. The same MEET again (same presence token, `R` and `meet_mac`)
  rebinds a reconnecting initiator and may update its push tag, unless it comes from a
  socket that is subscribed to the Meet's token and holds no place in the room: that is
  the invited phone, which learnt the same three values from MEET_IN, and it is ignored.
  Any other MEET for an existing `R` is ignored.
- SUBSCRIBE replaces the connection's token set, then delivers stored Forget notices,
  MEET_IN for rooms still waiting on those tokens, and MEET_ENDED_IN for Meets to those
  tokens that ended unanswered.
- JOIN for a waiting room adds member 2 and moves it to open. JOIN for an open or paused
  room rebinds the joiner after a reconnect; it never takes member 1's place. A MEET or
  JOIN from a new socket takes that member's place over at once; the old socket's later
  DATA gets ERROR 2 with `R`. A socket that tries to hold both places gets ERROR 3. A
  repeated MEET or JOIN on an already bound socket gets ROOM_STATE only.
- On every rebind the relay sends that member STORED (if it holds anything from it), then
  every DATA_IN it has not confirmed, in order, then ROOM_STATE to both members.
- DATA must carry the sender's next seq. The relay stores it, answers STORED, and sends it
  as DATA_IN to an online peer, or pushes a peer whose socket is away (either side), once
  per absence: the next push for the room can follow only after that member has bound to
  it again. It holds each DATA until the peer confirms it with RECEIVED (cumulative), then
  zeroes it. A repeated seq gets STORED (last) and is dropped; a gap or a full inbox gets
  ERROR 5 with `R`; so does a DATA that would take the held DATA of every member together
  over 256 MB. DATA from a non-member or into a waiting room gets ERROR 2 with `R`;
  RECEIVED from a non-member is ignored.
- CLOSE from anyone who knows `R` closes the room; this is also how a Meet is declined.
- A waiting room that ends without a decline leaves an ended Meet: after 300 s, or when
  the initiator sends CLOSE. The relay tells the two apart by the socket: a CLOSE from a
  socket subscribed to the Meet's token is the invited phone declining, since only a phone
  the Meet was addressed to subscribes to that token. The relay sends MEET_ENDED_IN to
  the token's subscribers at once and on every later SUBSCRIBE, until 7,200 s after the
  MEET or until a socket subscribed to the token sends CLOSE for `R`. An initiator's late
  CLOSE for a room that timed out is ignored, so it cannot erase the ended Meet. The same
  MEET sent again makes the room wait again. The initiator is told nothing of all this,
  and no push is sent for an ended Meet.
- NOTICE is delivered at once if anyone is subscribed to one of its tokens; otherwise it
  is stored once under each distinct token.
- A ticker every second closes expired and timed-out rooms, pauses members gone for 10 s,
  and drops expired ended Meets, notices, registrations and push counts. Notices and push
  registrations are kept in the order they were made and ended Meets in the order they
  ended, so a tick looks only at the ones that are due, however many are stored. An ended Meet can stay in memory up to
  300 s past its 7,200 s, behind one that ended earlier but was sent later; it is not
  sent in that time.
- Held DATA and refused ciphertext are byte slices overwritten with zeros before release;
  the WebSocket layer zeroes each frame after writing it.

## 6. Push

Push is optional, for the relay's operator and for each user.

- A phone with push on registers a push tag per contact (PUSH_REGISTER: tag, APNs device
  token, environment). The tag is derived from the pairing secret, so the relay cannot
  tell whose it is. Registrations expire 30 days after they were last made. The store
  holds 100,000; when it is full the one last made longest ago gives way, and since a
  phone registers again on every connection, an honest registration that was pushed out
  comes back by itself.
- MEET carries the recipient's push tag and the initiator's own; JOIN carries the joiner's
  own (zeros with push off). So the relay knows whom to notify for a new Meet, and can
  push either member when DATA waits for them. A reconnecting MEET or JOIN may bring a new
  tag; zeros keep the stored one.
- The alert has a fixed text, no name, no content and no badge count. One is sent for
  each new Meet nobody is subscribed for, and one for DATA that waits for a member, once
  per absence of that member. A repeated MEET, an ended Meet and further DATA for a
  member who is still away send none. A push tag gets at most 60 alerts in an hour; past
  that the Meet or DATA is delivered without one, and its sender is not told. Alerts go
  through a bounded queue, so push never slows
  the relay; when the queue is full an alert is dropped and counted.
- The cost: a push tag is stable, so the relay can tell that the same device is notified
  repeatedly, and because each MEET carries both tags of a pair, it can link the two.
  Users are told this before they turn push on.
- The relay needs an APNs key (`.p8`) with its key ID, the team ID and the app's bundle
  identifier: all four or none. Without them it runs with push off, and a partial setup
  refuses to start. Apple accepts pushes for an app only from that app's publisher, so a
  relay can push only to an app whose key its operator holds.

## 7. Logging and monitoring

- Logged: process start and stop, the version, one line of aggregate counters every 60 s
  (open connections, open rooms, bytes forwarded, pushes sent, failed and dropped), and
  errors without any token, `R` or address.
- Never logged: IP addresses, tokens, `R` values, push tokens, per-connection timestamps,
  user agents.
- Monitoring is `scripts/monitor.sh`, run every 5 minutes on the host: it checks
  `/health`, the container, the latest counter line against the limits, the kernel's
  connection table, the disks and a pending reboot, and reports to a heartbeat monitor, which raises the alarm when the
  reports stop or fail. A failure report is one line built from aggregate counters. An
  outside uptime check of `wss://<host>/v1` (a plain GET answers 426) completes it. No
  APM or tracing agents.

## 8. Deployment

`docs/deploy.md` has the steps; `scripts/install.sh` carries them out. The design points
behind them:

- The host has no swap, so held ciphertext is never paged to disk, and no process leaves
  a core dump.
- The image is a static Go binary on a distroless base, both base images pinned by
  digest, built reproducibly: CI builds it twice for every change and fails if the digests
  differ, and anyone can rebuild a release and compare its digest with the published one.
- The container runs as an unprivileged user with a read-only file system and every
  capability dropped. The only thing it writes is its own TLS certificate.
- The container has a memory limit and no swap, so the relay cannot take the memory the
  host needs. A relay killed at that limit starts again empty, which ends every room;
  `docs/deploy.md`, "Memory", says what the limit carries.
- Only port 443 is open to the world. No proxy, load balancer or CDN stands in front,
  because it would see client addresses.
- A restart ends every open room, so upgrades happen at quiet hours and protocol changes
  are announced in the release notes first.
