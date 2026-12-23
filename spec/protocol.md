# ACR1 — A Chat Room protocol, version 1

Status: final. Version 1 is the protocol the published app and relay 1.0.0 speak; a
change that older phones could not follow would be version 2. It has not had an
independent cryptographic review (section 10 lists the open questions). Every value below
is reproduced by `spec/reference/python/acr1.py` and independently by
`spec/reference/go/acr1.go`; both are checked against `spec/test-vectors/acr1.json`.

Notation: `‖` is concatenation. Strings are ASCII without terminators. Integers are
big-endian unless stated. `HKDF(ikm, info)` is HKDF-SHA256 (RFC 5869) with an empty
salt and 32-byte output. `HMAC(k, m)` is HMAC-SHA256.

## 1. Goals

1. Only the two paired people can read a room.
2. Nothing persists after a room closes: no history on phones, nothing on the relay. The
   one exception is a Meet nobody answered: the relay remembers for up to two hours that
   it ended, so the invited phone can be told (section 4).
3. Contacts can only be created by meeting in person.

Non-goals: protecting against the other participant, a compromised phone, or traffic
analysis by the relay beyond what section 9 lists.

## 2. Keys

| Name | Definition | Lifetime |
|---|---|---|
| Identity key | X25519 key pair | Device, Keychain (this device only) |
| Pairing nonce | 32 random bytes | Regenerated every 2 min while the QR is shown |
| PS | Pairing secret, section 3.3 | Per contact, Keychain |
| K_tok | `HKDF(PS, "ACR1 token")` | Derived on use |
| K_note | `HKDF(PS, "ACR1 notice")` | Derived on use |
| K_psk | `HKDF(PS, "ACR1 psk")` | Derived on use |
| R | Room token, 32 random bytes chosen by the initiator | Until the room closes |

## 3. Pairing (in person)

### 3.1 QR payload

`"ACR1:" ‖ base64url_nopad( 0x01 ‖ identity_public(32) ‖ nonce(32) ‖ created_at(8) )`

Decoding is strict, so each payload has exactly one text form: the base64url text has no
padding or whitespace, and the unused low bits of its last character are zero. Check the
version byte before the length, so that a code from a later version reads as "update
required" rather than as unreadable. The decoded body is exactly 73 bytes. Reject: wrong
prefix, non-canonical text, version ≠ 0x01, wrong length, or a public key equal to one's own.

### 3.2 Procedure

Both phones show their code and scan the other's. Order does not matter. Pairing only
proceeds when each phone holds both payloads.

### 3.3 Pairing secret

Let `(pk_lo, n_lo)` and `(pk_hi, n_hi)` be the two (public key, nonce) pairs ordered by
byte-wise comparison of the public keys.

`PS = SHA-256("ACR1 pair" ‖ pk_lo ‖ pk_hi ‖ n_lo ‖ n_hi)`

### 3.4 Confirmation emoji

`k = HKDF(PS, "ACR1 emoji")`; take the first 24 bits of `k` as an integer and split them
into four 6-bit indexes, most significant first. Each index selects a line of
`spec/emoji.txt` (64 entries, 0-based). Both people must confirm the four emoji match;
on mismatch nothing is stored.

`emoji_list_sha256` in the test vectors is SHA-256 of the 64 lines in UTF-8, joined by
single line feeds, without a trailing line feed. Implementations check it to be sure they
show the same list.

## 4. Presence, Meet and notices

All tokens are **directional**: each is bound to the public key of the phone that receives
on it (`pk_r`), so the two contacts of a pair subscribe to different tokens and the relay
cannot link them by watching subscriptions.

- Window: `w = floor(unix_seconds / 3600)`, encoded as 8 bytes.
- Presence token: `P(pk_r, w) = HMAC(K_tok, "presence" ‖ pk_r ‖ w)`.
- A connected client subscribes to `P(own_pk, w)` and `P(own_pk, w+1)` for every
  non-blocked contact and resubscribes at each hour boundary.
- Push tag (optional push): `T(pk_r) = HMAC(K_tok, "push" ‖ pk_r)`. A client with push on
  registers `T(own_pk)` for every contact.
- Meet: the initiator picks a random R and sends MEET to `P(peer_pk, w_meet)`, where
  `w_meet = floor(unix_seconds / 3600) + 1` is the next window. A phone subscribes to its
  current and next window, so the peer is subscribed to `w_meet` from the moment the Meet
  is sent until that window ends, one to two hours later: throughout the Meet's 300 s
  wait, across an hour boundary, and long enough afterwards to learn of a Meet it missed
  (below). MEET carries `meet_mac = HMAC(K_note, "meet" ‖ R)`, the peer's push tag
  `T(peer_pk)` and the initiator's own push tag `T(own_pk)` (32 zero bytes with push off).
- The relay forwards MEET_IN to the token's subscribers. It keeps the Meet while the room
  waits and sends MEET_IN to any phone that subscribes to the token in that time, so a
  phone woken by a push finds it. If nobody is subscribed when the Meet arrives and the
  peer's tag is registered, it sends a push. The receiver drops MEET_IN with an invalid
  MAC silently, and ignores MEET_IN for a room token it already knows.
- Ended Meet: when a waiting room ends because the initiator sent CLOSE or its 300 s ran
  out, the relay keeps the Meet (presence token, R, `meet_mac`) until 7,200 s after the
  MEET arrived, by when its window has ended. It sends MEET_ENDED_IN to the token's
  subscribers at that moment, and to every phone that subscribes to the token while it
  keeps the Meet. Nothing is kept when the invited phone declined (section 8) or the room
  opened. The receiver checks `meet_mac` as for MEET_IN and drops an invalid one
  silently. It ends the invitation if it shows one, and shows that the contact wanted to
  meet, until the Meet's window ends; it keeps this in memory only. A phone that answered,
  declined or replaced that Meet itself shows nothing. CLOSE for R from a socket
  subscribed to the Meet's token makes the relay drop the ended Meet: the invited phone
  sends it when its user dismisses the entry or invites the contact back, when a room
  with the contact opens, and for an ended Meet it shows nothing for. The relay sends no
  push for an ended Meet, and the initiator is told nothing about any of this.
- Join carries the joiner's own push tag (or 32 zero bytes with push off). With the
  initiator's tag from MEET, the relay can push either member when DATA waits for them. It
  pushes a member once while that member's socket is away; the next push for the room can
  follow only after the member has bound to the room again.
- Forget notice: `forget_mac = HMAC(K_note, "forget" ‖ peer_pk)`, sent as NOTICE kind 1
  together with the peer's presence tokens for the next 720 windows (30 days), each listed
  once. The relay stores it once under each distinct token and delivers it once, to the
  first subscriber of any of them, then deletes all copies.

## 5. Room handshake

- Noise pattern: `Noise_KKpsk2_25519_ChaChaPoly_SHA256` (Noise spec rev 34).
- Initiator: the person who sent MEET. Pre-messages: both static keys
  (initiator's hashed first).
- PSK: `K_psk`.
- Prologue: `"ACR1 room" ‖ R ‖ expires_at(8)` where `expires_at` is the relay time from
  ROOM_STATE. Disagreement on R or expiry makes the handshake fail.
- Message 1 (`e, es, ss`) and message 2 (`e, ee, se, psk`) carry empty payloads; each is
  48 bytes. An X25519 result of all zeros (a low-order public key) fails the handshake.
- After message 2: the initiator sends with the first split CipherState and receives with
  the second; the responder does the opposite.
- Session state is memory-only and lives as long as the room.

## 6. Inner messages

Plaintext before encryption:

`type(1) ‖ body_len(2) ‖ body ‖ zero bytes up to the next multiple of 256`

| Type | Code | Body |
|---|---|---|
| TEXT | 0x01 | message_id(16 random) ‖ valid UTF-8 text, at most 4,000 Unicode scalar values |
| LEAVE | 0x02 | empty |
| SCREENSHOT | 0x03 | empty |
| FORGET | 0x04 | empty |

Encryption uses the Noise transport CipherState (ChaCha20-Poly1305, empty associated data,
nonce = 4 zero bytes ‖ 64-bit little-endian counter). The nonce is implicit, so messages
must arrive exactly once and in order; section 8 makes delivery so, even across dropped
connections.

Decoding is exact: the plaintext is the shortest multiple of 256 bytes that holds type,
length and body; every padding byte is zero; LEAVE, SCREENSHOT and FORGET have empty
bodies. A decryption failure, any other plaintext, or an unknown type closes the room.

## 7. Relay frames

One WebSocket binary message per frame. `var(x)` = 4-byte length ‖ x.

| Frame | Code | Layout |
|---|---|---|
| HELLO | 0x01 | version(2) |
| SUBSCRIBE | 0x02 | var(concatenated 32-byte presence tokens) |
| MEET | 0x03 | presence(32) ‖ R(32) ‖ meet_mac(32) ‖ recipient_push_tag(32, zeros if unknown) ‖ own_push_tag(32, zeros if push is off) |
| JOIN | 0x04 | R(32) ‖ own_push_tag(32, zeros if push is off) |
| DATA | 0x05 | R(32) ‖ seq(8) ‖ var(ciphertext) |
| CLOSE | 0x06 | R(32) |
| NOTICE | 0x07 | kind(1) ‖ mac(32) ‖ var(concatenated recipient presence tokens, up to 720) |
| PUSH_REGISTER | 0x08 | push_tag(32) ‖ environment(1: 0 sandbox, 1 production) ‖ var(apns_token) |
| PUSH_UNREGISTER | 0x09 | push_tag(32) |
| PING | 0x0A | empty |
| RECEIVED | 0x0B | R(32) ‖ seq(8) |
| MEET_IN | 0x81 | presence(32) ‖ R(32) ‖ meet_mac(32) |
| ROOM_STATE | 0x82 | R(32) ‖ state(1) ‖ expires_at(8) ‖ seconds_remaining(4) |
| DATA_IN | 0x83 | as DATA, with the sender's seq |
| NOTICE_IN | 0x84 | presence(32, the token matched) ‖ kind(1) ‖ mac(32) |
| ERROR | 0x85 | code(2) ‖ R(32, zeros when the error is not about a room) |
| PONG | 0x86 | empty |
| STORED | 0x87 | R(32) ‖ seq(8) |
| MEET_ENDED_IN | 0x88 | presence(32) ‖ R(32) ‖ meet_mac(32) |

States: 1 waiting, 2 open, 3 peer paused, 4 closed.
Errors: 1 update required, 2 room unknown (or this socket holds no place in it), 3 room full
(the socket already holds the other place), 4 rate limited, 5 not stored (inbox full, or
the seq does not follow on), 6 frame invalid. ERROR names R for 2, 3, 5, and for 4 when
the refused frame carries one. `seq` is never 0.

The relay serves `wss://<relay>/v1`. The first frame must be HELLO within 10 s; a version
other than 1 gets ERROR 1 and the socket closes. A text message, a frame that does not
parse exactly (wrong length, trailing bytes, unknown code, a relay frame from a client) or
a second HELLO gets ERROR 6 and the socket closes. A socket silent for 60 s closes; PING
keeps it open. A phone that cannot keep up with its frames is disconnected.

### 7.1 Limits

| Limit | Value | When exceeded |
|---|---|---|
| Frame size | 64 KiB | ERROR 6, socket closes |
| Tokens in SUBSCRIBE (replaces the previous set; empty clears it) | 2,000 | ERROR 6, socket closes |
| Tokens in NOTICE | 720 | ERROR 6, socket closes |
| DATA ciphertext | at least 16 bytes | ERROR 6, socket closes |
| `seq` in DATA, DATA_IN, RECEIVED, STORED | at least 1 | ERROR 6, socket closes |
| APNs device token | up to 100 bytes | ERROR 6, socket closes |
| Sockets served at once | 5,000 (the operator may set another number) | the WebSocket upgrade is refused with HTTP 503; the phone retries with its usual backoff |
| Rooms per socket | 50 | ERROR 4 |
| DATA held for one member until it confirms them | 500 frames or 2 MB | ERROR 5 to the sender |
| DATA held for every member together | 256 MB | ERROR 5 to the sender |
| Frames per socket: DATA 20/s; RECEIVED 20/s; MEET, JOIN, CLOSE 30/min; NOTICE, SUBSCRIBE 10/min; PUSH_REGISTER and PUSH_UNREGISTER 2,000/h; PING 10 per 10 s | token buckets | ERROR 4; the frame is dropped, the socket stays open |
| Forget notices stored on the relay | 5,000 | ERROR 4 |
| Push registrations stored on the relay | 100,000 | the registration last made longest ago is dropped; phones register again on every connection |
| Ended Meets stored on the relay | 100,000 | the Meet ends without being kept |
| Pushes per push tag | 60 in an hour that starts with the first of them | later pushes are skipped; the Meet or DATA is delivered all the same, and its sender is told nothing |

Rates are counted per socket, never per IP address; the relay keeps no address table. The
caps on sockets, on held DATA for everyone, on notices, on push registrations and on ended
Meets bound the relay's memory however many sockets take part; a phone that cannot keep up
with its frames (1,024 frames or 16 MB queued) is disconnected.

## 8. Room lifecycle

| From | Event | To |
|---|---|---|
| — | MEET for a new R | Waiting; relay sets `expires_at = now + 3600` |
| Waiting | a phone subscribes to the Meet's token | Waiting; it receives MEET_IN |
| Waiting | JOIN within 300 s | Open; initiator starts the handshake |
| Waiting | 300 s pass, or CLOSE from the initiator | Closed; the relay keeps the Meet as ended (section 4) |
| Waiting | decline | Closed |
| Open | member socket gone for 10 s | Paused; DATA for that member waits at the relay |
| Paused | member reconnects (below) | Open; what waited is delivered in order |
| Any | CLOSE, inner LEAVE, expiry, panic wipe, Forget | Closed; relay deletes the room and all DATA it holds |

Delivery. A socket can die without either side knowing at once (a phone switching
networks), and anything written into it is lost; the Noise session cannot skip a message
(section 6). So delivery is confirmed on both legs:

- Each member numbers its DATA in a room 1, 2, 3… (`seq`). The relay accepts only the next
  number, holds the DATA for the peer, and answers STORED(R, seq). A seq it already holds
  gets STORED again and is dropped, so resending is always safe. A seq that does not
  follow on, or one that would take the peer's held DATA over 500 frames or 2 MB, or the
  relay's held DATA for everyone over 256 MB, gets ERROR 5 and is dropped; nothing
  overtakes a refused DATA.
- The relay delivers held DATA as DATA_IN with the sender's seq, and keeps it until the
  receiver confirms with RECEIVED(R, seq), which covers every seq up to that one.
  RECEIVED from a socket that holds no place in R is ignored without an answer.
- A phone keeps each DATA it sent until STORED covers it, and resends, in order, all it
  holds after the last STORED: whenever it rebinds, and after ERROR 5 both after a short
  wait and once the peer is back (ROOM_STATE open after paused), since the refusal may be
  the relay's own limit rather than the peer's inbox.
- A phone takes in DATA_IN only with the next seq it expects. A seq it already took in
  is a repeat after a reconnect: it confirms it again and drops it. A gap means the relay
  broke the rules: the phone closes the room.

Reconnecting: the initiator sends its original MEET again, unchanged except that its own
push tag may differ (zeros keep the stored one). The relay rebinds the initiator only if
presence, R and `meet_mac` match the stored Meet and the socket is not subscribed to the
Meet's token: the invited phone knows those three values from MEET_IN and is always
subscribed to that token, while the initiator never subscribes to a token it sends to
(section 4), so the invited phone cannot take the initiator's place. Any other MEET for an
existing R is ignored. The joiner sends JOIN again. A rebinding socket takes the member's place at once,
even while the old socket still looks open: only the two members know R. The old socket
keeps no place in the room (its DATA gets ERROR 2). One socket never holds both places:
a JOIN from the initiator's socket, or the initiator's MEET from the joiner's, gets
ERROR 3. A JOIN never takes the initiator's place, so the relay always knows which member
a socket is. On every rebind the relay sends the member, in order: STORED for the last
seq of its own it holds (if any), then every DATA_IN the member has not confirmed, then
ROOM_STATE to both members. A repeated MEET or JOIN on a socket that is already bound gets
ROOM_STATE only.

CLOSE from anyone who knows R closes the room; this is also how an invitation is declined.
The relay takes a CLOSE for a waiting room as a decline when its socket is subscribed to
the Meet's token, and as the initiator's otherwise: only a phone the Meet was addressed to
subscribes to that token. CLOSE for an R the relay holds only as an ended Meet drops it
when the socket is subscribed to that Meet's token, and is ignored otherwise, so the
initiator's late CLOSE for a room that timed out changes nothing (section 4). The same MEET
sent again for an ended R makes it a waiting room again.

Both at once: a phone with a waiting Meet to a contact that receives a valid MEET_IN from
the same contact keeps the room whose R is smaller (compared byte by byte). If the
incoming R is smaller, it closes its own room and joins the incoming one; otherwise it
ignores the incoming Meet, and the other phone, applying the same rule, joins its room.
The room that gave way ends as the initiator's CLOSE, so the relay keeps its Meet as
ended; the phone that ignored that Meet treats it as one it answered.

Phones count down from `seconds_remaining` and close locally at zero even when offline.
A phone that was killed during a room finds the stored R on next launch and sends CLOSE.

The relay keeps nothing on disk, so a restart ends every room. Afterwards an initiator's
reconnecting MEET finds no room and creates a new waiting one, and a joiner's JOIN gets
ERROR 2. A phone that gets ERROR 2, or ROOM_STATE waiting, for a room it had open
treats the room as closed: it sends CLOSE for R and ends the room locally. So does a phone
that gets ROOM_STATE open or paused with another `expires_at` for a room it had open: a
reconnecting joiner can land in the new waiting room the initiator's MEET just made.

## 9. What the relay can observe

- How many presence tokens one connection subscribes to in an hour (a contact count).
- When one connection sends MEET to a token another connection subscribes to: this links
  the two connections at the moment a room is opened, not before.
- That two connections share a room, its duration, and coarse message sizes
  (256-byte buckets), and when each message reached the other phone (RECEIVED). The
  relay sees most of this anyway, since it writes DATA_IN to the receiver's socket.
- A Meet nobody answered: its presence token, R and `meet_mac` stay in the relay's memory
  for up to 7,200 s after it was sent, and the relay sees when a phone subscribed to that
  token is told of it and when a phone drops it. So the relay can link the Meet to the
  invited phone's connection up to two hours later; a live Meet links them within 300 s.
- With push enabled, a stable push tag per contact, which lets the relay recognise the same
  device being notified over time. Each MEET carries both push tags of the pair, so the
  relay can link the two (it could already infer this from rooms they share).
- It cannot read messages, forge MEET or NOTICE, or join a room. It can drop traffic or
  close rooms (denial of service).

## 10. Open questions

These are the questions the project would put to an independent reviewer. None has been
settled by one; the design ships with the choices below as they stand.

1. Is a per-direction static `forget_mac` acceptable, given its only effect is deleting a
   contact that the sender already deleted?
2. Should presence tokens use a shorter window than one hour?
3. Is the 24-bit emoji check adequate given the QR itself is exchanged in person?
4. Any concern with reusing `K_psk` for every room between the same pair, given fresh
   ephemerals and a unique prologue per room?
5. In-person pairing is a convention, not a cryptographic guarantee: two people who both
   want to can photograph their codes and pair remotely. Strangers still cannot add anyone
   without that person's cooperation. Is there a cheap way to raise the bar further?

## 11. Changes since the first draft

All of these were made between the first draft (2026-12-04) and the first release used
by the published app, so they are all part of version 1.

1. MEET carries the initiator's own push tag (frame now 161 bytes), so the initiator can
   be pushed when DATA waits for them.
2. Meets are addressed to `w_meet`, the next window (section 4). This closes a gap at hour
   boundaries and keeps an ended Meet deliverable for at least 55 minutes after its wait.
3. The initiator reconnects by resending its MEET; JOIN is only ever the joiner (section 8).
4. The relay keeps a waiting room's Meet and delivers it to later subscribers.
5. NOTICE tokens are listed once and filed once per distinct token.
6. Stated precisely: canonical QR text, version checked before length, all-zero DH
   rejected, the emoji checksum, text length in Unicode scalar values, exact padding,
   socket rules and limits (section 7), and what follows a relay restart.
7. DATA and DATA_IN carry a sequence number; the relay confirms what it holds (STORED,
   new), the phone confirms what it received (RECEIVED, new), and the relay keeps DATA
   until it is confirmed and sends it again on every rebind. Before, a socket that died
   unnoticed lost messages, and one lost message broke the room's Noise session.
8. A rebinding socket takes the member's place from the old socket at once. Before, the
   relay refused it (MEET ignored, JOIN ERROR 3) until its 60 s idle timeout noticed the
   old socket was dead.
9. ERROR names the room it is about.
10. Two Meets sent at once end in one room: both phones keep the smaller R (section 8).
11. A changed `expires_at` for an open room also means the relay restarted (section 8).
12. A Meet that ends unanswered is kept for up to two hours as an ended Meet and reported
    with MEET_ENDED_IN (new), so that a phone woken by a push for it, or showing its
    invitation, learns that it ended (sections 4 and 8). Before, the invited phone was
    told nothing and found nothing. A phone built before this change does not know frame
    0x88 and takes it as a broken relay, so phones are updated before the relay.
13. Pushes follow requests: one per Meet and one per absence of a room member, at most
    60 an hour per push tag (section 7.1). Before, one per 5 minutes per push tag, which
    dropped the alert for a second Meet.
14. The reconnecting MEET is refused from a socket subscribed to the Meet's token
    (section 8). Before, the invited phone could replay the MEET it was sent and take the
    initiator's place in the room.
15. Limits that hold for everyone together (section 7.1): sockets served at once, DATA
    held in all inboxes, and a push-registration store that drops its oldest entry instead
    of refusing new ones. Before, every limit but three was per socket, so memory grew
    with the number of sockets an attacker opened, and a full registration store refused
    honest phones for 30 days.
