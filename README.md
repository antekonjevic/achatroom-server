# A Chat Room — relay and protocol

A Chat Room is an iPhone messenger for two people who have met in person. They pair by
scanning each other's QR codes; afterwards either can open a room that lasts until one
leaves or an hour passes, after which nothing remains anywhere.

This repository holds the protocol and the relay: everything needed to check how the
service works, to run a relay of your own, or to implement the protocol. The iPhone app
is a separate product, sold on the App Store; its source is not public. A setting that
points the app at a relay you run yourself is planned.

> **Status.** Protocol version 1 is final and is what the published app speaks; the relay
> is released as 1.0.0. Nobody outside the project has reviewed the protocol or audited
> the code. What the project has checked itself, and how, is set out at
> [achatroom.interesting-projects.com/security.html](https://achatroom.interesting-projects.com/security.html);
> the technical side is in `spec/threat-model.md` and `docs/design.md`. Section 10 of the
> spec lists the questions still open. `CHANGELOG.md` lists the releases.

| Path | What |
|---|---|
| `spec/` | The ACR1 protocol (canonical), threat model, emoji list, test vectors, and two reference implementations (Python, Go) |
| `cmd/relay/` | The relay: a Go WebSocket server that forwards ciphertext and keeps everything in RAM |
| `internal/frame/` | The relay wire format: a strict, canonical frame codec |
| `internal/relay/` | Rooms, subscriptions, delivery of DATA until the receiver confirms it, Meets that ended unanswered, Forget notices, push registrations, rate limits |
| `internal/server/` | WebSocket handling: HELLO, timeouts, per-socket send queues |
| `internal/push/` | Content-free APNs alerts with token authentication |
| `internal/e2e/` | Whole rooms over real sockets, both phones played by the Go reference |
| `scripts/` | `install.sh`: sets up a fresh server and runs, reconfigures or upgrades the relay on it. `monitor.sh`: checks the server every 5 minutes and reports to a heartbeat monitor |
| `docs/` | `design.md`: what the relay holds, its limits and how it behaves. `deploy.md`: running it |

## Test vectors

`spec/test-vectors/acr1.json` is the contract between the app and the relay. Every
implementation must reproduce every value in it; when two disagree, the spec decides.

```
cd spec/reference/go && go test ./...                 # Go reference
cd spec/reference/python && pip install cryptography \
  && python3 check_cacophony.py                        # third-party Noise vector
python3 gen_vectors.py                                 # regenerate (only on purpose)
```

The iPhone app is built against a pinned copy of the vectors; its build fails if that
copy differs from this repository's.

## Relay

```
go vet ./... && go test -race ./...                    # unit, socket and end-to-end tests
RELAY_DEV_LISTEN=127.0.0.1:8080 go run ./cmd/relay     # local relay on ws://127.0.0.1:8080/v1
go test ./internal/frame -run '^$' -fuzz '^FuzzParse$'  # fuzz the codec (CI runs both nightly)
go test ./internal/relay -run '^$' -fuzz '^FuzzHub$'    # fuzz the room logic
```

The relay logs only aggregate counters, never an address or a token. Releases are
built reproducibly into a Docker image whose digest is published with the release.
`scripts/install.sh` puts a release on a fresh Debian or Ubuntu server with one
command; `docs/deploy.md` explains what it does (no swap, no core dumps, the image
pinned by digest) and how to rebuild a release yourself and compare digests.

## Licence

Copyright © 2026 Ante Konjevic.

Code: AGPL-3.0 (`LICENSE`). `spec/`: CC BY 4.0 (`spec/LICENSE`), so anyone can implement
the protocol. The name and logo are not covered by either licence; see `TRADEMARKS.md`.

Contributions are ordinary pull requests, with no agreement to sign; see
`CONTRIBUTING.md`.

Security issues: see `SECURITY.md`. Please do not open public issues for them.
