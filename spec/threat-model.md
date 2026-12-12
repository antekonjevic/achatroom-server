# Threat model — ACR1

A Chat Room protects the channel between two phones and leaves nothing behind. It cannot
protect against the other person or a compromised phone, and the app says so.

| Adversary | Can get | Protected? | Why |
|---|---|---|---|
| Relay operator (including us) | IPs during connections, timing, 256-byte size buckets, ciphertext | Content yes; some metadata no | Noise KKpsk2 end to end, rotating tokens, no logs |
| Network observer / ISP | That the app is used, timing | Content yes | TLS 1.3 to the relay, Noise inside |
| Apple | Push deliveries if push is on | Content yes | Fixed alert text only |
| Seizure of the relay server | RAM at that moment: tokens, encrypted buffers, the unanswered Meets of the last two hours (token, R, MAC) | Yes | No keys on the server, nothing on disk |
| Legal order served on the operator | Nothing stored | Yes | The operator's published law-enforcement statement |
| Thief with a locked phone | Nothing | Yes | Face ID lock, Keychain locked while device locked |
| Someone with your unlocked phone and app | Contacts, currently open rooms | No | Mitigated by auto-lock and panic wipe |
| The other participant | Everything they see (screenshots, camera, modified app) | No | Screenshot notice is a courtesy, not a control |
| Spyware / jailbroken phone | Everything | No | Out of scope |
| Attacker without the pairing secret | Cannot join, decrypt, or forge MEET/NOTICE | Yes | Static keys + PSK in handshake, MACs |
| Malicious relay | Can close rooms early or drop frames | Partly | Cannot read or inject; DoS accepted |
| Later theft of an identity key | Past rooms | Yes | Per-room ephemeral keys (forward secrecy) |

## Residual metadata visible to the relay

- How many presence tokens one connection subscribes to in an hour (contact count).
  Tokens are directional, so two contacts' subscriptions cannot be linked to each other.
- The two connections of a room, linked when MEET is sent, and how long the room lasts.
- A Meet nobody answered, for up to two hours after it was sent: its presence token, and
  the connection that is later told of it (protocol section 9).
- With push on, a stable push tag per contact.

## Limits of "in person"

Pairing in person is enforced by design and convention, not by cryptography. Two people
who both want to can photograph their codes and pair remotely. Nobody can add a person
without that person scanning their code too, so strangers still cannot reach anyone.
