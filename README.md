# Encrypted Chat (Double Ratchet)

An end-to-end encrypted command-line chat client built for a simple line-based relay
server. The relay only forwards text and can read, modify, and replay anything it
carries, so all security is enforced by the client. After an authenticated handshake,
the relay sees only ciphertext and metadata (who talks to whom), never message contents.

Built with the reviewed [`cryptography`](https://cryptography.io) library — no
cryptographic primitives are implemented by hand.

## Features

**Core**

- **Ed25519 identities** — each user has a long-term signing key that is their identity.
- **Trust on first use (TOFU)** — a peer's identity key is pinned on first contact; a
  later change is detected and the handshake is refused.
- **Authenticated handshake** — a signed ephemeral X25519 exchange (station-to-station).
  Each side signs a transcript binding both identities and both ephemeral keys, so a
  man-in-the-middle who swaps a key cannot forge the signature and is rejected.
- **AEAD messaging** — ChaCha20-Poly1305, so messages are encrypted and authenticated.
- **Session forward secrecy** — ephemeral keys are never written to disk.

**Beyond the minimum**

- **Double ratchet** — every message is encrypted under its own key (symmetric-key
  ratchet), and the session automatically re-keys with a new Diffie-Hellman step on each
  change of direction (DH ratchet). Compromising one message key does not expose past or
  future messages.
- **Out-of-order delivery** — skipped-message keys are kept (up to a bound) so messages
  that arrive late or out of order still decrypt, while replays and tampering are rejected.
- **Identity verification UX** — `/fp` shows your fingerprint, the peer's fingerprint, and
  a Signal-style safety number to compare out of band; `/verify` marks a peer verified;
  `/qr` prints a scannable code of your identity.
- **Multi-device contacts** — group several usernames under one contact; messages fan out
  to every device, each with its own ratchet session.

For a full explanation of the protocol, design decisions, and security
analysis, see the [project write-up](docs/WRITEUP.md).

## Screenshots

Identity verification — compare fingerprints and the safety number, then `/verify`:

![Identity verification](docs/feat_verify.png)

TOFU protection — a changed identity key aborts the handshake:

![Key-change warning](docs/feat_keychange.png)

Multi-device — one message fans out to every device, each with its own ratchet:

![Multi-device fan-out](docs/feat_multidevice.png)

QR code of your identity for easy, out-of-band key sharing:

![Identity QR code](docs/feat_qr.png)

## Setup

```bash
pip install cryptography       # required
pip install qrcode             # optional, only for /qr
```

## Running

Open two terminals and connect both to the relay (same host and port):

```bash
python3 crypto_client.py <relay_host> <relay_port>
```

Then:

```
REGISTER alice                 # a unique name per user (and 'bob' in the other terminal)
/secure bob                    # start an encrypted session
hello                          # anything you type is encrypted to your current target
```

## Commands

| Command | Description |
|---|---|
| `REGISTER <name>` | Register your username with the relay |
| `LIST` | List who is online |
| `/secure <peer\|group>` | Start an encrypted session (a group fans out to all its devices) |
| `/peer <target>` | Set who your typed messages go to |
| `/group <name> <u1> <u2> …` | Define a multi-device contact |
| `/fp` | Show your fingerprint, the peer's, and the safety number |
| `/verify <peer>` | Mark a peer's key as verified |
| `/qr` | Print a QR code of your identity (needs `qrcode`) |
| `/keygen` | Generate a new identity key |
| `/quit` | Disconnect |

## Protocol summary

1. **Handshake** (3 messages): `HS1` (identity + ephemeral), `HS2` (identity + ephemeral +
   ratchet prekey + signature), `HS3` (signature). Both sides derive a shared secret and
   authenticate each other.
2. **Ratchet init**: the shared secret seeds the double ratchet's root key.
3. **Messages** (`RT`): each carries the sender's current ratchet public key and message
   counters in the authenticated header, plus the ChaCha20-Poly1305 ciphertext.

## Tests

```bash
python3 selftest.py
```

Covers the handshake, two-way messaging with DH ratchets, out-of-order delivery, replay
rejection, tamper rejection, matching safety numbers, and multi-device fan-out.

## Security notes

- The relay still sees metadata (who is talking to whom, and when).
- TOFU is safe after first contact, but a man-in-the-middle present during the very first
  contact could plant a key. Compare fingerprints / safety numbers out of band and
  `/verify` to close that gap.
- There is no offline delivery: both parties must be online.

## Files written at runtime (git-ignored)

- `identity_<name>.key` — your private identity key.
- `known_peers_<name>.json` — pinned peer keys and verification state.
- `contacts_<name>.json` — your multi-device contact groups.
