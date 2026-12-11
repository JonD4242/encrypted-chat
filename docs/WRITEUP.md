# End-to-End Encrypted Chat — Project Write-Up

**FCM 741 Applied Cryptography — Final Project**
Jonathan Diaz

## 1. Overview

This project turns the provided plaintext relay client into an end-to-end
encrypted chat client. The relay forwards one line of text per message and can
read, change, or replay anything it carries, so all security has to come from
the client. After a short authenticated handshake, the relay sees only
ciphertext and metadata (who is talking to whom), never message contents.

All cryptographic primitives come from the Python
[`cryptography`](https://cryptography.io) library — none are home-rolled.

## 2. Protocol

The protocol has three phases: identity and key distribution, an authenticated
key exchange, and encrypted messaging.

### Identity and trust

Each user has a long-term **Ed25519** signing key that represents their
identity. Keys are learned trust-on-first-use (TOFU): the first time a peer is
seen, their identity key is pinned to their name and saved. If that key ever
changes, the client warns and refuses to continue.

![Key-change warning](feat_keychange.png)

### Handshake

The key exchange is a signed ephemeral Diffie-Hellman (station-to-station
style) carried over three messages. Each side generates a fresh **X25519**
ephemeral key for the session only. Every field is sent in the clear; the
signatures are what authenticate them. Each side signs a transcript that binds
**both identities and both ephemeral public keys**, so a man-in-the-middle who
swaps an ephemeral key cannot forge the signature over it and is rejected.

### Key derivation

Both sides compute the same X25519 shared secret and run it through
**HKDF-SHA256**, salted with the handshake transcript. This shared secret seeds
the root key of the message ratchet (below).

### Messaging and the double ratchet

Rather than using one static key per direction for the whole session, this
client implements a **Signal-style double ratchet**:

- **Symmetric-key ratchet** — every message is encrypted under its own key,
  derived by chaining an HMAC-SHA256 key-derivation step forward for each
  message. Compromising one message key does not expose the others.
- **Diffie-Hellman ratchet** — each time the direction of conversation changes,
  a new X25519 exchange mixes fresh entropy into the root key. This gives
  forward secrecy and post-compromise security *within* a single session, not
  just between sessions.

Each message is sealed with **ChaCha20-Poly1305**, which encrypts and
authenticates together. The sender's current ratchet public key and the message
counters travel in the authenticated associated data, along with the sender and
recipient names, so none of that header can be altered undetected.

### Out-of-order delivery, replay, and tamper protection

Because messages can arrive late or out of order, the receiver stores a bounded
number of **skipped message keys** so earlier messages still decrypt when they
show up. Decryption is made atomic with a snapshot/rollback: if a message fails
to authenticate — a tampered message or a replayed one — the ratchet state is
rolled back rather than advanced, so a bad message can never corrupt the
session or be accepted twice.

### Identity verification

TOFU is safe after first contact, but a man-in-the-middle present during the
very first contact could plant a key. To close that gap, the client lets users
verify each other out of band:

- `/fp` shows your own fingerprint, the peer's fingerprint, and a Signal-style
  **safety number** to compare over a trusted channel.
- `/verify <peer>` marks a peer's key as verified once confirmed.
- `/qr` prints a scannable QR code of your identity for easy sharing.

![Identity verification](feat_verify.png)

![Identity QR code](feat_qr.png)

### Multi-device contacts

A contact can be defined as a group of several usernames (one person's laptop,
phone, etc.). A message sent to that contact **fans out** to every device, each
with its own independent ratchet session.

![Multi-device fan-out](feat_multidevice.png)

## 3. Security Analysis

**Threat model.** The adversary is the relay itself and anyone on the network:
they can read, modify, drop, replay, and reorder messages, and can register any
free username. The goal is that they learn nothing of message contents and
cannot undetectably change or replay them. Endpoints and the local key files are
assumed secure.

**Key exchange and identity.** Because the handshake signatures cover both
identities and both ephemeral keys, an active man-in-the-middle without a
party's identity key is rejected. The weak point is how keys are first learned:
TOFU trusts the first key it sees, so an attacker already in the middle during
the very first contact could plant their own key. After that first contact the
pin protects every later session, a changed key is flagged, and the
fingerprint / safety-number verification above lets users close the
first-contact gap manually.

**Forward secrecy.** The ephemeral X25519 keys and the derived keys are never
written to disk, so stealing a long-term identity key in the future does not
decrypt past recorded sessions. With the double ratchet, secrecy is also
**per-message**: each message has its own key, and the DH ratchet means
compromising current state does not expose earlier or later messages within the
session.

**Limitations.** The relay still sees metadata (who talks to whom and when).
The first-contact MITM is mitigated but not eliminated without out-of-band
verification. There is no offline delivery — both parties must be online.

## 4. Live Demonstrations

The client was demonstrated against the course relay server
(`167.172.239.107`), which runs special ports that attack the traffic. These
are real captures of two clients (`diaz-alice` and `diaz-bob`) talking through
it.

**Relay sees only ciphertext.** On the relay-view port, Alice's window shows the
exact line the relay forwarded — a base64 ciphertext blob — while Bob's window
shows the same message decrypted. The relay never sees the plaintext.

![Relay sees only ciphertext](demos/demo_relay_ciphertext_alice.png)

![Bob decrypts the message](demos/demo_decrypted_bob.png)

**Tampering detected.** This port alters every message after the first five. Bob
accepts the early messages, then rejects each altered one because the
ChaCha20-Poly1305 authentication tag fails.

![Tampered messages rejected](demos/demo_tamper_rejected.png)

**Replay detected.** This port delivers later messages twice. Bob accepts each
message once and rejects the duplicate by its sequence number.

![Replayed messages rejected](demos/demo_replay_rejected.png)

**Teardown and re-establish.** A session is quit, then both clients reconnect and
run a fresh handshake to establish a new secure session.

![Session teardown and reconnect](demos/demo_teardown_reconnect.png)

**Identity-key change handled.** Alice generates a new identity key and
reconnects. Bob still has her original key pinned, so his client detects the
mismatch and aborts the handshake — the protection TOFU provides.

![Identity-key change detected](demos/demo_keychange_detected.png)

## 5. How I Used AI

AI assistance was permitted for this project, and I used it as a tool while
keeping ownership of the design decisions. Specifically:

- I used AI to help scaffold and debug the client code, to talk through the
  cryptographic design (the handshake transcript, the ratchet key-derivation
  chain, and the snapshot/rollback that makes replay rejection safe), and to
  generate the test harness in `selftest.py`.
- I used it to help produce the feature screenshots and to draft documentation.
- I reviewed, ran, and verified all of the code myself — the self-tests pass
  (handshake, two-way ratcheting, out-of-order delivery, replay rejection,
  tamper rejection, matching safety numbers, and multi-device fan-out) — and I
  made the final decisions about the protocol and how each feature works.

## 6. References

- Paar, C. and Pelzl, J., *Understanding Cryptography*.
- Python `cryptography` library documentation (Ed25519, X25519, HKDF,
  ChaCha20-Poly1305).
- The Signal Protocol: *The Double Ratchet Algorithm* specification.
- RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 5869 (HKDF), RFC 8439
  (ChaCha20-Poly1305).
