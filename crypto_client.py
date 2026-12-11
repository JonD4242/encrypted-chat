#!/usr/bin/env python3
"""
crypto_client.py - end-to-end encrypted chat client for the FCM 741 relay.

Core protocol:
  Identity : long-term Ed25519 key pair per user.
  Trust    : trust-on-first-use (TOFU) with fingerprint verification (/verify, /fp, /qr).
  Handshake: signed ephemeral X25519 (station-to-station), 3 messages, authenticated.
  Session  : a Signal-style DOUBLE RATCHET - per-message keys, automatic DH re-keying
             each round trip, and tolerance of out-of-order messages (skipped keys).
  Messages : ChaCha20-Poly1305 AEAD under a fresh key per message.
  Devices  : a contact can have several devices; messages fan out to all of them.

Everything uses the reviewed `cryptography` library; no primitives are home-rolled.
"""

import os, sys, json, base64, hmac, hashlib, threading, socket

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature, InvalidTag

CONNECT_TIMEOUT_SECS = 10
MAX_SKIP = 1000                      # most out-of-order messages we will store keys for


# ------------------------------------------------------------------ helpers
def b64e(b): return base64.b64encode(b).decode()
def b64d(s): return base64.b64decode(s)

def raw_pub(pk):                     # 32 raw bytes of a public key
    return pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def hkdf(ikm, salt, info, length):   # HKDF-SHA256 wrapper
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)

def dh(priv, peer_pub_bytes):        # X25519 Diffie-Hellman
    return priv.exchange(X25519PublicKey.from_public_bytes(peer_pub_bytes))


# ------------------------------------------------------------------ identity + TOFU
def load_or_create_identity(username):
    path = f"identity_{username}.key"
    if os.path.exists(path):
        with open(path, "rb") as f:
            return Ed25519PrivateKey.from_private_bytes(f.read())
    key = Ed25519PrivateKey.generate()
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.Raw,
                                  serialization.PrivateFormat.Raw,
                                  serialization.NoEncryption()))
    return key

def _peers_path(me): return f"known_peers_{me}.json"

def load_peers(me):
    p = _peers_path(me)
    return json.load(open(p)) if os.path.exists(p) else {}

def save_peers(me, peers):
    json.dump(peers, open(_peers_path(me), "w"))

def check_or_store_peer(me, peer, peer_hex):
    """TOFU: pin a peer's identity key on first sight; flag any later change."""
    peers = load_peers(me)
    rec = peers.get(peer)
    if rec is None:                                  # first contact
        peers[peer] = {"key": peer_hex, "verified": False}
        save_peers(me, peers)
        return "new"
    if rec["key"] != peer_hex:                       # key changed -> danger
        return "changed"
    return "ok"

def fingerprint(pub_bytes):                          # short human-comparable fingerprint
    h = hashlib.sha256(pub_bytes).hexdigest().upper()
    return " ".join(h[i:i+4] for i in range(0, 24, 4))   # 6 groups of 4 hex chars

def safety_number(id_a, id_b):                       # Signal-style combined number for two identities
    a, b = sorted([id_a, id_b])                      # order-independent so both sides match
    h = hashlib.sha256(a + b).digest()
    num = str(int.from_bytes(h[:15], "big")).zfill(36)
    return " ".join(num[i:i+6] for i in range(0, 36, 6))


# ------------------------------------------------------------------ double ratchet
def kdf_rk(rk, dh_out):                              # root-key KDF: (new_root, chain_key)
    out = hkdf(dh_out, rk, b"fcm741-ratchet-root", 64)
    return out[:32], out[32:]

def kdf_ck(ck):                                      # chain-key KDF: (next_chain, message_key)
    mk = hmac.new(ck, b"\x01", hashlib.sha256).digest()
    nk = hmac.new(ck, b"\x02", hashlib.sha256).digest()
    return nk, mk

def msg_seal(mk, pt, aad):                           # AEAD encrypt under a one-time message key
    k = hkdf(mk, b"\x00" * 32, b"fcm741-msg", 44)    # expand mk into a 32-byte key + 12-byte nonce
    return ChaCha20Poly1305(k[:32]).encrypt(k[32:], pt, aad)

def msg_open(mk, ct, aad):                           # AEAD decrypt (raises InvalidTag if wrong/tampered)
    k = hkdf(mk, b"\x00" * 32, b"fcm741-msg", 44)
    return ChaCha20Poly1305(k[:32]).decrypt(k[32:], ct, aad)


class Ratchet:
    """Double-ratchet state for one secure session (one peer device)."""
    def __init__(self):
        self.DHs = None       # our current ratchet key pair (X25519 private)
        self.DHr = None       # peer's current ratchet public key (bytes)
        self.RK = None        # root key
        self.CKs = None       # sending chain key
        self.CKr = None       # receiving chain key
        self.Ns = 0           # messages sent in the current sending chain
        self.Nr = 0           # messages received in the current receiving chain
        self.PN = 0           # length of the previous sending chain
        self.skipped = {}     # (dh_pub_bytes, n) -> message key, for out-of-order messages

    # --- the two ways a ratchet is initialized after the handshake ---
    def init_alice(self, sk, bob_ratchet_pub):       # initiator: already has peer's ratchet prekey
        self.DHs = X25519PrivateKey.generate()
        self.DHr = bob_ratchet_pub
        self.RK, self.CKs = kdf_rk(sk, dh(self.DHs, self.DHr))

    def init_bob(self, sk, bob_ratchet_priv):         # responder: keeps the prekey, waits for first msg
        self.DHs = bob_ratchet_priv
        self.RK = sk

    # --- snapshot/restore so a failed decrypt never corrupts state (replay/tamper safety) ---
    def _snap(self):
        return (self.DHs, self.DHr, self.RK, self.CKs, self.CKr,
                self.Ns, self.Nr, self.PN, dict(self.skipped))
    def _restore(self, s):
        (self.DHs, self.DHr, self.RK, self.CKs, self.CKr,
         self.Ns, self.Nr, self.PN, self.skipped) = s

    def encrypt(self, pt, ad_prefix):
        self.CKs, mk = kdf_ck(self.CKs)              # ratchet the sending chain -> this message's key
        dh_pub = raw_pub(self.DHs.public_key())      # our current ratchet public key (goes in the header)
        n = self.Ns                                  # this message's number
        self.Ns += 1
        aad = ad_prefix + dh_pub + self.PN.to_bytes(4, "big") + n.to_bytes(4, "big")  # authenticate the header
        ct = msg_seal(mk, pt, aad)
        return dh_pub, self.PN, n, ct                # header fields + ciphertext

    def _skip(self, until):                          # stash keys for messages we haven't seen yet
        if self.CKr is None:
            return
        if self.Nr + MAX_SKIP < until:
            raise ValueError("too many skipped messages")
        while self.Nr < until:
            self.CKr, mk = kdf_ck(self.CKr)
            self.skipped[(self.DHr, self.Nr)] = mk
            self.Nr += 1

    def _dh_ratchet(self, dh_pub):                   # a new peer ratchet key -> derive fresh chains (re-key)
        self.PN = self.Ns
        self.Ns = 0
        self.Nr = 0
        self.DHr = dh_pub
        self.RK, self.CKr = kdf_rk(self.RK, dh(self.DHs, self.DHr))   # new receiving chain
        self.DHs = X25519PrivateKey.generate()                       # new ratchet key for our next sends
        self.RK, self.CKs = kdf_rk(self.RK, dh(self.DHs, self.DHr))   # new sending chain

    def decrypt(self, dh_pub, pn, n, ct, ad_prefix):
        snap = self._snap()                          # so we can roll back on any failure
        try:
            aad = ad_prefix + dh_pub + pn.to_bytes(4, "big") + n.to_bytes(4, "big")
            if (dh_pub, n) in self.skipped:          # an out-of-order message we kept a key for
                mk = self.skipped.pop((dh_pub, n))
                return msg_open(mk, ct, aad)
            if dh_pub != self.DHr:                   # peer sent a new ratchet key -> DH ratchet step
                self._skip(pn)                       # finish the old receiving chain first
                self._dh_ratchet(dh_pub)
            self._skip(n)                            # skip ahead to this message's number if needed
            self.CKr, mk = kdf_ck(self.CKr)          # ratchet the receiving chain -> this message's key
            self.Nr += 1
            return msg_open(mk, ct, aad)
        except Exception:
            self._restore(snap)                      # replay/tamper/garbage: leave state untouched
            raise


# ------------------------------------------------------------------ handshake transcript
def transcript(a_id, b_id, a_eph, b_eph, b_ratchet, a_name, b_name):
    return (b"FCM741v2" + a_id + b_id + a_eph + b_eph + b_ratchet
            + a_name.encode() + b"\x00" + b_name.encode() + b"\x00")


class Session:
    def __init__(self, role, peer):
        self.role = role                 # "init" or "resp"
        self.peer = peer
        self.state = "handshaking"
        self.a_eph = None                # our handshake ephemeral (initiator)
        self.b_eph = None                # our handshake ephemeral (responder)
        self.b_ratchet = None            # responder's ratchet prekey (private, responder side)
        self.transcript = None
        self.peer_id = None
        self.ratchet = Ratchet()


# ------------------------------------------------------------------ the client core
class SecureClient:
    def __init__(self, send_raw, display):
        self.send_raw = send_raw
        self.display = display
        self.me = None
        self.identity = None
        self.sessions = {}               # peer -> Session
        self.groups = {}                 # group name -> [member usernames]  (multi-device contacts)
        self.current = None              # current send target (a peer or a group)
        self.lock = threading.Lock()

    # ---- identity ----
    def set_identity(self, username):
        self.me = username
        self.identity = load_or_create_identity(username)
        self._load_groups()

    def my_id(self):
        return raw_pub(self.identity.public_key())

    def _groups_path(self): return f"contacts_{self.me}.json"
    def _load_groups(self):
        p = self._groups_path()
        self.groups = json.load(open(p)) if os.path.exists(p) else {}
    def _save_groups(self):
        json.dump(self.groups, open(self._groups_path(), "w"))

    # ---- fingerprints / verification ----
    def show_fingerprint(self, peer=None):
        self.display(f"Your fingerprint ({self.me}): {fingerprint(self.my_id())}")
        peer = peer or (self.current if self.current in self.sessions else None)
        if peer and peer in self.sessions and self.sessions[peer].peer_id:
            pid = self.sessions[peer].peer_id
            self.display(f"{peer}'s fingerprint: {fingerprint(pid)}")
            self.display(f"Safety number with {peer}: {safety_number(self.my_id(), pid)}")
            self.display("Compare these over a trusted channel, then run /verify " + peer)
        else:
            self.display("(start a session to see a peer's fingerprint)")

    def show_qr(self):
        data = f"fcm741:{self.me}:{b64e(self.my_id())}"
        try:
            import qrcode                             # optional dependency
            qr = qrcode.QRCode(border=1)
            qr.add_data(data); qr.make()
            qr.print_ascii(invert=True)
            self.display("Scan to import this identity (username + public key).")
        except ImportError:
            self.display("QR needs the 'qrcode' package: pip install qrcode")
            self.display("Identity string: " + data)

    def verify(self, peer):
        peers = load_peers(self.me)
        if peer in peers:
            peers[peer]["verified"] = True
            save_peers(self.me, peers)
            self.display(f"[verified] {peer}'s key is now marked verified.")
        else:
            self.display(f"[!] No pinned key for {peer} yet.")

    # ---- groups (multi-device contacts) ----
    def define_group(self, name, members):
        self.groups[name] = members
        self._save_groups()
        self.display(f"[group] {name} = {', '.join(members)}")

    # ---- start a secure session (initiator) ----
    def start_secure(self, target):
        if self.me is None:
            self.display("[!] Register first.")
            return
        self.current = target
        members = self.groups.get(target, [target])   # a group fans out to each device
        for peer in members:
            with self.lock:
                s = Session("init", peer)
                s.a_eph = X25519PrivateKey.generate()
                self.sessions[peer] = s
            a_id = b64e(self.my_id())
            a_eph = b64e(raw_pub(s.a_eph.public_key()))
            self.send_raw(f"MSG {peer} HS1 {a_id} {a_eph}")
        self.display(f"[*] Handshake started with {target} ...")

    # ---- send a chat line (encrypted) ----
    def send_text(self, target, text):
        members = self.groups.get(target, [target])
        sent = False
        for peer in members:
            with self.lock:
                s = self.sessions.get(peer)
                if not s or s.state != "established":
                    continue
                dh_pub, pn, n, ct = s.ratchet.encrypt(text.encode(), f"{self.me}|{peer}".encode())
            self.send_raw(f"MSG {peer} RT {b64e(dh_pub)} {pn} {n} {b64e(ct)}")
            sent = True
        if not sent:
            self.display(f"[!] No secure session with {target}. Use /secure {target} first.")

    def rotate_identity(self):
        if self.me is None: return
        os.remove(f"identity_{self.me}.key")
        self.set_identity(self.me)
        self.display("[*] New identity key generated. Peers will see a key-change warning.")

    # ---- dispatch incoming lines ----
    def handle_line(self, line):
        parts = line.split(" ", 2)
        if parts[0] == "FROM" and len(parts) == 3:
            self._protocol(parts[1], parts[2])
        elif parts[0] == "INFO" and ("has joined" in line or "has left" in line):
            pass
        else:
            self.display(line)

    def _protocol(self, sender, payload):
        f = payload.split()
        kind = f[0]
        if kind == "HS1":   self._on_hs1(sender, f)
        elif kind == "HS2": self._on_hs2(sender, f)
        elif kind == "HS3": self._on_hs3(sender, f)
        elif kind == "RT":  self._on_rt(sender, f)

    def _tofu(self, sender, id_bytes):
        """Returns True if ok to proceed, else warns and returns False."""
        status = check_or_store_peer(self.me, sender, id_bytes.hex())
        if status == "changed":
            self.display(f"[!!] WARNING: {sender}'s identity key CHANGED. Aborting handshake.")
            return False
        if status == "new":
            self.display(f"[*] First contact with {sender}. Fingerprint: {fingerprint(id_bytes)}")
            self.display(f"    Verify out of band, then run /verify {sender}.")
        else:
            rec = load_peers(self.me).get(sender, {})
            if not rec.get("verified"):
                self.display(f"[*] {sender}'s key matches (not yet verified).")
        return True

    # ---- responder receives HS1 ----
    def _on_hs1(self, sender, f):
        a_id, a_eph = b64d(f[1]), b64d(f[2])
        with self.lock:
            ex = self.sessions.get(sender)
            if ex and ex.role == "init" and self.me < sender:   # simultaneous-open tie-break
                return
        if not self._tofu(sender, a_id):
            return
        s = Session("resp", sender)
        s.b_eph = X25519PrivateKey.generate()                   # handshake ephemeral
        s.b_ratchet = X25519PrivateKey.generate()               # ratchet prekey
        s.peer_id = a_id
        b_id = self.my_id()
        b_eph = raw_pub(s.b_eph.public_key())
        b_rat = raw_pub(s.b_ratchet.public_key())
        tr = transcript(a_id, b_id, a_eph, b_eph, b_rat, sender, self.me)
        s.transcript = tr
        sig = self.identity.sign(tr)
        sk = hkdf(dh(s.b_eph, a_eph), tr, b"fcm741-handshake", 32)   # shared secret seeds the ratchet
        s.ratchet.init_bob(sk, s.b_ratchet)
        with self.lock:
            self.sessions[sender] = s
        self.send_raw(f"MSG {sender} HS2 {b64e(b_id)} {b64e(b_eph)} {b64e(b_rat)} {b64e(sig)}")

    # ---- initiator receives HS2 ----
    def _on_hs2(self, sender, f):
        with self.lock:
            s = self.sessions.get(sender)
        if not s or s.role != "init":
            return
        b_id, b_eph, b_rat, sig = b64d(f[1]), b64d(f[2]), b64d(f[3]), b64d(f[4])
        if not self._tofu(sender, b_id):
            return
        a_id = self.my_id()
        a_eph = raw_pub(s.a_eph.public_key())
        tr = transcript(a_id, b_id, a_eph, b_eph, b_rat, self.me, sender)
        try:
            Ed25519PublicKey.from_public_bytes(b_id).verify(sig, tr)
        except InvalidSignature:
            self.display(f"[!!] {sender}'s handshake signature FAILED. Aborting.")
            return
        sk = hkdf(dh(s.a_eph, b_eph), tr, b"fcm741-handshake", 32)
        s.ratchet.init_alice(sk, b_rat)
        s.state = "established"
        s.peer_id = b_id
        self.send_raw(f"MSG {sender} HS3 {b64e(self.identity.sign(tr))}")
        self.display(f"[+] Secure session established with {sender}.")

    # ---- responder receives HS3 ----
    def _on_hs3(self, sender, f):
        with self.lock:
            s = self.sessions.get(sender)
        if not s or s.role != "resp":
            return
        try:
            Ed25519PublicKey.from_public_bytes(s.peer_id).verify(b64d(f[1]), s.transcript)
        except InvalidSignature:
            self.display(f"[!!] {sender}'s handshake signature FAILED. Aborting.")
            return
        s.state = "established"
        self.display(f"[+] Secure session established with {sender}.")

    # ---- a ratchet message ----
    def _on_rt(self, sender, f):
        with self.lock:
            s = self.sessions.get(sender)
        if not s or s.state != "established":
            return
        try:
            dh_pub, pn, n, ct = b64d(f[1]), int(f[2]), int(f[3]), b64d(f[4])
            with self.lock:
                pt = s.ratchet.decrypt(dh_pub, pn, n, ct, f"{sender}|{self.me}".encode())
        except InvalidTag:
            self.display(f"[rejected] bad message from {sender} (tampered or replayed)")
            return
        except Exception as e:
            self.display(f"[rejected] message from {sender}: {type(e).__name__}")
            return
        self.display(f"{sender}: {pt.decode(errors='replace')}")


# ------------------------------------------------------------------ socket + terminal
def recv_loop(sock, core):
    try:
        fh = sock.makefile("r", encoding="utf-8", newline="\n")
        for line in fh:
            line = line.rstrip("\r\n")
            try:
                core.handle_line(line)
            except Exception as e:
                print(f"\n[System] bad message: {type(e).__name__}: {e}")
            print("> ", end="", flush=True)
    except Exception as e:
        print(f"\n[System] receive error: {e}")
    finally:
        print("\n[System] Disconnected.")
        try: sock.close()
        except Exception: pass
        os._exit(0)


HELP = ("Commands: REGISTER <name> | LIST | /secure <peer|group> | /peer <t> | "
        "/group <name> <u1> <u2> | /fp | /qr | /verify <peer> | /keygen | /quit")

def send_loop(sock, core):
    sendline = lambda s: sock.sendall((s + "\n").encode("utf-8"))
    print(HELP)
    try:
        while True:
            msg = input("> ").strip()
            if not msg:
                continue
            low = msg.lower()
            if low in ("/quit", "quit", "exit"):
                sendline("QUIT"); break
            elif low.startswith("/secure "):
                core.start_secure(msg.split(maxsplit=1)[1])
            elif low.startswith("/peer "):
                core.current = msg.split(maxsplit=1)[1]
                print(f"[*] Current target: {core.current}")
            elif low.startswith("/group "):
                a = msg.split()
                if len(a) >= 3: core.define_group(a[1], a[2:])
                else: print("[!] usage: /group <name> <user1> <user2> ...")
            elif low == "/fp" or low == "/fingerprint":
                core.show_fingerprint()
            elif low == "/qr":
                core.show_qr()
            elif low.startswith("/verify "):
                core.verify(msg.split(maxsplit=1)[1])
            elif low == "/keygen":
                core.rotate_identity()
            elif low == "/help":
                print(HELP)
            elif msg.split()[0].upper() in ("REGISTER", "LIST"):
                if msg.split()[0].upper() == "REGISTER":
                    core.set_identity(msg.split()[1])
                sendline(msg)
            else:
                if core.current:
                    core.send_text(core.current, msg)
                else:
                    print("[!] No target. Use /secure <peer> first.")
    except (EOFError, KeyboardInterrupt):
        try: sendline("QUIT")
        except Exception: pass
    finally:
        try: sock.close()
        except Exception: pass


def main():
    if len(sys.argv) != 3:
        print("Usage: python3 crypto_client.py <server_host> <server_port>")
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    print(f"[System] Connecting to {host}:{port} ...")
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT_SECS)
    except OSError as e:
        print(f"[System] Could not connect: {e}"); sys.exit(1)
    sock.settimeout(None)
    print("[System] Connected.")
    core = SecureClient(send_raw=lambda s: sock.sendall((s + "\n").encode("utf-8")),
                        display=lambda t: print("\n" + t))
    threading.Thread(target=recv_loop, args=(sock, core), daemon=True).start()
    send_loop(sock, core)


if __name__ == "__main__":
    main()
