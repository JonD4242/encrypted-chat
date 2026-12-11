#!/usr/bin/env python3
"""In-memory tests for the double-ratchet client. No sockets."""
import os, tempfile, importlib.util

spec = importlib.util.spec_from_file_location("cc", os.path.join(os.path.dirname(__file__), "crypto_client.py"))
cc = importlib.util.module_from_spec(spec); spec.loader.exec_module(cc)
os.chdir(tempfile.mkdtemp())

def make(name, out):
    return cc.SecureClient(send_raw=lambda l, n=name: queue.append((n, l)),
                           display=lambda t, o=out: o.append(t))

queue = []
outA, outB = [], []
A = make("alice", outA); B = make("bob", outB)
cores = {"alice": A, "bob": B}
A.set_identity("alice"); B.set_identity("bob")

def deliver_one(frm, line, drop_to=None):
    to = line.split()[1]
    payload = line.split(" ", 2)[2]
    cores[to].handle_line(f"FROM {frm} {payload}")

def pump():
    while queue:
        frm, line = queue.pop(0)
        deliver_one(frm, line)

# 1) handshake
A.start_secure("bob"); pump()
assert A.sessions["bob"].state == "established"
assert B.sessions["alice"].state == "established"
print("PASS handshake")

# 2) messages both directions (each direction change triggers a DH ratchet)
def send(core, peer, text):
    core.send_text(peer, text)
    line = queue.pop()[1]           # the RT line just queued
    return line
for i in range(3):
    outB.clear(); deliver_one("alice", send(A, "bob", f"a{i}")); assert any(f"alice: a{i}" in m for m in outB), outB
    outA.clear(); deliver_one("bob", send(B, "alice", f"b{i}")); assert any(f"bob: b{i}" in m for m in outA), outA
print("PASS two-way messaging with DH ratchets")

# 3) out-of-order: send three, deliver 1st, 3rd, then 2nd
l0 = send(A, "bob", "m0"); l1 = send(A, "bob", "m1"); l2 = send(A, "bob", "m2")
outB.clear()
deliver_one("alice", l0); deliver_one("alice", l2); deliver_one("alice", l1)
for want in ("alice: m0", "alice: m1", "alice: m2"):
    assert any(want in m for m in outB), (want, outB)
print("PASS out-of-order delivery (skipped keys)")

# 4) replay: re-deliver a message already processed
outB.clear()
deliver_one("alice", l0)            # l0 was already consumed
assert any("rejected" in m for m in outB), outB
print("PASS replay rejected")

# 5) tamper: flip a char in a fresh ciphertext
l = send(A, "bob", "secret")
kind, dh_, pn, n, b64 = l.split(" ", 4)[2:] if False else l.split()[2:]  # RT dh pn n ct
# rebuild a tampered line
parts = l.split()
ct = parts[-1]; parts[-1] = ct[:-2] + ("A" if ct[-2] != "A" else "B") + ct[-1]
outB.clear()
deliver_one("alice", " ".join(parts))
assert any("rejected" in m for m in outB), outB
print("PASS tamper rejected")

# 6) safety numbers match on both sides
sa = cc.safety_number(A.my_id(), B.my_id())
sb = cc.safety_number(B.my_id(), A.my_id())
assert sa == sb and len(sa.replace(" ", "")) == 36
print("PASS safety number matches:", sa)

# 7) multi-device group fan-out: alice -> contact "bobby" = [bob, bob2]
outB2 = []
B2 = make("bob2", outB2); cores["bob2"] = B2; B2.set_identity("bob2")
A.define_group("bobby", ["bob", "bob2"])
A.start_secure("bobby"); pump()
assert A.sessions["bob"].state == "established" and A.sessions["bob2"].state == "established"
outB.clear(); outB2.clear()
A.send_text("bobby", "hi all"); pump()
assert any("alice: hi all" in m for m in outB), outB
assert any("alice: hi all" in m for m in outB2), outB2
print("PASS multi-device fan-out (bob + bob2 both got it)")

print("\nALL TESTS PASSED")
