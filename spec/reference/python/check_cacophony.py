"""Check the reference Noise layer against the third-party cacophony vector. Run: python3 check_cacophony.py"""
import json, sys
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent))
import acr1 as a
d = {"vectors": [json.load(open(__import__("pathlib").Path(__file__).resolve().parents[2] / "test-vectors" / "noise-kkpsk2-cacophony.json"))["vector"]]}
v = next(x for x in d["vectors"] if x["protocol_name"] == "Noise_KKpsk2_25519_ChaChaPoly_SHA256")
H = bytes.fromhex
ini = a.Handshake(True, H(v["init_static"]), H(v["init_remote_static"]), H(v["init_psks"][0]), H(v["init_prologue"]), H(v["init_ephemeral"]))
res = a.Handshake(False, H(v["resp_static"]), H(v["resp_remote_static"]), H(v["resp_psks"][0]), H(v["resp_prologue"]), H(v["resp_ephemeral"]))
m = v["messages"]; ok = True
def chk(name, got, want):
    global ok
    r = got.hex() == want; ok &= r
    print(("PASS" if r else "FAIL"), name)
c = ini.write_message_1(H(m[0]["payload"])); chk("message 1 ciphertext", c, m[0]["ciphertext"])
assert res.read_message_1(c) == H(m[0]["payload"])
c, rs, rr = res.write_message_2(H(m[1]["payload"])); chk("message 2 ciphertext", c, m[1]["ciphertext"])
p, isend, irecv = ini.read_message_2(c); assert p == H(m[1]["payload"])
chk("handshake hash", ini.ss.h, v["handshake_hash"])
for i, msg in enumerate(m[2:], start=3):
    s, r = (isend, rr) if i % 2 == 1 else (rs, irecv)
    c = s.encrypt(b"", H(msg["payload"])); chk(f"transport message {i}", c, msg["ciphertext"])
    assert r.decrypt(b"", c) == H(msg["payload"])
print("ALL PASS" if ok else "MISMATCH")
