"""
ACR1 reference implementation (Python) for A Chat Room.

This file is the executable companion to spec/protocol.md. It is written for
clarity, not speed, and is used to generate spec/test-vectors/*.json.
Production code (Swift app, Go relay) must reproduce every vector exactly.

Requires: Python 3.11+, the `cryptography` package.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

PROTOCOL_VERSION = 1
QR_PREFIX = "ACR1:"
QR_VERSION = 0x01
PAD_BLOCK = 256
MAX_TEXT_CHARS = 4000

EMOJI = Path(__file__).resolve().parents[2].joinpath("emoji.txt").read_text(encoding="utf-8").split()
assert len(EMOJI) == 64

# ---------------------------------------------------------------- primitives

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf32(ikm: bytes, info: bytes) -> bytes:
    """HKDF-SHA256, empty salt, 32-byte output (spec 4.1)."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ikm)


def x25519_pub(priv: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def x25519_dh(priv: bytes, pub: bytes) -> bytes:
    return X25519PrivateKey.from_private_bytes(priv).exchange(X25519PublicKey.from_public_bytes(pub))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

# ------------------------------------------------------------------ pairing

@dataclass(frozen=True)
class QRPayload:
    public_key: bytes   # 32
    nonce: bytes        # 32
    created_at: int     # Unix seconds


def qr_encode(p: QRPayload) -> str:
    assert len(p.public_key) == 32 and len(p.nonce) == 32
    raw = bytes([QR_VERSION]) + p.public_key + p.nonce + struct.pack(">Q", p.created_at)
    return QR_PREFIX + b64url(raw)


def qr_decode(text: str, own_public_key: bytes | None = None) -> QRPayload:
    if not text.startswith(QR_PREFIX):
        raise ValueError("not an ACR1 code")
    raw = b64url_decode(text[len(QR_PREFIX):])
    if len(raw) != 73:
        raise ValueError("bad length")
    if raw[0] != QR_VERSION:
        raise ValueError("unsupported version")
    p = QRPayload(raw[1:33], raw[33:65], struct.unpack(">Q", raw[65:73])[0])
    if own_public_key is not None and p.public_key == own_public_key:
        raise ValueError("scanned own code")
    return p


def pairing_secret(pk_a: bytes, nonce_a: bytes, pk_b: bytes, nonce_b: bytes) -> bytes:
    """PS = SHA-256("ACR1 pair" || min(pk) || max(pk) || nonce(min) || nonce(max))."""
    (lo_pk, lo_n), (hi_pk, hi_n) = sorted([(pk_a, nonce_a), (pk_b, nonce_b)], key=lambda t: t[0])
    if lo_pk == hi_pk:
        raise ValueError("identical public keys")
    return sha256(b"ACR1 pair" + lo_pk + hi_pk + lo_n + hi_n)


def emoji_indexes(ps: bytes) -> list[int]:
    k = hkdf32(ps, b"ACR1 emoji")
    bits = int.from_bytes(k[:3], "big")          # first 24 bits
    return [(bits >> shift) & 0x3F for shift in (18, 12, 6, 0)]


def emoji_string(ps: bytes) -> str:
    return "".join(EMOJI[i] for i in emoji_indexes(ps))

# ------------------------------------------------------------- derivations

@dataclass(frozen=True)
class ContactKeys:
    k_tok: bytes
    k_note: bytes
    k_psk: bytes

    @staticmethod
    def from_ps(ps: bytes) -> "ContactKeys":
        return ContactKeys(hkdf32(ps, b"ACR1 token"), hkdf32(ps, b"ACR1 notice"), hkdf32(ps, b"ACR1 psk"))


def hour_window(unix_seconds: int) -> int:
    return unix_seconds // 3600


MEET_WAIT = 300   # seconds a Meet waits on the relay


ENDED_MEET_LIFETIME = 7200   # seconds from MEET that the relay keeps an ended Meet


def meet_window(unix_seconds: int) -> int:
    """The window a Meet is addressed to: the next one.

    Every phone subscribes to its current and next window, so the recipient is
    subscribed to this window from the moment the Meet is sent until the window ends,
    one to two hours later: throughout the wait, and long enough afterwards to be told
    of a Meet it missed (MEET_ENDED_IN)."""
    return unix_seconds // 3600 + 1


NOTICE_WINDOWS = 720   # 30 days of hourly windows


def presence_token(keys: ContactKeys, recipient_pk: bytes, window: int) -> bytes:
    """Inbound token for `recipient_pk` in hour `window`. Directional: the two contacts
    subscribe to different tokens, so the relay cannot link them by subscription."""
    return hmac256(keys.k_tok, b"presence" + recipient_pk + struct.pack(">Q", window))


def push_tag(keys: ContactKeys, recipient_pk: bytes) -> bytes:
    return hmac256(keys.k_tok, b"push" + recipient_pk)


def meet_mac(keys: ContactKeys, room_token: bytes) -> bytes:
    return hmac256(keys.k_note, b"meet" + room_token)


def forget_mac(keys: ContactKeys, recipient_pk: bytes) -> bytes:
    return hmac256(keys.k_note, b"forget" + recipient_pk)


def notice_tokens(keys: ContactKeys, recipient_pk: bytes, window: int, count: int = NOTICE_WINDOWS) -> list[bytes]:
    """Presence tokens for the recipient for the next `count` windows, starting at `window`."""
    return [presence_token(keys, recipient_pk, window + i) for i in range(count)]


# ------------------------------------------------------- inner room messages

TEXT, LEAVE, SCREENSHOT, FORGET = 0x01, 0x02, 0x03, 0x04


def inner_encode(msg_type: int, body: bytes = b"") -> bytes:
    """type(1) || body_len(2, BE) || body || zero padding to a multiple of 256."""
    if len(body) > 0xFFFF:
        raise ValueError("body too long")
    frame = bytes([msg_type]) + struct.pack(">H", len(body)) + body
    return frame + b"\x00" * (-len(frame) % PAD_BLOCK)


def inner_decode(plaintext: bytes) -> tuple[int, bytes]:
    if len(plaintext) < 3 or len(plaintext) % PAD_BLOCK:
        raise ValueError("bad padding")
    (n,) = struct.unpack(">H", plaintext[1:3])
    if 3 + n > len(plaintext) or any(plaintext[3 + n:]):
        raise ValueError("bad padding")
    return plaintext[0], plaintext[3:3 + n]


def text_body(message_id: bytes, text: str) -> bytes:
    assert len(message_id) == 16
    if len(text) > MAX_TEXT_CHARS:
        raise ValueError("text too long")
    return message_id + text.encode("utf-8")

# ----------------------------------------------------------- Noise KKpsk2

PROTOCOL_NAME = b"Noise_KKpsk2_25519_ChaChaPoly_SHA256"


def noise_hkdf(ck: bytes, ikm: bytes, n: int) -> list[bytes]:
    temp = hmac256(ck, ikm)
    out, prev = [], b""
    for i in range(1, n + 1):
        prev = hmac256(temp, prev + bytes([i]))
        out.append(prev)
    return out


class CipherState:
    def __init__(self, k: bytes | None = None):
        self.k, self.n = k, 0

    def _nonce(self) -> bytes:
        return b"\x00" * 4 + struct.pack("<Q", self.n)

    def encrypt(self, ad: bytes, pt: bytes) -> bytes:
        if self.k is None:
            return pt
        ct = ChaCha20Poly1305(self.k).encrypt(self._nonce(), pt, ad)
        self.n += 1
        return ct

    def decrypt(self, ad: bytes, ct: bytes) -> bytes:
        if self.k is None:
            return ct
        pt = ChaCha20Poly1305(self.k).decrypt(self._nonce(), ct, ad)
        self.n += 1
        return pt


class SymmetricState:
    def __init__(self):
        self.h = PROTOCOL_NAME.ljust(32, b"\x00") if len(PROTOCOL_NAME) <= 32 else sha256(PROTOCOL_NAME)
        self.ck = self.h
        self.cs = CipherState()

    def mix_hash(self, data: bytes):
        self.h = sha256(self.h + data)

    def mix_key(self, ikm: bytes):
        self.ck, k = noise_hkdf(self.ck, ikm, 2)
        self.cs = CipherState(k)

    def mix_key_and_hash(self, ikm: bytes):
        self.ck, th, k = noise_hkdf(self.ck, ikm, 3)
        self.mix_hash(th)
        self.cs = CipherState(k)

    def encrypt_and_hash(self, pt: bytes) -> bytes:
        ct = self.cs.encrypt(self.h, pt)
        self.mix_hash(ct)
        return ct

    def decrypt_and_hash(self, ct: bytes) -> bytes:
        pt = self.cs.decrypt(self.h, ct)
        self.mix_hash(ct)
        return pt

    def split(self) -> tuple[CipherState, CipherState]:
        k1, k2 = noise_hkdf(self.ck, b"", 2)
        return CipherState(k1), CipherState(k2)


def room_prologue(room_token: bytes, expires_at: int) -> bytes:
    return b"ACR1 room" + room_token + struct.pack(">Q", expires_at)


@dataclass
class Handshake:
    """Noise_KKpsk2:  -> s, <- s ... -> e, es, ss ; <- e, ee, se, psk"""
    initiator: bool
    s_priv: bytes
    rs: bytes
    psk: bytes
    prologue: bytes
    e_priv: bytes            # injected so vectors are deterministic; random in production
    ss: SymmetricState = field(default_factory=SymmetricState)
    re: bytes | None = None

    def __post_init__(self):
        s_pub = x25519_pub(self.s_priv)
        init_s, resp_s = (s_pub, self.rs) if self.initiator else (self.rs, s_pub)
        self.ss.mix_hash(self.prologue)
        self.ss.mix_hash(init_s)
        self.ss.mix_hash(resp_s)

    def _e(self) -> bytes:
        e_pub = x25519_pub(self.e_priv)
        self.ss.mix_hash(e_pub)
        self.ss.mix_key(e_pub)          # psk handshakes mix e into the key
        return e_pub

    def _read_e(self, e_pub: bytes):
        self.re = e_pub
        self.ss.mix_hash(e_pub)
        self.ss.mix_key(e_pub)

    # message 1: initiator -> responder
    def write_message_1(self, payload: bytes = b"") -> bytes:
        assert self.initiator
        out = self._e()
        self.ss.mix_key(x25519_dh(self.e_priv, self.rs))     # es
        self.ss.mix_key(x25519_dh(self.s_priv, self.rs))     # ss
        return out + self.ss.encrypt_and_hash(payload)

    def read_message_1(self, msg: bytes) -> bytes:
        assert not self.initiator
        self._read_e(msg[:32])
        self.ss.mix_key(x25519_dh(self.s_priv, self.re))     # es
        self.ss.mix_key(x25519_dh(self.s_priv, self.rs))     # ss
        return self.ss.decrypt_and_hash(msg[32:])

    # message 2: responder -> initiator
    def write_message_2(self, payload: bytes = b"") -> tuple[bytes, CipherState, CipherState]:
        assert not self.initiator
        out = self._e()
        self.ss.mix_key(x25519_dh(self.e_priv, self.re))     # ee
        self.ss.mix_key(x25519_dh(self.e_priv, self.rs))     # se
        self.ss.mix_key_and_hash(self.psk)                   # psk
        out += self.ss.encrypt_and_hash(payload)
        c1, c2 = self.ss.split()
        return out, c2, c1          # responder sends with c2, receives with c1

    def read_message_2(self, msg: bytes) -> tuple[bytes, CipherState, CipherState]:
        assert self.initiator
        self._read_e(msg[:32])
        self.ss.mix_key(x25519_dh(self.e_priv, self.re))     # ee
        self.ss.mix_key(x25519_dh(self.s_priv, self.re))     # se
        self.ss.mix_key_and_hash(self.psk)                   # psk
        payload = self.ss.decrypt_and_hash(msg[32:])
        c1, c2 = self.ss.split()
        return payload, c1, c2      # initiator sends with c1, receives with c2

# --------------------------------------------------------- relay wire frames

HELLO, SUBSCRIBE, MEET, JOIN, DATA, CLOSE, NOTICE, PUSH_REGISTER, PUSH_UNREGISTER, PING, RECEIVED = range(0x01, 0x0C)
MEET_IN, ROOM_STATE, DATA_IN, NOTICE_IN, ERROR, PONG, STORED, MEET_ENDED_IN = range(0x81, 0x89)


def var(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def frame_hello() -> bytes:
    return bytes([HELLO]) + struct.pack(">H", PROTOCOL_VERSION)


def frame_subscribe(tokens: list[bytes]) -> bytes:
    return bytes([SUBSCRIBE]) + var(b"".join(tokens))


def frame_meet(presence: bytes, room_token: bytes, mac: bytes,
               recipient_push_tag: bytes = bytes(32), own_push_tag: bytes = bytes(32)) -> bytes:
    return bytes([MEET]) + presence + room_token + mac + recipient_push_tag + own_push_tag


def frame_meet_in(presence: bytes, room_token: bytes, mac: bytes) -> bytes:
    return bytes([MEET_IN]) + presence + room_token + mac


def frame_meet_ended_in(presence: bytes, room_token: bytes, mac: bytes) -> bytes:
    """MEET_ENDED_IN: a Meet to this token ended unanswered (section 4)."""
    return bytes([MEET_ENDED_IN]) + presence + room_token + mac


def frame_join(room_token: bytes, own_push_tag: bytes = bytes(32)) -> bytes:
    return bytes([JOIN]) + room_token + own_push_tag


def frame_data(room_token: bytes, seq: int, ciphertext: bytes, inbound: bool = False) -> bytes:
    """DATA (or DATA_IN): seq numbers the sender's DATA in the room from 1 (section 8)."""
    assert seq >= 1
    return bytes([DATA_IN if inbound else DATA]) + room_token + struct.pack(">Q", seq) + var(ciphertext)


def frame_received(room_token: bytes, seq: int) -> bytes:
    """RECEIVED: the phone has every DATA_IN of the room up to and including seq."""
    assert seq >= 1
    return bytes([RECEIVED]) + room_token + struct.pack(">Q", seq)


def frame_stored(room_token: bytes, seq: int) -> bytes:
    """STORED: the relay holds every DATA the phone sent to the room up to seq."""
    assert seq >= 1
    return bytes([STORED]) + room_token + struct.pack(">Q", seq)


def frame_close(room_token: bytes) -> bytes:
    return bytes([CLOSE]) + room_token


def frame_notice(kind: int, mac: bytes, tokens: list[bytes]) -> bytes:
    return bytes([NOTICE]) + bytes([kind]) + mac + var(b"".join(tokens))


def frame_notice_in(presence: bytes, kind: int, mac: bytes) -> bytes:
    return bytes([NOTICE_IN]) + presence + bytes([kind]) + mac


def frame_push_register(tag: bytes, environment: int, apns_token: bytes) -> bytes:
    return bytes([PUSH_REGISTER]) + tag + bytes([environment]) + var(apns_token)


def frame_room_state(room_token: bytes, state: int, expires_at: int, seconds_remaining: int) -> bytes:
    return bytes([ROOM_STATE]) + room_token + bytes([state]) + struct.pack(">QI", expires_at, seconds_remaining)


def frame_error(code: int, room_token: bytes = bytes(32)) -> bytes:
    """ERROR names the room it is about, or carries 32 zero bytes."""
    return bytes([ERROR]) + struct.pack(">H", code) + room_token
