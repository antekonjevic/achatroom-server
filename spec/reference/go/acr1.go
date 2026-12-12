// Package acr1 is an independent Go implementation of the ACR1 protocol.
// It exists to cross-check spec/test-vectors/acr1.json and is the starting
// point for the relay's frame codec. Written separately from the Python
// reference so that a misreading of the spec shows up as a test failure.
package acr1

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sort"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	QRPrefix        = "ACR1:"
	QRVersion       = 0x01
	PadBlock        = 256
	ProtocolVersion = 1
	ProtocolName    = "Noise_KKpsk2_25519_ChaChaPoly_SHA256"
)

// ---------------------------------------------------------------- primitives

func hmac256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func hkdf32(ikm []byte, info string) []byte {
	k, err := hkdf.Key(sha256.New, ikm, nil, info, 32)
	if err != nil {
		panic(err)
	}
	return k
}

func X25519Public(priv []byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}

func dh(priv, pub []byte) []byte {
	k, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		panic(err)
	}
	p, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		panic(err)
	}
	out, err := k.ECDH(p)
	if err != nil {
		panic(err)
	}
	return out
}

func be64(v uint64) []byte { b := make([]byte, 8); binary.BigEndian.PutUint64(b, v); return b }
func be32(v uint32) []byte { b := make([]byte, 4); binary.BigEndian.PutUint32(b, v); return b }
func be16(v uint16) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, v); return b }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// ------------------------------------------------------------------ pairing

type QRPayload struct {
	PublicKey, Nonce []byte
	CreatedAt        uint64
}

func QREncode(p QRPayload) string {
	raw := cat([]byte{QRVersion}, p.PublicKey, p.Nonce, be64(p.CreatedAt))
	return QRPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func QRDecode(s string) (QRPayload, error) {
	if len(s) < len(QRPrefix) || s[:len(QRPrefix)] != QRPrefix {
		return QRPayload{}, errors.New("not an ACR1 code")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(QRPrefix):])
	if err != nil || len(raw) != 73 || raw[0] != QRVersion {
		return QRPayload{}, errors.New("malformed code")
	}
	return QRPayload{raw[1:33], raw[33:65], binary.BigEndian.Uint64(raw[65:73])}, nil
}

func PairingSecret(pkA, nonceA, pkB, nonceB []byte) []byte {
	type side struct{ pk, n []byte }
	s := []side{{pkA, nonceA}, {pkB, nonceB}}
	sort.Slice(s, func(i, j int) bool { return bytes.Compare(s[i].pk, s[j].pk) < 0 })
	h := sha256.Sum256(cat([]byte("ACR1 pair"), s[0].pk, s[1].pk, s[0].n, s[1].n))
	return h[:]
}

func EmojiIndexes(ps []byte) []int {
	k := hkdf32(ps, "ACR1 emoji")
	bits := int(k[0])<<16 | int(k[1])<<8 | int(k[2])
	return []int{(bits >> 18) & 63, (bits >> 12) & 63, (bits >> 6) & 63, bits & 63}
}

// ------------------------------------------------------------- derivations

type ContactKeys struct{ Tok, Note, PSK []byte }

func KeysFromPS(ps []byte) ContactKeys {
	return ContactKeys{hkdf32(ps, "ACR1 token"), hkdf32(ps, "ACR1 notice"), hkdf32(ps, "ACR1 psk")}
}

// HourWindow is the presence window containing a Unix time.
func HourWindow(unix uint64) uint64 { return unix / 3600 }

// MeetWait is how long a Meet waits on the relay, in seconds.
const MeetWait = 300

// EndedMeetLifetime is how long after a MEET the relay keeps it as an ended Meet, in
// seconds.
const EndedMeetLifetime = 7200

// MeetWindow is the window a Meet is addressed to: the next one. The recipient
// subscribes to its current and next window, so it is subscribed to this one from the
// moment the Meet is sent until the window ends, one to two hours later: throughout
// the wait, and long enough afterwards to be told of a Meet it missed.
func MeetWindow(unix uint64) uint64 { return unix/3600 + 1 }

// NoticeWindows is how many hourly presence tokens a NOTICE carries (30 days).
const NoticeWindows = 720

// Presence is the inbound token for recipientPK in an hourly window. The two
// contacts subscribe to different tokens, so subscriptions cannot be linked.
func (k ContactKeys) Presence(recipientPK []byte, window uint64) []byte {
	return hmac256(k.Tok, cat([]byte("presence"), recipientPK, be64(window)))
}

func (k ContactKeys) PushTag(recipientPK []byte) []byte {
	return hmac256(k.Tok, cat([]byte("push"), recipientPK))
}

func (k ContactKeys) MeetMAC(room []byte) []byte { return hmac256(k.Note, cat([]byte("meet"), room)) }

func (k ContactKeys) ForgetMAC(recipientPK []byte) []byte {
	return hmac256(k.Note, cat([]byte("forget"), recipientPK))
}

func (k ContactKeys) NoticeTokens(recipientPK []byte, window uint64, count int) [][]byte {
	out := make([][]byte, count)
	for i := range out {
		out[i] = k.Presence(recipientPK, window+uint64(i))
	}
	return out
}

// ------------------------------------------------------- inner room messages

const (
	Text       = 0x01
	Leave      = 0x02
	Screenshot = 0x03
	Forget     = 0x04
)

func InnerEncode(t byte, body []byte) []byte {
	f := cat([]byte{t}, be16(uint16(len(body))), body)
	if r := len(f) % PadBlock; r != 0 {
		f = append(f, make([]byte, PadBlock-r)...)
	}
	return f
}

func InnerDecode(pt []byte) (byte, []byte, error) {
	if len(pt) < 3 || len(pt)%PadBlock != 0 {
		return 0, nil, errors.New("bad padding")
	}
	n := int(binary.BigEndian.Uint16(pt[1:3]))
	if 3+n > len(pt) {
		return 0, nil, errors.New("bad padding")
	}
	for _, b := range pt[3+n:] {
		if b != 0 {
			return 0, nil, errors.New("bad padding")
		}
	}
	return pt[0], pt[3 : 3+n], nil
}

// ------------------------------------------------------------ Noise KKpsk2

type CipherState struct {
	K []byte
	N uint64
}

func (c *CipherState) nonce() []byte {
	n := make([]byte, 12)
	binary.LittleEndian.PutUint64(n[4:], c.N)
	return n
}

func (c *CipherState) Encrypt(ad, pt []byte) []byte {
	if c.K == nil {
		return pt
	}
	a, _ := chacha20poly1305.New(c.K)
	out := a.Seal(nil, c.nonce(), pt, ad)
	c.N++
	return out
}

func (c *CipherState) Decrypt(ad, ct []byte) ([]byte, error) {
	if c.K == nil {
		return ct, nil
	}
	a, _ := chacha20poly1305.New(c.K)
	out, err := a.Open(nil, c.nonce(), ct, ad)
	if err != nil {
		return nil, err
	}
	c.N++
	return out, nil
}

func noiseHKDF(ck, ikm []byte, n int) [][]byte {
	temp := hmac256(ck, ikm)
	var out [][]byte
	prev := []byte{}
	for i := 1; i <= n; i++ {
		prev = hmac256(temp, cat(prev, []byte{byte(i)}))
		out = append(out, prev)
	}
	return out
}

type symmetric struct {
	h, ck []byte
	cs    CipherState
}

func newSymmetric() *symmetric {
	var h []byte
	if len(ProtocolName) <= 32 {
		h = make([]byte, 32)
		copy(h, ProtocolName)
	} else {
		s := sha256.Sum256([]byte(ProtocolName))
		h = s[:]
	}
	return &symmetric{h: h, ck: h}
}

func (s *symmetric) mixHash(d []byte) { x := sha256.Sum256(cat(s.h, d)); s.h = x[:] }
func (s *symmetric) mixKey(ikm []byte) {
	o := noiseHKDF(s.ck, ikm, 2)
	s.ck, s.cs = o[0], CipherState{K: o[1]}
}
func (s *symmetric) mixKeyAndHash(ikm []byte) {
	o := noiseHKDF(s.ck, ikm, 3)
	s.ck = o[0]
	s.mixHash(o[1])
	s.cs = CipherState{K: o[2]}
}
func (s *symmetric) encryptAndHash(pt []byte) []byte {
	ct := s.cs.Encrypt(s.h, pt)
	s.mixHash(ct)
	return ct
}
func (s *symmetric) decryptAndHash(ct []byte) ([]byte, error) {
	pt, err := s.cs.Decrypt(s.h, ct)
	if err != nil {
		return nil, err
	}
	s.mixHash(ct)
	return pt, nil
}
func (s *symmetric) split() (CipherState, CipherState) {
	o := noiseHKDF(s.ck, nil, 2)
	return CipherState{K: o[0]}, CipherState{K: o[1]}
}

func RoomPrologue(room []byte, expiresAt uint64) []byte {
	return cat([]byte("ACR1 room"), room, be64(expiresAt))
}

// Handshake runs Noise_KKpsk2_25519_ChaChaPoly_SHA256.
type Handshake struct {
	Initiator         bool
	S, RS, PSK, EPriv []byte
	RE                []byte
	ss                *symmetric
}

func NewHandshake(initiator bool, sPriv, rs, psk, prologue, ePriv []byte) *Handshake {
	h := &Handshake{Initiator: initiator, S: sPriv, RS: rs, PSK: psk, EPriv: ePriv, ss: newSymmetric()}
	sPub := X25519Public(sPriv)
	h.ss.mixHash(prologue)
	if initiator {
		h.ss.mixHash(sPub)
		h.ss.mixHash(rs)
	} else {
		h.ss.mixHash(rs)
		h.ss.mixHash(sPub)
	}
	return h
}

func (h *Handshake) HandshakeHash() []byte { return h.ss.h }

func (h *Handshake) writeE() []byte {
	e := X25519Public(h.EPriv)
	h.ss.mixHash(e)
	h.ss.mixKey(e)
	return e
}

func (h *Handshake) readE(e []byte) {
	h.RE = e
	h.ss.mixHash(e)
	h.ss.mixKey(e)
}

func (h *Handshake) WriteMessage1(payload []byte) []byte {
	e := h.writeE()
	h.ss.mixKey(dh(h.EPriv, h.RS)) // es
	h.ss.mixKey(dh(h.S, h.RS))     // ss
	return cat(e, h.ss.encryptAndHash(payload))
}

func (h *Handshake) ReadMessage1(msg []byte) ([]byte, error) {
	if len(msg) < 48 {
		return nil, errors.New("short message")
	}
	h.readE(msg[:32])
	h.ss.mixKey(dh(h.S, h.RE)) // es
	h.ss.mixKey(dh(h.S, h.RS)) // ss
	return h.ss.decryptAndHash(msg[32:])
}

// WriteMessage2 returns message 2 plus (send, receive) cipher states for the responder.
func (h *Handshake) WriteMessage2(payload []byte) ([]byte, CipherState, CipherState) {
	e := h.writeE()
	h.ss.mixKey(dh(h.EPriv, h.RE)) // ee
	h.ss.mixKey(dh(h.EPriv, h.RS)) // se
	h.ss.mixKeyAndHash(h.PSK)      // psk
	out := cat(e, h.ss.encryptAndHash(payload))
	c1, c2 := h.ss.split()
	return out, c2, c1
}

// ReadMessage2 returns the payload plus (send, receive) cipher states for the initiator.
func (h *Handshake) ReadMessage2(msg []byte) ([]byte, CipherState, CipherState, error) {
	if len(msg) < 48 {
		return nil, CipherState{}, CipherState{}, errors.New("short message")
	}
	h.readE(msg[:32])
	h.ss.mixKey(dh(h.EPriv, h.RE)) // ee
	h.ss.mixKey(dh(h.S, h.RE))     // se
	h.ss.mixKeyAndHash(h.PSK)      // psk
	p, err := h.ss.decryptAndHash(msg[32:])
	if err != nil {
		return nil, CipherState{}, CipherState{}, err
	}
	c1, c2 := h.ss.split()
	return p, c1, c2, nil
}

// --------------------------------------------------------- relay wire frames

const (
	FHello = 0x01 + iota
	FSubscribe
	FMeet
	FJoin
	FData
	FClose
	FNotice
	FPushRegister
	FPushUnregister
	FPing
	FReceived
)

const (
	FMeetIn = 0x81 + iota
	FRoomState
	FDataIn
	FNoticeIn
	FError
	FPong
	FStored
	FMeetEndedIn
)

func varField(b []byte) []byte { return cat(be32(uint32(len(b))), b) }

func FrameHello() []byte { return cat([]byte{FHello}, be16(ProtocolVersion)) }
func FrameSubscribe(tokens ...[]byte) []byte {
	return cat([]byte{FSubscribe}, varField(cat(tokens...)))
}
func FrameMeet(presence, room, mac, recipientPushTag, ownPushTag []byte) []byte {
	return cat([]byte{FMeet}, presence, room, mac, recipientPushTag, ownPushTag)
}
func FrameMeetIn(presence, room, mac []byte) []byte { return cat([]byte{FMeetIn}, presence, room, mac) }
func FrameJoin(room, ownPushTag []byte) []byte      { return cat([]byte{FJoin}, room, ownPushTag) }

// FrameMeetEndedIn tells a phone that a Meet to this token ended unanswered.
func FrameMeetEndedIn(presence, room, mac []byte) []byte {
	return cat([]byte{FMeetEndedIn}, presence, room, mac)
}
func FrameData(room []byte, seq uint64, ct []byte) []byte {
	return cat([]byte{FData}, room, be64(seq), varField(ct))
}
func FrameDataIn(room []byte, seq uint64, ct []byte) []byte {
	return cat([]byte{FDataIn}, room, be64(seq), varField(ct))
}
func FrameReceived(room []byte, seq uint64) []byte { return cat([]byte{FReceived}, room, be64(seq)) }
func FrameStored(room []byte, seq uint64) []byte   { return cat([]byte{FStored}, room, be64(seq)) }
func FrameClose(room []byte) []byte                { return cat([]byte{FClose}, room) }
func FrameNotice(kind byte, mac []byte, tokens [][]byte) []byte {
	return cat([]byte{FNotice}, []byte{kind}, mac, varField(cat(tokens...)))
}
func FrameNoticeIn(presence []byte, kind byte, mac []byte) []byte {
	return cat([]byte{FNoticeIn}, presence, []byte{kind}, mac)
}
func FramePushRegister(tag []byte, env byte, apns []byte) []byte {
	return cat([]byte{FPushRegister}, tag, []byte{env}, varField(apns))
}
func FrameRoomState(room []byte, state byte, expiresAt uint64, remaining uint32) []byte {
	return cat([]byte{FRoomState}, room, []byte{state}, be64(expiresAt), be32(remaining))
}

// FrameError names the room the error is about; pass 32 zero bytes when there is none.
func FrameError(code uint16, room []byte) []byte { return cat([]byte{FError}, be16(code), room) }
