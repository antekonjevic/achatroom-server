package acr1

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectors struct {
	EmojiListSHA256 string `json:"emoji_list_sha256"`
	Pairing         struct {
		AnaPriv, AnaPub, AnaNonce, BenPriv, BenPub, BenNonce string
		AnaCreated, BenCreated                               uint64
		QRAna, QRBen, PS                                     string
		EmojiIndexes                                         []int
	}
	Derivations map[string]any
	Handshake   map[string]any
	Transport   []struct {
		From         string `json:"from"`
		Type         byte   `json:"type"`
		Body         string `json:"body"`
		PlaintextLen int    `json:"plaintext_len"`
		Ciphertext   string `json:"ciphertext"`
	}
	InnerPadding []struct {
		Type    byte   `json:"type"`
		Body    string `json:"body"`
		Encoded string `json:"encoded"`
	} `json:"inner_padding"`
	Frames map[string]string
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t *testing.T) (vectors, map[string]any) {
	raw, err := os.ReadFile("../../test-vectors/acr1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(raw, &v)
	p := m["pairing"].(map[string]any)
	v.Pairing.AnaPriv, v.Pairing.AnaPub, v.Pairing.AnaNonce = p["ana_static_private"].(string), p["ana_static_public"].(string), p["ana_nonce"].(string)
	v.Pairing.BenPriv, v.Pairing.BenPub, v.Pairing.BenNonce = p["ben_static_private"].(string), p["ben_static_public"].(string), p["ben_nonce"].(string)
	v.Pairing.AnaCreated, v.Pairing.BenCreated = uint64(p["ana_created_at"].(float64)), uint64(p["ben_created_at"].(float64))
	v.Pairing.QRAna, v.Pairing.QRBen, v.Pairing.PS = p["qr_ana"].(string), p["qr_ben"].(string), p["pairing_secret"].(string)
	for _, x := range p["emoji_indexes"].([]any) {
		v.Pairing.EmojiIndexes = append(v.Pairing.EmojiIndexes, int(x.(float64)))
	}
	return v, m
}

func eq(t *testing.T, name string, got []byte, wantHex string) {
	t.Helper()
	if hex.EncodeToString(got) != wantHex {
		t.Errorf("%s mismatch:\n got  %x\n want %s", name, got, wantHex)
	}
}

func TestVectors(t *testing.T) {
	v, _ := load(t)
	p := v.Pairing

	// emoji list is the one the vectors were generated with
	el, err := os.ReadFile("../../emoji.txt")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.Join(strings.Fields(string(el)), "\n")))
	eq(t, "emoji list", sum[:], v.EmojiListSHA256)

	anaPriv, benPriv := unhex(t, p.AnaPriv), unhex(t, p.BenPriv)
	eq(t, "ana public", X25519Public(anaPriv), p.AnaPub)
	eq(t, "ben public", X25519Public(benPriv), p.BenPub)

	if got := QREncode(QRPayload{unhex(t, p.AnaPub), unhex(t, p.AnaNonce), p.AnaCreated}); got != p.QRAna {
		t.Errorf("qr ana: %s", got)
	}
	scanned, err := QRDecode(p.QRBen)
	if err != nil || !bytes.Equal(scanned.PublicKey, unhex(t, p.BenPub)) {
		t.Fatal("qr decode failed")
	}
	ps := PairingSecret(unhex(t, p.AnaPub), unhex(t, p.AnaNonce), scanned.PublicKey, scanned.Nonce)
	eq(t, "pairing secret", ps, p.PS)
	eq(t, "pairing secret (Ben's side)", PairingSecret(unhex(t, p.BenPub), unhex(t, p.BenNonce), unhex(t, p.AnaPub), unhex(t, p.AnaNonce)), p.PS)
	for i, x := range EmojiIndexes(ps) {
		if x != p.EmojiIndexes[i] {
			t.Errorf("emoji index %d: got %d want %d", i, x, p.EmojiIndexes[i])
		}
	}

	d := v.Derivations
	k := KeysFromPS(ps)
	eq(t, "k_tok", k.Tok, d["k_tok"].(string))
	eq(t, "k_note", k.Note, d["k_note"].(string))
	eq(t, "k_psk", k.PSK, d["k_psk"].(string))
	w := uint64(d["window"].(float64))
	if HourWindow(uint64(d["now"].(float64))) != w {
		t.Error("window")
	}
	if MeetWindow(uint64(d["now"].(float64))) != uint64(d["meet_window"].(float64)) ||
		MeetWindow(uint64(d["late_in_hour"].(float64))) != uint64(d["meet_window_late_in_hour"].(float64)) ||
		uint64(d["meet_window"].(float64)) != w+1 || uint64(d["meet_window_late_in_hour"].(float64)) != w+1 ||
		MeetWindow(w*3600) != w+1 || MeetWindow(w*3600+3599) != w+1 {
		t.Error("meet window")
	}
	anaPK, benPK := unhex(t, p.AnaPub), unhex(t, p.BenPub)
	eq(t, "presence to ben w", k.Presence(benPK, w), d["presence_to_ben_w"].(string))
	eq(t, "presence to ben w+1", k.Presence(benPK, w+1), d["presence_to_ben_w_plus_1"].(string))
	eq(t, "presence to ana w", k.Presence(anaPK, w), d["presence_to_ana_w"].(string))
	if bytes.Equal(k.Presence(anaPK, w), k.Presence(benPK, w)) || bytes.Equal(k.PushTag(anaPK), k.PushTag(benPK)) {
		t.Error("tokens are not directional")
	}
	eq(t, "push tag ben", k.PushTag(benPK), d["push_tag_ben"].(string))
	eq(t, "push tag ana", k.PushTag(anaPK), d["push_tag_ana"].(string))
	room := unhex(t, d["room_token"].(string))
	eq(t, "meet mac", k.MeetMAC(room), d["meet_mac"].(string))
	eq(t, "forget mac", k.ForgetMAC(benPK), d["forget_mac_to_ben"].(string))

	h := v.Handshake
	exp := uint64(h["expires_at"].(float64))
	pro := RoomPrologue(room, exp)
	eq(t, "prologue", pro, h["prologue"].(string))
	ini := NewHandshake(true, anaPriv, unhex(t, p.BenPub), k.PSK, pro, unhex(t, h["initiator_ephemeral_private"].(string)))
	res := NewHandshake(false, benPriv, unhex(t, p.AnaPub), k.PSK, pro, unhex(t, h["responder_ephemeral_private"].(string)))
	m1 := ini.WriteMessage1(nil)
	eq(t, "message 1", m1, h["message_1"].(string))
	if _, err := res.ReadMessage1(m1); err != nil {
		t.Fatal(err)
	}
	m2, resSend, resRecv := res.WriteMessage2(nil)
	eq(t, "message 2", m2, h["message_2"].(string))
	_, iniSend, iniRecv, err := ini.ReadMessage2(m2)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "handshake hash", ini.HandshakeHash(), h["handshake_hash"].(string))
	eq(t, "initiator send key", iniSend.K, h["initiator_send_key"].(string))
	eq(t, "initiator receive key", iniRecv.K, h["initiator_receive_key"].(string))

	for i, m := range v.Transport {
		body := unhex(t, m.Body)
		pt := InnerEncode(m.Type, body)
		if len(pt) != m.PlaintextLen {
			t.Errorf("transport %d plaintext len %d", i, len(pt))
		}
		send, recv := &iniSend, &resRecv
		if m.From == "responder" {
			send, recv = &resSend, &iniRecv
		}
		ct := send.Encrypt(nil, pt)
		eq(t, "transport ciphertext", ct, m.Ciphertext)
		back, err := recv.Decrypt(nil, ct)
		if err != nil {
			t.Fatal(err)
		}
		typ, b, err := InnerDecode(back)
		if err != nil || typ != m.Type || !bytes.Equal(b, body) {
			t.Errorf("transport %d round trip", i)
		}
	}

	for _, ip := range v.InnerPadding {
		eq(t, "inner padding", InnerEncode(ip.Type, unhex(t, ip.Body)), ip.Encoded)
	}

	f := v.Frames
	pw := k.Presence(benPK, w)
	zero := make([]byte, 32)
	eq(t, "frame hello", FrameHello(), f["hello"])
	eq(t, "frame subscribe", FrameSubscribe(pw, k.Presence(benPK, w+1)), f["subscribe_ben"])
	eq(t, "frame meet", FrameMeet(pw, room, k.MeetMAC(room), k.PushTag(benPK), k.PushTag(anaPK)), f["meet_ana_to_ben"])
	eq(t, "frame meet in", FrameMeetIn(pw, room, k.MeetMAC(room)), f["meet_in"])
	eq(t, "frame meet ended in", FrameMeetEndedIn(pw, room, k.MeetMAC(room)), f["meet_ended_in"])
	eq(t, "frame join push on", FrameJoin(room, k.PushTag(benPK)), f["join_ben_push_on"])
	eq(t, "frame join push off", FrameJoin(room, zero), f["join_push_off"])
	eq(t, "frame data", FrameData(room, 2, unhex(t, v.Transport[0].Ciphertext)), f["data"])
	eq(t, "frame data in", FrameDataIn(room, 2, unhex(t, v.Transport[0].Ciphertext)), f["data_in"])
	eq(t, "frame received", FrameReceived(room, 2), f["received"])
	eq(t, "frame stored", FrameStored(room, 2), f["stored"])
	eq(t, "frame close", FrameClose(room), f["close"])
	eq(t, "frame notice", FrameNotice(1, k.ForgetMAC(benPK), k.NoticeTokens(benPK, w, 3)), f["notice_forget_3_windows"])
	eq(t, "frame notice in", FrameNoticeIn(k.Presence(benPK, w+2), 1, k.ForgetMAC(benPK)), f["notice_in"])
	if n := len(FrameNotice(1, k.ForgetMAC(benPK), k.NoticeTokens(benPK, w, NoticeWindows))); n >= 64*1024 {
		t.Errorf("full notice frame %d bytes exceeds 64 KB", n)
	}
	eq(t, "frame push register", FramePushRegister(k.PushTag(benPK), 1, bytes.Repeat([]byte{0xaa}, 32)), f["push_register_ben"])
	eq(t, "frame room state", FrameRoomState(room, 2, exp, 3600), f["room_state_open"])
	eq(t, "frame error", FrameError(1, zero), f["error_update_required"])
	eq(t, "frame error with room", FrameError(5, room), f["error_buffer_full"])
}

func TestWrongPSKFails(t *testing.T) {
	v, _ := load(t)
	p := v.Pairing
	k := KeysFromPS(unhex(t, p.PS))
	pro := RoomPrologue(make([]byte, 32), 1)
	e1, e2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	ini := NewHandshake(true, unhex(t, p.AnaPriv), unhex(t, p.BenPub), k.PSK, pro, e1)
	res := NewHandshake(false, unhex(t, p.BenPriv), unhex(t, p.AnaPub), bytes.Repeat([]byte{9}, 32), pro, e2)
	m1 := ini.WriteMessage1(nil)
	if _, err := res.ReadMessage1(m1); err != nil {
		t.Fatal(err)
	}
	m2, _, _ := res.WriteMessage2(nil)
	if _, _, _, err := ini.ReadMessage2(m2); err == nil {
		t.Fatal("wrong PSK accepted")
	}
}

func TestWrongPrologueFails(t *testing.T) {
	v, _ := load(t)
	p := v.Pairing
	k := KeysFromPS(unhex(t, p.PS))
	e1 := bytes.Repeat([]byte{1}, 32)
	ini := NewHandshake(true, unhex(t, p.AnaPriv), unhex(t, p.BenPub), k.PSK, RoomPrologue(make([]byte, 32), 1), e1)
	res := NewHandshake(false, unhex(t, p.BenPriv), unhex(t, p.AnaPub), k.PSK, RoomPrologue(make([]byte, 32), 2), e1)
	if _, err := res.ReadMessage1(ini.WriteMessage1(nil)); err == nil {
		t.Fatal("different expiry accepted")
	}
}

func TestTamperedCiphertextFails(t *testing.T) {
	c := CipherState{K: bytes.Repeat([]byte{7}, 32)}
	ct := c.Encrypt(nil, InnerEncode(Text, []byte("hello")))
	ct[5] ^= 1
	r := CipherState{K: bytes.Repeat([]byte{7}, 32)}
	if _, err := r.Decrypt(nil, ct); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}
