package acr1

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestCacophonyKKpsk2 checks the Noise layer against the third-party
// cacophony vector for Noise_KKpsk2_25519_ChaChaPoly_SHA256.
func TestCacophonyKKpsk2(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/noise-kkpsk2-cacophony.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vector struct {
			InitPrologue     string   `json:"init_prologue"`
			InitPSKs         []string `json:"init_psks"`
			InitStatic       string   `json:"init_static"`
			InitEphemeral    string   `json:"init_ephemeral"`
			InitRemoteStatic string   `json:"init_remote_static"`
			RespPrologue     string   `json:"resp_prologue"`
			RespPSKs         []string `json:"resp_psks"`
			RespStatic       string   `json:"resp_static"`
			RespEphemeral    string   `json:"resp_ephemeral"`
			RespRemoteStatic string   `json:"resp_remote_static"`
			HandshakeHash    string   `json:"handshake_hash"`
			Messages         []struct {
				Payload    string `json:"payload"`
				Ciphertext string `json:"ciphertext"`
			} `json:"messages"`
		} `json:"vector"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	v := f.Vector
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	ini := NewHandshake(true, h(v.InitStatic), h(v.InitRemoteStatic), h(v.InitPSKs[0]), h(v.InitPrologue), h(v.InitEphemeral))
	res := NewHandshake(false, h(v.RespStatic), h(v.RespRemoteStatic), h(v.RespPSKs[0]), h(v.RespPrologue), h(v.RespEphemeral))
	m := v.Messages

	c := ini.WriteMessage1(h(m[0].Payload))
	eq(t, "message 1", c, m[0].Ciphertext)
	if p, err := res.ReadMessage1(c); err != nil || !bytes.Equal(p, h(m[0].Payload)) {
		t.Fatal("responder could not read message 1")
	}
	c, resSend, resRecv := res.WriteMessage2(h(m[1].Payload))
	eq(t, "message 2", c, m[1].Ciphertext)
	p, iniSend, iniRecv, err := ini.ReadMessage2(c)
	if err != nil || !bytes.Equal(p, h(m[1].Payload)) {
		t.Fatal("initiator could not read message 2")
	}
	eq(t, "handshake hash", ini.HandshakeHash(), v.HandshakeHash)

	for i, msg := range m[2:] {
		send, recv := &iniSend, &resRecv
		if i%2 == 1 {
			send, recv = &resSend, &iniRecv
		}
		ct := send.Encrypt(nil, h(msg.Payload))
		eq(t, "transport", ct, msg.Ciphertext)
		if pt, err := recv.Decrypt(nil, ct); err != nil || !bytes.Equal(pt, h(msg.Payload)) {
			t.Fatalf("transport %d decrypt", i+3)
		}
	}
}
