package frame

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"
)

// TestWriteCorpus writes a corpus of 50,000 frames judged by this codec, for the
// differential check in the iPhone app's tests: the app's Swift codec must reach the
// same verdict on every one. Valid frames are mutated by one byte about half
// the time, so both verdicts are well represented. Runs only when asked:
//
//	ACR_WRITE_CORPUS=/tmp/corpus.json go test ./internal/frame -run TestWriteCorpus
func TestWriteCorpus(t *testing.T) {
	path := os.Getenv("ACR_WRITE_CORPUS")
	if path == "" {
		t.Skip("set ACR_WRITE_CORPUS to write the differential corpus")
	}
	rng := rand.New(rand.NewPCG(1, 2))
	tok := func() (t Token) {
		for i := range t {
			t[i] = byte(rng.IntN(4)) // few values, so zero and repeated tokens occur
		}
		return t
	}
	blob := func(lo, hi int) []byte {
		b := make([]byte, lo+rng.IntN(hi-lo+1))
		for i := range b {
			b[i] = byte(rng.IntN(256))
		}
		return b
	}
	toks := func(lo, hi int) []Token {
		ts := make([]Token, lo+rng.IntN(hi-lo+1))
		for i := range ts {
			ts[i] = tok()
		}
		return ts
	}
	gen := func() Frame {
		seq := func() uint64 { return []uint64{0, 1, 2, rng.Uint64()}[rng.IntN(4)] }
		switch rng.IntN(19) {
		case 0:
			return Hello{Version: uint16(rng.IntN(4))}
		case 1:
			return Subscribe{Tokens: toks(0, 3)}
		case 2:
			return Meet{tok(), tok(), tok(), tok(), tok()}
		case 3:
			return Join{tok(), tok()}
		case 4:
			return Data{Room: tok(), Seq: seq(), Ciphertext: blob(14, 40)}
		case 5:
			return Close{Room: tok()}
		case 6:
			return Notice{Kind: byte(rng.IntN(3)), MAC: tok(), Tokens: toks(0, 3)}
		case 7:
			return PushRegister{Tag: tok(), Environment: byte(rng.IntN(3)), APNsToken: blob(0, 102)}
		case 8:
			return PushUnregister{Tag: tok()}
		case 9:
			return Ping{}
		case 10:
			return MeetIn{tok(), tok(), tok()}
		case 11:
			return RoomState{Room: tok(), State: byte(rng.IntN(6)), ExpiresAt: rng.Uint64(), SecondsRemaining: rng.Uint32()}
		case 12:
			return DataIn{Room: tok(), Seq: seq(), Ciphertext: blob(14, 40)}
		case 13:
			return NoticeIn{Presence: tok(), Kind: byte(rng.IntN(3)), MAC: tok()}
		case 14:
			return Error{Value: uint16(rng.IntN(10)), Room: tok()}
		case 15:
			return Received{Room: tok(), Seq: seq()}
		case 16:
			return Stored{Room: tok(), Seq: seq()}
		case 17:
			return MeetEndedIn{tok(), tok(), tok()}
		default:
			return Pong{}
		}
	}
	type entry struct {
		Hex   string `json:"hex"`
		Valid bool   `json:"valid"`
	}
	out := make([]entry, 0, 50_000)
	valid := 0
	for i := 0; i < 50_000; i++ {
		b := gen().Encode()
		switch i % 5 {
		case 0:
			b[rng.IntN(len(b))] = byte(rng.IntN(256))
		case 1:
			j := rng.IntN(len(b) + 1)
			b = append(b[:j:j], append([]byte{byte(rng.IntN(256))}, b[j:]...)...)
		case 2:
			if len(b) > 1 {
				j := rng.IntN(len(b))
				b = append(b[:j:j], b[j+1:]...)
			}
		}
		f, err := Parse(b)
		if err == nil {
			valid++
			if !bytes.Equal(f.Encode(), b) {
				t.Fatalf("accepted %x but re-encodes differently", b)
			}
		}
		out = append(out, entry{hex.EncodeToString(b), err == nil})
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %d frames (%d valid) to %s", len(out), valid, path)
}
