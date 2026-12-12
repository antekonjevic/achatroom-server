package frame

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// vectors loads spec/test-vectors/acr1.json: the frames plus the derivations they use.
type vectors struct {
	Derivations map[string]any    `json:"derivations"`
	Handshake   map[string]any    `json:"handshake"`
	Transport   []map[string]any  `json:"transport"`
	Frames      map[string]string `json:"frames"`
}

func load(t testing.TB) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../spec/test-vectors/acr1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tok(t testing.TB, s any) Token {
	t.Helper()
	var out Token
	b := unhex(t, s.(string))
	if len(b) != 32 {
		t.Fatalf("token length %d", len(b))
	}
	copy(out[:], b)
	return out
}

// Every frame vector parses, re-encodes to the same bytes, and carries the expected fields.
func TestFrameVectors(t *testing.T) {
	v := load(t)
	d := v.Derivations
	presence := tok(t, d["presence_to_ben_w"])
	room := tok(t, d["room_token"])
	mac := tok(t, d["meet_mac"])
	push := tok(t, d["push_tag_ben"])
	forget := tok(t, d["forget_mac_to_ben"])
	expiresAt := uint64(v.Handshake["expires_at"].(float64))

	want := map[string]Frame{
		"hello":                 Hello{Version: 1},
		"subscribe_ben":         Subscribe{Tokens: []Token{presence, tok(t, d["presence_to_ben_w_plus_1"])}},
		"meet_ana_to_ben":       Meet{Presence: presence, Room: room, MAC: mac, RecipientPushTag: push, OwnPushTag: tok(t, d["push_tag_ana"])},
		"meet_in":               MeetIn{Presence: presence, Room: room, MAC: mac},
		"meet_ended_in":         MeetEndedIn{Presence: presence, Room: room, MAC: mac},
		"join_ben_push_on":      Join{Room: room, OwnPushTag: push},
		"join_push_off":         Join{Room: room, OwnPushTag: Zero},
		"data":                  Data{Room: room, Seq: 2, Ciphertext: unhex(t, v.Transport[0]["ciphertext"].(string))},
		"data_in":               DataIn{Room: room, Seq: 2, Ciphertext: unhex(t, v.Transport[0]["ciphertext"].(string))},
		"received":              Received{Room: room, Seq: 2},
		"stored":                Stored{Room: room, Seq: 2},
		"close":                 Close{Room: room},
		"push_register_ben":     PushRegister{Tag: push, Environment: EnvProduction, APNsToken: bytes.Repeat([]byte{0xaa}, 32)},
		"room_state_open":       RoomState{Room: room, State: StateOpen, ExpiresAt: expiresAt, SecondsRemaining: 3600},
		"error_update_required": Error{Value: ErrUpdateRequired},
		"error_buffer_full":     Error{Value: ErrBufferFull, Room: room},
	}
	for name, raw := range v.Frames {
		t.Run(name, func(t *testing.T) {
			b := unhex(t, raw)
			f, err := Parse(b)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if !bytes.Equal(f.Encode(), b) {
				t.Fatalf("re-encode differs:\n got %x\nwant %x", f.Encode(), b)
			}
			if w, ok := want[name]; ok {
				if !bytes.Equal(w.Encode(), b) {
					t.Fatalf("encoding the expected fields gives %x, want %x", w.Encode(), b)
				}
			}
		})
	}

	// The notice frames carry Ben's tokens for windows w, w+1, w+2 and the Forget MAC.
	n, err := Parse(unhex(t, v.Frames["notice_forget_3_windows"]))
	if err != nil {
		t.Fatal(err)
	}
	notice := n.(Notice)
	if notice.Kind != NoticeForget || notice.MAC != forget || len(notice.Tokens) != 3 || notice.Tokens[0] != presence ||
		notice.Tokens[1] != tok(t, d["presence_to_ben_w_plus_1"]) {
		t.Fatalf("notice fields: %+v", notice)
	}
	ni, err := Parse(unhex(t, v.Frames["notice_in"]))
	if err != nil {
		t.Fatal(err)
	}
	if got := ni.(NoticeIn); got.Presence != notice.Tokens[2] || got.MAC != forget || got.Kind != NoticeForget {
		t.Fatalf("notice_in fields: %+v", got)
	}
	if len(v.Frames) != 18 {
		t.Fatalf("expected 18 frame vectors, have %d", len(v.Frames))
	}
}

// Truncating or extending any vector by one byte makes it invalid.
func TestVectorsWithWrongLengthsAreInvalid(t *testing.T) {
	for name, raw := range load(t).Frames {
		b := unhex(t, raw)
		if _, err := Parse(b[:len(b)-1]); !errors.Is(err, ErrInvalid) && len(b) > 1 {
			t.Errorf("%s truncated: accepted", name)
		}
		if _, err := Parse(append(append([]byte{}, b...), 0)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s extended: accepted", name)
		}
	}
}

func be32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

var (
	seq0 = make([]byte, 8)
	seq1 = []byte{0, 0, 0, 0, 0, 0, 0, 1}
)

func TestRejectsMalformedFrames(t *testing.T) {
	t32 := bytes.Repeat([]byte{7}, 32)
	cases := map[string][]byte{
		"empty":                            {},
		"unknown code 0x00":                {0x00},
		"unknown code 0x0C":                {0x0C},
		"unknown code 0x80":                {0x80},
		"unknown code 0x88":                {0x88},
		"unknown code 0xFF":                {0xFF},
		"hello too short":                  {CodeHello, 0},
		"ping with a body":                 {CodePing, 0},
		"subscribe length not 32k":         cat([]byte{CodeSubscribe}, be32(31), t32[:31]),
		"subscribe length too long":        cat([]byte{CodeSubscribe}, be32(64), t32),
		"subscribe length too short":       cat([]byte{CodeSubscribe}, be32(0), t32),
		"subscribe 2001 tokens":            cat([]byte{CodeSubscribe}, be32(2001*32), bytes.Repeat(t32, 2001)),
		"subscribe huge declared length":   cat([]byte{CodeSubscribe}, []byte{0xFF, 0xFF, 0xFF, 0xE0}),
		"notice with no tokens":            cat([]byte{CodeNotice, NoticeForget}, t32, be32(0)),
		"notice 721 tokens":                cat([]byte{CodeNotice, NoticeForget}, t32, be32(721*32), bytes.Repeat(t32, 721)),
		"notice kind 0":                    cat([]byte{CodeNotice, 0}, t32, be32(32), t32),
		"notice kind 2":                    cat([]byte{CodeNotice, 2}, t32, be32(32), t32),
		"data ciphertext shorter than tag": cat([]byte{CodeData}, t32, seq1, be32(15), t32[:15]),
		"data declared longer than sent":   cat([]byte{CodeData}, t32, seq1, be32(40), t32),
		"data huge declared length":        cat([]byte{CodeData}, t32, seq1, []byte{0xFF, 0xFF, 0xFF, 0xFF}),
		"data without seq":                 cat([]byte{CodeData}, t32, be32(16), t32[:16]),
		"data seq 0":                       cat([]byte{CodeData}, t32, seq0, be32(16), t32[:16]),
		"data_in seq 0":                    cat([]byte{CodeDataIn}, t32, seq0, be32(16), t32[:16]),
		"received seq 0":                   cat([]byte{CodeReceived}, t32, seq0),
		"received without seq":             cat([]byte{CodeReceived}, t32),
		"stored seq 0":                     cat([]byte{CodeStored}, t32, seq0),
		"error without room":               {CodeError, 0, 2},
		"push environment 2":               cat([]byte{CodePushRegister}, t32, []byte{2}, be32(32), t32),
		"push empty apns token":            cat([]byte{CodePushRegister}, t32, []byte{1}, be32(0)),
		"push apns token too long":         cat([]byte{CodePushRegister}, t32, []byte{1}, be32(101), bytes.Repeat([]byte{1}, 101)),
		"room state 0":                     cat([]byte{CodeRoomState}, t32, []byte{0}, make([]byte, 12)),
		"room state 5":                     cat([]byte{CodeRoomState}, t32, []byte{5}, make([]byte, 12)),
		"notice_in kind 2":                 cat([]byte{CodeNoticeIn}, t32, []byte{2}, t32),
		"meet one byte short":              cat([]byte{CodeMeet}, bytes.Repeat(t32, 5)[:159]),
		"meet without own push tag":        cat([]byte{CodeMeet}, bytes.Repeat(t32, 4)),
		"over 64 KB":                       cat([]byte{CodeData}, t32, seq1, be32(MaxFrameSize), make([]byte, MaxFrameSize)),
	}
	for name, b := range cases {
		if f, err := Parse(b); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted as %T", name, f)
		}
	}
}

func TestAcceptsTheLimits(t *testing.T) {
	t32 := bytes.Repeat([]byte{7}, 32)
	cases := map[string][]byte{
		"subscribe 0 tokens":     cat([]byte{CodeSubscribe}, be32(0)),
		"subscribe 2000 tokens":  cat([]byte{CodeSubscribe}, be32(2000*32), bytes.Repeat(t32, 2000)),
		"notice 720 tokens":      cat([]byte{CodeNotice, NoticeForget}, t32, be32(720*32), bytes.Repeat(t32, 720)),
		"data tag only":          cat([]byte{CodeData}, t32, seq1, be32(16), t32[:16]),
		"data the last seq":      cat([]byte{CodeData}, t32, bytes.Repeat([]byte{0xFF}, 8), be32(16), t32[:16]),
		"apns token 100 bytes":   cat([]byte{CodePushRegister}, t32, []byte{0}, be32(100), bytes.Repeat([]byte{1}, 100)),
		"hello from the future":  {CodeHello, 0x00, 0x02},
		"data filling one frame": cat([]byte{CodeData}, t32, seq1, be32(MaxFrameSize-45), make([]byte, MaxFrameSize-45)),
	}
	for name, b := range cases {
		f, err := Parse(b)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !bytes.Equal(f.Encode(), b) {
			t.Errorf("%s: re-encode differs", name)
		}
	}
	if n := len(Notice{Kind: NoticeForget, Tokens: make([]Token, MaxNoticeTokens)}.Encode()); n >= MaxFrameSize {
		t.Errorf("a full notice is %d bytes, over the frame limit", n)
	}
}

// Parsed variable fields must not alias the input: the relay buffers ciphertext
// after the socket's read buffer is reused.
func TestParsedCiphertextIsACopy(t *testing.T) {
	b := cat([]byte{CodeData}, make([]byte, 32), seq1, be32(16), bytes.Repeat([]byte{9}, 16))
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	for i := range b {
		b[i] = 0
	}
	if !bytes.Equal(f.(Data).Ciphertext, bytes.Repeat([]byte{9}, 16)) {
		t.Fatal("ciphertext changed with the input buffer")
	}
}

func TestFromClient(t *testing.T) {
	for code := 0; code < 256; code++ {
		want := code >= 0x01 && code <= 0x0B
		if FromClient(byte(code)) != want {
			t.Errorf("FromClient(%#x) = %v", code, !want)
		}
	}
}

// Parse never panics, and anything it accepts re-encodes to exactly the input.
func FuzzParse(f *testing.F) {
	for _, raw := range load(f).Frames {
		f.Add(unhex(f, raw))
	}
	f.Add([]byte{})
	f.Add([]byte{CodeSubscribe, 0xFF, 0xFF, 0xFF, 0xFF})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := Parse(b)
		if err != nil {
			return
		}
		if !bytes.Equal(fr.Encode(), b) {
			t.Fatalf("accepted %x but re-encodes as %x", b, fr.Encode())
		}
	})
}

// Every frame type round-trips, reports the code it encodes with, and is classified
// correctly as client → relay or relay → client.
func TestEveryFrameTypeRoundTrips(t *testing.T) {
	t1, t2, t3 := Token{1}, Token{2}, Token{3}
	all := []Frame{
		Hello{Version: 1}, Subscribe{Tokens: []Token{t1, t2}}, Meet{t1, t2, t3, Zero, t1}, Join{t1, t2},
		Data{Room: t1, Seq: 1, Ciphertext: make([]byte, 48)}, Close{Room: t1}, Received{Room: t1, Seq: 9},
		Notice{Kind: NoticeForget, MAC: t1, Tokens: []Token{t2}},
		PushRegister{Tag: t1, Environment: EnvSandbox, APNsToken: []byte{1, 2}}, PushUnregister{Tag: t1}, Ping{},
		MeetIn{t1, t2, t3}, RoomState{Room: t1, State: StateClosed, ExpiresAt: 7, SecondsRemaining: 0},
		DataIn{Room: t1, Seq: 3, Ciphertext: make([]byte, 16)}, NoticeIn{Presence: t1, Kind: NoticeForget, MAC: t2},
		Error{Value: ErrRateLimited, Room: t2}, Pong{}, Stored{Room: t1, Seq: 2}, MeetEndedIn{t1, t2, t3},
	}
	seen := map[byte]bool{}
	for _, f := range all {
		b := f.Encode()
		if b[0] != f.Code() {
			t.Errorf("%T encodes with %#x but reports %#x", f, b[0], f.Code())
		}
		g, err := Parse(b)
		if err != nil {
			t.Errorf("%T: %v", f, err)
			continue
		}
		if !bytes.Equal(g.Encode(), b) || g.Code() != f.Code() {
			t.Errorf("%T did not round-trip", f)
		}
		if FromClient(f.Code()) != (f.Code() < 0x80) {
			t.Errorf("%T misclassified", f)
		}
		seen[f.Code()] = true
	}
	if len(seen) != 19 {
		t.Errorf("covered %d frame codes, want 19", len(seen))
	}
}
