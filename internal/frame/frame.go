// Package frame encodes and decodes ACR1 relay frames (spec/protocol.md, section 7).
//
// One WebSocket binary message carries one frame: a 1-byte code followed by fixed
// fields and at most one length-prefixed field, var(x) = 4-byte big-endian length ‖ x.
//
// Parse is strict and canonical: it accepts a frame only if its fields have exactly the
// lengths the spec gives, and every accepted frame re-encodes to the identical bytes.
// Variable fields are copied, so a parsed frame never aliases the read buffer.
package frame

import (
	"encoding/binary"
	"errors"
)

// Frame codes (spec 7). Client → relay below 0x80, relay → client from 0x81.
const (
	CodeHello          byte = 0x01
	CodeSubscribe      byte = 0x02
	CodeMeet           byte = 0x03
	CodeJoin           byte = 0x04
	CodeData           byte = 0x05
	CodeClose          byte = 0x06
	CodeNotice         byte = 0x07
	CodePushRegister   byte = 0x08
	CodePushUnregister byte = 0x09
	CodePing           byte = 0x0A
	CodeReceived       byte = 0x0B
	CodeMeetIn         byte = 0x81
	CodeRoomState      byte = 0x82
	CodeDataIn         byte = 0x83
	CodeNoticeIn       byte = 0x84
	CodeError          byte = 0x85
	CodePong           byte = 0x86
	CodeStored         byte = 0x87
	CodeMeetEndedIn    byte = 0x88
)

// Limits (spec 7; docs/design.md, section 4).
const (
	MaxFrameSize       = 64 * 1024
	MaxSubscribeTokens = 2000 // 1,000 contacts × 2 windows
	MaxNoticeTokens    = 720  // 30 days of hourly windows
	MinCiphertext      = 16   // the shortest AEAD output: a tag alone
	MaxAPNsToken       = 100  // Apple allows device tokens of up to 100 bytes
)

// Room states in ROOM_STATE (spec 7).
const (
	StateWaiting byte = 1
	StateOpen    byte = 2
	StatePaused  byte = 3
	StateClosed  byte = 4
)

// Error codes in ERROR (spec 7).
const (
	ErrUpdateRequired uint16 = 1
	ErrRoomUnknown    uint16 = 2
	ErrRoomFull       uint16 = 3
	ErrRateLimited    uint16 = 4
	ErrBufferFull     uint16 = 5
	ErrFrameInvalid   uint16 = 6
)

// NoticeForget is the only notice kind ACR1 defines (spec 4).
const NoticeForget byte = 1

// Push environments in PUSH_REGISTER.
const (
	EnvSandbox    byte = 0
	EnvProduction byte = 1
)

// Token is a 32-byte presence token, push tag, room token or MAC.
type Token [32]byte

// Zero is the all-zero token: "no push tag" in MEET and JOIN.
var Zero Token

// ErrInvalid means the bytes are not a well-formed ACR1 frame. The relay answers
// with ERROR 6 and closes the connection.
var ErrInvalid = errors.New("frame invalid")

// Frame is any decoded frame.
type Frame interface {
	// Code is the frame's first byte.
	Code() byte
	// Encode returns the frame's wire bytes.
	Encode() []byte
}

type (
	Hello struct{ Version uint16 }

	Subscribe struct{ Tokens []Token }

	Meet struct {
		Presence         Token
		Room             Token
		MAC              Token
		RecipientPushTag Token // Zero if unknown
		OwnPushTag       Token // the initiator's own, Zero if push is off
	}

	Join struct {
		Room       Token
		OwnPushTag Token // Zero if push is off
	}

	// Data is one message into a room. Seq numbers the sender's DATA in this room from
	// 1, so the relay can drop duplicates and both sides can confirm delivery (spec 8).
	Data struct {
		Room       Token
		Seq        uint64
		Ciphertext []byte
	}

	Close struct{ Room Token }

	Notice struct {
		Kind   byte
		MAC    Token
		Tokens []Token
	}

	PushRegister struct {
		Tag         Token
		Environment byte
		APNsToken   []byte
	}

	PushUnregister struct{ Tag Token }

	Ping struct{}

	// Received confirms every DATA_IN of the room up to and including Seq; the relay
	// then deletes them.
	Received struct {
		Room Token
		Seq  uint64
	}

	MeetIn struct {
		Presence Token
		Room     Token
		MAC      Token
	}

	RoomState struct {
		Room             Token
		State            byte
		ExpiresAt        uint64
		SecondsRemaining uint32
	}

	DataIn struct {
		Room       Token
		Seq        uint64 // the sender's
		Ciphertext []byte
	}

	NoticeIn struct {
		Presence Token
		Kind     byte
		MAC      Token
	}

	// Error names the room it is about, or Zero.
	Error struct {
		Value uint16
		Room  Token
	}

	Pong struct{}

	// Stored confirms that the relay holds every DATA the client sent to the room up to
	// and including Seq; the client stops resending them.
	Stored struct {
		Room Token
		Seq  uint64
	}

	// MeetEndedIn tells a phone that a Meet addressed to one of its presence tokens
	// ended before anyone answered it (spec 4).
	MeetEndedIn struct {
		Presence Token
		Room     Token
		MAC      Token
	}
)

func (Hello) Code() byte          { return CodeHello }
func (Subscribe) Code() byte      { return CodeSubscribe }
func (Meet) Code() byte           { return CodeMeet }
func (Join) Code() byte           { return CodeJoin }
func (Data) Code() byte           { return CodeData }
func (Close) Code() byte          { return CodeClose }
func (Notice) Code() byte         { return CodeNotice }
func (PushRegister) Code() byte   { return CodePushRegister }
func (PushUnregister) Code() byte { return CodePushUnregister }
func (Ping) Code() byte           { return CodePing }
func (Received) Code() byte       { return CodeReceived }
func (MeetIn) Code() byte         { return CodeMeetIn }
func (RoomState) Code() byte      { return CodeRoomState }
func (DataIn) Code() byte         { return CodeDataIn }
func (NoticeIn) Code() byte       { return CodeNoticeIn }
func (Error) Code() byte          { return CodeError }
func (Pong) Code() byte           { return CodePong }
func (Stored) Code() byte         { return CodeStored }
func (MeetEndedIn) Code() byte    { return CodeMeetEndedIn }

// ------------------------------------------------------------------ encoding

type writer []byte

func (w writer) byte_(b byte) writer      { return append(w, b) }
func (w writer) token(t Token) writer     { return append(w, t[:]...) }
func (w writer) u16(v uint16) writer      { return binary.BigEndian.AppendUint16(w, v) }
func (w writer) u32(v uint32) writer      { return binary.BigEndian.AppendUint32(w, v) }
func (w writer) u64(v uint64) writer      { return binary.BigEndian.AppendUint64(w, v) }
func (w writer) varBytes(b []byte) writer { return append(w.u32(uint32(len(b))), b...) }
func (w writer) varTokens(ts []Token) writer {
	w = w.u32(uint32(len(ts) * 32))
	for _, t := range ts {
		w = w.token(t)
	}
	return w
}

func start(code byte, size int) writer { return append(make(writer, 0, size), code) }

func (f Hello) Encode() []byte { return start(CodeHello, 3).u16(f.Version) }
func (f Subscribe) Encode() []byte {
	return start(CodeSubscribe, 5+32*len(f.Tokens)).varTokens(f.Tokens)
}
func (f Meet) Encode() []byte {
	return start(CodeMeet, 161).token(f.Presence).token(f.Room).token(f.MAC).token(f.RecipientPushTag).token(f.OwnPushTag)
}
func (f Join) Encode() []byte { return start(CodeJoin, 65).token(f.Room).token(f.OwnPushTag) }
func (f Data) Encode() []byte {
	return start(CodeData, 45+len(f.Ciphertext)).token(f.Room).u64(f.Seq).varBytes(f.Ciphertext)
}
func (f Close) Encode() []byte { return start(CodeClose, 33).token(f.Room) }
func (f Notice) Encode() []byte {
	return start(CodeNotice, 38+32*len(f.Tokens)).byte_(f.Kind).token(f.MAC).varTokens(f.Tokens)
}
func (f PushRegister) Encode() []byte {
	return start(CodePushRegister, 38+len(f.APNsToken)).token(f.Tag).byte_(f.Environment).varBytes(f.APNsToken)
}
func (f PushUnregister) Encode() []byte { return start(CodePushUnregister, 33).token(f.Tag) }
func (Ping) Encode() []byte             { return []byte{CodePing} }
func (f Received) Encode() []byte       { return start(CodeReceived, 41).token(f.Room).u64(f.Seq) }
func (f MeetIn) Encode() []byte {
	return start(CodeMeetIn, 97).token(f.Presence).token(f.Room).token(f.MAC)
}
func (f RoomState) Encode() []byte {
	return start(CodeRoomState, 46).token(f.Room).byte_(f.State).u64(f.ExpiresAt).u32(f.SecondsRemaining)
}
func (f DataIn) Encode() []byte {
	return start(CodeDataIn, 45+len(f.Ciphertext)).token(f.Room).u64(f.Seq).varBytes(f.Ciphertext)
}
func (f NoticeIn) Encode() []byte {
	return start(CodeNoticeIn, 66).token(f.Presence).byte_(f.Kind).token(f.MAC)
}
func (f Error) Encode() []byte  { return start(CodeError, 35).u16(f.Value).token(f.Room) }
func (Pong) Encode() []byte     { return []byte{CodePong} }
func (f Stored) Encode() []byte { return start(CodeStored, 41).token(f.Room).u64(f.Seq) }
func (f MeetEndedIn) Encode() []byte {
	return start(CodeMeetEndedIn, 97).token(f.Presence).token(f.Room).token(f.MAC)
}

// ------------------------------------------------------------------ decoding

// reader consumes a frame body; any short read marks it failed.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) byte_() byte {
	if b := r.take(1); b != nil {
		return b[0]
	}
	return 0
}

func (r *reader) token() (t Token) {
	copy(t[:], r.take(32))
	return t
}

func (r *reader) u16() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (r *reader) u32() uint32 {
	if b := r.take(4); b != nil {
		return binary.BigEndian.Uint32(b)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if b := r.take(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

// varBytes reads var(x) and returns a copy of x.
func (r *reader) varBytes() []byte {
	n := r.u32()
	if n > MaxFrameSize {
		r.bad = true
		return nil
	}
	b := r.take(int(n))
	if b == nil {
		return nil
	}
	return append([]byte{}, b...)
}

// varTokens reads var(concatenated 32-byte tokens).
func (r *reader) varTokens(max int) []Token {
	n := r.u32()
	if n%32 != 0 || int(n/32) > max {
		r.bad = true
		return nil
	}
	b := r.take(int(n))
	if b == nil {
		return nil
	}
	ts := make([]Token, len(b)/32)
	for i := range ts {
		copy(ts[i][:], b[i*32:])
	}
	return ts
}

// done reports whether the whole body was consumed with no short read.
func (r *reader) done() bool { return !r.bad && len(r.b) == 0 }

// Parse decodes one frame. It returns ErrInvalid for anything that is not exactly a
// well-formed frame: unknown code, wrong length, trailing bytes, a length field that
// disagrees with the data, or a value outside the spec.
func Parse(b []byte) (Frame, error) {
	if len(b) == 0 || len(b) > MaxFrameSize {
		return nil, ErrInvalid
	}
	r := &reader{b: b[1:]}
	var f Frame
	ok := true
	switch b[0] {
	case CodeHello:
		f = Hello{Version: r.u16()}
	case CodeSubscribe:
		f = Subscribe{Tokens: r.varTokens(MaxSubscribeTokens)}
	case CodeMeet:
		f = Meet{Presence: r.token(), Room: r.token(), MAC: r.token(), RecipientPushTag: r.token(), OwnPushTag: r.token()}
	case CodeJoin:
		f = Join{Room: r.token(), OwnPushTag: r.token()}
	case CodeData:
		d := Data{Room: r.token(), Seq: r.u64(), Ciphertext: r.varBytes()}
		ok = d.Seq > 0 && len(d.Ciphertext) >= MinCiphertext
		f = d
	case CodeClose:
		f = Close{Room: r.token()}
	case CodeNotice:
		n := Notice{Kind: r.byte_(), MAC: r.token(), Tokens: r.varTokens(MaxNoticeTokens)}
		ok = n.Kind == NoticeForget && len(n.Tokens) > 0
		f = n
	case CodePushRegister:
		p := PushRegister{Tag: r.token(), Environment: r.byte_(), APNsToken: r.varBytes()}
		ok = p.Environment <= EnvProduction && len(p.APNsToken) > 0 && len(p.APNsToken) <= MaxAPNsToken
		f = p
	case CodePushUnregister:
		f = PushUnregister{Tag: r.token()}
	case CodePing:
		f = Ping{}
	case CodeReceived:
		x := Received{Room: r.token(), Seq: r.u64()}
		ok = x.Seq > 0
		f = x
	case CodeMeetIn:
		f = MeetIn{Presence: r.token(), Room: r.token(), MAC: r.token()}
	case CodeRoomState:
		s := RoomState{Room: r.token(), State: r.byte_(), ExpiresAt: r.u64(), SecondsRemaining: r.u32()}
		ok = s.State >= StateWaiting && s.State <= StateClosed
		f = s
	case CodeDataIn:
		d := DataIn{Room: r.token(), Seq: r.u64(), Ciphertext: r.varBytes()}
		ok = d.Seq > 0 && len(d.Ciphertext) >= MinCiphertext
		f = d
	case CodeNoticeIn:
		n := NoticeIn{Presence: r.token(), Kind: r.byte_(), MAC: r.token()}
		ok = n.Kind == NoticeForget
		f = n
	case CodeError:
		f = Error{Value: r.u16(), Room: r.token()}
	case CodePong:
		f = Pong{}
	case CodeStored:
		x := Stored{Room: r.token(), Seq: r.u64()}
		ok = x.Seq > 0
		f = x
	case CodeMeetEndedIn:
		f = MeetEndedIn{Presence: r.token(), Room: r.token(), MAC: r.token()}
	default:
		return nil, ErrInvalid
	}
	if !ok || !r.done() {
		return nil, ErrInvalid
	}
	return f, nil
}

// FromClient reports whether a frame code may be sent by a client.
func FromClient(code byte) bool { return code >= CodeHello && code <= CodeReceived }
