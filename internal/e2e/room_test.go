// Package e2e runs whole rooms through the real relay over real WebSockets, with both
// phones played by the independent Go reference implementation in spec/reference/go.
// Client frames are built by the reference's encoder, so the relay's codec is checked
// against a second reading of the spec, and every room message is real Noise
// KKpsk2 ciphertext.
package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	acr1 "github.com/antekonjevic/achatroom-server/spec/reference/go"

	"github.com/antekonjevic/achatroom-server/internal/frame"
	"github.com/antekonjevic/achatroom-server/internal/relay"
	"github.com/antekonjevic/achatroom-server/internal/server"
)

// ------------------------------------------------------------------ relay

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type push struct {
	device []byte
	env    byte
}

type pusher struct{ pushes chan push }

func (p *pusher) Push(device []byte, env byte) {
	p.pushes <- push{append([]byte(nil), device...), env}
}

type world struct {
	t      *testing.T
	clock  *clock
	hub    *relay.Hub
	pusher *pusher
	url    string
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, clock: &clock{t: time.Unix(1_795_000_000, 0)}, pusher: &pusher{make(chan push, 16)}}
	w.hub = relay.New(relay.DefaultConfig(), relay.DefaultLimits(), w.clock.now, w.pusher)
	srv := httptest.NewServer(server.New(w.hub, server.DefaultConfig()).Handler())
	t.Cleanup(srv.Close)
	w.url = "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1"
	return w
}

// window is the current hourly presence window by the relay's clock.
func (w *world) window() uint64 { return uint64(w.clock.now().Unix() / 3600) }

// tick advances the relay's clock and runs its timers.
func (w *world) tick(d time.Duration) {
	w.clock.advance(d)
	w.hub.Tick()
}

func (w *world) waitConnections(n int) {
	w.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for w.hub.Stats().Connections != n {
		if time.Now().After(deadline) {
			w.t.Fatalf("connections %d, want %d", w.hub.Stats().Connections, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (w *world) expectPush(device []byte) {
	w.t.Helper()
	select {
	case p := <-w.pusher.pushes:
		if !bytes.Equal(p.device, device) || p.env != frame.EnvProduction {
			w.t.Fatalf("push to %x/%d", p.device, p.env)
		}
	case <-time.After(5 * time.Second):
		w.t.Fatal("no push")
	}
}

// ------------------------------------------------------------------ phones

type phone struct {
	t      *testing.T
	name   string
	priv   []byte
	pk     []byte
	keys   acr1.ContactKeys // for the single contact in these tests
	peerPK []byte
	ws     *websocket.Conn

	send, recv acr1.CipherState

	// Delivery in the one room these tests use (spec 8).
	seq      uint64            // the last DATA this phone numbered
	sent     map[uint64][]byte // its DATA frames, until the relay has STORED them
	stored   uint64            // the highest Seq the relay confirmed holding
	got      uint64            // the last DATA_IN taken in, in order
	holdAcks bool              // read without confirming, as if the socket died first
}

func newPhone(t *testing.T, name string) *phone {
	priv := random(t, 32)
	return &phone{t: t, name: name, priv: priv, pk: acr1.X25519Public(priv), sent: map[uint64][]byte{}}
}

func random(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// connect opens a socket and says HELLO.
func (p *phone) connect(w *world) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, w.url, nil)
	if err != nil {
		p.t.Fatal(err)
	}
	ws.SetReadLimit(frame.MaxFrameSize)
	p.t.Cleanup(func() { ws.CloseNow() })
	p.ws = ws
	p.write(acr1.FrameHello())
}

// drop loses the socket without a goodbye, as when a phone goes out of coverage.
func (p *phone) drop() { p.ws.CloseNow() }

func (p *phone) write(b []byte) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.ws.Write(ctx, websocket.MessageBinary, b); err != nil {
		p.t.Fatalf("%s write: %v", p.name, err)
	}
}

// read returns the next frame, taking in STORED on the way as the app does: what the
// relay holds needs no resending.
func (p *phone) read() frame.Frame {
	p.t.Helper()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, b, err := p.ws.Read(ctx)
		cancel()
		if err != nil {
			p.t.Fatalf("%s read: %v", p.name, err)
		}
		f, err := frame.Parse(b)
		if err != nil {
			p.t.Fatalf("%s got an invalid frame %x", p.name, b)
		}
		s, ok := f.(frame.Stored)
		if !ok {
			return f
		}
		if s.Seq > p.seq {
			p.t.Fatalf("%s: relay stored %d, but only %d were sent", p.name, s.Seq, p.seq)
		}
		for n := p.stored + 1; n <= s.Seq; n++ {
			delete(p.sent, n)
		}
		p.stored = max(p.stored, s.Seq)
	}
}

// sendData numbers a DATA and keeps it until the relay has stored it.
func (p *phone) sendData(room, ct []byte) {
	p.t.Helper()
	p.seq++
	p.sent[p.seq] = acr1.FrameData(room, p.seq, ct)
	p.write(p.sent[p.seq])
}

// resend writes, in order, every DATA the relay has not confirmed holding.
func (p *phone) resend() {
	p.t.Helper()
	for n := p.stored + 1; n <= p.seq; n++ {
		p.write(p.sent[n])
	}
}

// sync proves the relay has handled everything sent so far and that nothing else
// was waiting for this phone.
func (p *phone) sync() {
	p.t.Helper()
	p.write([]byte{acr1.FPing})
	if f := p.read(); f.Code() != frame.CodePong {
		p.t.Fatalf("%s expected PONG, got %T %+v", p.name, f, f)
	}
}

func (p *phone) state(room []byte, want byte) frame.RoomState {
	p.t.Helper()
	s, ok := p.read().(frame.RoomState)
	if !ok || !bytes.Equal(s.Room[:], room) || s.State != want {
		p.t.Fatalf("%s expected room state %d, got %#v", p.name, want, s)
	}
	return s
}

// dataIn returns the next new message: one the relay sends again (Seq already taken
// in) is dropped, as the app does, and a gap would be a relay fault. Each is confirmed
// with RECEIVED unless holdAcks is set.
func (p *phone) dataIn(room []byte) []byte {
	p.t.Helper()
	for {
		d, ok := p.read().(frame.DataIn)
		if !ok || !bytes.Equal(d.Room[:], room) {
			p.t.Fatalf("%s expected DATA_IN, got %#v", p.name, d)
		}
		if d.Seq > p.got+1 {
			p.t.Fatalf("%s: DATA_IN %d after %d, a gap", p.name, d.Seq, p.got)
		}
		if !p.holdAcks {
			p.write(acr1.FrameReceived(room, d.Seq))
		}
		if d.Seq <= p.got {
			continue
		}
		p.got = d.Seq
		return d.Ciphertext
	}
}

// subscribe listens on this and the next hour's presence tokens, as the app does.
func (p *phone) subscribe(w *world) {
	win := w.window()
	p.write(acr1.FrameSubscribe(p.keys.Presence(p.pk, win), p.keys.Presence(p.pk, win+1)))
}

// sendText seals a TEXT message and returns the ciphertext the relay will see.
func (p *phone) sendText(room []byte, text string) []byte {
	body := append(random(p.t, 16), text...)
	ct := p.send.Encrypt(nil, acr1.InnerEncode(acr1.Text, body))
	p.sendData(room, ct)
	return ct
}

func (p *phone) open(ct []byte) (byte, []byte) {
	p.t.Helper()
	pt, err := p.recv.Decrypt(nil, ct)
	if err != nil {
		p.t.Fatalf("%s cannot decrypt: %v", p.name, err)
	}
	typ, body, err := acr1.InnerDecode(pt)
	if err != nil {
		p.t.Fatalf("%s: %v", p.name, err)
	}
	return typ, body
}

func (p *phone) expectText(room []byte, want string) {
	p.t.Helper()
	typ, body := p.open(p.dataIn(room))
	if typ != acr1.Text || string(body[16:]) != want {
		p.t.Fatalf("%s read type %d %q, want %q", p.name, typ, body, want)
	}
}

// pair runs the in-person QR exchange: each phone scans the other's code.
func pair(t *testing.T, a, b *phone, createdAt uint64) {
	na, nb := random(t, 32), random(t, 32)
	codeA := acr1.QREncode(acr1.QRPayload{PublicKey: a.pk, Nonce: na, CreatedAt: createdAt})
	codeB := acr1.QREncode(acr1.QRPayload{PublicKey: b.pk, Nonce: nb, CreatedAt: createdAt})
	scannedByA, err1 := acr1.QRDecode(codeB)
	scannedByB, err2 := acr1.QRDecode(codeA)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	psA := acr1.PairingSecret(a.pk, na, scannedByA.PublicKey, scannedByA.Nonce)
	psB := acr1.PairingSecret(b.pk, nb, scannedByB.PublicKey, scannedByB.Nonce)
	if !bytes.Equal(psA, psB) || !slicesEqual(acr1.EmojiIndexes(psA), acr1.EmojiIndexes(psB)) {
		t.Fatal("the two phones disagree on the pairing")
	}
	a.keys, a.peerPK = acr1.KeysFromPS(psA), scannedByA.PublicKey
	b.keys, b.peerPK = acr1.KeysFromPS(psB), scannedByB.PublicKey
}

func slicesEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ------------------------------------------------------------------ the room

// TestWholeRoom follows one room from pairing to Forget: push to an offline phone, the
// Noise handshake over DATA, padded messages both ways, a dropped connection with
// buffering and reconnect, LEAVE, and a Forget notice stored for an offline phone.
func TestWholeRoom(t *testing.T) {
	w := newWorld(t)
	ana, ben := newPhone(t, "ana"), newPhone(t, "ben")
	pair(t, ana, ben, uint64(w.clock.now().Unix()))
	benDevice, anaDevice := []byte{0xAB, 0xCD, 0xEF}, []byte{0xA1, 0xA2}

	// Ben registers for push and goes to the background.
	ben.connect(w)
	ben.write(acr1.FramePushRegister(ben.keys.PushTag(ben.pk), frame.EnvProduction, benDevice))
	ben.subscribe(w)
	ben.sync()
	ben.drop()
	w.waitConnections(0)

	// Ana invites him. Nobody is listening, so the relay pushes Ben's phone.
	// The Meet is addressed to the next hour's token, which Ben's phone listens on already.
	ana.connect(w)
	ana.write(acr1.FramePushRegister(ana.keys.PushTag(ana.pk), frame.EnvProduction, anaDevice))
	ana.subscribe(w)
	room := random(t, 32)
	meet := acr1.FrameMeet(ana.keys.Presence(ana.peerPK, acr1.MeetWindow(uint64(w.clock.now().Unix()))), room,
		ana.keys.MeetMAC(room), ana.keys.PushTag(ana.peerPK), ana.keys.PushTag(ana.pk))
	ana.write(meet)
	waiting := ana.state(room, frame.StateWaiting)
	if want := uint64(w.clock.now().Unix() + 3600); waiting.ExpiresAt != want || waiting.SecondsRemaining != 3600 {
		t.Fatalf("waiting room %+v, want expiry %d", waiting, want)
	}
	w.expectPush(benDevice)

	// The push wakes Ben's app: it subscribes and finds the stored Meet.
	w.tick(30 * time.Second)
	ben.connect(w)
	ben.subscribe(w)
	in, ok := ben.read().(frame.MeetIn)
	if !ok || !bytes.Equal(in.Room[:], room) {
		t.Fatalf("ben expected MEET_IN, got %#v", in)
	}
	if !hmac.Equal(in.MAC[:], ben.keys.MeetMAC(room)) {
		t.Fatal("Meet MAC does not verify")
	}
	ben.write(acr1.FrameJoin(room, ben.keys.PushTag(ben.pk)))
	openA, openB := ana.state(room, frame.StateOpen), ben.state(room, frame.StateOpen)
	if openA.ExpiresAt != waiting.ExpiresAt || openB.ExpiresAt != waiting.ExpiresAt || openB.SecondsRemaining != 3570 {
		t.Fatalf("open states %+v %+v", openA, openB)
	}

	// Noise KKpsk2, bound to this room and its expiry through the prologue.
	prologue := acr1.RoomPrologue(room, openB.ExpiresAt)
	hsA := acr1.NewHandshake(true, ana.priv, ana.peerPK, ana.keys.PSK, prologue, random(t, 32))
	hsB := acr1.NewHandshake(false, ben.priv, ben.peerPK, ben.keys.PSK, prologue, random(t, 32))
	msg1 := hsA.WriteMessage1(nil)
	ana.sendData(room, msg1)
	if _, err := hsB.ReadMessage1(ben.dataIn(room)); err != nil {
		t.Fatalf("message 1: %v", err)
	}
	msg2, bSend, bRecv := hsB.WriteMessage2(nil)
	ben.sendData(room, msg2)
	_, aSend, aRecv, err := hsA.ReadMessage2(ana.dataIn(room))
	if err != nil {
		t.Fatalf("message 2: %v", err)
	}
	if len(msg1) != 48 || len(msg2) != 48 {
		t.Fatalf("handshake messages %d and %d bytes, want 48", len(msg1), len(msg2))
	}
	ana.send, ana.recv, ben.send, ben.recv = aSend, aRecv, bSend, bRecv

	// Messages both ways. Padding hides length: short texts all look the same.
	short := []string{"hi", "are you at the café?", "😀"}
	for _, text := range short {
		if ct := ana.sendText(room, text); len(ct) != 256+16 {
			t.Fatalf("%q sealed to %d bytes", text, len(ct))
		}
		ben.expectText(room, text)
	}
	long := strings.Repeat("ž", 200) // 400 bytes of UTF-8
	if ct := ben.sendText(room, long); len(ct) != 512+16 {
		t.Fatalf("long text sealed to %d bytes", len(ct))
	}
	ana.expectText(room, long)

	// Ana loses coverage. After the grace Ben sees her paused; his messages wait, and
	// the first one pushes her phone.
	ana.drop()
	w.waitConnections(1)
	w.tick(10 * time.Second)
	ben.state(room, frame.StatePaused)
	queued := []string{"still there?", "I'll wait", "ok"}
	for _, text := range queued {
		ben.sendText(room, text)
	}
	ben.sync() // buffered, so nothing comes back
	w.expectPush(anaDevice)

	// She reconnects by repeating her MEET and gets them in order. The relay first
	// tells her it holds all she sent, so she has nothing to resend.
	ana.connect(w)
	ana.subscribe(w)
	ana.write(meet)
	for _, text := range queued {
		ana.expectText(room, text)
	}
	ana.state(room, frame.StateOpen)
	ben.state(room, frame.StateOpen)
	if ana.stored != ana.seq || len(ana.sent) != 0 {
		t.Fatalf("ana: relay holds %d of %d", ana.stored, ana.seq)
	}
	ana.sendText(room, "back")
	ben.expectText(room, "back")

	// Ben's phone switches networks. His old socket is dead to him but still open as
	// far as the relay knows. He reads one more message there, never confirms it, and
	// connects again: the new socket takes his place at once, the message comes again,
	// and he drops the repeat by its Seq.
	ben.sync() // his confirmations so far have reached the relay
	ana.sendText(room, "where are you now?")
	ben.holdAcks = true
	ben.expectText(room, "where are you now?")
	ben.holdAcks = false
	oldBen := ben.ws
	ben.connect(w)
	ben.subscribe(w)
	ben.write(acr1.FrameJoin(room, ben.keys.PushTag(ben.pk)))
	if d, ok := ben.read().(frame.DataIn); !ok || d.Seq != ben.got {
		t.Fatalf("ben expected the unconfirmed message again, got %#v", d)
	}
	ben.write(acr1.FrameReceived(room, ben.got))
	ben.state(room, frame.StateOpen)
	ana.state(room, frame.StateOpen)
	ana.sendText(room, "on the train?")
	ben.expectText(room, "on the train?")
	// The old socket holds no place in the room any more.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := oldBen.Write(ctx, websocket.MessageBinary, acr1.FrameData(room, ben.seq+1, random(t, 272))); err != nil {
		t.Fatal(err)
	}
	if _, b, err := oldBen.Read(ctx); err != nil || !bytes.Equal(b, acr1.FrameError(frame.ErrRoomUnknown, room)) {
		t.Fatalf("old socket got %x, %v", b, err)
	}
	oldBen.CloseNow()
	w.waitConnections(2)

	// One of Ana's messages is lost on the way: she wrote it into a socket that had
	// already died. (Here she seals and numbers it but it never reaches the relay.)
	// After she reconnects, the relay's STORED shows what it lacks and she resends it.
	body := append(random(t, 16), "lost and found"...)
	ana.seq++
	ana.sent[ana.seq] = acr1.FrameData(room, ana.seq, ana.send.Encrypt(nil, acr1.InnerEncode(acr1.Text, body)))
	ana.drop()
	ana.connect(w)
	ana.subscribe(w)
	ana.write(meet)
	ana.state(room, frame.StateOpen)
	ben.state(room, frame.StateOpen)
	if ana.stored != ana.seq-1 {
		t.Fatalf("ana: relay holds %d, want %d", ana.stored, ana.seq-1)
	}
	ana.resend()
	ben.expectText(room, "lost and found")
	ana.sync()
	if len(ana.sent) != 0 {
		t.Fatalf("ana still keeps %d unconfirmed messages", len(ana.sent))
	}

	// Ben leaves: LEAVE inside the room, then CLOSE to the relay.
	ben.sendData(room, ben.send.Encrypt(nil, acr1.InnerEncode(acr1.Leave, nil)))
	ben.write(acr1.FrameClose(room))
	if typ, _ := ana.open(ana.dataIn(room)); typ != acr1.Leave {
		t.Fatalf("ana read type %d, want LEAVE", typ)
	}
	ana.state(room, frame.StateClosed)
	ben.state(room, frame.StateClosed)
	ben.write(acr1.FrameData(room, ben.seq+1, random(t, 272)))
	if e, ok := ben.read().(frame.Error); !ok || e.Value != frame.ErrRoomUnknown || !bytes.Equal(e.Room[:], room) {
		t.Fatalf("DATA after close: %#v", e)
	}
	if s := w.hub.Stats(); s.Rooms != 0 {
		t.Fatalf("%d rooms left on the relay", s.Rooms)
	}

	// Later Ana forgets Ben while he is offline. The notice waits for him, is delivered
	// once, and proves it came from Ana.
	ben.drop()
	w.waitConnections(1)
	w.tick(2 * time.Hour)
	ana.write(acr1.FrameNotice(frame.NoticeForget, ana.keys.ForgetMAC(ana.peerPK),
		ana.keys.NoticeTokens(ana.peerPK, w.window(), acr1.NoticeWindows)))
	ana.sync()
	w.tick(3 * 24 * time.Hour)
	ben.connect(w)
	ben.subscribe(w)
	n, ok := ben.read().(frame.NoticeIn)
	if !ok || n.Kind != frame.NoticeForget || !bytes.Equal(n.Presence[:], ben.keys.Presence(ben.pk, w.window())) {
		t.Fatalf("ben expected NOTICE_IN, got %#v", n)
	}
	if !hmac.Equal(n.MAC[:], ben.keys.ForgetMAC(ben.pk)) {
		t.Fatal("Forget MAC does not verify")
	}
	ben.subscribe(w)
	ben.sync() // delivered once only
}

// TestMissedMeet follows two Meets nobody answers, sent a minute before the hour ends:
// each is pushed, the relay keeps both as ended (one the initiator took back, one that
// timed out), tells the invited phone when it opens the app in the next hour, and drops
// them when that phone says so. The initiator learns nothing of it.
func TestMissedMeet(t *testing.T) {
	w := newWorld(t)
	ana, ben := newPhone(t, "ana"), newPhone(t, "ben")
	pair(t, ana, ben, uint64(w.clock.now().Unix()))
	benDevice := []byte{0xAB, 0xCD, 0xEF}

	ben.connect(w)
	ben.write(acr1.FramePushRegister(ben.keys.PushTag(ben.pk), frame.EnvProduction, benDevice))
	ben.subscribe(w)
	ben.sync()
	ben.drop()
	w.waitConnections(0)

	w.tick(time.Duration(3600-w.clock.now().Unix()%3600-60) * time.Second) // xx:59:00
	sentIn := w.window()
	ana.connect(w)
	meet := func(room []byte) []byte {
		return acr1.FrameMeet(ana.keys.Presence(ana.peerPK, acr1.MeetWindow(uint64(w.clock.now().Unix()))), room,
			ana.keys.MeetMAC(room), ana.keys.PushTag(ana.peerPK), make([]byte, 32))
	}

	// She asks, takes it back, and asks again 20 seconds later: two requests, two pushes.
	first, second := random(t, 32), random(t, 32)
	ana.write(meet(first))
	ana.state(first, frame.StateWaiting)
	w.expectPush(benDevice)
	w.tick(20 * time.Second)
	ana.write(acr1.FrameClose(first))
	ana.state(first, frame.StateClosed)
	ana.write(meet(second))
	ana.state(second, frame.StateWaiting)
	w.expectPush(benDevice)

	// Nobody answers the second one. Its 300 s end in the next hour.
	w.tick(300 * time.Second)
	ana.state(second, frame.StateClosed)
	if w.window() != sentIn+1 {
		t.Fatalf("the test should have crossed one hour boundary: window %d, sent in %d", w.window(), sentIn)
	}

	// Ben opens the app. Both Meets went to this hour's token, and both MACs verify.
	ben.connect(w)
	ben.subscribe(w)
	told := map[string]bool{}
	for range 2 {
		e, ok := ben.read().(frame.MeetEndedIn)
		if !ok || !hmac.Equal(e.MAC[:], ben.keys.MeetMAC(e.Room[:])) ||
			!bytes.Equal(e.Presence[:], ben.keys.Presence(ben.pk, w.window())) {
			t.Fatalf("ben expected MEET_ENDED_IN with a valid MAC on this hour's token, got %#v", e)
		}
		told[string(e.Room[:])] = true
	}
	if !told[string(first)] || !told[string(second)] {
		t.Fatal("ben was not told of both Meets")
	}
	ben.sync() // and of nothing else: no MEET_IN, as neither room waits any more

	// Her phone's late CLOSE for the room that timed out changes nothing.
	ana.write(acr1.FrameClose(second))
	ana.sync()
	ben.subscribe(w)
	for range 2 {
		if _, ok := ben.read().(frame.MeetEndedIn); !ok {
			t.Fatal("an ended Meet was dropped by the initiator's CLOSE")
		}
	}

	// He dismisses one and invites her back for the other: his phone drops both.
	ben.write(acr1.FrameClose(first))
	ben.write(acr1.FrameClose(second))
	ben.subscribe(w)
	ben.sync()
	ana.sync() // she was told nothing about any of this
	select {
	case p := <-w.pusher.pushes:
		t.Fatalf("an ended Meet was pushed: %x", p.device)
	default:
	}
}

// TestTamperedCiphertextIsRejected shows that the relay, or anyone on the path, cannot
// change a message unnoticed: the receiving phone's decryption fails.
func TestTamperedCiphertextIsRejected(t *testing.T) {
	a, b := newPhone(t, "a"), newPhone(t, "b")
	pair(t, a, b, 1_795_000_000)
	prologue := acr1.RoomPrologue(make([]byte, 32), 1_795_003_600)
	hsA := acr1.NewHandshake(true, a.priv, a.peerPK, a.keys.PSK, prologue, random(t, 32))
	hsB := acr1.NewHandshake(false, b.priv, b.peerPK, b.keys.PSK, prologue, random(t, 32))
	if _, err := hsB.ReadMessage1(hsA.WriteMessage1(nil)); err != nil {
		t.Fatal(err)
	}
	msg2, _, bRecv := hsB.WriteMessage2(nil)
	_, aSend, _, err := hsA.ReadMessage2(msg2)
	if err != nil {
		t.Fatal(err)
	}
	ct := aSend.Encrypt(nil, acr1.InnerEncode(acr1.Text, append(make([]byte, 16), "hi"...)))
	ct[20] ^= 1
	if _, err := bRecv.Decrypt(nil, ct); err == nil {
		t.Fatal("tampered message decrypted")
	}

	// A different expiry in the prologue (a relay lying about the room) fails the handshake.
	hsA = acr1.NewHandshake(true, a.priv, a.peerPK, a.keys.PSK, prologue, random(t, 32))
	hsB = acr1.NewHandshake(false, b.priv, b.peerPK, b.keys.PSK, acr1.RoomPrologue(make([]byte, 32), 1_795_007_200), random(t, 32))
	if _, err := hsB.ReadMessage1(hsA.WriteMessage1(nil)); err == nil {
		t.Fatal("handshake succeeded across different prologues")
	}
}
