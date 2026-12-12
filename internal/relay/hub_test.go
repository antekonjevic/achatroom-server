package relay

import (
	"bytes"
	"testing"
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

// ------------------------------------------------------------------ fakes

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

type client struct {
	t      *testing.T
	name   string
	frames [][]byte
	full   bool
	closed bool
}

func (c *client) Send(b []byte) bool {
	if c.full {
		return false
	}
	c.frames = append(c.frames, b)
	return true
}
func (c *client) Close() { c.closed = true }

// next pops the oldest frame the client received.
func (c *client) next() frame.Frame {
	c.t.Helper()
	if len(c.frames) == 0 {
		c.t.Fatalf("%s: expected a frame, got none", c.name)
	}
	f, err := frame.Parse(c.frames[0])
	if err != nil {
		c.t.Fatalf("%s: relay sent an invalid frame %x", c.name, c.frames[0])
	}
	c.frames = c.frames[1:]
	return f
}

func (c *client) none() {
	c.t.Helper()
	if len(c.frames) > 0 {
		f, _ := frame.Parse(c.frames[0])
		c.t.Fatalf("%s: expected nothing, got %T %+v", c.name, f, f)
	}
}

func (c *client) state(room frame.Token, state byte) frame.RoomState {
	c.t.Helper()
	f, ok := c.next().(frame.RoomState)
	if !ok || f.Room != room || f.State != state {
		c.t.Fatalf("%s: expected ROOM_STATE %d, got %+v", c.name, state, f)
	}
	return f
}

// err expects an ERROR about the given room (Zero for none).
func (c *client) err(code uint16, room frame.Token) {
	c.t.Helper()
	if f, ok := c.next().(frame.Error); !ok || f.Value != code || f.Room != room {
		c.t.Fatalf("%s: expected ERROR %d for room %x, got %+v", c.name, code, room[:1], f)
	}
}

func (c *client) data(room frame.Token, seq uint64, ct []byte) {
	c.t.Helper()
	f, ok := c.next().(frame.DataIn)
	if !ok || f.Room != room || f.Seq != seq || !bytes.Equal(f.Ciphertext, ct) {
		c.t.Fatalf("%s: expected DATA_IN %d %x, got %+v", c.name, seq, ct[:1], f)
	}
}

func (c *client) stored(room frame.Token, seq uint64) {
	c.t.Helper()
	if f, ok := c.next().(frame.Stored); !ok || f.Room != room || f.Seq != seq {
		c.t.Fatalf("%s: expected STORED %d, got %+v", c.name, seq, f)
	}
}

type pusher struct{ pushes [][]byte }

func (p *pusher) Push(token []byte, env byte) { p.pushes = append(p.pushes, token) }

type fixture struct {
	t     *testing.T
	clock *clock
	push  *pusher
	hub   *Hub
}

func newFixture(t *testing.T) *fixture { return newFixtureWith(t, DefaultLimits()) }

// noRates keeps the global caps but lifts the per-connection rates, for tests about
// other limits.
func noRates() Limits {
	l := DefaultLimits()
	l.Rates = nil
	return l
}

func newFixtureWith(t *testing.T, limits Limits) *fixture {
	return newFixtureCfg(t, DefaultConfig(), limits)
}

func newFixtureCfg(t *testing.T, cfg Config, limits Limits) *fixture {
	c := &clock{t: time.Unix(1_795_012_345, 0)}
	p := &pusher{}
	return &fixture{t: t, clock: c, push: p, hub: New(cfg, limits, c.now, p)}
}

func (fx *fixture) connect(name string) (*client, *Conn) {
	c := &client{t: fx.t, name: name}
	return c, fx.hub.Attach(c)
}

func (fx *fixture) handle(c *Conn, f frame.Frame) bool { return fx.hub.Handle(c, f) }

// send hands the relay one DATA for roomR and expects it confirmed with STORED.
func (fx *fixture) send(from *client, c *Conn, seq uint64, ct []byte) {
	fx.t.Helper()
	fx.handle(c, frame.Data{Room: roomR, Seq: seq, Ciphertext: ct})
	from.stored(roomR, seq)
}

func (fx *fixture) tick(d time.Duration) {
	fx.clock.advance(d)
	fx.hub.Tick()
}

func tk(b byte) frame.Token {
	var t frame.Token
	for i := range t {
		t[i] = b
	}
	return t
}

func ct(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

var (
	presenceBen = tk(0xB0)
	roomR       = tk(0x52)
	macR        = tk(0x4D)
	pushBen     = tk(0xB1)
	pushAna     = tk(0xA1)
)

func meetFrame() frame.Meet {
	return frame.Meet{Presence: presenceBen, Room: roomR, MAC: macR, RecipientPushTag: pushBen, OwnPushTag: pushAna}
}

// openRoom runs Meet and Join: Ana initiates, Ben is subscribed and joins.
func (fx *fixture) openRoom() (ana *client, anaC *Conn, ben *client, benC *Conn) {
	ana, anaC = fx.connect("ana")
	ben, benC = fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	if m, ok := ben.next().(frame.MeetIn); !ok || m.Room != roomR || m.MAC != macR || m.Presence != presenceBen {
		fx.t.Fatalf("ben: expected MEET_IN, got %+v", m)
	}
	fx.handle(benC, frame.Join{Room: roomR, OwnPushTag: pushBen})
	ana.state(roomR, frame.StateOpen)
	ben.state(roomR, frame.StateOpen)
	return
}

// ------------------------------------------------------------ happy path

func TestFullRoomLifecycle(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen, tk(0xB2)}})

	fx.handle(anaC, meetFrame())
	w := ana.state(roomR, frame.StateWaiting)
	if w.ExpiresAt != 1_795_012_345+3600 || w.SecondsRemaining != 3600 {
		t.Fatalf("waiting state times: %+v", w)
	}
	if m := ben.next().(frame.MeetIn); m.Room != roomR {
		t.Fatalf("meet in: %+v", m)
	}
	if len(fx.push.pushes) != 0 {
		t.Fatal("pushed although Ben is online")
	}

	fx.clock.advance(30 * time.Second)
	fx.handle(benC, frame.Join{Room: roomR, OwnPushTag: pushBen})
	open := ana.state(roomR, frame.StateOpen)
	if open.SecondsRemaining != 3570 || open.ExpiresAt != w.ExpiresAt {
		t.Fatalf("open state times: %+v", open)
	}
	ben.state(roomR, frame.StateOpen)

	fx.send(ana, anaC, 1, ct(1, 48))
	ben.data(roomR, 1, ct(1, 48))
	fx.send(ben, benC, 1, ct(2, 48))
	ana.data(roomR, 1, ct(2, 48))
	fx.send(ana, anaC, 2, ct(3, 272))
	ben.data(roomR, 2, ct(3, 272))
	fx.handle(benC, frame.Received{Room: roomR, Seq: 2}) // answered by nothing
	ben.none()
	ana.none()

	fx.handle(anaC, frame.Close{Room: roomR})
	ana.state(roomR, frame.StateClosed)
	ben.state(roomR, frame.StateClosed)
	if s := fx.hub.Stats(); s.Rooms != 0 || s.Connections != 2 || s.BytesForwarded != 48+48+272 {
		t.Fatalf("stats: %+v", s)
	}
	fx.handle(benC, frame.Data{Room: roomR, Seq: 2, Ciphertext: ct(4, 48)})
	ben.err(frame.ErrRoomUnknown, roomR)
	ana.none()
}

func TestPingPong(t *testing.T) {
	fx := newFixture(t)
	c, conn := fx.connect("c")
	if !fx.handle(conn, frame.Ping{}) {
		t.Fatal("ping closed the connection")
	}
	if _, ok := c.next().(frame.Pong); !ok {
		t.Fatal("no pong")
	}
}

func TestClientMayNotSendHelloAgainOrRelayFrames(t *testing.T) {
	for _, f := range []frame.Frame{frame.Hello{Version: 1}, frame.Pong{}, frame.MeetIn{}, frame.Error{Value: 1}} {
		fx := newFixture(t)
		c, conn := fx.connect("c")
		if fx.handle(conn, f) {
			t.Errorf("%T accepted", f)
		}
		c.err(frame.ErrFrameInvalid, frame.Zero)
	}
}

// ----------------------------------------------------------- meet and push

func TestEveryMeetToAnOfflinePhonePushes(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	_, benC := fx.connect("ben")
	fx.handle(benC, frame.PushRegister{Tag: pushBen, Environment: frame.EnvProduction, APNsToken: []byte("ben-device")})

	fx.handle(anaC, meetFrame())
	if len(fx.push.pushes) != 1 || string(fx.push.pushes[0]) != "ben-device" {
		t.Fatalf("pushes: %q", fx.push.pushes)
	}
	m := meetFrame()
	m.Room = tk(0x53)
	fx.tick(10 * time.Second)
	fx.handle(anaC, m)
	if len(fx.push.pushes) != 2 {
		t.Fatal("a second Meet within minutes was not pushed")
	}
	// The same MEET again is the initiator reconnecting, not a new request.
	ana2, ana2C := fx.connect("ana again")
	fx.handle(ana2C, m)
	ana2.state(tk(0x53), frame.StateWaiting)
	if len(fx.push.pushes) != 2 {
		t.Fatal("a repeated MEET was pushed again")
	}
	// A Meet that ends is not pushed either.
	fx.tick(5 * time.Minute)
	if len(fx.push.pushes) != 2 {
		t.Fatal("an ended Meet was pushed")
	}
}

func TestPushesPerTagAreCappedPerHour(t *testing.T) {
	fx := newFixtureWith(t, noRates())
	_, anaC := fx.connect("ana")
	_, benC := fx.connect("ben")
	fx.handle(benC, frame.PushRegister{Tag: pushBen, Environment: frame.EnvProduction, APNsToken: []byte("ben-device")})
	fx.handle(benC, frame.PushRegister{Tag: tk(0xB2), Environment: frame.EnvProduction, APNsToken: []byte("ben-other-contact")})

	n := byte(0)
	meet := func(tag frame.Token) {
		n++
		m := meetFrame()
		m.Room, m.RecipientPushTag = tk(n), tag
		fx.handle(anaC, m)
		fx.handle(anaC, frame.Close{Room: m.Room}) // stay under the rooms-per-socket limit
	}
	for i := 0; i < 60; i++ {
		fx.tick(30 * time.Second)
		meet(pushBen)
	}
	if len(fx.push.pushes) != 60 {
		t.Fatalf("pushes before the cap: %d", len(fx.push.pushes))
	}
	meet(pushBen) // the 61st in the hour that began with the first
	if len(fx.push.pushes) != 60 {
		t.Fatal("pushed past the cap")
	}
	meet(tk(0xB2)) // another tag has its own count
	if len(fx.push.pushes) != 61 {
		t.Fatal("the cap of one tag held back another")
	}
	fx.tick(30*time.Minute + 29*time.Second)
	meet(pushBen) // one second short of an hour after the first push
	if len(fx.push.pushes) != 61 {
		t.Fatal("pushed before the hour was over")
	}
	fx.tick(time.Second)
	meet(pushBen)
	if len(fx.push.pushes) != 62 {
		t.Fatal("no push once the hour was over")
	}
}

func TestNoPushWithoutAValidRegistration(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	_, benC := fx.connect("ben")

	m := meetFrame()
	m.RecipientPushTag = frame.Zero
	fx.handle(anaC, m) // push off
	m.Room, m.RecipientPushTag = tk(0x60), tk(0x99)
	fx.handle(anaC, m) // tag never registered

	fx.handle(benC, frame.PushRegister{Tag: pushBen, Environment: 0, APNsToken: []byte("x")})
	fx.handle(benC, frame.PushUnregister{Tag: pushBen})
	m.Room, m.RecipientPushTag = tk(0x61), pushBen
	fx.handle(anaC, m) // unregistered

	fx.handle(benC, frame.PushRegister{Tag: pushBen, Environment: 0, APNsToken: []byte("x")})
	fx.tick(30*24*time.Hour + time.Second)
	m.Room = tk(0x62)
	fx.handle(anaC, m) // registration expired after 30 days
	if len(fx.push.pushes) != 0 {
		t.Fatalf("pushes: %q", fx.push.pushes)
	}
}

func TestLateSubscriberReceivesTheWaitingMeet(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)

	fx.tick(2 * time.Minute) // Ben's phone was pushed and opens the app
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0x01), presenceBen}})
	if m, ok := ben.next().(frame.MeetIn); !ok || m.Room != roomR || m.MAC != macR {
		t.Fatalf("late meet: %+v", m)
	}

	// Once joined (or closed), resubscribing does not repeat it.
	fx.handle(benC, frame.Join{Room: roomR})
	ana.state(roomR, frame.StateOpen)
	ben.state(roomR, frame.StateOpen)
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.none()
}

func TestResubscribeReplacesTokens(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0xB9)}})
	fx.handle(anaC, meetFrame())
	ben.none()
	fx.handle(benC, frame.Subscribe{Tokens: nil})
	m := meetFrame()
	m.Room, m.Presence = tk(0x70), tk(0xB9)
	fx.handle(anaC, m)
	ben.none()
}

// A MEET for an existing room counts only with the stored presence and MAC. From the
// initiator's own socket it only refreshes the state; from Ben's socket it is refused,
// because one socket never holds both slots.
func TestRepeatedMeetForAnExistingRoom(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, benC := fx.openRoom()
	eve, eveC := fx.connect("eve")
	m := meetFrame()
	m.MAC = tk(0xEE)
	fx.handle(eveC, m) // wrong MAC: ignored
	eve.none()
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateOpen)
	fx.handle(benC, meetFrame())
	ben.err(frame.ErrRoomFull, roomR)
	ana.none()
	ben.none()
	fx.send(ana, anaC, 1, ct(1, 48))
	ben.data(roomR, 1, ct(1, 48))
}

// ----------------------------------------------------------------- timers

func TestWaitingRoomTimesOutAfter300Seconds(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.tick(299 * time.Second)
	ana.none()
	fx.tick(time.Second)
	ana.state(roomR, frame.StateClosed)
	fx.handle(benC, frame.Join{Room: roomR})
	ben.err(frame.ErrRoomUnknown, roomR)
}

func TestOpenRoomExpiresAfterAnHourFromMeet(t *testing.T) {
	fx := newFixture(t)
	ana, _, ben, _ := fx.openRoom()
	fx.tick(3599 * time.Second)
	ana.none()
	fx.tick(time.Second)
	ana.state(roomR, frame.StateClosed)
	ben.state(roomR, frame.StateClosed)
	if fx.hub.Stats().Rooms != 0 {
		t.Fatal("room still held after expiry")
	}
}

// ------------------------------------------- delivery until confirmed

// Resending is always safe: a Seq the relay holds is confirmed again and dropped. A Seq
// that does not follow on is refused, so nothing ever overtakes a refused message.
func TestDataSequenceNumbers(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, benC := fx.openRoom()
	fx.send(ana, anaC, 1, ct(1, 48))
	ben.data(roomR, 1, ct(1, 48))
	dup := ct(1, 48)
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 1, Ciphertext: dup})
	ana.stored(roomR, 1)
	ben.none()
	if !bytes.Equal(dup, make([]byte, 48)) {
		t.Error("duplicate ciphertext not zeroed")
	}
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 3, Ciphertext: ct(3, 48)})
	ana.err(frame.ErrBufferFull, roomR)
	ben.none()
	fx.send(ana, anaC, 2, ct(2, 48))
	ben.data(roomR, 2, ct(2, 48))
	// Each direction counts on its own.
	fx.send(ben, benC, 1, ct(4, 48))
	ana.data(roomR, 1, ct(4, 48))

	// RECEIVED from a socket outside the room changes nothing and gets no answer.
	eve, eveC := fx.connect("eve")
	fx.handle(eveC, frame.Received{Room: roomR, Seq: 2})
	eve.none()
	fx.handle(eveC, frame.Received{Room: tk(0x99), Seq: 1})
	eve.none()
	ben2, ben2C := fx.connect("ben again")
	fx.handle(ben2C, frame.Join{Room: roomR})
	ben2.stored(roomR, 1)          // Ben's own DATA 1 is held
	ben2.data(roomR, 1, ct(1, 48)) // and Ana's, which he never confirmed, come again
	ben2.data(roomR, 2, ct(2, 48))
}

// The relay keeps DATA until the receiver confirms it, and a member coming back gets,
// in order, everything it has not confirmed, whether or not it was sent before.
func TestMemberGetsWhatItHasNotConfirmedInOrder(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, _, benC := fx.openRoom()
	fx.hub.Detach(benC)

	sent := [][]byte{ct(1, 272), ct(2, 528), ct(3, 272)}
	for i, c := range sent {
		fx.send(ana, anaC, uint64(i+1), c)
	}
	ana.none() // held, no error
	fx.tick(9 * time.Second)
	ana.none()
	fx.tick(time.Second)
	ana.state(roomR, frame.StatePaused)

	ben2, ben2C := fx.connect("ben again")
	fx.handle(ben2C, frame.Join{Room: roomR, OwnPushTag: pushBen})
	for i, c := range sent {
		ben2.data(roomR, uint64(i+1), c)
	}
	ben2.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	for i, c := range sent {
		if bytes.Equal(c, make([]byte, len(c))) {
			t.Errorf("ciphertext %d zeroed before Ben confirmed it", i)
		}
	}

	fx.handle(ben2C, frame.Received{Room: roomR, Seq: 2})
	ben2.none()
	if !bytes.Equal(sent[0], make([]byte, 272)) || !bytes.Equal(sent[1], make([]byte, 528)) {
		t.Error("confirmed ciphertext not zeroed")
	}
	if bytes.Equal(sent[2], make([]byte, 272)) {
		t.Error("unconfirmed ciphertext zeroed")
	}

	// Ben's socket dies before he confirms the third: a new socket gets only that one.
	ben3, ben3C := fx.connect("ben third")
	fx.handle(ben3C, frame.Join{Room: roomR})
	ben3.data(roomR, 3, ct(3, 272))
	ben3.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	fx.handle(ben3C, frame.Received{Room: roomR, Seq: 3})
	if !bytes.Equal(sent[2], make([]byte, 272)) {
		t.Error("last ciphertext not zeroed after confirmation")
	}
}

func TestRejoinWithinTheGraceIsInvisibleToThePeer(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, _, benC := fx.openRoom()
	fx.hub.Detach(benC)
	fx.tick(5 * time.Second)
	fx.send(ana, anaC, 1, ct(7, 48))
	ben2, ben2C := fx.connect("ben again")
	fx.handle(ben2C, frame.Join{Room: roomR})
	ben2.data(roomR, 1, ct(7, 48))
	ben2.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen) // state refresh, never "paused"
	fx.tick(20 * time.Second)
	ana.none()
}

func TestDataForAnAbsentMemberPushesOncePerAbsence(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, _, benC := fx.openRoom()
	fx.handle(benC, frame.PushRegister{Tag: pushBen, Environment: 1, APNsToken: []byte("ben-device")})
	fx.hub.Detach(benC)
	for i := 1; i <= 5; i++ {
		fx.send(ana, anaC, uint64(i), ct(byte(i), 48))
	}
	if len(fx.push.pushes) != 1 {
		t.Fatalf("pushes: %d", len(fx.push.pushes))
	}
	fx.tick(10 * time.Minute)
	ana.state(roomR, frame.StatePaused)
	fx.send(ana, anaC, 6, ct(9, 48))
	if len(fx.push.pushes) != 1 {
		t.Fatalf("pushed again while he was still away: %d", len(fx.push.pushes))
	}

	// He opens the app, takes what waited, and leaves again: the next DATA pushes.
	ben2, ben2C := fx.connect("ben again")
	fx.handle(ben2C, frame.Join{Room: roomR})
	for i := 1; i <= 6; i++ {
		ben2.next()
	}
	ben2.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	fx.handle(ben2C, frame.Received{Room: roomR, Seq: 6})
	fx.hub.Detach(ben2C)
	fx.send(ana, anaC, 7, ct(7, 48))
	fx.send(ana, anaC, 8, ct(8, 48))
	if len(fx.push.pushes) != 2 {
		t.Fatalf("pushes after he was back and left: %d", len(fx.push.pushes))
	}
}

// A push the cap or a missing registration held back does not use up the absence.
func TestAnAbsenceIsNotSpentByAPushThatWasNotSent(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, _, benC := fx.openRoom()
	fx.hub.Detach(benC)
	fx.send(ana, anaC, 1, ct(1, 48)) // Ben has no registration yet
	_, otherC := fx.connect("ben's phone registering")
	fx.handle(otherC, frame.PushRegister{Tag: pushBen, Environment: 1, APNsToken: []byte("ben-device")})
	fx.send(ana, anaC, 2, ct(2, 48))
	if len(fx.push.pushes) != 1 {
		t.Fatalf("pushes: %d", len(fx.push.pushes))
	}
}

// MEET carries the initiator's own push tag, so she is pushed like the joiner when
// messages wait for her. A reconnecting MEET can change the tag or, with zeros, keep it.
func TestDataForAnAbsentInitiatorPushesHer(t *testing.T) {
	fx := newFixture(t)
	_, anaC, ben, benC := fx.openRoom()
	fx.handle(anaC, frame.PushRegister{Tag: pushAna, Environment: 1, APNsToken: []byte("ana-device")})
	fx.handle(anaC, frame.PushRegister{Tag: tk(0xA2), Environment: 1, APNsToken: []byte("ana-new-device")})
	fx.hub.Detach(anaC)
	fx.send(ben, benC, 1, ct(1, 48))
	if len(fx.push.pushes) != 1 || string(fx.push.pushes[0]) != "ana-device" {
		t.Fatalf("pushes: %q", fx.push.pushes)
	}

	ana2, ana2C := fx.connect("ana again")
	m := meetFrame()
	m.OwnPushTag = frame.Zero
	fx.handle(ana2C, m)
	ana2.data(roomR, 1, ct(1, 48))
	ben.state(roomR, frame.StateOpen)
	fx.hub.Detach(ana2C) // gone again before confirming it
	fx.tick(5 * time.Minute)
	ben.state(roomR, frame.StatePaused)
	fx.send(ben, benC, 2, ct(2, 48))
	if len(fx.push.pushes) != 2 || string(fx.push.pushes[1]) != "ana-device" {
		t.Fatalf("zero tag did not keep the old one: %q", fx.push.pushes)
	}

	ana3, ana3C := fx.connect("ana third")
	m.OwnPushTag = tk(0xA2)
	fx.handle(ana3C, m)
	ana3.data(roomR, 1, ct(1, 48))
	ana3.data(roomR, 2, ct(2, 48))
	ben.state(roomR, frame.StateOpen)
	fx.hub.Detach(ana3C)
	fx.send(ben, benC, 3, ct(3, 48))
	if len(fx.push.pushes) != 3 || string(fx.push.pushes[2]) != "ana-new-device" {
		t.Fatalf("new tag not used: %q", fx.push.pushes)
	}
}

func TestBufferLimits(t *testing.T) {
	fx := newFixtureWith(t, noRates())
	ana, anaC, _, benC := fx.openRoom()
	fx.hub.Detach(benC)
	for i := 1; i <= 500; i++ {
		fx.send(ana, anaC, uint64(i), ct(1, 48))
	}
	ana.none()
	dropped := ct(2, 48)
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 501, Ciphertext: dropped})
	ana.err(frame.ErrBufferFull, roomR)
	if !bytes.Equal(dropped, make([]byte, 48)) {
		t.Error("refused ciphertext not zeroed")
	}
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 502, Ciphertext: ct(3, 48)})
	ana.err(frame.ErrBufferFull, roomR) // nothing overtakes a refused message

	// Ben comes back and confirms everything: 501 fits now.
	ben2, ben2C := fx.connect("ben again")
	fx.handle(ben2C, frame.Join{Room: roomR})
	for i := 1; i <= 500; i++ {
		ben2.data(roomR, uint64(i), ct(1, 48))
	}
	ben2.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	fx.handle(ben2C, frame.Received{Room: roomR, Seq: 500})
	fx.send(ana, anaC, 501, ct(2, 48))
	ben2.data(roomR, 501, ct(2, 48))

	// The byte limit, with a peer who is online but never confirms.
	fx2 := newFixtureWith(t, noRates())
	ana2, ana2C, ben3, _ := fx2.openRoom()
	big := 60_000
	n := (2 << 20) / big
	for i := 1; i <= n; i++ {
		fx2.send(ana2, ana2C, uint64(i), ct(1, big))
		ben3.data(roomR, uint64(i), ct(1, big))
	}
	fx2.handle(ana2C, frame.Data{Room: roomR, Seq: uint64(n + 1), Ciphertext: ct(1, big)})
	ana2.err(frame.ErrBufferFull, roomR)
}

func TestClosingARoomZeroesWhatItHolds(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, _ := fx.openRoom()
	delivered := ct(4, 48)
	fx.send(ana, anaC, 1, delivered)
	ben.data(roomR, 1, ct(4, 48))
	fx.tick(time.Hour)
	if !bytes.Equal(delivered, make([]byte, 48)) {
		t.Fatal("unconfirmed ciphertext not zeroed at expiry")
	}
}

// --------------------------------------------- reconnects and membership

func TestInitiatorReconnectsByRepeatingMeet(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.hub.Detach(anaC) // network change while waiting

	ana2, ana2C := fx.connect("ana again")
	fx.handle(ana2C, meetFrame())
	ana2.state(roomR, frame.StateWaiting)

	fx.handle(benC, frame.Join{Room: roomR})
	ana2.state(roomR, frame.StateOpen)
	ben.state(roomR, frame.StateOpen)

	// Away again during the room: Ben's messages wait, and MEET again collects them.
	fx.send(ana2, ana2C, 1, ct(5, 48))
	ben.data(roomR, 1, ct(5, 48))
	fx.hub.Detach(ana2C)
	fx.send(ben, benC, 1, ct(8, 48))
	ana3, ana3C := fx.connect("ana third")
	fx.handle(ana3C, meetFrame())
	ana3.stored(roomR, 1) // how far the relay holds her own DATA, so she resends the rest
	ana3.data(roomR, 1, ct(8, 48))
	ana3.state(roomR, frame.StateOpen)
	ben.state(roomR, frame.StateOpen)
}

func TestInviteeJoiningWhileTheInitiatorIsAwayGetsSlotOne(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.hub.Detach(anaC)
	fx.handle(benC, frame.Join{Room: roomR})
	ben.state(roomR, frame.StateOpen)
	fx.send(ben, benC, 1, ct(4, 48)) // waits for Ana
	ben.none()
	fx.tick(10 * time.Second)
	ben.state(roomR, frame.StatePaused)

	ana2, ana2C := fx.connect("ana again")
	fx.handle(ana2C, meetFrame())
	ana2.data(roomR, 1, ct(4, 48))
	ana2.state(roomR, frame.StateOpen)
	ben.state(roomR, frame.StateOpen)
}

// A JOIN from a new socket takes Ben's slot over at once, even while his old socket
// still looks alive: after a network change it may be dead without the relay knowing.
func TestJoinFromANewSocketTakesTheSlotOver(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, benC := fx.openRoom()
	fx.send(ana, anaC, 1, ct(1, 48))
	ben.data(roomR, 1, ct(1, 48)) // written to a socket that is about to die unnoticed

	ben2, ben2C := fx.connect("ben on mobile data")
	fx.handle(ben2C, frame.Join{Room: roomR})
	ben2.data(roomR, 1, ct(1, 48)) // never confirmed, so delivered again
	ben2.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	fx.send(ana, anaC, 2, ct(2, 48))
	ben2.data(roomR, 2, ct(2, 48))
	ben.none()

	fx.handle(benC, frame.Data{Room: roomR, Seq: 1, Ciphertext: ct(3, 48)})
	ben.err(frame.ErrRoomUnknown, roomR) // the old socket holds no slot any more
	fx.hub.Detach(benC)                  // and its eventual close changes nothing
	fx.tick(20 * time.Second)
	ana.none()
	fx.send(ana, anaC, 3, ct(4, 48))
	ben2.data(roomR, 3, ct(4, 48))
}

// The same for the initiator, by her MEET.
func TestMeetFromANewSocketTakesTheSlotOver(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, benC := fx.openRoom()
	fx.send(ana, anaC, 1, ct(1, 48))
	ben.data(roomR, 1, ct(1, 48))

	ana2, ana2C := fx.connect("ana on mobile data")
	fx.handle(ana2C, meetFrame())
	ana2.stored(roomR, 1)
	ana2.state(roomR, frame.StateOpen)
	ben.state(roomR, frame.StateOpen)
	fx.send(ben, benC, 1, ct(2, 48))
	ana2.data(roomR, 1, ct(2, 48))
	ana.none()
	fx.send(ana2, ana2C, 2, ct(3, 48))
	ben.data(roomR, 2, ct(3, 48))
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 3, Ciphertext: ct(4, 48)})
	ana.err(frame.ErrRoomUnknown, roomR)
}

// One socket never holds both slots of a room, so the relay always knows who is who.
func TestOneSocketCannotHoldBothSlots(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.handle(anaC, frame.Join{Room: roomR})
	ana.err(frame.ErrRoomFull, roomR)

	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Join{Room: roomR})
	ben.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	fx.handle(anaC, frame.Join{Room: roomR})
	ana.err(frame.ErrRoomFull, roomR)
	fx.handle(benC, meetFrame())
	ben.err(frame.ErrRoomFull, roomR)
	ana.none()
	ben.none()
}

func TestDataBeforeTheRoomOpensIsRefused(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 1, Ciphertext: ct(1, 48)})
	ana.err(frame.ErrRoomUnknown, roomR)
}

func TestDeclineClosesTheWaitingRoom(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	ben.next() // MEET_IN
	fx.handle(benC, frame.Close{Room: roomR})
	ana.state(roomR, frame.StateClosed)
	ben.none()

	// A declined Meet is over: nothing is kept, and nothing comes on the next SUBSCRIBE.
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.none()
	if len(fx.hub.ended) != 0 || fx.hub.endedAge.Len() != 0 {
		t.Fatal("a declined Meet was kept as ended")
	}
}

// ------------------------------------------------------------ ended Meets

func (c *client) meetEnded(room frame.Token) {
	c.t.Helper()
	if f, ok := c.next().(frame.MeetEndedIn); !ok || f.Room != room || f.MAC != macR || f.Presence != presenceBen {
		c.t.Fatalf("%s: expected MEET_ENDED_IN for room %x, got %+v", c.name, room[:1], f)
	}
}

func (fx *fixture) endedCount() int {
	fx.t.Helper()
	n := 0
	for _, set := range fx.hub.endedAt {
		n += len(set)
	}
	if n != len(fx.hub.ended) || n != fx.hub.endedAge.Len() {
		fx.t.Fatalf("ended Meets indexed unevenly: %d by R, %d by token, %d by age", len(fx.hub.ended), n, fx.hub.endedAge.Len())
	}
	return n
}

func TestMeetThatTimesOutIsKeptAsEnded(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	ben.next() // MEET_IN

	fx.tick(300 * time.Second)
	ana.state(roomR, frame.StateClosed)
	ana.none()
	ben.meetEnded(roomR) // his invitation closes now, not when his own timer runs out
	ben.none()

	// A phone that comes later is told on SUBSCRIBE, and again on the next one.
	late, lateC := fx.connect("ben later")
	fx.handle(lateC, frame.Subscribe{Tokens: []frame.Token{tk(0x01), presenceBen}})
	late.meetEnded(roomR)
	fx.handle(lateC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	late.meetEnded(roomR)
	late.none()
	if fx.endedCount() != 1 {
		t.Fatal("not kept once")
	}
	// The room itself is gone.
	fx.handle(lateC, frame.Join{Room: roomR})
	late.err(frame.ErrRoomUnknown, roomR)
}

func TestMeetTheInitiatorTakesBackIsKeptAsEnded(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.handle(anaC, frame.Close{Room: roomR})
	ana.state(roomR, frame.StateClosed)

	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.meetEnded(roomR)
	ben.none()
	ana.none() // she is told nothing about it
}

func TestOnlyTheInvitedPhoneDropsAnEndedMeet(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.tick(300 * time.Second)
	ana.state(roomR, frame.StateClosed)

	// Her phone still owes the relay a CLOSE for the room that timed out.
	fx.handle(anaC, frame.Close{Room: roomR})
	_, strangerC := fx.connect("stranger")
	fx.handle(strangerC, frame.Close{Room: roomR})
	if fx.endedCount() != 1 {
		t.Fatal("dropped by a socket the Meet was not addressed to")
	}

	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.meetEnded(roomR)
	fx.handle(benC, frame.Close{Room: roomR}) // Not now, or he invited her back
	ben.none()
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.none()
	ana.none()
	if fx.endedCount() != 0 {
		t.Fatal("kept after the invited phone dropped it")
	}
}

func TestEndedMeetExpires7200SecondsAfterItsMeet(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	fx.tick(300 * time.Second)

	ben, benC := fx.connect("ben")
	fx.tick(6899 * time.Second) // 7,199 s after the MEET
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.meetEnded(roomR)
	fx.tick(time.Second)
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.none()
	if fx.endedCount() != 0 {
		t.Fatal("kept past its lifetime")
	}
}

// Ended Meets are kept in the order they ended, which is not quite the order they
// expire in. One that expired behind a younger one is not sent, and goes with it.
func TestEndedMeetBehindAYoungerOneIsNotSentOnceExpired(t *testing.T) {
	fx := newFixtureWith(t, noRates())
	_, anaC := fx.connect("ana")
	first, second := meetFrame(), meetFrame()
	second.Room = tk(0x53)

	fx.handle(anaC, first) // expires at 7,200 s
	fx.tick(100 * time.Second)
	fx.handle(anaC, second) // expires at 7,300 s
	fx.tick(50 * time.Second)
	fx.handle(anaC, frame.Close{Room: second.Room}) // ends first, at 150 s
	fx.tick(150 * time.Second)                      // the other times out at 300 s
	if fx.endedCount() != 2 {
		t.Fatalf("kept: %d", fx.endedCount())
	}

	fx.tick(6950 * time.Second) // 7,250 s
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.meetEnded(second.Room)
	ben.none()
	fx.tick(50 * time.Second) // 7,300 s
	if fx.endedCount() != 0 {
		t.Fatalf("kept after both expired: %d", fx.endedCount())
	}
}

func TestEndedMeetStoreIsCapped(t *testing.T) {
	limits := noRates()
	limits.MaxEndedMeets = 2
	fx := newFixtureWith(t, limits)
	_, anaC := fx.connect("ana")
	for i := byte(1); i <= 3; i++ {
		m := meetFrame()
		m.Room = tk(i)
		fx.handle(anaC, m)
		fx.handle(anaC, frame.Close{Room: m.Room})
	}
	if fx.endedCount() != 2 {
		t.Fatalf("kept: %d", fx.endedCount())
	}
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.next()
	ben.next()
	ben.none() // the third just ended
}

func TestTheSameMeetAgainForAnEndedRoomWaitsAgain(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.tick(300 * time.Second)
	ana.state(roomR, frame.StateClosed)

	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	if fx.endedCount() != 0 {
		t.Fatal("a waiting room is also kept as ended")
	}
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	if _, ok := ben.next().(frame.MeetIn); !ok {
		t.Fatal("expected MEET_IN for the room that waits again")
	}
	ben.none()
}

func TestARoomThatOpenedLeavesNoEndedMeet(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, benC := fx.openRoom()
	fx.handle(anaC, frame.Close{Room: roomR})
	ana.state(roomR, frame.StateClosed)
	ben.state(roomR, frame.StateClosed)
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben.none()
	if fx.endedCount() != 0 {
		t.Fatal("an answered Meet was kept as ended")
	}
}

func TestRoomLimitPerConnection(t *testing.T) {
	fx := newFixtureWith(t, noRates())
	ana, anaC := fx.connect("ana")
	for i := 0; i < 50; i++ {
		m := meetFrame()
		m.Room = tk(byte(i))
		fx.handle(anaC, m)
		ana.state(m.Room, frame.StateWaiting)
	}
	m := meetFrame()
	m.Room = tk(0xFE)
	fx.handle(anaC, m)
	ana.err(frame.ErrRateLimited, tk(0xFE))
}

// ----------------------------------------------------------------- notices

func TestForgetNoticeIsDeliveredOnceToTheFirstSubscriber(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	tokens := []frame.Token{tk(0xC0), tk(0xC1), tk(0xC2)}
	fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(0xF0), Tokens: tokens})

	fx.tick(48 * time.Hour)
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0x11), tk(0xC2)}})
	if n, ok := ben.next().(frame.NoticeIn); !ok || n.Presence != tk(0xC2) || n.MAC != tk(0xF0) || n.Kind != frame.NoticeForget {
		t.Fatalf("notice: %+v", n)
	}
	ben.none()

	other, otherC := fx.connect("other")
	fx.handle(otherC, frame.Subscribe{Tokens: tokens})
	other.none()
	if len(fx.hub.notices) != 0 {
		t.Fatal("copies of a delivered notice remain")
	}
}

func TestForgetNoticeToAnOnlinePhoneIsImmediate(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0xC0)}})
	fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(0xF0), Tokens: []frame.Token{tk(0xC0), tk(0xC1)}})
	if _, ok := ben.next().(frame.NoticeIn); !ok {
		t.Fatal("no immediate notice")
	}
	if len(fx.hub.notices) != 0 {
		t.Fatal("delivered notice was stored")
	}
}

func TestForgetNoticeExpiresAfter30Days(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(0xF0), Tokens: []frame.Token{tk(0xC0), tk(0xC1)}})
	fx.tick(30 * 24 * time.Hour)
	if len(fx.hub.notices) != 0 {
		t.Fatal("notice outlived 30 days")
	}
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0xC0)}})
	ben.none()
}

// Each notice expires 30 days after it arrived, whatever arrived or was delivered around
// it; a tick looks only at the ones that are due.
func TestForgetNoticesExpireEachAtTheirOwnTime(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	day := 24 * time.Hour
	for i := byte(0); i < 4; i++ {
		// Notice i goes to token 0xC0+i and, like the others, to 0xD0.
		fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(0xF0 + i), Tokens: []frame.Token{tk(0xC0 + i), tk(0xD0)}})
		fx.tick(day)
	}
	// The second one is delivered and dropped from the middle of the order.
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0xC1)}})
	if n, ok := ben.next().(frame.NoticeIn); !ok || n.MAC != tk(0xF1) {
		t.Fatalf("notice: %+v", n)
	}
	fx.handle(benC, frame.Subscribe{})

	stored := func() int { return fx.hub.noticeAge.Len() }
	fx.tick(26*day - time.Second) // one second short of the first notice's 30 days
	if stored() != 3 || len(fx.hub.notices[tk(0xD0)]) != 3 {
		t.Fatalf("%d notices left before any was due", stored())
	}
	fx.tick(time.Second)
	if stored() != 2 || fx.hub.notices[tk(0xC0)] != nil {
		t.Fatalf("%d notices left after the first was due", stored())
	}
	fx.tick(day) // the second would be due now; it is gone already
	if stored() != 2 {
		t.Fatalf("%d notices left on day 31", stored())
	}
	fx.tick(day)
	if stored() != 1 || fx.hub.notices[tk(0xC2)] != nil || len(fx.hub.notices[tk(0xD0)]) != 1 {
		t.Fatalf("%d notices left after the third was due", stored())
	}
	fx.tick(day)
	if stored() != 0 || len(fx.hub.notices) != 0 {
		t.Fatalf("%d notices left at the end", stored())
	}
}

// A tick with many notices stored and none due must not look at them all (it ran once a
// second over every stored copy, which a full store made slow).
func TestTickDoesNotScanStoredNotices(t *testing.T) {
	limits := noRates()
	limits.MaxNotices = 2000
	fx := newFixtureWith(t, limits)
	_, anaC := fx.connect("ana")
	tokens := make([]frame.Token, frame.MaxNoticeTokens)
	for i := 0; i < limits.MaxNotices; i++ {
		for j := range tokens {
			tokens[j] = frame.Token{1, byte(i), byte(i >> 8), byte(j), byte(j >> 8)}
		}
		fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(0xF0), Tokens: tokens})
	}
	if fx.hub.noticeAge.Len() != limits.MaxNotices {
		t.Fatalf("%d notices stored", fx.hub.noticeAge.Len())
	}
	perTick := testing.AllocsPerRun(10, func() { fx.tick(time.Second) })
	if perTick > 0 {
		t.Fatalf("a tick allocates %v times with nothing due", perTick)
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		fx.tick(time.Second)
	}
	// 1,000 ticks over 1.4 million stored copies took tens of seconds when each tick
	// scanned them; now they take well under a millisecond in all.
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("1000 ticks took %v", took)
	}
}

func TestSeveralNoticesForOneTokenAreAllDelivered(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	for i := byte(0); i < 3; i++ {
		fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(0xF0 + i), Tokens: []frame.Token{tk(0xC0), tk(0xC1 + i)}})
	}
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0xC0)}})
	for i := byte(0); i < 3; i++ {
		if n := ben.next().(frame.NoticeIn); n.MAC != tk(0xF0+i) {
			t.Fatalf("notice %d: %+v", i, n)
		}
	}
	if len(fx.hub.notices) != 0 {
		t.Fatalf("leftover notices under %d tokens", len(fx.hub.notices))
	}
}

// ------------------------------------------------------------ connections

func TestSlowClientIsClosed(t *testing.T) {
	fx := newFixture(t)
	_, anaC, ben, _ := fx.openRoom()
	ben.full = true
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 1, Ciphertext: ct(1, 48)})
	if !ben.closed {
		t.Fatal("client with a full queue was not closed")
	}
}

func TestDetachDropsSubscriptions(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	_, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	fx.hub.Detach(benC)
	if len(fx.hub.subs) != 0 || fx.hub.Stats().Connections != 1 {
		t.Fatal("subscriptions or connection survived detach")
	}
	if fx.handle(benC, frame.Ping{}) {
		t.Fatal("detached connection still handled")
	}
	fx.handle(anaC, meetFrame())
	fx.hub.Detach(benC) // twice is harmless
}

func TestPushCountsAreForgottenAfterTheirHour(t *testing.T) {
	fx := newFixture(t)
	_, anaC := fx.connect("ana")
	fx.handle(anaC, frame.PushRegister{Tag: pushAna, Environment: 0, APNsToken: []byte("a")})
	fx.hub.mu.Lock()
	fx.hub.pushTo(pushAna, fx.clock.now())
	fx.hub.mu.Unlock()
	fx.tick(59 * time.Minute)
	if len(fx.hub.pushes) != 1 {
		t.Fatal("push count dropped inside its hour")
	}
	fx.tick(time.Minute)
	if len(fx.hub.pushes) != 0 {
		t.Fatal("push count kept after its hour")
	}
}

func TestRepeatedJoinAnswersOnlyTheJoiner(t *testing.T) {
	fx := newFixture(t)
	ana, _, ben, benC := fx.openRoom()
	fx.handle(benC, frame.Join{Room: roomR})
	ben.state(roomR, frame.StateOpen)
	ana.none()
}

func TestJoinRespectsTheRoomLimit(t *testing.T) {
	fx := newFixtureWith(t, noRates())
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	for i := 0; i < 50; i++ {
		m := meetFrame()
		m.Room = tk(byte(i))
		fx.handle(benC, m)
		ben.state(m.Room, frame.StateWaiting)
	}
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	fx.handle(benC, frame.Join{Room: roomR})
	ben.err(frame.ErrRateLimited, roomR)
	ana.none()
}

func TestNothingIsSentToAClosingClient(t *testing.T) {
	fx := newFixture(t)
	_, anaC, ben, _ := fx.openRoom()
	ben.full = true
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 1, Ciphertext: ct(1, 48)})
	ben.full = false
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 2, Ciphertext: ct(2, 48)})
	ben.none()
}

// ------------------------------------------------------------- global caps

// The invited phone knows presence, R and meet_mac from MEET_IN, which is all a
// reconnecting MEET carries. It is subscribed to the Meet's token and the initiator never
// is, so a subscribed socket cannot take the initiator's place.
func TestInvitedPhoneCannotTakeTheInitiatorsPlace(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	fx.handle(anaC, meetFrame())
	ana.state(roomR, frame.StateWaiting)
	ben.next() // MEET_IN

	replay := meetFrame()
	replay.RecipientPushTag, replay.OwnPushTag = frame.Zero, frame.Zero
	fx.handle(benC, replay)
	ben.none()
	ana.none()
	if fx.hub.rooms[roomR].members[0].conn != anaC {
		t.Fatal("the invited phone took the initiator's place")
	}
	// A second subscribed socket is refused too; the initiator's new socket, which is
	// not subscribed, still rebinds.
	ben2, ben2C := fx.connect("ben again")
	fx.handle(ben2C, frame.Subscribe{Tokens: []frame.Token{presenceBen}})
	ben2.next() // MEET_IN for the room that waits
	fx.handle(ben2C, replay)
	ben2.none()
	ana2, ana2C := fx.connect("ana again")
	fx.handle(ana2C, meetFrame())
	ana2.state(roomR, frame.StateWaiting)
	if fx.hub.rooms[roomR].members[0].conn != ana2C {
		t.Fatal("the initiator could not reconnect")
	}
}

// Held DATA is capped for everyone together, not only per inbox, so that many rooms
// with absent receivers cannot exhaust memory. A refused DATA gets ERROR 5 like a full
// inbox; the sender resends after a wait, and space returns as receivers confirm or rooms
// close.
func TestHeldDataIsCappedForEveryone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HeldBytes = 100
	fx := newFixtureCfg(t, cfg, noRates())
	ana, anaC, _, benC := fx.openRoom()
	fx.hub.Detach(benC)
	fx.send(ana, anaC, 1, ct(1, 48))
	fx.send(ana, anaC, 2, ct(2, 48))
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 3, Ciphertext: ct(3, 48)})
	ana.err(frame.ErrBufferFull, roomR)
	if fx.hub.Stats().HeldBytes != 96 {
		t.Fatalf("held %d bytes", fx.hub.Stats().HeldBytes)
	}
	// Ben comes back, takes what waited and confirms it: the cap has room again.
	ben, benC := fx.connect("ben again")
	fx.handle(benC, frame.Join{Room: roomR})
	ben.data(roomR, 1, ct(1, 48))
	ben.data(roomR, 2, ct(2, 48))
	ben.state(roomR, frame.StateOpen)
	ana.state(roomR, frame.StateOpen)
	fx.handle(benC, frame.Received{Room: roomR, Seq: 2})
	if fx.hub.Stats().HeldBytes != 0 {
		t.Fatalf("held %d bytes after RECEIVED", fx.hub.Stats().HeldBytes)
	}
	fx.send(ana, anaC, 3, ct(3, 48))
	ben.data(roomR, 3, ct(3, 48))
	// Closing the room frees what it held.
	fx.handle(anaC, frame.Close{Room: roomR})
	if fx.hub.Stats().HeldBytes != 0 {
		t.Fatalf("held %d bytes after CLOSE", fx.hub.Stats().HeldBytes)
	}
}

func TestPushRegistrationsExpireInTheOrderTheyWereMade(t *testing.T) {
	fx := newFixture(t)
	_, c := fx.connect("c")
	fx.handle(c, frame.PushRegister{Tag: tk(1), Environment: 1, APNsToken: []byte{1}})
	fx.tick(time.Hour)
	fx.handle(c, frame.PushRegister{Tag: tk(2), Environment: 1, APNsToken: []byte{2}})
	fx.tick(time.Hour)
	fx.handle(c, frame.PushRegister{Tag: tk(1), Environment: 1, APNsToken: []byte{1}}) // renewed: now the youngest
	fx.tick(fx.hub.cfg.PushLifetime - time.Hour)                                       // tag 2 is now one lifetime old
	if _, ok := fx.hub.pushRegs[tk(2)]; ok {
		t.Fatal("the older registration was kept past its lifetime")
	}
	if _, ok := fx.hub.pushRegs[tk(1)]; !ok {
		t.Fatal("the renewed registration expired with its first lifetime")
	}
	fx.tick(time.Hour)
	if len(fx.hub.pushRegs) != 0 || fx.hub.pushAge.Len() != 0 {
		t.Fatal("registrations kept past their lifetime")
	}
}
