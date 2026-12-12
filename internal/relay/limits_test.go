package relay

import (
	"bytes"
	"testing"
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

func TestDataIsLimitedTo20PerSecond(t *testing.T) {
	fx := newFixture(t)
	ana, anaC, ben, _ := fx.openRoom()
	for i := 1; i <= 20; i++ {
		fx.send(ana, anaC, uint64(i), ct(1, 48))
		ben.data(roomR, uint64(i), ct(1, 48))
	}
	over := ct(2, 48)
	if !fx.handle(anaC, frame.Data{Room: roomR, Seq: 21, Ciphertext: over}) {
		t.Fatal("rate limit closed the connection")
	}
	ana.err(frame.ErrRateLimited, roomR)
	ben.none()
	if !bytes.Equal(over, make([]byte, 48)) {
		t.Error("refused ciphertext not zeroed")
	}
	fx.clock.advance(50 * time.Millisecond) // one token back
	fx.send(ana, anaC, 21, ct(3, 48))
	ben.data(roomR, 21, ct(3, 48))
	fx.handle(anaC, frame.Data{Room: roomR, Seq: 22, Ciphertext: ct(4, 48)})
	ana.err(frame.ErrRateLimited, roomR)
}

func TestMeetIsLimitedTo30PerMinute(t *testing.T) {
	fx := newFixture(t)
	ana, anaC := fx.connect("ana")
	meet := func(i int) {
		m := meetFrame()
		m.Room = tk(byte(i))
		fx.handle(anaC, m)
	}
	for i := 0; i < 30; i++ {
		meet(i)
		ana.state(tk(byte(i)), frame.StateWaiting)
	}
	meet(30)
	ana.err(frame.ErrRateLimited, tk(30))
	fx.clock.advance(2 * time.Second)
	meet(31)
	ana.state(tk(31), frame.StateWaiting)
}

func TestRatesAreCountedPerConnection(t *testing.T) {
	fx := newFixture(t)
	a, aC := fx.connect("a")
	b, bC := fx.connect("b")
	for i := 0; i < 10; i++ {
		fx.handle(aC, frame.Ping{})
		a.next()
	}
	fx.handle(aC, frame.Ping{})
	a.err(frame.ErrRateLimited, frame.Zero)
	fx.handle(bC, frame.Ping{})
	if _, ok := b.next().(frame.Pong); !ok {
		t.Fatal("another connection was limited too")
	}
}

func TestBucketsRefillOnlyUpToTheirBurst(t *testing.T) {
	fx := newFixture(t)
	c, conn := fx.connect("c")
	fx.handle(conn, frame.Subscribe{}) // the bucket now exists, with 9 left
	fx.clock.advance(24 * time.Hour)   // a day of refill still tops out at 10
	for i := 0; i < 10; i++ {
		fx.handle(conn, frame.Subscribe{})
	}
	c.none()
	fx.handle(conn, frame.Subscribe{})
	c.err(frame.ErrRateLimited, frame.Zero)
}

func TestEveryClientFrameExceptHelloHasARate(t *testing.T) {
	limits := DefaultLimits()
	for code := frame.CodeSubscribe; code <= frame.CodeReceived; code++ {
		if r, ok := limits.Rates[code]; !ok || r.Burst < 1 || r.Per <= 0 {
			t.Errorf("frame %#x has no usable rate", code)
		}
	}
	if r := limits.Rates[frame.CodePushRegister]; r.Burst < 2000 {
		t.Error("a phone with 1,000 contacts cannot re-register them all at launch")
	}
}

func TestStoredNoticesAreCapped(t *testing.T) {
	limits := noRates()
	limits.MaxNotices = 2
	fx := newFixtureWith(t, limits)
	ana, anaC := fx.connect("ana")
	send := func(b byte) {
		fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(b), Tokens: []frame.Token{tk(b), tk(b + 1)}})
	}
	send(0x10)
	send(0x20)
	ana.none()
	send(0x30)
	ana.err(frame.ErrRateLimited, frame.Zero)

	// Delivering one frees its place; a notice delivered at once never takes one.
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(0x11), tk(0x50)}})
	ben.next()
	send(0x50)
	ben.next()
	send(0x30)
	ana.none()
	send(0x40)
	ana.err(frame.ErrRateLimited, frame.Zero)

	fx.tick(30 * 24 * time.Hour) // expiry frees the rest
	send(0x60)
	send(0x70)
	ana.none()
}

// With the store full, the registration last made longest ago gives way: a flood of
// registrations pushes out honest ones, which come back when those phones next connect,
// instead of refusing every new registration for 30 days.
func TestPushRegistrationsEvictTheOldest(t *testing.T) {
	limits := noRates()
	limits.MaxRegistrations = 2
	fx := newFixtureWith(t, limits)
	c, conn := fx.connect("c")
	reg := func(b byte) { fx.handle(conn, frame.PushRegister{Tag: tk(b), Environment: 1, APNsToken: []byte{b}}) }
	has := func(b byte) bool { _, ok := fx.hub.pushRegs[tk(b)]; return ok }
	reg(1)
	fx.tick(time.Second)
	reg(2)
	fx.tick(time.Second)
	reg(1) // renewed: 2 is now the oldest
	reg(3) // full: 2 gives way
	c.none()
	if has(2) || !has(1) || !has(3) || fx.hub.pushAge.Len() != 2 {
		t.Fatalf("kept 1:%v 2:%v 3:%v, %d in order", has(1), has(2), has(3), fx.hub.pushAge.Len())
	}
	fx.handle(conn, frame.PushUnregister{Tag: tk(1)})
	reg(4)
	if has(1) || !has(3) || !has(4) {
		t.Fatal("unregistering did not make room without an eviction")
	}
}

// Found by FuzzHub: a token listed twice filed the notice twice, so delivering it
// dropped it twice and the stored count went negative, lifting the cap.
func TestNoticeWithRepeatedTokensIsStoredOnce(t *testing.T) {
	limits := noRates()
	limits.MaxNotices = 1
	fx := newFixtureWith(t, limits)
	ana, anaC := fx.connect("ana")
	fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(1), Tokens: []frame.Token{tk(2), tk(2), tk(3)}})
	ana.none()
	ben, benC := fx.connect("ben")
	fx.handle(benC, frame.Subscribe{Tokens: []frame.Token{tk(2), tk(3)}})
	ben.next()
	ben.none()
	for _, b := range []byte{4, 5} {
		fx.handle(anaC, frame.Notice{Kind: frame.NoticeForget, MAC: tk(b), Tokens: []frame.Token{tk(b + 10)}})
	}
	ana.err(frame.ErrRateLimited, frame.Zero) // the cap of 1 still holds
}
