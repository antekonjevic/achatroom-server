package relay

import (
	"testing"
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

// fuzzClient records what the Hub does with one socket and checks every frame it is
// sent.
type fuzzClient struct {
	t        *testing.T
	queue    int // frames the socket can still take; 0 makes it a slow client
	closed   bool
	detached bool
}

func (c *fuzzClient) Send(b []byte) bool {
	if c.detached {
		c.t.Fatal("frame sent to a detached connection")
	}
	f, err := frame.Parse(b)
	if err != nil || frame.FromClient(f.Code()) {
		c.t.Fatalf("relay sent an invalid frame %x", b)
	}
	if c.queue == 0 {
		return false
	}
	c.queue--
	return true
}

func (c *fuzzClient) Close() { c.closed = true }

// FuzzHub drives the Hub with random sequences of frames from a few connections, using
// a handful of tokens so that rooms, subscriptions and notices collide, with
// disconnects and time passing in between. After every step the Hub's bookkeeping must
// be consistent. Run nightly in CI; seeds run with every go test.
func FuzzHub(f *testing.F) {
	// meet, subscribe + join, data both ways, drop, tick, reconnect by MEET, close.
	f.Add([]byte{0, 0, 0, 1, 3, 0, 1, 2, 3, 0, 2, 1, 1, 4, 1, 2, 0, 5, 0, 2, 7, 5, 1, 2, 3, 1, 0, 9, 1, 0, 0, 3, 2, 1, 2, 3, 6, 1, 2})
	f.Add([]byte{0, 0, 7, 0, 1, 2, 0, 1, 2, 1, 9, 4, 8, 0, 1, 1, 8, 0, 2, 0, 10, 0})
	f.Add([]byte{0, 0, 3, 0, 0, 0, 0, 0, 3, 0, 0, 1, 0, 0, 3, 0, 0, 2, 0, 0, 9, 3, 9, 3})
	// meet, the initiator closes (kept as ended), subscribe, the invited phone drops it,
	// the same meet again, timeout (kept again, told to the subscriber), expiry.
	f.Add([]byte{0, 7, 0, 7, 3, 0, 1, 2, 3, 0, 0, 6, 0, 2, 2, 1, 1, 1, 6, 1, 2, 3, 0, 1, 2, 3, 0, 0, 9, 2, 9, 3, 9, 3})

	f.Fuzz(func(t *testing.T, ops []byte) {
		now := time.Unix(1_795_000_000, 0)
		cfg := DefaultConfig()
		cfg.MaxRoomsPerClient = 2
		cfg.BufferFrames = 3
		cfg.BufferBytes = 600
		cfg.HeldBytes = 1000
		limits := DefaultLimits()
		limits.MaxNotices = 3
		limits.MaxRegistrations = 2
		limits.MaxEndedMeets = 3
		h := New(cfg, limits, func() time.Time { return now }, nopPusher{})

		var conns []*Conn
		var clients []*fuzzClient
		pos := 0
		next := func() byte {
			if pos >= len(ops) {
				return 0
			}
			pos++
			return ops[pos-1]
		}
		token := func() frame.Token { return frame.Token{next() % 4} }
		conn := func() int {
			if len(conns) == 0 {
				return -1
			}
			return int(next()) % len(conns)
		}
		handle := func(i int, fr frame.Frame) {
			if i < 0 || clients[i].detached {
				return
			}
			// Frames must survive their own encoding, as they would arriving on a socket.
			parsed, err := frame.Parse(fr.Encode())
			if err != nil {
				t.Fatalf("test built an invalid frame %+v", fr)
			}
			if !h.Handle(conns[i], parsed) {
				clients[i].closed = true
			}
		}

		for steps := 0; pos < len(ops) && steps < 500; steps++ {
			switch next() % 12 {
			case 0:
				if len(conns) < 4 {
					c := &fuzzClient{t: t, queue: int(next()%8) * 8}
					clients = append(clients, c)
					conns = append(conns, h.Attach(c))
				}
			case 1:
				if i := conn(); i >= 0 {
					clients[i].closed = true
				}
			case 2:
				handle(conn(), frame.Subscribe{Tokens: []frame.Token{token(), token()}})
			case 3:
				handle(conn(), frame.Meet{Presence: token(), Room: token(), MAC: token(), RecipientPushTag: token(), OwnPushTag: token()})
			case 4:
				handle(conn(), frame.Join{Room: token(), OwnPushTag: token()})
			case 5:
				handle(conn(), frame.Data{Room: token(), Seq: uint64(next()%5) + 1, Ciphertext: make([]byte, 16+int(next())*2)})
			case 6:
				handle(conn(), frame.Close{Room: token()})
			case 7:
				handle(conn(), frame.Notice{Kind: frame.NoticeForget, MAC: token(), Tokens: []frame.Token{token(), token()}})
			case 8:
				if next()%2 == 0 {
					handle(conn(), frame.PushRegister{Tag: token(), Environment: next() % 2, APNsToken: []byte{next()}})
				} else {
					handle(conn(), frame.PushUnregister{Tag: token()})
				}
			case 9:
				steps := []time.Duration{time.Second, 10 * time.Second, 5 * time.Minute, time.Hour, 30 * 24 * time.Hour}
				now = now.Add(steps[int(next())%len(steps)])
				h.Tick()
			case 10:
				handle(conn(), frame.Ping{})
			case 11:
				handle(conn(), frame.Received{Room: token(), Seq: uint64(next()%5) + 1})
			}
			// The server detaches whatever the Hub (or the socket) closed.
			for i, c := range clients {
				if c.closed && !c.detached {
					h.Detach(conns[i])
					c.detached = true
				}
			}
			checkHub(t, h)
		}
	})
}

type nopPusher struct{}

func (nopPusher) Push([]byte, byte) {}

// checkHub verifies that every index in the Hub agrees with every other.
func checkHub(t *testing.T, h *Hub) {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, r := range h.rooms {
		if r.id != id || r.state < frame.StateWaiting || r.state > frame.StatePaused {
			t.Fatalf("room %x in state %d", id[:1], r.state)
		}
		if r.members[0] == nil || (r.state == frame.StateWaiting) != (r.members[1] == nil) {
			t.Fatalf("room %x state %d with members %v", id[:1], r.state, r.members)
		}
		if _, ok := h.waiting[r.meetPresence][r]; ok != (r.state == frame.StateWaiting) {
			t.Fatalf("room %x waiting index %v in state %d", id[:1], ok, r.state)
		}
		for _, m := range r.members {
			if m == nil {
				continue
			}
			if m.room != r {
				t.Fatal("member points at another room")
			}
			if m.conn != nil {
				if _, ok := h.conns[m.conn]; !ok {
					t.Fatal("member bound to a detached connection")
				}
				if _, ok := m.conn.members[m]; !ok {
					t.Fatal("connection does not know its member")
				}
			}
			// The inbox holds the peer's DATA in order, never more than the peer was
			// told is stored, within the limits.
			total, last := 0, uint64(0)
			for _, p := range m.inbox {
				total += len(p.ciphertext)
				if p.seq <= last {
					t.Fatalf("inbox out of order: %d after %d", p.seq, last)
				}
				last = p.seq
			}
			if total != m.inboxBytes || total > h.cfg.BufferBytes || len(m.inbox) > h.cfg.BufferFrames {
				t.Fatalf("inbox %d frames, %d bytes, counted %d", len(m.inbox), total, m.inboxBytes)
			}
			if len(m.inbox) > 0 {
				var peer *member
				if r.members[0] == m {
					peer = r.members[1]
				} else {
					peer = r.members[0]
				}
				if peer == nil || last > peer.stored {
					t.Fatalf("inbox holds Seq %d beyond what the sender was told", last)
				}
			}
		}
	}
	for presence, set := range h.waiting {
		if len(set) == 0 {
			t.Fatal("empty waiting set kept")
		}
		for r := range set {
			if h.rooms[r.id] != r || r.meetPresence != presence {
				t.Fatal("waiting index points at a room that is gone")
			}
		}
	}
	for c := range h.conns {
		if len(c.members) > h.cfg.MaxRoomsPerClient {
			t.Fatalf("connection in %d rooms", len(c.members))
		}
		for m := range c.members {
			if m.conn != c || h.rooms[m.room.id] != m.room {
				t.Fatal("connection lists a member it does not hold")
			}
		}
		for _, tok := range c.subs {
			if _, ok := h.subs[tok][c]; !ok {
				t.Fatal("subscription missing from the index")
			}
		}
	}
	for tok, set := range h.subs {
		if len(set) == 0 {
			t.Fatal("empty subscription set kept")
		}
		for c := range set {
			if _, ok := h.conns[c]; !ok {
				t.Fatalf("token %x subscribed by a detached connection", tok[:1])
			}
		}
	}
	distinct := map[*notice]struct{}{}
	for tok, list := range h.notices {
		if len(list) == 0 {
			t.Fatal("empty notice list kept")
		}
		for _, n := range list {
			distinct[n] = struct{}{}
			found := false
			for _, x := range n.tokens {
				found = found || x == tok
			}
			if !found {
				t.Fatal("notice filed under a token it does not carry")
			}
		}
	}
	if len(distinct) != h.noticeAge.Len() || h.noticeAge.Len() > h.limits.MaxNotices {
		t.Fatalf("%d notices stored, %d in the expiry order", len(distinct), h.noticeAge.Len())
	}
	var last time.Time
	for e := h.noticeAge.Front(); e != nil; e = e.Next() {
		n := e.Value.(*notice)
		if _, ok := distinct[n]; !ok || n.age != e {
			t.Fatal("the expiry order holds a notice that is not stored")
		}
		if n.expiresAt.Before(last) {
			t.Fatal("notices are not kept oldest first")
		}
		last = n.expiresAt
	}
	// Push registrations: one per tag, each once in the order of last registration,
	// which is their order of expiry, never more than the cap.
	if len(h.pushRegs) != h.pushAge.Len() || len(h.pushRegs) > h.limits.MaxRegistrations {
		t.Fatalf("%d push registrations, %d in order", len(h.pushRegs), h.pushAge.Len())
	}
	last = time.Time{}
	for e := h.pushAge.Front(); e != nil; e = e.Next() {
		reg := e.Value.(*pushRegistration)
		if h.pushRegs[reg.tag] != reg || reg.age != e {
			t.Fatal("the registration order holds a registration that is not stored")
		}
		if reg.expiresAt.Before(last) {
			t.Fatal("registrations are not kept oldest first")
		}
		last = reg.expiresAt
	}
	// Held DATA: the total equals the sum of the inboxes, which equal their frames, and
	// never passes the cap.
	held := 0
	for _, r := range h.rooms {
		for _, m := range r.members {
			if m == nil {
				continue
			}
			bytes := 0
			for _, p := range m.inbox {
				bytes += len(p.ciphertext)
			}
			if bytes != m.inboxBytes {
				t.Fatalf("inbox holds %d bytes, counted %d", bytes, m.inboxBytes)
			}
			held += bytes
		}
	}
	if held != h.held || h.held > h.cfg.HeldBytes {
		t.Fatalf("held %d bytes, counted %d, cap %d", h.held, held, h.cfg.HeldBytes)
	}
	// An ended Meet is filed once by R, once under its token and once in the order of
	// ending, and its R is no longer a room.
	if len(h.ended) != h.endedAge.Len() || len(h.ended) > h.limits.MaxEndedMeets {
		t.Fatalf("%d ended Meets stored, %d in the order of ending", len(h.ended), h.endedAge.Len())
	}
	for id, e := range h.ended {
		if e.room != id || h.rooms[id] != nil {
			t.Fatalf("ended Meet %x misfiled, or its room still exists", id[:1])
		}
		if _, ok := h.endedAt[e.presence][e]; !ok {
			t.Fatal("ended Meet missing under its token")
		}
		if e.age == nil || e.age.Value.(*endedMeet) != e {
			t.Fatal("ended Meet missing from the order of ending")
		}
	}
	filed := 0
	for presence, set := range h.endedAt {
		if len(set) == 0 {
			t.Fatal("empty ended set kept")
		}
		for e := range set {
			if h.ended[e.room] != e || e.presence != presence {
				t.Fatal("token index points at an ended Meet that is gone")
			}
			filed++
		}
	}
	if filed != len(h.ended) {
		t.Fatalf("%d ended Meets under tokens, %d stored", filed, len(h.ended))
	}
	for _, count := range h.pushes {
		if count.n < 1 || count.n > h.cfg.PushesPerWindow {
			t.Fatalf("push count %d", count.n)
		}
	}
}
