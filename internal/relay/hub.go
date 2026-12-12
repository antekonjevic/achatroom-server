// Package relay is the relay's in-memory core: subscriptions, Meet routing, rooms,
// delivery of DATA until the receiver confirms it, expiry, Meets that ended unanswered,
// Forget notices and push registrations (spec/protocol.md sections 4, 7 and 8;
// docs/design.md).
//
// The Hub holds all state in RAM behind one mutex. It never blocks on a client: frames
// go to Client.Send, which queues them and reports a full queue, and the Hub then asks
// that client to close. Time comes from an injected clock, so tests drive every timer.
//
// The Hub never sees an IP address, never logs, and holds no keys: it routes opaque
// tokens and ciphertext.
package relay

import (
	"container/list"
	"sync"
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

// Config holds the relay's timers and limits (docs/design.md, section 4).
type Config struct {
	RoomLifetime      time.Duration // from MEET to forced close
	WaitingTimeout    time.Duration // MEET without JOIN
	ReconnectGrace    time.Duration // a member's socket gone this long → peer paused
	BufferFrames      int           // DATA held for one member until it confirms them
	BufferBytes       int           // the same, in ciphertext bytes
	HeldBytes         int           // DATA held for every member together, in ciphertext bytes
	NoticeLifetime    time.Duration // Forget notices waiting for delivery
	PushLifetime      time.Duration // push registrations
	PushWindow        time.Duration // the push cap is counted over this span, from a tag's first push
	PushesPerWindow   int           // pushes per push tag in one PushWindow
	EndedMeetLifetime time.Duration // from MEET: how long a Meet nobody answered is kept as ended
	MaxRoomsPerClient int
}

func DefaultConfig() Config {
	return Config{
		RoomLifetime:      3600 * time.Second,
		WaitingTimeout:    300 * time.Second,
		ReconnectGrace:    10 * time.Second,
		BufferFrames:      500,
		BufferBytes:       2 << 20,
		HeldBytes:         256 << 20,
		NoticeLifetime:    30 * 24 * time.Hour,
		PushLifetime:      30 * 24 * time.Hour,
		PushWindow:        time.Hour,
		PushesPerWindow:   60,
		EndedMeetLifetime: 7200 * time.Second,
		MaxRoomsPerClient: 50,
	}
}

// Client is one connected socket, as the Hub sees it.
type Client interface {
	// Send queues a frame without blocking. It returns false if the queue is full.
	Send(frame []byte) bool
	// Close asks the connection to close; its owner then calls Hub.Detach.
	Close()
}

// Pusher sends a content-free APNs alert. It must not block.
type Pusher interface {
	Push(apnsToken []byte, environment byte)
}

// Conn is the Hub's state for one attached client.
type Conn struct {
	client  Client
	subs    []frame.Token
	members map[*member]struct{}
	closing bool
	buckets map[byte]*bucket
}

type member struct {
	room       *room
	conn       *Conn // nil while the socket is gone
	pushTag    frame.Token
	goneAt     time.Time
	pushed     bool      // a push for waiting DATA went out since this member's socket left
	stored     uint64    // the highest Seq of this member's own DATA the relay accepted
	inbox      []pending // DATA for this member that it has not confirmed, in order
	inboxBytes int
}

// pending is one DATA held for its receiver until RECEIVED confirms it.
type pending struct {
	seq        uint64
	ciphertext []byte
}

type room struct {
	id           frame.Token
	state        byte
	members      [2]*member // [0] sent MEET, [1] joined; nil until JOIN
	createdAt    time.Time
	expiresAt    time.Time
	meetPresence frame.Token // kept while waiting, to deliver MEET_IN on late subscribe
	meetMAC      frame.Token
}

// endedMeet is a Meet nobody answered. The relay keeps it for a while after its room
// closed, so that the invited phone learns that it ended (spec 4).
type endedMeet struct {
	presence  frame.Token
	room      frame.Token
	mac       frame.Token
	expiresAt time.Time
	age       *list.Element // its place in Hub.endedAge
}

type notice struct {
	kind      byte
	mac       frame.Token
	tokens    []frame.Token
	expiresAt time.Time
	age       *list.Element // its place in Hub.noticeAge
}

// pushRegistration is one push tag's APNs token. Registrations are kept in the order
// they were last made, which is also their order of expiry.
type pushRegistration struct {
	tag         frame.Token
	apnsToken   []byte
	environment byte
	expiresAt   time.Time
	age         *list.Element // its place in Hub.pushAge
}

// pushCount counts a push tag's pushes in the window that began with the first of them.
type pushCount struct {
	since time.Time
	n     int
}

// Stats are the only figures the relay reports: aggregate counts, no identifiers.
type Stats struct {
	Connections    int
	Rooms          int
	BytesForwarded uint64
	HeldBytes      int // ciphertext waiting for a receiver, in every inbox together
}

// Hub is the relay's whole in-memory state.
type Hub struct {
	mu     sync.Mutex
	cfg    Config
	limits Limits
	now    func() time.Time
	push   Pusher

	conns     map[*Conn]struct{}
	subs      map[frame.Token]map[*Conn]struct{}
	rooms     map[frame.Token]*room
	waiting   map[frame.Token]map[*room]struct{} // meet presence token → waiting rooms
	notices   map[frame.Token][]*notice
	noticeAge *list.List                              // every stored Forget notice once, oldest first
	ended     map[frame.Token]*endedMeet              // by R
	endedAt   map[frame.Token]map[*endedMeet]struct{} // meet presence token → ended Meets
	endedAge  *list.List                              // every ended Meet once, in the order they ended
	pushRegs  map[frame.Token]*pushRegistration
	pushAge   *list.List // every registration once, in the order they were last made
	pushes    map[frame.Token]pushCount
	held      int // ciphertext bytes in every inbox together
	forwarded uint64
}

func New(cfg Config, limits Limits, now func() time.Time, push Pusher) *Hub {
	return &Hub{
		cfg:       cfg,
		limits:    limits,
		now:       now,
		push:      push,
		conns:     map[*Conn]struct{}{},
		subs:      map[frame.Token]map[*Conn]struct{}{},
		rooms:     map[frame.Token]*room{},
		waiting:   map[frame.Token]map[*room]struct{}{},
		notices:   map[frame.Token][]*notice{},
		noticeAge: list.New(),
		ended:     map[frame.Token]*endedMeet{},
		endedAt:   map[frame.Token]map[*endedMeet]struct{}{},
		endedAge:  list.New(),
		pushRegs:  map[frame.Token]*pushRegistration{},
		pushAge:   list.New(),
		pushes:    map[frame.Token]pushCount{},
	}
}

// Attach registers a client after its HELLO was accepted.
func (h *Hub) Attach(c Client) *Conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	conn := &Conn{client: c, members: map[*member]struct{}{}}
	h.conns[conn] = struct{}{}
	return conn
}

// Detach forgets a closed client: its subscriptions go, and its room slots wait for a
// rejoin (the ticker pauses them after the reconnect grace).
func (h *Hub) Detach(c *Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.conns[c]; !ok {
		return
	}
	h.setSubscriptions(c, nil)
	now := h.now()
	for m := range c.members {
		m.conn = nil
		m.goneAt = now
	}
	c.members = nil
	delete(h.conns, c)
}

// Handle processes one frame from a client. It returns false when the connection must
// close (the error frame, if any, has been queued).
func (h *Hub) Handle(c *Conn, f frame.Frame) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.conns[c]; !ok || c.closing {
		return false
	}
	if frame.FromClient(f.Code()) && f.Code() != frame.CodeHello && !c.allow(f.Code(), h.limits, h.now()) {
		h.send(c, frame.Error{Value: frame.ErrRateLimited, Room: roomOf(f)})
		if d, ok := f.(frame.Data); ok {
			zero(d.Ciphertext)
		}
		return !c.closing
	}
	switch f := f.(type) {
	case frame.Subscribe:
		h.subscribe(c, f.Tokens)
	case frame.Meet:
		h.meet(c, f)
	case frame.Join:
		h.join(c, f)
	case frame.Data:
		h.data(c, f)
	case frame.Received:
		h.received(c, f)
	case frame.Close:
		h.close(c, f.Room)
	case frame.Notice:
		h.notice(c, f)
	case frame.PushRegister:
		h.registerPush(f)
	case frame.PushUnregister:
		if reg, ok := h.pushRegs[f.Tag]; ok {
			h.dropPushReg(reg)
		}
	case frame.Ping:
		h.send(c, frame.Pong{})
	default:
		// HELLO after the first frame, or a relay → client frame.
		h.send(c, frame.Error{Value: frame.ErrFrameInvalid})
		return false
	}
	return !c.closing
}

// roomOf is the room a client frame is about, so that an ERROR for it can name it.
func roomOf(f frame.Frame) frame.Token {
	switch f := f.(type) {
	case frame.Meet:
		return f.Room
	case frame.Join:
		return f.Room
	case frame.Data:
		return f.Room
	case frame.Received:
		return f.Room
	case frame.Close:
		return f.Room
	}
	return frame.Zero
}

// ------------------------------------------------------------ subscriptions

func (h *Hub) subscribe(c *Conn, tokens []frame.Token) {
	h.setSubscriptions(c, tokens)
	now := h.now()
	for _, t := range tokens {
		// Forget notices waiting for this token: deliver once, then drop every copy.
		for _, n := range append([]*notice(nil), h.notices[t]...) {
			h.send(c, frame.NoticeIn{Presence: t, Kind: n.kind, MAC: n.mac})
			h.dropNotice(n)
		}
		// Meets sent while this phone was away (it was pushed, or opened the app).
		for r := range h.waiting[t] {
			if r.members[0].conn != c {
				h.send(c, frame.MeetIn{Presence: t, Room: r.id, MAC: r.meetMAC})
			}
		}
		// Meets that ended unanswered, again on every SUBSCRIBE until the invited phone
		// drops them or they expire.
		for e := range h.endedAt[t] {
			if now.Before(e.expiresAt) {
				h.send(c, frame.MeetEndedIn{Presence: t, Room: e.room, MAC: e.mac})
			}
		}
	}
}

func (h *Hub) setSubscriptions(c *Conn, tokens []frame.Token) {
	for _, t := range c.subs {
		if set := h.subs[t]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(h.subs, t)
			}
		}
	}
	c.subs = append(c.subs[:0:0], tokens...)
	for _, t := range c.subs {
		if h.subs[t] == nil {
			h.subs[t] = map[*Conn]struct{}{}
		}
		h.subs[t][c] = struct{}{}
	}
}

// ------------------------------------------------------------------- rooms

func (h *Hub) meet(c *Conn, f frame.Meet) {
	if r, exists := h.rooms[f.Room]; exists {
		// The initiator reconnecting: the same MEET again rebinds slot 0 (and may
		// bring a new push tag). The invited phone knows the same three values from
		// MEET_IN, but it is subscribed to the Meet's token and the initiator never
		// is, so a subscribed socket that holds no place in the room is ignored: it
		// cannot take the initiator's place. A member's socket goes to bind, which
		// answers the initiator with ROOM_STATE and the joiner with ERROR 3. Anything
		// else for an existing R is ignored.
		_, invited := h.subs[f.Presence][c]
		self, _ := h.memberOf(c, r.id)
		if f.MAC == r.meetMAC && f.Presence == r.meetPresence && (!invited || self != nil) {
			h.bind(r, r.members[0], c, f.OwnPushTag)
		}
		return
	}
	if len(c.members) >= h.cfg.MaxRoomsPerClient {
		h.send(c, frame.Error{Value: frame.ErrRateLimited, Room: f.Room})
		return
	}
	if e, ok := h.ended[f.Room]; ok {
		h.dropEnded(e) // the same Meet, sent again after its room was gone: it waits again
	}
	now := h.now()
	r := &room{
		id:           f.Room,
		state:        frame.StateWaiting,
		createdAt:    now,
		expiresAt:    now.Add(h.cfg.RoomLifetime).Truncate(time.Second),
		meetPresence: f.Presence,
		meetMAC:      f.MAC,
	}
	r.members[0] = &member{room: r, conn: c, pushTag: f.OwnPushTag}
	c.members[r.members[0]] = struct{}{}
	h.rooms[r.id] = r
	if h.waiting[f.Presence] == nil {
		h.waiting[f.Presence] = map[*room]struct{}{}
	}
	h.waiting[f.Presence][r] = struct{}{}

	h.send(c, h.roomState(r, now))
	delivered := false
	for sub := range h.subs[f.Presence] {
		if sub != c {
			h.send(sub, frame.MeetIn{Presence: f.Presence, Room: f.Room, MAC: f.MAC})
			delivered = true
		}
	}
	if !delivered {
		h.pushTo(f.RecipientPushTag, now)
	}
}

// join handles the invited phone: the first JOIN fills slot 1 and opens the room;
// later JOINs rebind slot 1 after a reconnect. The initiator never JOINs: it reconnects
// by sending its MEET again, so the relay always knows which member a socket is.
func (h *Hub) join(c *Conn, f frame.Join) {
	r, ok := h.rooms[f.Room]
	if !ok {
		h.send(c, frame.Error{Value: frame.ErrRoomUnknown, Room: f.Room})
		return
	}
	slot := r.members[1]
	if slot == nil {
		if r.members[0].conn == c {
			h.send(c, frame.Error{Value: frame.ErrRoomFull, Room: f.Room}) // the initiator's own socket
			return
		}
		if len(c.members) >= h.cfg.MaxRoomsPerClient {
			h.send(c, frame.Error{Value: frame.ErrRateLimited, Room: f.Room})
			return
		}
		slot = &member{room: r}
		r.members[1] = slot
		h.unindexWaiting(r)
		r.state = frame.StateOpen
	}
	h.bind(r, slot, c, f.OwnPushTag)
}

// bind attaches a socket to a member slot and tells every connected member the room's
// state. A new socket takes the slot over from an old one at once: after a network
// change the old socket may be dead without the relay knowing for up to a minute, and
// only the two members know R. The member first learns how far the relay holds its own
// DATA (STORED), then gets every DATA it has not confirmed, again, in order.
func (h *Hub) bind(r *room, slot *member, c *Conn, pushTag frame.Token) {
	if slot.conn == c {
		h.send(c, h.roomState(r, h.now())) // already bound: answer only the asker
		return
	}
	for _, m := range r.members {
		if m != nil && m != slot && m.conn == c {
			// One socket never holds both slots: the relay must always know who is who.
			h.send(c, frame.Error{Value: frame.ErrRoomFull, Room: r.id})
			return
		}
	}
	if len(c.members) >= h.cfg.MaxRoomsPerClient {
		h.send(c, frame.Error{Value: frame.ErrRateLimited, Room: r.id})
		return
	}
	if old := slot.conn; old != nil {
		delete(old.members, slot)
	}
	slot.conn = c
	slot.pushed = false
	if pushTag != frame.Zero {
		slot.pushTag = pushTag
	}
	c.members[slot] = struct{}{}
	if r.state == frame.StatePaused && r.members[0].conn != nil && r.members[1].conn != nil {
		r.state = frame.StateOpen
	}
	if slot.stored > 0 {
		h.send(c, frame.Stored{Room: r.id, Seq: slot.stored})
	}
	for _, p := range slot.inbox {
		h.send(c, frame.DataIn{Room: r.id, Seq: p.seq, Ciphertext: p.ciphertext})
		h.forwarded += uint64(len(p.ciphertext))
	}
	now := h.now()
	for _, m := range r.members {
		if m != nil && m.conn != nil {
			h.send(m.conn, h.roomState(r, now))
		}
	}
}

// memberOf returns the slot a socket holds in a room and the other slot (nil before
// JOIN), or nil if the socket is not bound to the room.
func (h *Hub) memberOf(c *Conn, room frame.Token) (self, peer *member) {
	if r, ok := h.rooms[room]; ok {
		for i, m := range r.members {
			if m != nil && m.conn == c {
				return m, r.members[1-i]
			}
		}
	}
	return nil, nil
}

// data accepts a member's next DATA, holds it for the peer until the peer confirms it,
// and confirms it to the sender with STORED. A Seq the relay already holds is answered
// with STORED again and dropped, so resending is always safe. A Seq that does not follow
// on, or one that would overfill the peer's inbox or the relay's whole store of held
// DATA, is refused with ERROR 5: the sender keeps it and resends from its last STORED
// after a short wait and once the peer has caught up.
func (h *Hub) data(c *Conn, f frame.Data) {
	from, to := h.memberOf(c, f.Room)
	switch {
	case from == nil || to == nil:
		h.send(c, frame.Error{Value: frame.ErrRoomUnknown, Room: f.Room})
	case f.Seq <= from.stored:
		h.send(c, frame.Stored{Room: f.Room, Seq: from.stored})
	case f.Seq != from.stored+1 ||
		len(to.inbox) >= h.cfg.BufferFrames || to.inboxBytes+len(f.Ciphertext) > h.cfg.BufferBytes ||
		h.held+len(f.Ciphertext) > h.cfg.HeldBytes:
		h.send(c, frame.Error{Value: frame.ErrBufferFull, Room: f.Room})
	default:
		from.stored = f.Seq
		to.inbox = append(to.inbox, pending{seq: f.Seq, ciphertext: f.Ciphertext})
		to.inboxBytes += len(f.Ciphertext)
		h.held += len(f.Ciphertext)
		h.send(c, frame.Stored{Room: f.Room, Seq: f.Seq})
		if to.conn != nil {
			h.send(to.conn, frame.DataIn{Room: f.Room, Seq: f.Seq, Ciphertext: f.Ciphertext})
			h.forwarded += uint64(len(f.Ciphertext))
		} else if !to.pushed {
			// One push per absence: the next can follow once the member has been back.
			to.pushed = h.pushTo(to.pushTag, h.now())
		}
		return
	}
	zero(f.Ciphertext)
}

// received deletes the DATA a member confirms having, up to and including Seq. A
// confirmation for a room the socket is not in needs no answer: it often crosses a
// CLOSE, or comes from a socket another one has replaced.
func (h *Hub) received(c *Conn, f frame.Received) {
	self, _ := h.memberOf(c, f.Room)
	if self == nil {
		return
	}
	n := 0
	for n < len(self.inbox) && self.inbox[n].seq <= f.Seq {
		self.inboxBytes -= len(self.inbox[n].ciphertext)
		h.held -= len(self.inbox[n].ciphertext)
		zero(self.inbox[n].ciphertext)
		n++
	}
	self.inbox = append(self.inbox[:0:0], self.inbox[n:]...)
}

// close handles CLOSE. Anyone who knows R closes its room. For a waiting room the relay
// tells the invited phone's decline from the initiator taking the Meet back: only a phone
// the Meet was addressed to subscribes to its token. A declined Meet is over; one the
// initiator took back is kept as ended. The same test guards an ended Meet: the invited
// phone drops it, and an initiator's late CLOSE for a room that timed out does not.
func (h *Hub) close(c *Conn, id frame.Token) {
	if r, ok := h.rooms[id]; ok {
		_, invited := h.subs[r.meetPresence][c]
		h.closeRoom(r, !invited)
		return
	}
	if e, ok := h.ended[id]; ok {
		if _, invited := h.subs[e.presence][c]; invited {
			h.dropEnded(e)
		}
	}
}

// closeRoom ends a room. unanswered says that a waiting room did not end by the invited
// phone declining; its Meet is then kept as ended.
func (h *Hub) closeRoom(r *room, unanswered bool) {
	now := h.now()
	waiting := r.state == frame.StateWaiting
	r.state = frame.StateClosed
	for _, m := range r.members {
		if m == nil {
			continue
		}
		if m.conn != nil {
			h.send(m.conn, h.roomState(r, now))
			delete(m.conn.members, m)
		}
		for _, p := range m.inbox {
			zero(p.ciphertext)
		}
		h.held -= m.inboxBytes
		m.inbox, m.inboxBytes, m.conn = nil, 0, nil
	}
	h.unindexWaiting(r)
	delete(h.rooms, r.id)
	if waiting && unanswered {
		h.keepEnded(r, now)
	}
}

// keepEnded files a Meet nobody answered and tells the phones subscribed to its token
// now; subscribe tells those that come later. With the store full the Meet just ends.
func (h *Hub) keepEnded(r *room, now time.Time) {
	expiresAt := r.createdAt.Add(h.cfg.EndedMeetLifetime)
	if !now.Before(expiresAt) || len(h.ended) >= h.limits.MaxEndedMeets {
		return
	}
	e := &endedMeet{presence: r.meetPresence, room: r.id, mac: r.meetMAC, expiresAt: expiresAt}
	h.ended[e.room] = e
	if h.endedAt[e.presence] == nil {
		h.endedAt[e.presence] = map[*endedMeet]struct{}{}
	}
	h.endedAt[e.presence][e] = struct{}{}
	e.age = h.endedAge.PushBack(e)
	for sub := range h.subs[e.presence] {
		h.send(sub, frame.MeetEndedIn{Presence: e.presence, Room: e.room, MAC: e.mac})
	}
}

func (h *Hub) dropEnded(e *endedMeet) {
	h.endedAge.Remove(e.age)
	delete(h.ended, e.room)
	if set := h.endedAt[e.presence]; set != nil {
		delete(set, e)
		if len(set) == 0 {
			delete(h.endedAt, e.presence)
		}
	}
}

func (h *Hub) unindexWaiting(r *room) {
	if set := h.waiting[r.meetPresence]; set != nil {
		delete(set, r)
		if len(set) == 0 {
			delete(h.waiting, r.meetPresence)
		}
	}
}

func (h *Hub) roomState(r *room, now time.Time) frame.RoomState {
	remaining := r.expiresAt.Sub(now)
	if remaining < 0 || r.state == frame.StateClosed {
		remaining = 0
	}
	return frame.RoomState{
		Room:             r.id,
		State:            r.state,
		ExpiresAt:        uint64(r.expiresAt.Unix()),
		SecondsRemaining: uint32(remaining / time.Second),
	}
}

// ----------------------------------------------------------------- notices

func (h *Hub) notice(c *Conn, f frame.Notice) {
	// Deliver at once if the recipient is online on any of the tokens.
	for _, t := range f.Tokens {
		for sub := range h.subs[t] {
			h.send(sub, frame.NoticeIn{Presence: t, Kind: f.Kind, MAC: f.MAC})
			return
		}
	}
	if h.noticeAge.Len() >= h.limits.MaxNotices {
		h.send(c, frame.Error{Value: frame.ErrRateLimited}) // about no room
		return
	}
	// File it once under each distinct token: a token listed twice must not file it
	// twice, or delivering and dropping it would undercount the stored notices.
	tokens := make([]frame.Token, 0, len(f.Tokens))
	seen := make(map[frame.Token]struct{}, len(f.Tokens))
	for _, t := range f.Tokens {
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			tokens = append(tokens, t)
		}
	}
	n := &notice{kind: f.Kind, mac: f.MAC, tokens: tokens, expiresAt: h.now().Add(h.cfg.NoticeLifetime)}
	for _, t := range tokens {
		h.notices[t] = append(h.notices[t], n)
	}
	// Every notice lives equally long, so the newest also expires last: the back.
	n.age = h.noticeAge.PushBack(n)
}

func (h *Hub) dropNotice(n *notice) {
	h.noticeAge.Remove(n.age)
	for _, t := range n.tokens {
		list := h.notices[t]
		for i, x := range list {
			if x == n {
				list = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(h.notices, t)
		} else {
			h.notices[t] = list
		}
	}
}

// -------------------------------------------------------------------- push

// pushTo sends a content-free push for a registered tag and reports whether it did. A
// tag gets at most PushesPerWindow pushes in a PushWindow that starts with the first of
// them; what a skipped push was about is delivered all the same.
func (h *Hub) pushTo(tag frame.Token, now time.Time) bool {
	if tag == frame.Zero || h.push == nil {
		return false
	}
	reg, ok := h.pushRegs[tag]
	if !ok || !now.Before(reg.expiresAt) {
		return false
	}
	count, ok := h.pushes[tag]
	if !ok || now.Sub(count.since) >= h.cfg.PushWindow {
		count = pushCount{since: now}
	}
	if count.n >= h.cfg.PushesPerWindow {
		return false
	}
	count.n++
	h.pushes[tag] = count
	h.push.Push(reg.apnsToken, reg.environment)
	return true
}

// registerPush stores a push tag's APNs token, or refreshes it. Every registration lives
// equally long from its last PUSH_REGISTER, so the order they were last made is the order
// they expire. With the store full the oldest gives way: a phone registers again on every
// connection, so an honest registration that was pushed out comes back by itself.
func (h *Hub) registerPush(f frame.PushRegister) {
	expiresAt := h.now().Add(h.cfg.PushLifetime)
	if reg, ok := h.pushRegs[f.Tag]; ok {
		reg.apnsToken, reg.environment, reg.expiresAt = f.APNsToken, f.Environment, expiresAt
		h.pushAge.MoveToBack(reg.age)
		return
	}
	if len(h.pushRegs) >= h.limits.MaxRegistrations && h.pushAge.Len() > 0 {
		h.dropPushReg(h.pushAge.Front().Value.(*pushRegistration))
	}
	reg := &pushRegistration{tag: f.Tag, apnsToken: f.APNsToken, environment: f.Environment, expiresAt: expiresAt}
	reg.age = h.pushAge.PushBack(reg)
	h.pushRegs[reg.tag] = reg
}

func (h *Hub) dropPushReg(reg *pushRegistration) {
	h.pushAge.Remove(reg.age)
	delete(h.pushRegs, reg.tag)
}

// -------------------------------------------------------------------- time

// Tick runs the timers: room expiry, the waiting timeout, pausing members whose socket
// has been gone for the reconnect grace, and expiry of ended Meets, notices, push
// registrations and push counts. The server calls it every second.
func (h *Hub) Tick() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	for _, r := range h.rooms {
		switch {
		case !now.Before(r.expiresAt):
			h.closeRoom(r, true)
		case r.state == frame.StateWaiting && now.Sub(r.createdAt) >= h.cfg.WaitingTimeout:
			h.closeRoom(r, true)
		case r.state == frame.StateOpen:
			for i, m := range r.members {
				if m != nil && m.conn == nil && now.Sub(m.goneAt) >= h.cfg.ReconnectGrace {
					r.state = frame.StatePaused
					if peer := r.members[1-i]; peer.conn != nil {
						h.send(peer.conn, h.roomState(r, now))
					}
					break
				}
			}
		}
	}
	// Notices are kept oldest first, so only those that are due are looked at: the
	// cost of a tick does not grow with the number of notices stored.
	for e := h.noticeAge.Front(); e != nil; e = h.noticeAge.Front() {
		n := e.Value.(*notice)
		if now.Before(n.expiresAt) {
			break
		}
		h.dropNotice(n)
	}
	// Push registrations are kept in the order they were last made, which is the order
	// they expire: only the due ones are looked at.
	for e := h.pushAge.Front(); e != nil; e = h.pushAge.Front() {
		reg := e.Value.(*pushRegistration)
		if now.Before(reg.expiresAt) {
			break
		}
		h.dropPushReg(reg)
	}
	// Ended Meets are kept in the order they ended. Each expires a fixed time after its
	// MEET arrived, which was up to WaitingTimeout before it ended, so this is not quite
	// the order of expiry: one behind a younger Meet stays in memory that much longer at
	// most. It is not sent in that time (subscribe checks), and a tick stays cheap.
	for e := h.endedAge.Front(); e != nil; e = h.endedAge.Front() {
		ended := e.Value.(*endedMeet)
		if now.Before(ended.expiresAt) {
			break
		}
		h.dropEnded(ended)
	}
	for tag, count := range h.pushes {
		if now.Sub(count.since) >= h.cfg.PushWindow {
			delete(h.pushes, tag)
		}
	}
}

// Stats returns aggregate counters for the 60-second status line.
func (h *Hub) Stats() Stats {
	h.mu.Lock()
	defer h.mu.Unlock()
	return Stats{Connections: len(h.conns), Rooms: len(h.rooms), BytesForwarded: h.forwarded, HeldBytes: h.held}
}

// ----------------------------------------------------------------- helpers

// send queues a frame; a client whose queue is full is closed (slow consumer).
func (h *Hub) send(c *Conn, f frame.Frame) {
	if c.closing {
		return
	}
	if !c.client.Send(f.Encode()) {
		c.closing = true
		c.client.Close()
	}
}

// zero overwrites a buffer before it is released (docs/design.md, section 5).
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
