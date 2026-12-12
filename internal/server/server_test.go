package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/antekonjevic/achatroom-server/internal/frame"
	"github.com/antekonjevic/achatroom-server/internal/relay"
)

type env struct {
	t   *testing.T
	hub *relay.Hub
	srv *httptest.Server
	url string
}

func start(t *testing.T, cfg Config) *env {
	t.Helper()
	return startWith(t, cfg, relay.DefaultConfig(), relay.DefaultLimits())
}

func startWith(t *testing.T, cfg Config, hubCfg relay.Config, limits relay.Limits) *env {
	t.Helper()
	hub := relay.New(hubCfg, limits, time.Now, nil)
	srv := httptest.NewServer(New(hub, cfg).Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, hub: hub, srv: srv, url: "ws" + strings.TrimPrefix(srv.URL, "http") + "/v1"}
}

func fastConfig() Config {
	cfg := DefaultConfig()
	cfg.HelloTimeout = 300 * time.Millisecond
	cfg.IdleTimeout = 300 * time.Millisecond
	return cfg
}

type peer struct {
	t  *testing.T
	ws *websocket.Conn
}

func (e *env) dial() *peer {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, e.url, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	ws.SetReadLimit(1 << 20)
	e.t.Cleanup(func() { ws.CloseNow() })
	return &peer{t: e.t, ws: ws}
}

// hello dials and completes HELLO.
func (e *env) hello() *peer {
	p := e.dial()
	p.send(frame.Hello{Version: 1})
	return p
}

func (p *peer) raw(typ websocket.MessageType, b []byte) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.ws.Write(ctx, typ, b); err != nil {
		p.t.Fatalf("write: %v", err)
	}
}

func (p *peer) send(f frame.Frame) { p.raw(websocket.MessageBinary, f.Encode()) }

func (p *peer) recv() frame.Frame {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, b, err := p.ws.Read(ctx)
	if err != nil {
		p.t.Fatalf("read: %v", err)
	}
	if typ != websocket.MessageBinary {
		p.t.Fatalf("relay sent a %v message", typ)
	}
	f, err := frame.Parse(b)
	if err != nil {
		p.t.Fatalf("relay sent an invalid frame %x", b)
	}
	return f
}

func (p *peer) expectError(code uint16) {
	p.t.Helper()
	if f, ok := p.recv().(frame.Error); !ok || f.Value != code {
		p.t.Fatalf("expected ERROR %d, got %+v", code, f)
	}
}

// expectClosed waits for the relay to close the socket.
func (p *peer) expectClosed() {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, _, err := p.ws.Read(ctx)
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			p.t.Fatal("socket still open")
		}
		return
	}
}

// --------------------------------------------------------------- handshake

func TestHelloThenPing(t *testing.T) {
	p := start(t, DefaultConfig()).hello()
	p.send(frame.Ping{})
	if _, ok := p.recv().(frame.Pong); !ok {
		t.Fatal("no pong")
	}
}

func TestUnknownVersionGetsUpdateRequired(t *testing.T) {
	p := start(t, DefaultConfig()).dial()
	p.send(frame.Hello{Version: 2})
	p.expectError(frame.ErrUpdateRequired)
	p.expectClosed()
}

func TestFirstFrameMustBeHello(t *testing.T) {
	e := start(t, DefaultConfig())
	for _, first := range [][]byte{frame.Ping{}.Encode(), {0xFF}, frame.Subscribe{}.Encode()} {
		p := e.dial()
		p.raw(websocket.MessageBinary, first)
		p.expectError(frame.ErrFrameInvalid)
		p.expectClosed()
	}
}

func TestNoHelloInTimeCloses(t *testing.T) {
	start(t, fastConfig()).dial().expectClosed()
}

// ---------------------------------------------------------- bad frames

func TestInvalidFrameAfterHelloCloses(t *testing.T) {
	p := start(t, DefaultConfig()).hello()
	p.raw(websocket.MessageBinary, []byte{frame.CodeJoin, 1, 2})
	p.expectError(frame.ErrFrameInvalid)
	p.expectClosed()
}

func TestTextMessagesAreRefused(t *testing.T) {
	p := start(t, DefaultConfig()).hello()
	p.raw(websocket.MessageText, []byte("hello"))
	p.expectError(frame.ErrFrameInvalid)
	p.expectClosed()
}

func TestOversizedFramesAreRefused(t *testing.T) {
	e := start(t, DefaultConfig())
	justOver := append([]byte{frame.CodePing}, make([]byte, frame.MaxFrameSize)...)
	p := e.hello()
	p.raw(websocket.MessageBinary, justOver)
	p.expectError(frame.ErrFrameInvalid)
	p.expectClosed()

	p = e.hello()
	p.raw(websocket.MessageBinary, make([]byte, 200_000))
	p.expectClosed()
}

func TestRelayFramesFromAClientAreRefused(t *testing.T) {
	p := start(t, DefaultConfig()).hello()
	p.send(frame.Pong{})
	p.expectError(frame.ErrFrameInvalid)
	p.expectClosed()
}

// ------------------------------------------------------------------ idle

func TestIdleConnectionCloses(t *testing.T) {
	start(t, fastConfig()).hello().expectClosed()
}

func TestPingsKeepTheConnectionOpen(t *testing.T) {
	p := start(t, fastConfig()).hello()
	for i := 0; i < 8; i++ {
		time.Sleep(100 * time.Millisecond)
		p.send(frame.Ping{})
		if _, ok := p.recv().(frame.Pong); !ok {
			t.Fatal("no pong")
		}
	}
}

// ------------------------------------------------------------------ http

func TestOnlyV1IsServed(t *testing.T) {
	e := start(t, DefaultConfig())
	for path, want := range map[string]int{"/": 404, "/v2": 404, "/health": 404, "/v1": 426} {
		resp, err := http.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s: %d, want %d", path, resp.StatusCode, want)
		}
	}
	resp, err := http.Post(e.srv.URL+"/v1", "application/octet-stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /v1: %d", resp.StatusCode)
	}
}

// ---------------------------------------------------------- a whole room

func TestRoomOverRealSockets(t *testing.T) {
	e := start(t, DefaultConfig())
	ana, ben := e.hello(), e.hello()
	presence, room, mac := frame.Token{0xB0}, frame.Token{0x52}, frame.Token{0x4D}

	ben.send(frame.Subscribe{Tokens: []frame.Token{presence}})
	ben.send(frame.Ping{}) // the PONG proves SUBSCRIBE was handled first
	if _, ok := ben.recv().(frame.Pong); !ok {
		t.Fatal("no pong")
	}
	ana.send(frame.Meet{Presence: presence, Room: room, MAC: mac})
	if s := ana.recv().(frame.RoomState); s.State != frame.StateWaiting {
		t.Fatalf("ana: %+v", s)
	}
	if m := ben.recv().(frame.MeetIn); m.Room != room || m.MAC != mac {
		t.Fatalf("ben: %+v", m)
	}
	ben.send(frame.Join{Room: room})
	if s := ana.recv().(frame.RoomState); s.State != frame.StateOpen {
		t.Fatalf("ana: %+v", s)
	}
	if s := ben.recv().(frame.RoomState); s.State != frame.StateOpen {
		t.Fatalf("ben: %+v", s)
	}

	for i := 1; i <= 20; i++ {
		ct := bytes.Repeat([]byte{byte(i)}, 272)
		ana.send(frame.Data{Room: room, Seq: uint64(i), Ciphertext: ct})
		if s := ana.recv().(frame.Stored); s.Seq != uint64(i) {
			t.Fatalf("stored %d, want %d", s.Seq, i)
		}
		if d := ben.recv().(frame.DataIn); d.Seq != uint64(i) || !bytes.Equal(d.Ciphertext, ct) {
			t.Fatalf("message %d changed in transit", i)
		}
		ben.send(frame.Received{Room: room, Seq: uint64(i)})
	}
	ben.send(frame.Close{Room: room})
	for _, p := range []*peer{ana, ben} {
		if s := p.recv().(frame.RoomState); s.State != frame.StateClosed {
			t.Fatalf("closed state: %+v", s)
		}
	}
}

func TestDisconnectDetachesFromTheHub(t *testing.T) {
	e := start(t, DefaultConfig())
	p := e.hello()
	p.send(frame.Ping{})
	p.recv()
	if n := e.hub.Stats().Connections; n != 1 {
		t.Fatalf("connections: %d", n)
	}
	p.ws.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(5 * time.Second)
	for e.hub.Stats().Connections != 0 {
		if time.Now().After(deadline) {
			t.Fatal("connection still attached after close")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSlowReaderIsDisconnected(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SendQueue = 4
	floodSlowReader(t, cfg)
}

// The queue is bounded in bytes as well as frames: a few large frames count as much as
// many small ones.
func TestSlowReaderIsDisconnectedByQueuedBytes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SendQueue = 1 << 20
	cfg.SendQueueBytes = 100_000
	floodSlowReader(t, cfg)
}

func floodSlowReader(t *testing.T, cfg Config) {
	t.Helper()
	cfg.WriteTimeout = 200 * time.Millisecond
	// With the default DATA rate and inbox limits the relay stops forwarding after about
	// 2 MiB. Linux socket buffers hold that much, so Ben would never look slow; lift them.
	hubCfg := relay.DefaultConfig()
	hubCfg.BufferFrames, hubCfg.BufferBytes, hubCfg.HeldBytes = 1<<20, 1<<30, 1<<30
	limits := relay.DefaultLimits()
	limits.Rates = nil
	e := startWith(t, cfg, hubCfg, limits)
	ana, ben := e.hello(), e.hello()
	presence, room := frame.Token{1}, frame.Token{2}
	ben.send(frame.Subscribe{Tokens: []frame.Token{presence}})
	ben.send(frame.Ping{})
	ben.recv()
	ana.send(frame.Meet{Presence: presence, Room: room})
	ana.recv()
	ben.recv()
	ben.send(frame.Join{Room: room})
	ana.recv()
	ben.recv()

	// Ben stops reading; Ana floods him with large frames until the relay gives up.
	big := make([]byte, 60_000)
	deadline := time.Now().Add(10 * time.Second)
	for seq := uint64(1); e.hub.Stats().Connections == 2; seq++ {
		if time.Now().After(deadline) {
			t.Fatal("slow reader never disconnected")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = ana.ws.Write(ctx, websocket.MessageBinary, frame.Data{Room: room, Seq: seq, Ciphertext: big}.Encode())
		cancel()
	}
}

// The cap on sockets is the one limit that holds however many clients arrive, since the
// relay counts nothing per address. A refused client gets 503 before the upgrade.
func TestConnectionsAreCapped(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MaxConnections = 2
	e := start(t, cfg)
	a, b := e.hello(), e.hello()
	a.send(frame.Ping{})
	a.recv()
	b.send(frame.Ping{})
	b.recv()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ws, _, err := websocket.Dial(ctx, e.url, nil); err == nil {
		ws.CloseNow()
		t.Fatal("a third connection was accepted")
	}
	// Once one has gone, the next is served.
	a.ws.CloseNow()
	deadline := time.Now().Add(5 * time.Second)
	for {
		dctx, dcancel := context.WithTimeout(context.Background(), time.Second)
		ws, _, err := websocket.Dial(dctx, e.url, nil)
		dcancel()
		if err == nil {
			ws.CloseNow()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no connection accepted after one closed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}
