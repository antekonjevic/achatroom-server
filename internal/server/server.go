// Package server connects WebSocket clients to the relay Hub (docs/design.md, section 2).
//
// One endpoint, /v1. The first frame must be HELLO with protocol version 1; an unknown
// version gets ERROR 1 and the socket closes. After that every binary message is one
// frame. A connection that sends nothing for the idle timeout is closed; clients send
// PING to stay connected.
//
// This package never logs and never reads the client's address.
package server

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/antekonjevic/achatroom-server/internal/frame"
	"github.com/antekonjevic/achatroom-server/internal/relay"
)

// ProtocolVersion is the ACR1 version this relay speaks (HELLO).
const ProtocolVersion = 1

// Config holds the connection timers and limits.
type Config struct {
	HelloTimeout   time.Duration // first frame must arrive within this
	IdleTimeout    time.Duration // close after this long without any frame
	WriteTimeout   time.Duration // per outgoing frame
	SendQueue      int           // frames queued per connection before it counts as slow
	SendQueueBytes int           // the same, in bytes; 0 means no byte limit
	MaxConnections int           // sockets served at once; more are refused before the upgrade. 0 means no limit
}

func DefaultConfig() Config {
	return Config{
		HelloTimeout:   10 * time.Second,
		IdleTimeout:    60 * time.Second,
		WriteTimeout:   10 * time.Second,
		SendQueue:      1024,
		SendQueueBytes: 16 << 20,
		MaxConnections: 5000,
	}
}

// Server serves the relay's WebSocket endpoint.
type Server struct {
	hub    *relay.Hub
	cfg    Config
	active atomic.Int64 // sockets being served, counted from before the upgrade
}

func New(hub *relay.Hub, cfg Config) *Server { return &Server{hub: hub, cfg: cfg} }

// Handler serves /v1 and nothing else.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1", s.serveWS)
	return mux
}

func (s *Server) serveWS(w http.ResponseWriter, r *http.Request) {
	// The cap on sockets bounds memory however many clients arrive; limits per socket
	// cannot, and the relay keeps no table of addresses to count by. A refused client
	// gets a plain 503 and tries again later with its usual backoff.
	if s.active.Add(1) > int64(s.cfg.MaxConnections) && s.cfg.MaxConnections > 0 {
		s.active.Add(-1)
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer s.active.Add(-1)
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return // Accept already wrote the HTTP error
	}
	defer ws.CloseNow()
	// One byte over the frame limit, so an oversized frame up to that size still gets
	// ERROR 6; anything larger is refused by the WebSocket layer itself.
	ws.SetReadLimit(frame.MaxFrameSize + 1)
	ctx := r.Context()

	first, err := s.read(ctx, ws, s.cfg.HelloTimeout)
	hello, isHello := first.(frame.Hello)
	switch {
	case err == errGone:
		return
	case err != nil || !isHello:
		s.reject(ctx, ws, frame.ErrFrameInvalid)
		return
	case hello.Version != ProtocolVersion:
		s.reject(ctx, ws, frame.ErrUpdateRequired)
		return
	}

	c := newClient(ws, s.cfg)
	conn := s.hub.Attach(c)
	go c.writeLoop(ctx)
	defer func() {
		s.hub.Detach(conn)
		c.finish()
		<-c.finished
	}()

	for {
		f, err := s.read(ctx, ws, s.cfg.IdleTimeout)
		if err == errGone {
			return
		}
		if err != nil {
			c.Send(frame.Error{Value: frame.ErrFrameInvalid}.Encode())
			return
		}
		if !s.hub.Handle(conn, f) {
			return
		}
	}
}

// reject answers a bad first frame with an ERROR and closes.
func (s *Server) reject(ctx context.Context, ws *websocket.Conn, code uint16) {
	wctx, cancel := context.WithTimeout(ctx, s.cfg.WriteTimeout)
	defer cancel()
	_ = ws.Write(wctx, websocket.MessageBinary, frame.Error{Value: code}.Encode())
	_ = ws.Close(websocket.StatusPolicyViolation, "")
}

type gone struct{}

func (gone) Error() string { return "connection gone" }

// errGone means the socket closed or timed out; nothing more can be sent.
var errGone error = gone{}

// read waits up to timeout for one binary frame and parses it. The raw message is
// overwritten after parsing (frames carry ciphertext; parsing copies what it keeps).
func (s *Server) read(ctx context.Context, ws *websocket.Conn, timeout time.Duration) (frame.Frame, error) {
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	typ, b, err := ws.Read(rctx)
	if err != nil {
		return nil, errGone
	}
	defer clear(b)
	if typ != websocket.MessageBinary {
		return nil, frame.ErrInvalid
	}
	return frame.Parse(b)
}

// client is the Hub's handle on one socket: a bounded queue drained by writeLoop.
type client struct {
	ws       *websocket.Conn
	cfg      Config
	queue    chan []byte
	queued   atomic.Int64 // bytes in queue
	stop     chan struct{}
	finished chan struct{}
	once     sync.Once
	flush    bool // set before stop closes: write what is queued first
}

func newClient(ws *websocket.Conn, cfg Config) *client {
	return &client{
		ws:       ws,
		cfg:      cfg,
		queue:    make(chan []byte, cfg.SendQueue),
		stop:     make(chan struct{}),
		finished: make(chan struct{}),
	}
}

// Send queues a frame without blocking; false means the client is closing or too slow:
// too many frames queued, or too many bytes.
func (c *client) Send(b []byte) bool {
	select {
	case <-c.stop:
		return false
	default:
	}
	n := int64(len(b))
	if limit := int64(c.cfg.SendQueueBytes); limit > 0 && c.queued.Add(n) > limit {
		c.queued.Add(-n)
		return false
	}
	select {
	case c.queue <- b:
		return true
	default:
		c.queued.Add(-n)
		return false
	}
}

// Close is the Hub's call for a client that cannot keep up: drop what is queued and
// close now.
func (c *client) Close() { c.stopWith(false) }

// finish closes after writing what is already queued (an ERROR, a final ROOM_STATE).
func (c *client) finish() { c.stopWith(true) }

func (c *client) stopWith(flush bool) {
	c.once.Do(func() {
		c.flush = flush
		close(c.stop)
	})
}

func (c *client) writeLoop(ctx context.Context) {
	defer close(c.finished)
	defer c.ws.CloseNow()
	defer c.drop()
	for {
		select {
		case b := <-c.queue:
			if !c.write(ctx, b) {
				c.stopWith(false)
				return
			}
		case <-c.stop:
			if !c.flush {
				return
			}
			for {
				select {
				case b := <-c.queue:
					if !c.write(ctx, b) {
						return
					}
				default:
					_ = c.ws.Close(websocket.StatusNormalClosure, "")
					return
				}
			}
		}
	}
}

// write sends one frame and then overwrites it: outgoing frames carry ciphertext.
func (c *client) write(ctx context.Context, b []byte) bool {
	c.queued.Add(-int64(len(b)))
	defer clear(b)
	wctx, cancel := context.WithTimeout(ctx, c.cfg.WriteTimeout)
	defer cancel()
	return c.ws.Write(wctx, websocket.MessageBinary, b) == nil
}

// drop overwrites frames that will never be written.
func (c *client) drop() {
	for {
		select {
		case b := <-c.queue:
			c.queued.Add(-int64(len(b)))
			clear(b)
		default:
			return
		}
	}
}
