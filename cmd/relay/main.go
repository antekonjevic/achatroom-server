// Command relay is the A Chat Room relay: a WebSocket server that matches connections
// by routing token and forwards opaque ciphertext. It holds everything in RAM, writes
// no user data to disk and logs no per-user data (docs/design.md).
//
// Configuration, from the environment:
//
//	RELAY_DOMAIN         public host name; serves wss://<domain>/v1 with a Let's Encrypt
//	                     certificate (TLS 1.3 only, tls-alpn-01, so only port 443 is needed)
//	RELAY_LISTEN         TLS listen address (default :443)
//	RELAY_CERT_DIR       where autocert keeps the relay's own certificate
//	                     (default /var/lib/achatroom/certs); no user data is stored there
//	RELAY_ACME_EMAIL     optional contact address for Let's Encrypt
//	RELAY_HEALTH_LISTEN  local-only health endpoint (default 127.0.0.1:8081)
//	RELAY_MAX_CONNECTIONS sockets served at once (default 5000); more are refused with
//	                     HTTP 503 until one closes. Raise it with the machine.
//	RELAY_DEV_LISTEN     development only: plain ws:// on this address, without TLS;
//	                     refused when RELAY_DOMAIN is set
//
// Push (optional; all four or none):
//
//	APNS_KEY             the .p8 key's PEM text (or APNS_KEY_FILE, a path to it)
//	APNS_KEY_ID          the key's ID
//	APNS_TEAM_ID         the Apple Developer team ID
//	APNS_TOPIC           the app's bundle ID
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/antekonjevic/achatroom-server/internal/push"
	"github.com/antekonjevic/achatroom-server/internal/relay"
	"github.com/antekonjevic/achatroom-server/internal/server"
)

// version is set at build time with -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

func main() {
	logger := log.New(os.Stderr, "relay ", log.LstdFlags|log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, logger); err != nil {
		logger.Printf("stopped: %v", err)
		os.Exit(1)
	}
	logger.Print("stopped")
}

func run(ctx context.Context, getenv func(string) string, logger *log.Logger) error {
	env := func(key, fallback string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return fallback
	}
	domain, dev := getenv("RELAY_DOMAIN"), getenv("RELAY_DEV_LISTEN")
	if domain == "" && dev == "" {
		return errors.New("set RELAY_DOMAIN (or RELAY_DEV_LISTEN for local development)")
	}
	if domain != "" && dev != "" {
		return errors.New("RELAY_DEV_LISTEN is for development only and cannot be combined with RELAY_DOMAIN")
	}

	apns, err := pushFromEnv(getenv)
	if err != nil {
		return err
	}
	var pusher relay.Pusher // stays a nil interface when push is off
	if apns != nil {
		pusher = apns
		apns.Start(ctx)
		logger.Print("push enabled")
	} else {
		logger.Print("push disabled (no APNs key configured)")
	}

	srvCfg := server.DefaultConfig()
	if v := getenv("RELAY_MAX_CONNECTIONS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return fmt.Errorf("RELAY_MAX_CONNECTIONS must be a positive number, got %q", v)
		}
		srvCfg.MaxConnections = n
	}

	hub := relay.New(relay.DefaultConfig(), relay.DefaultLimits(), time.Now, pusher)
	srv := &http.Server{
		Handler:           server.New(hub, srvCfg).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    8 << 10,
		// net/http logs TLS handshake errors with the client's IP address. Discard them.
		ErrorLog: log.New(io.Discard, "", 0),
	}

	var ln net.Listener
	if domain != "" {
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(domain),
			Cache:      autocert.DirCache(env("RELAY_CERT_DIR", "/var/lib/achatroom/certs")),
			Email:      getenv("RELAY_ACME_EMAIL"),
		}
		if ln, err = net.Listen("tcp", env("RELAY_LISTEN", ":443")); err != nil {
			return err
		}
		ln = tls.NewListener(ln, tlsConfig(m))
		logger.Printf("version %s, serving wss://%s/v1", version, domain)
	} else {
		if ln, err = net.Listen("tcp", dev); err != nil {
			return err
		}
		logger.Printf("version %s, DEVELOPMENT MODE without TLS: ws://%s/v1", version, ln.Addr())
	}

	health := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/health" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "ok")
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	healthLn, err := net.Listen("tcp", env("RELAY_HEALTH_LISTEN", "127.0.0.1:8081"))
	if err != nil {
		ln.Close()
		return err
	}

	errs := make(chan error, 2)
	go func() { errs <- srv.Serve(ln) }()
	go func() { errs <- health.Serve(healthLn) }()
	go tick(ctx, hub, apns, logger)

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	_ = health.Shutdown(shutdown)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// tlsConfig is autocert's configuration restricted to TLS 1.3, offering HTTP/1.1 (the
// WebSocket upgrade needs it; no HTTP/2) and the tls-alpn-01 challenge protocol.
func tlsConfig(m *autocert.Manager) *tls.Config {
	c := m.TLSConfig()
	c.MinVersion = tls.VersionTLS13
	c.NextProtos = []string{"http/1.1", acme.ALPNProto}
	return c
}

// pushFromEnv builds the APNs pusher, or returns nil when push is not configured.
func pushFromEnv(getenv func(string) string) (*push.APNs, error) {
	keyPEM, keyFile := getenv("APNS_KEY"), getenv("APNS_KEY_FILE")
	ids := []string{getenv("APNS_KEY_ID"), getenv("APNS_TEAM_ID"), getenv("APNS_TOPIC")}
	set := 0
	for _, v := range append(ids, keyPEM+keyFile) {
		if v != "" {
			set++
		}
	}
	switch {
	case set == 0:
		return nil, nil
	case set < 4:
		return nil, errors.New("push needs all of APNS_KEY (or APNS_KEY_FILE), APNS_KEY_ID, APNS_TEAM_ID and APNS_TOPIC")
	case keyPEM != "" && keyFile != "":
		return nil, errors.New("set APNS_KEY or APNS_KEY_FILE, not both")
	}
	raw := []byte(keyPEM)
	if keyFile != "" {
		var err error
		if raw, err = os.ReadFile(keyFile); err != nil {
			return nil, fmt.Errorf("APNS_KEY_FILE: %w", err)
		}
	}
	key, err := push.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	return push.New(push.Config{KeyID: ids[0], TeamID: ids[1], Topic: ids[2], Key: key})
}

// tick drives the Hub's timers every second and logs aggregate counters every minute:
// connections, rooms, bytes forwarded and pushes, never anything about a user.
func tick(ctx context.Context, hub *relay.Hub, apns *push.APNs, logger *log.Logger) {
	second := time.NewTicker(time.Second)
	minute := time.NewTicker(time.Minute)
	defer second.Stop()
	defer minute.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-second.C:
			hub.Tick()
		case <-minute.C:
			s := hub.Stats()
			line := fmt.Sprintf("connections=%d rooms=%d held_bytes=%d bytes_forwarded=%d", s.Connections, s.Rooms, s.HeldBytes, s.BytesForwarded)
			if apns != nil {
				p := apns.Stats()
				line += fmt.Sprintf(" pushes_sent=%d pushes_failed=%d pushes_dropped=%d", p.Sent, p.Failed, p.Dropped)
			}
			logger.Print(line)
		}
	}
}
