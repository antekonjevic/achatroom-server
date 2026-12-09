// Package push sends content-free APNs alerts with token-based authentication
// (docs/design.md, section 6).
//
// Every push is identical: the alert is the app's own localized "push.body" string
// ("Something new in A Chat Room"), with a fixed collapse ID so several pushes show as
// one notification. Nothing about the sender, the room or the message is sent to Apple.
//
// Push never blocks the relay: alerts go to a bounded queue served by a few workers,
// and are dropped (and counted) when the queue is full. This package never logs.
package push

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

// Payload is the only push body the relay ever sends.
const Payload = `{"aps":{"alert":{"loc-key":"push.body"},"sound":"default"}}`

const (
	ProductionURL = "https://api.push.apple.com"
	SandboxURL    = "https://api.sandbox.push.apple.com"
	// Apple accepts a provider token for up to an hour and asks for a new one at most
	// every 20 minutes.
	tokenLifetime = 40 * time.Minute
	expiry        = 5 * time.Minute // a Meet waits 300 s
	collapseID    = "achatroom"
)

// Config identifies the app to APNs.
type Config struct {
	KeyID  string // the .p8 key's ID
	TeamID string
	Topic  string // the app's bundle ID
	Key    *ecdsa.PrivateKey

	ProductionURL string // defaults to ProductionURL
	SandboxURL    string // defaults to SandboxURL
	Client        *http.Client
	Workers       int
	Queue         int
	Now           func() time.Time
}

// APNs is a Pusher for the relay Hub.
type APNs struct {
	cfg  Config
	jobs chan job

	mu       sync.Mutex
	token    string
	tokenAt  time.Time
	sent     atomic.Uint64
	failed   atomic.Uint64
	dropped  atomic.Uint64
	workers  sync.WaitGroup
	startOne sync.Once
}

type job struct {
	device      []byte
	environment byte
}

// Stats are aggregate counts for the relay's status line.
type Stats struct{ Sent, Failed, Dropped uint64 }

func New(cfg Config) (*APNs, error) {
	if cfg.KeyID == "" || cfg.TeamID == "" || cfg.Topic == "" || cfg.Key == nil {
		return nil, errors.New("APNs needs a key, its key ID, the team ID and the topic")
	}
	if cfg.ProductionURL == "" {
		cfg.ProductionURL = ProductionURL
	}
	if cfg.SandboxURL == "" {
		cfg.SandboxURL = SandboxURL
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second} // HTTP/2 over TLS by default
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.Queue <= 0 {
		cfg.Queue = 10_000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &APNs{cfg: cfg, jobs: make(chan job, cfg.Queue)}, nil
}

// ParseKey reads an APNs .p8 key: a PKCS #8 PEM block holding a P-256 private key.
func ParseKey(p8 []byte) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode(p8)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("APNs key: expected a PEM \"PRIVATE KEY\" block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("APNs key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("APNs key: expected a P-256 ECDSA key")
	}
	return key, nil
}

// Start runs the workers until ctx ends.
func (a *APNs) Start(ctx context.Context) {
	a.startOne.Do(func() {
		for range a.cfg.Workers {
			a.workers.Add(1)
			go func() {
				defer a.workers.Done()
				for {
					select {
					case <-ctx.Done():
						return
					case j := <-a.jobs:
						if a.send(ctx, j) == nil {
							a.sent.Add(1)
						} else {
							a.failed.Add(1)
						}
					}
				}
			}()
		}
	})
}

// Wait blocks until the workers have stopped.
func (a *APNs) Wait() { a.workers.Wait() }

// Push queues an alert without blocking; a full queue drops it.
func (a *APNs) Push(device []byte, environment byte) {
	select {
	case a.jobs <- job{device: append([]byte(nil), device...), environment: environment}:
	default:
		a.dropped.Add(1)
	}
}

func (a *APNs) Stats() Stats {
	return Stats{Sent: a.sent.Load(), Failed: a.failed.Load(), Dropped: a.dropped.Load()}
}

func (a *APNs) send(ctx context.Context, j job) error {
	base := a.cfg.ProductionURL
	if j.environment == frame.EnvSandbox {
		base = a.cfg.SandboxURL
	}
	token, err := a.providerToken()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/3/device/"+hex.EncodeToString(j.device), bytes.NewReader([]byte(Payload)))
	if err != nil {
		return err
	}
	req.Header.Set("authorization", "bearer "+token)
	req.Header.Set("apns-topic", a.cfg.Topic)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", strconv.FormatInt(a.cfg.Now().Add(expiry).Unix(), 10))
	req.Header.Set("apns-collapse-id", collapseID)
	req.Header.Set("content-type", "application/json")
	resp, err := a.cfg.Client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("APNs status %d", resp.StatusCode)
	}
	return nil
}

// providerToken returns the cached ES256 JWT, renewing it after tokenLifetime.
func (a *APNs) providerToken() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.cfg.Now()
	if a.token != "" && now.Sub(a.tokenAt) < tokenLifetime {
		return a.token, nil
	}
	enc := base64.RawURLEncoding
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.cfg.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": a.cfg.TeamID, "iat": now.Unix()})
	input := enc.EncodeToString(header) + "." + enc.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, a.cfg.Key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64) // JWS ES256: r ‖ s, 32 bytes each
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.token, a.tokenAt = input+"."+enc.EncodeToString(sig), now
	return a.token, nil
}
