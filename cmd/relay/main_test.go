package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

func TestTLSIsVersion13WithoutHTTP2(t *testing.T) {
	c := tlsConfig(&autocert.Manager{Prompt: autocert.AcceptTOS, HostPolicy: autocert.HostWhitelist("relay.example.com")})
	if c.MinVersion != tls.VersionTLS13 {
		t.Errorf("MinVersion %#x", c.MinVersion)
	}
	if slices.Contains(c.NextProtos, "h2") || !slices.Contains(c.NextProtos, "http/1.1") || !slices.Contains(c.NextProtos, acme.ALPNProto) {
		t.Errorf("NextProtos %v", c.NextProtos)
	}
	if c.GetCertificate == nil {
		t.Error("no certificate source")
	}
}

func TestRefusesIncompleteOrMixedConfiguration(t *testing.T) {
	logger := log.New(io.Discard, "", 0)
	for name, vars := range map[string]map[string]string{
		"nothing set":         {},
		"dev mode and domain": {"RELAY_DOMAIN": "relay.example.com", "RELAY_DEV_LISTEN": "127.0.0.1:0"},
	} {
		err := run(context.Background(), func(k string) string { return vars[k] }, logger)
		if err == nil || !strings.Contains(err.Error(), "RELAY_") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPushConfiguration(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	p8 := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	file := filepath.Join(t.TempDir(), "AuthKey.p8")
	if err := os.WriteFile(file, []byte(p8), 0o600); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"APNS_KEY_ID": "K", "APNS_TEAM_ID": "T", "APNS_TOPIC": "app.achatroom"}
	with := func(extra map[string]string) func(string) string {
		m := map[string]string{}
		for k, v := range ids {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return func(k string) string { return m[k] }
	}

	if p, err := pushFromEnv(func(string) string { return "" }); p != nil || err != nil {
		t.Errorf("nothing set: %v %v", p, err)
	}
	if p, err := pushFromEnv(with(map[string]string{"APNS_KEY": p8})); p == nil || err != nil {
		t.Errorf("key in env: %v", err)
	}
	if p, err := pushFromEnv(with(map[string]string{"APNS_KEY_FILE": file})); p == nil || err != nil {
		t.Errorf("key file: %v", err)
	}
	// A partial configuration names what is missing rather than failing later on.
	for name, getenv := range map[string]func(string) string{
		"ids without key":   with(nil),
		"key without topic": with(map[string]string{"APNS_KEY": p8, "APNS_TOPIC": ""}),
		"key without ids":   func(k string) string { return map[string]string{"APNS_KEY": p8}[k] },
	} {
		if _, err := pushFromEnv(getenv); err == nil || !strings.Contains(err.Error(), "needs all of") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, getenv := range map[string]func(string) string{
		"ids without key": with(nil),
		"key without ids": func(k string) string { return map[string]string{"APNS_KEY": p8}[k] },
		"both key forms":  with(map[string]string{"APNS_KEY": p8, "APNS_KEY_FILE": file}),
		"missing file":    with(map[string]string{"APNS_KEY_FILE": file + ".missing"}),
		"bad key":         with(map[string]string{"APNS_KEY": "not a key"}),
	} {
		if _, err := pushFromEnv(getenv); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDevModeStartsAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	vars := map[string]string{"RELAY_DEV_LISTEN": "127.0.0.1:0", "RELAY_HEALTH_LISTEN": "127.0.0.1:0"}
	done := make(chan error)
	go func() { done <- run(ctx, func(k string) string { return vars[k] }, log.New(io.Discard, "", 0)) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
