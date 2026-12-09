package push

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/antekonjevic/achatroom-server/internal/frame"
)

type request struct {
	path    string
	proto   string
	headers http.Header
	body    string
}

type apple struct {
	srv      *httptest.Server
	mu       sync.Mutex
	requests []request
	status   int
}

func newApple(t *testing.T) *apple {
	a := &apple{status: http.StatusOK}
	a.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.requests = append(a.requests, request{r.URL.Path, r.Proto, r.Header.Clone(), string(body)})
		status := a.status
		a.mu.Unlock()
		w.WriteHeader(status)
	}))
	a.srv.EnableHTTP2 = true
	a.srv.StartTLS()
	t.Cleanup(a.srv.Close)
	return a
}

func (a *apple) received() []request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]request(nil), a.requests...)
}

type fixture struct {
	key        *ecdsa.PrivateKey
	prod, sand *apple
	now        time.Time
	apns       *APNs
}

func setup(t *testing.T, workers bool) *fixture {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{key: key, prod: newApple(t), sand: newApple(t), now: time.Unix(1_795_012_345, 0)}
	fx.apns, err = New(Config{
		KeyID: "KEY123", TeamID: "TEAM456", Topic: "app.achatroom", Key: key,
		ProductionURL: fx.prod.srv.URL, SandboxURL: fx.sand.srv.URL,
		Client: fx.prod.srv.Client(), Queue: 4,
		Now: func() time.Time { return fx.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	// Both test servers share httptest's certificate, so one client trusts both.
	if workers {
		ctx, cancel := context.WithCancel(context.Background())
		fx.apns.Start(ctx)
		t.Cleanup(func() { cancel(); fx.apns.Wait() })
	}
	return fx
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// verifyJWT checks an ES256 provider token against the public key.
func verifyJWT(t *testing.T, token string, pub *ecdsa.PublicKey) (header, claims map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	enc := base64.RawURLEncoding
	for i, dst := range []*map[string]any{&header, &claims} {
		raw, err := enc.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, dst) != nil {
			t.Fatalf("token part %d is not base64url JSON", i)
		}
	}
	sig, err := enc.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature: %d bytes, %v", len(sig), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatal("token signature does not verify")
	}
	return header, claims
}

func TestPushRequestIsExactlyTheFixedAlert(t *testing.T) {
	fx := setup(t, true)
	device := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	fx.apns.Push(device, frame.EnvProduction)
	waitFor(t, func() bool { return len(fx.prod.received()) == 1 })

	r := fx.prod.received()[0]
	if r.path != "/3/device/"+hex.EncodeToString(device) {
		t.Errorf("path %s", r.path)
	}
	if r.proto != "HTTP/2.0" {
		t.Errorf("protocol %s, APNs requires HTTP/2", r.proto)
	}
	if r.body != Payload {
		t.Errorf("body %s", r.body)
	}
	var fixed = `{"aps":{"alert":{"loc-key":"push.body"},"sound":"default"}}` // the app's push.body string
	if Payload != fixed {
		t.Errorf("payload changed: %s", Payload)
	}
	want := map[string]string{
		"Apns-Topic": "app.achatroom", "Apns-Push-Type": "alert", "Apns-Priority": "10",
		"Apns-Collapse-Id": "achatroom", "Content-Type": "application/json",
		"Apns-Expiration": strconv.FormatInt(fx.now.Unix()+300, 10),
	}
	for k, v := range want {
		if got := r.headers.Get(k); got != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}
	header, claims := verifyJWT(t, strings.TrimPrefix(r.headers.Get("Authorization"), "bearer "), &fx.key.PublicKey)
	if header["alg"] != "ES256" || header["kid"] != "KEY123" || len(header) != 2 {
		t.Errorf("JWT header %v", header)
	}
	if claims["iss"] != "TEAM456" || claims["iat"] != float64(fx.now.Unix()) || len(claims) != 2 {
		t.Errorf("JWT claims %v", claims)
	}
	if s := fx.apns.Stats(); s.Sent != 1 || s.Failed != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestEnvironmentChoosesTheServer(t *testing.T) {
	fx := setup(t, true)
	fx.apns.Push([]byte{1}, frame.EnvSandbox)
	waitFor(t, func() bool { return len(fx.sand.received()) == 1 })
	if len(fx.prod.received()) != 0 {
		t.Fatal("sandbox push went to production")
	}
}

func TestProviderTokenIsReusedThenRenewed(t *testing.T) {
	fx := setup(t, false)
	first, _ := fx.apns.providerToken()
	fx.now = fx.now.Add(39 * time.Minute)
	if again, _ := fx.apns.providerToken(); again != first {
		t.Fatal("token renewed within 40 minutes")
	}
	fx.now = fx.now.Add(time.Minute)
	renewed, _ := fx.apns.providerToken()
	if renewed == first {
		t.Fatal("token not renewed after 40 minutes")
	}
	if _, claims := verifyJWT(t, renewed, &fx.key.PublicKey); claims["iat"] != float64(fx.now.Unix()) {
		t.Errorf("renewed iat %v", claims["iat"])
	}
}

func TestFullQueueDropsWithoutBlocking(t *testing.T) {
	fx := setup(t, false) // no workers: the queue of 4 fills up
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10; i++ {
			fx.apns.Push([]byte{byte(i)}, frame.EnvProduction)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Push blocked")
	}
	if s := fx.apns.Stats(); s.Dropped != 6 {
		t.Errorf("dropped %d, want 6", s.Dropped)
	}
}

func TestRejectedPushesAreCounted(t *testing.T) {
	fx := setup(t, true)
	fx.prod.mu.Lock()
	fx.prod.status = http.StatusGone // device token no longer valid
	fx.prod.mu.Unlock()
	fx.apns.Push([]byte{1}, frame.EnvProduction)
	waitFor(t, func() bool { return fx.apns.Stats().Failed == 1 })
}

func TestPushCopiesTheDeviceToken(t *testing.T) {
	fx := setup(t, false)
	device := []byte{1, 2, 3}
	fx.apns.Push(device, frame.EnvProduction)
	device[0] = 9
	if j := <-fx.apns.jobs; j.device[0] != 1 {
		t.Fatal("queued token changed with the caller's slice")
	}
}

func pemBlock(t *testing.T, key any) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestParseKey(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if k, err := ParseKey(pemBlock(t, p256)); err != nil || !k.Equal(p256) {
		t.Fatalf("P-256 .p8: %v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecDER, _ := x509.MarshalECPrivateKey(p256)
	for name, b := range map[string][]byte{
		"P-384":            pemBlock(t, p384),
		"RSA":              pemBlock(t, rsaKey),
		"SEC 1, not PKCS8": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}),
		"not PEM":          []byte("hello"),
		"empty":            nil,
	} {
		if _, err := ParseKey(b); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNewRequiresEveryIdentifier(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	full := Config{KeyID: "k", TeamID: "t", Topic: "b", Key: key}
	if _, err := New(full); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{
		{TeamID: "t", Topic: "b", Key: key}, {KeyID: "k", Topic: "b", Key: key},
		{KeyID: "k", TeamID: "t", Key: key}, {KeyID: "k", TeamID: "t", Topic: "b"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("accepted incomplete config %+v", c)
		}
	}
}
