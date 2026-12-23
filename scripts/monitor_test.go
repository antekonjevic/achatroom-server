package scripts

// Tests for monitor.sh: the script runs as it would on the server, with a fake docker
// command, a fake /health and a fake heartbeat monitor that records each ping.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type ping struct{ method, path, body string }

type fixture struct {
	t        *testing.T
	dir      string
	env      []string
	health   string
	mu       sync.Mutex
	pings    []ping
	hbStatus int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("needs bash")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	f := &fixture{t: t, dir: t.TempDir(), health: "ok", hbStatus: 200}

	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		answer := f.health
		f.mu.Unlock()
		io.WriteString(w, answer)
	}))
	t.Cleanup(health.Close)
	monitor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.pings = append(f.pings, ping{r.Method, r.URL.Path, string(body)})
		status := f.hbStatus
		f.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, "ok")
	}))
	t.Cleanup(monitor.Close)

	bin := filepath.Join(f.dir, "bin")
	must(t, os.Mkdir(bin, 0o755))
	must(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
case "$1" in
inspect) cat "$FAKE_DOCKER/running" ;;
logs) cat "$FAKE_DOCKER/logs" ;;
esac
`), 0o755))
	f.write("running", "true\n")
	f.write("logs", "")
	f.write("env", "RELAY_DOMAIN=relay.example.org\nHEARTBEAT_URL="+monitor.URL+"/ping/TOKEN123\n")
	must(t, os.Mkdir(filepath.Join(f.dir, "disk"), 0o755))
	f.write("conntrack_count", "12\n")
	f.write("conntrack_max", "65536\n")

	f.env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DOCKER="+f.dir,
		"MONITOR_ENV_FILE="+filepath.Join(f.dir, "env"),
		"MONITOR_HEALTH_URL="+health.URL+"/health",
		"MONITOR_DISK_PATHS="+filepath.Join(f.dir, "disk"),
		"MONITOR_DISK_LIMIT=100",
		"MONITOR_REBOOT_FILE="+filepath.Join(f.dir, "reboot-required"),
		// Stand-ins for the kernel's files, so that no test reads this machine's own.
		"MONITOR_CONNTRACK_COUNT="+filepath.Join(f.dir, "conntrack_count"),
		"MONITOR_CONNTRACK_MAX="+filepath.Join(f.dir, "conntrack_max"),
	)
	return f
}

func (f *fixture) set(health string, hbStatus int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.health, f.hbStatus = health, hbStatus
}

func (f *fixture) pinged() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.pings)
}

func (f *fixture) write(name, content string) {
	must(f.t, os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o644))
}

func (f *fixture) logs(lines ...string) {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("relay 2026/12/13 10:00:00 " + l + "\n")
	}
	f.write("logs", b.String())
}

func (f *fixture) run(args ...string) (string, int) {
	f.t.Helper()
	cmd := exec.Command("bash", append([]string{"monitor.sh"}, args...)...)
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimSpace(string(out)), code
}

func (f *fixture) onlyPing() ping {
	f.t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.pings) != 1 {
		f.t.Fatalf("%d pings, want 1: %v", len(f.pings), f.pings)
	}
	return f.pings[0]
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

const quiet = "connections=12 rooms=3 held_bytes=4096 bytes_forwarded=99 pushes_sent=40 pushes_failed=1 pushes_dropped=0"

func TestAllWellPingsTheURL(t *testing.T) {
	f := newFixture(t)
	f.logs(quiet)
	out, code := f.run()
	if code != 0 || out != "relay: ok" {
		t.Fatalf("exit %d, output %q", code, out)
	}
	if p := f.onlyPing(); p.method != http.MethodGet || p.path != "/ping/TOKEN123" {
		t.Errorf("ping %+v, want GET /ping/TOKEN123", p)
	}
}

func TestFailurePingCarriesEveryReason(t *testing.T) {
	f := newFixture(t)
	f.write("running", "false\n")
	f.set("starting", http.StatusOK)
	out, code := f.run()
	if code != 0 {
		t.Fatalf("exit %d (a delivered failure ping is not an error): %s", code, out)
	}
	p := f.onlyPing()
	if p.method != http.MethodPost || p.path != "/ping/TOKEN123/fail" {
		t.Fatalf("ping %+v, want POST /ping/TOKEN123/fail", p)
	}
	for _, want := range []string{"relay: ", "container not running", "/health does not answer ok", "no counter line"} {
		if !strings.Contains(p.body, want) {
			t.Errorf("reason %q lacks %q", p.body, want)
		}
	}
	if strings.Contains(p.body, "\n") || len(p.body) > 500 {
		t.Errorf("reason is not one short line: %q", p.body)
	}
}

func TestThresholds(t *testing.T) {
	for _, tc := range []struct {
		name  string
		env   string
		lines []string
		want  string // "" = ok
	}{
		{"connections near the cap", "", []string{"connections=4100 rooms=1 held_bytes=0 bytes_forwarded=0"}, "connections at 82 % of 5000"},
		{"near the installer's cap", "RELAY_MAX_CONNECTIONS=2000\n", []string{"connections=1600 rooms=1 held_bytes=0 bytes_forwarded=0"}, "connections at 80 % of 2000"},
		{"a raised cap", "RELAY_MAX_CONNECTIONS=10000\n", []string{"connections=4100 rooms=1 held_bytes=0 bytes_forwarded=0"}, ""},
		{"held ciphertext near the limit", "", []string{"connections=1 rooms=1 held_bytes=230000000 bytes_forwarded=0"}, "held ciphertext at 85 % of 256 MB"},
		{"push off", "", []string{"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0"}, ""},
		{"pushes mostly failing", "", []string{
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=100 pushes_failed=2 pushes_dropped=0",
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=105 pushes_failed=22 pushes_dropped=0",
		}, "20 of 25 pushes failed"},
		{"a few failures among many", "", []string{
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=100 pushes_failed=0 pushes_dropped=0",
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=400 pushes_failed=12 pushes_dropped=0",
		}, ""},
		{"pushes dropped", "", []string{
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=1 pushes_failed=0 pushes_dropped=0",
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=2 pushes_failed=0 pushes_dropped=3",
		}, "3 pushes dropped"},
		{"after a restart the totals count from zero", "", []string{
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=900 pushes_failed=300 pushes_dropped=0",
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=2 pushes_failed=15 pushes_dropped=0",
		}, "15 of 17 pushes failed"},
		{"a restart is not a failure", "", []string{
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=900 pushes_failed=300 pushes_dropped=0",
			"connections=1 rooms=0 held_bytes=0 bytes_forwarded=0 pushes_sent=4 pushes_failed=0 pushes_dropped=0",
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if tc.env != "" {
				old, _ := os.ReadFile(filepath.Join(f.dir, "env"))
				f.write("env", string(old)+tc.env)
			}
			f.logs(tc.lines...)
			out, _ := f.run("--check")
			if tc.want == "" && out != "relay: ok" {
				t.Errorf("got %q, want ok", out)
			}
			if tc.want != "" && !strings.Contains(out, tc.want) {
				t.Errorf("got %q, want it to contain %q", out, tc.want)
			}
		})
	}
}

func TestConnectionTable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		count, max string // "" = the file is missing
		want       string // "" = ok
	}{
		{"just below 80 %", "6143", "7680", ""},
		{"exactly 80 %", "6144", "7680", "connection table at 80 % of 7680"},
		{"full", "65536", "65536", "connection table at 100 % of 65536"},
		{"a host that tracks no connections", "", "", ""},
		{"only one of the two files", "6144", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.logs(quiet)
			for name, content := range map[string]string{"conntrack_count": tc.count, "conntrack_max": tc.max} {
				if content == "" {
					must(t, os.Remove(filepath.Join(f.dir, name)))
				} else {
					f.write(name, content+"\n")
				}
			}
			out, _ := f.run("--check")
			if tc.want == "" && out != "relay: ok" {
				t.Errorf("got %q, want ok", out)
			}
			if tc.want != "" && !strings.Contains(out, tc.want) {
				t.Errorf("got %q, want it to contain %q", out, tc.want)
			}
		})
	}
}

func TestDiskAndReboot(t *testing.T) {
	f := newFixture(t)
	f.logs(quiet)
	f.env = append(f.env, "MONITOR_DISK_LIMIT=0")
	if out, _ := f.run("--check"); !strings.Contains(out, "disk ") || !strings.Contains(out, " %") {
		t.Errorf("a full disk was not reported: %q", out)
	}

	f = newFixture(t)
	f.logs(quiet)
	reboot := filepath.Join(f.dir, "reboot-required")
	f.write("reboot-required", "")
	if out, _ := f.run("--check"); out != "relay: ok" {
		t.Errorf("a fresh pending reboot was reported: %q", out)
	}
	old := time.Now().Add(-30 * time.Hour)
	must(t, os.Chtimes(reboot, old, old))
	if out, _ := f.run("--check"); !strings.Contains(out, "reboot pending for 30 hours") {
		t.Errorf("a reboot pending for 30 hours was not reported: %q", out)
	}
}

func TestCheckPingsNothing(t *testing.T) {
	f := newFixture(t)
	f.logs(quiet)
	if out, code := f.run("--check"); code != 0 || out != "relay: ok" {
		t.Fatalf("exit %d, output %q", code, out)
	}
	if n := f.pinged(); n != 0 {
		t.Errorf("--check pinged %d times", n)
	}
}

func TestMissingURLAndUnreachableMonitor(t *testing.T) {
	f := newFixture(t)
	f.logs(quiet)
	f.write("env", "RELAY_DOMAIN=relay.example.org\n")
	if out, code := f.run(); code != 2 || !strings.Contains(out, "no HEARTBEAT_URL") {
		t.Errorf("without a URL: exit %d, %q", code, out)
	}

	f = newFixture(t)
	f.logs(quiet)
	f.set("ok", http.StatusNotFound)
	if out, code := f.run(); code != 1 || !strings.Contains(out, "ping failed") {
		t.Errorf("monitor refusing the ping: exit %d, %q", code, out)
	}
}
