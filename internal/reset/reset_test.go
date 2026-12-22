package reset

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// button is held for its first `held` reads.
type button struct{ reads, held int }

func (b *button) Held() (bool, error) { b.reads++; return b.reads <= b.held, nil }
func (b *button) Close() error        { return nil }

type led struct{ log []string }

func (l *led) Flash(on bool) {
	if on {
		l.log = append(l.log, "flash-on")
	} else {
		l.log = append(l.log, "flash-off")
	}
}
func (l *led) Off()     { l.log = append(l.log, "off") }
func (l *led) Restore() { l.log = append(l.log, "restore") }

func config(b Button, l *led, wiped *bool) Config {
	return Config{
		Button:  b,
		FindLED: func() LED { return l },
		Hold:    500 * time.Millisecond,
		Poll:    100 * time.Millisecond,
		Show:    time.Second,
		Wipe:    func() error { *wiped = true; return nil },
		Sleep:   func(ctx context.Context, d time.Duration) bool { return ctx.Err() == nil },
	}
}

func TestRunHeld(t *testing.T) {
	var wiped bool
	l := &led{}
	b := &button{held: 1000}
	did, err := Run(context.Background(), config(b, l, &wiped))
	if !did || err != nil || !wiped {
		t.Fatalf("Run = %v, %v; wiped %v", did, err, wiped)
	}
	if b.reads != 6 { // once at start, then once per 100ms of the 500ms hold
		t.Errorf("%d reads", b.reads)
	}
	want := "flash-on flash-off flash-on flash-off flash-on off restore"
	if got := strings.Join(l.log, " "); got != want {
		t.Errorf("LED: %s\nwant %s", got, want)
	}
}

func TestRunReleasedEarly(t *testing.T) {
	var wiped bool
	l := &led{}
	did, err := Run(context.Background(), config(&button{held: 3}, l, &wiped))
	if did || err != nil || wiped {
		t.Fatalf("Run = %v, %v; wiped %v", did, err, wiped)
	}
	if got := l.log[len(l.log)-1]; got != "restore" {
		t.Errorf("LED left at %s", got)
	}
}

func TestRunNotHeld(t *testing.T) {
	var wiped, found bool
	c := config(&button{held: 0}, &led{}, &wiped)
	c.FindLED = func() LED { found = true; return nil }
	if did, _ := Run(context.Background(), c); did || wiped || found {
		t.Errorf("Run = %v; wiped %v; LED looked for %v", did, wiped, found)
	}
}

func TestRunCancelled(t *testing.T) {
	var wiped bool
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l := &led{}
	did, err := Run(ctx, config(&button{held: 1000}, l, &wiped))
	if did || wiped || !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v, %v; wiped %v", did, err, wiped)
	}
}

func TestRunNoLED(t *testing.T) {
	var wiped bool
	c := config(&button{held: 1000}, nil, &wiped)
	c.FindLED = func() LED { return nil }
	if did, err := Run(context.Background(), c); !did || err != nil {
		t.Errorf("Run = %v, %v", did, err)
	}
}

func TestWipe(t *testing.T) {
	dir := t.TempDir()
	api := filepath.Join(dir, "api")
	os.MkdirAll(filepath.Join(api, "sub"), 0o700)
	for _, f := range []string{"api/token", "api/cert.pem", "api/settings.json", "api/allows.json", "api/unpaired", "api/sub/x", "state.json", "blocks.jsonl", "blocks.jsonl.1", "other"} {
		os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600)
	}
	if Requested(api) {
		t.Fatal("Requested before Request")
	}
	if err := Request(api); err != nil || !Requested(api) {
		t.Fatalf("Request: %v, Requested %v", err, Requested(api))
	}
	now := time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC)
	files := []string{filepath.Join(dir, "state.json"), filepath.Join(dir, "blocks.jsonl"), filepath.Join(dir, "blocks.jsonl.1"), filepath.Join(dir, "missing"), ""}
	if err := Wipe(api, files, now, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	var left []string
	filepath.Walk(dir, func(p string, fi os.FileInfo, _ error) error {
		if !fi.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			left = append(left, rel)
		}
		return nil
	})
	if got := strings.Join(left, " "); got != "api/reset.json api/unpaired other" {
		t.Errorf("left: %s", got)
	}
	if Requested(api) {
		t.Error("still Requested after Wipe")
	}
	if got := LastReset(api); !got.Equal(now) {
		t.Errorf("LastReset = %v", got)
	}
	if !LastReset(dir).IsZero() {
		t.Error("LastReset without a marker")
	}
}

func TestIoctlNumbers(t *testing.T) {
	// From linux/input.h, as C computes them.
	for name, c := range map[string]struct{ got, want uintptr }{
		"EVIOCGNAME(256)":       {eviocgname, 0x81004506},
		"EVIOCGKEY(96)":         {eviocgkey, 0x80604518},
		"EVIOCGBIT(EV_KEY, 96)": {eviocgbitKey, 0x80604521},
	} {
		if c.got != c.want {
			t.Errorf("%s = %#x, want %#x", name, c.got, c.want)
		}
	}
	if keyBytes != 96 {
		t.Errorf("keyBytes = %d", keyBytes)
	}
}

func TestCurrentTrigger(t *testing.T) {
	for in, want := range map[string]string{
		"none timer [heartbeat] netdev\n": "heartbeat",
		"[none] heartbeat":                "none",
		"weird":                           "none",
	} {
		if got := current(in); got != want {
			t.Errorf("current(%q) = %q", in, got)
		}
	}
}

func TestSysLED(t *testing.T) {
	dir := t.TempDir()
	sysLEDs = dir
	defer func() { sysLEDs = "/sys/class/leds" }()
	d := filepath.Join(dir, "red:power")
	os.Mkdir(d, 0o755)
	os.WriteFile(filepath.Join(d, "trigger"), []byte("none [heartbeat] netdev\n"), 0o644)
	os.WriteFile(filepath.Join(d, "brightness"), []byte("0"), 0o644)
	l := FindLED()
	if l == nil {
		t.Fatal("no LED")
	}
	read := func(f string) string { b, _ := os.ReadFile(filepath.Join(d, f)); return string(b) }
	if read("trigger") != "none" {
		t.Errorf("trigger while resetting = %q", read("trigger"))
	}
	l.Flash(true)
	if read("brightness") != "1" {
		t.Error("not lit")
	}
	l.Restore()
	if read("trigger") != "heartbeat" {
		t.Errorf("restored trigger = %q", read("trigger"))
	}

	// Read-only (no bind): no LED.
	os.Chmod(filepath.Join(d, "trigger"), 0o444)
	if os.Geteuid() != 0 && FindLED() != nil {
		t.Error("read-only LED found")
	}
}

func TestSettle(t *testing.T) {
	api := t.TempDir()
	good := time.Date(2026, 11, 28, 15, 0, 0, 0, time.UTC)  // last heartbeat
	boot := time.Date(2026, 11, 27, 14, 44, 0, 0, time.UTC) // the RTC after a power cut
	if err := Wipe(api, nil, boot, good); err != nil {
		t.Fatal(err)
	}
	if got := LastReset(api); !got.IsZero() {
		t.Fatalf("time recorded from an unset clock: %v", got)
	}
	if got := Settle(api, boot.Add(10*time.Second), 10*time.Second); !got.IsZero() {
		t.Fatalf("settled before the clock was set: %v", got)
	}
	// The clock is set 40s after the reset.
	synced := good.Add(2 * time.Hour)
	want := synced.Add(-40 * time.Second)
	if got := Settle(api, synced, 40*time.Second); !got.Equal(want) {
		t.Fatalf("Settle = %v, want %v", got, want)
	}
	if got := LastReset(api); !got.Equal(want) {
		t.Errorf("LastReset = %v", got)
	}
	// Settled once: later calls keep it.
	if got := Settle(api, synced.Add(time.Hour), 0); !got.Equal(want) {
		t.Errorf("resettled: %v", got)
	}
	// Never before After, however long ago FLTR thinks it was.
	api2 := t.TempDir()
	Wipe(api2, nil, boot, good)
	if got := Settle(api2, good.Add(time.Minute), time.Hour); !got.Equal(good) {
		t.Errorf("Settle before After = %v", got)
	}
	// No reset: nothing.
	if got := Settle(t.TempDir(), synced, 0); !got.IsZero() {
		t.Errorf("Settle without a reset = %v", got)
	}
}

func TestAgentLED(t *testing.T) {
	dir, err := os.MkdirTemp("", "rk") // short: a Unix socket path
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "agent.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var modes []string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/leds", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"name":"green:lan","mode":"default"},{"name":"red:power","mode":"default"}]`)
	})
	mux.HandleFunc("PUT /v1/leds/{name}", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Mode string }
		json.NewDecoder(r.Body).Decode(&b)
		modes = append(modes, r.PathValue("name")+"="+b.Mode)
		w.WriteHeader(http.StatusNoContent)
	})
	go http.Serve(ln, mux)

	t.Setenv("RAMEKIN_AGENT_SOCKET", sock)
	sysLEDs = t.TempDir() // no /sys LEDs: must come from the agent
	defer func() { sysLEDs = "/sys/class/leds" }()
	l := FindLED()
	if l == nil {
		t.Fatal("no LED from the agent")
	}
	l.Flash(true)
	l.Flash(false)
	l.Flash(true)
	l.Off()
	l.Restore()
	if got := strings.Join(modes, " "); got != "red:power=blink red:power=off red:power=default" {
		t.Errorf("modes: %s", got)
	}

	// An agent that doesn't answer: fall back to /sys (none here).
	t.Setenv("RAMEKIN_AGENT_SOCKET", filepath.Join(dir, "missing.sock"))
	if FindLED() != nil {
		t.Error("LED without an agent or /sys")
	}
}

// An app's reset request outlasts a wipe that fails, so the next start
// tries again, and goes once a wipe succeeds.
func TestWipeKeepsRequestOnFailure(t *testing.T) {
	dir := t.TempDir()
	apiDir := filepath.Join(dir, "api")
	os.MkdirAll(apiDir, 0o700)
	if err := Request(apiDir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(apiDir, "token"), []byte("secret\n"), 0o600)
	stuck := filepath.Join(dir, "state") // a directory with something in it: os.Remove fails
	os.MkdirAll(filepath.Join(stuck, "x"), 0o700)

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	if err := Wipe(apiDir, []string{stuck}, now, now.Add(-time.Hour)); err == nil {
		t.Fatal("Wipe succeeded, want an error")
	}
	if !Requested(apiDir) {
		t.Fatal("the request went with a failed wipe")
	}
	if _, err := os.Stat(filepath.Join(apiDir, "token")); !os.IsNotExist(err) {
		t.Errorf("the token is still there: %v", err)
	}

	os.RemoveAll(stuck)
	if err := Wipe(apiDir, []string{stuck}, now, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if Requested(apiDir) {
		t.Error("the request outlasted a wipe that worked")
	}
}
