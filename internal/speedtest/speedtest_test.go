package speedtest

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// server is a fake LibreSpeed backend under /backend that sends and takes
// bytes at about rate bytes a second, answering pings after delay.
func server(t *testing.T, rate int, delay time.Duration) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var uploaded atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pace := func(n int) { time.Sleep(time.Duration(n) * time.Second / time.Duration(rate)) }
		switch {
		case r.URL.Path == "/backend/empty.php" && r.Method == http.MethodGet:
			time.Sleep(delay)
		case r.URL.Path == "/backend/empty.php" && r.Method == http.MethodPost:
			buf := make([]byte, 16<<10)
			for {
				k, err := r.Body.Read(buf)
				uploaded.Add(int64(k))
				pace(k)
				if err != nil {
					break
				}
			}
		case r.URL.Path == "/backend/garbage.php":
			chunks, err := strconv.Atoi(r.URL.Query().Get("ckSize"))
			if err != nil || chunks < 1 {
				http.Error(w, "ckSize", http.StatusBadRequest)
				return
			}
			buf := make([]byte, 16<<10)
			for n := chunks << 20; n > 0; {
				k := min(n, len(buf))
				if _, err := w.Write(buf[:k]); err != nil {
					return
				}
				pace(k)
				n -= k
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &uploaded
}

func backend(name, base string) Server {
	return Server{Name: name, Base: base, Download: "backend/garbage.php", Upload: "backend/empty.php", Ping: "backend/empty.php"}
}

// quick is a short test, for a fake server.
func quick(s *Server, list string) Test {
	return Test{Server: s, List: list, Streams: 2, Duration: 400 * time.Millisecond,
		DownloadGrace: 100 * time.Millisecond, UploadGrace: 100 * time.Millisecond,
		ChunkMiB: 1, UploadBytes: 64 << 10, Pings: 3,
		Client: &http.Client{Timeout: time.Minute}} // the fake servers are local: the default refuses them
}

func TestRun(t *testing.T) {
	srv, uploaded := server(t, 2_000_000, 0) // 16 Mbps per stream, 32 with two
	s := backend("Test City (Sponsor)", srv.URL+"/")
	r, err := quick(&s, "").Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.DownloadMbps < 10 || r.DownloadMbps > 80 || r.UploadMbps < 10 || r.UploadMbps > 80 || r.LatencyMs <= 0 || r.Server != "Test City (Sponsor)" {
		t.Errorf("Run = %+v (want about 32 Mbps each way, a latency, the server's name)", r)
	}
	if uploaded.Load() == 0 {
		t.Error("nothing reached the server's upload URL")
	}
}

func TestRunPicksTheNearestServer(t *testing.T) {
	far, _ := server(t, 2_000_000, 150*time.Millisecond)
	near, _ := server(t, 2_000_000, 0)
	list := []Server{
		backend("Far", far.URL),
		backend("Down", "https://127.0.0.1:1"),
		backend("Not HTTP", "ftp://example.com"),
		backend("Near", near.URL),
	}
	ls := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(list)
	}))
	t.Cleanup(ls.Close)
	r, err := quick(nil, ls.URL).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Server != "Near" {
		t.Errorf("tested against %q, want the nearest, Near", r.Server)
	}
}

func TestRunWithNoServerAnswering(t *testing.T) {
	ls := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]Server{backend("Down", "https://127.0.0.1:1")})
	}))
	t.Cleanup(ls.Close)
	if _, err := quick(nil, ls.URL).Run(context.Background()); err == nil || !strings.Contains(err.Error(), "no LibreSpeed server answered") {
		t.Errorf("Run = %v, want no LibreSpeed server answered", err)
	}
}

func TestRunReportsServerErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/backend/garbage.php" {
			http.Error(w, "no", http.StatusForbidden)
		}
	}))
	t.Cleanup(srv.Close)
	s := backend("Broken", srv.URL)
	_, err := quick(&s, "").Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "download: 403") {
		t.Errorf("Run against a server refusing downloads = %v, want a download 403 error", err)
	}
}

func TestRunStopsWithItsContext(t *testing.T) {
	srv, _ := server(t, 2_000_000, 0)
	s := backend("Slow", srv.URL)
	tt := quick(&s, "")
	tt.Duration = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := tt.Run(ctx); err == nil {
		t.Error("Run with a context that ends mid-test: want an error")
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("Run took %v after its context ended", time.Since(start))
	}
}

func TestServerURL(t *testing.T) {
	for _, c := range []struct{ base, rel, want string }{
		{"https://a.example/backend", "garbage.php", "https://a.example/backend/garbage.php"},
		{"https://a.example/", "backend/empty.php", "https://a.example/backend/empty.php"},
		{"//a.example/", "empty.php", "https://a.example/empty.php"},
	} {
		if got, err := (Server{Base: c.base}).url(c.rel); err != nil || got != c.want {
			t.Errorf("%q + %q = %q, %v; want %q", c.base, c.rel, got, err, c.want)
		}
	}
	if _, err := (Server{Base: "ftp://a.example"}).url("x"); err == nil {
		t.Error("an ftp server: want an error")
	}
}

// The default client connects only to public addresses: a listed server, or
// a redirect from one, can't reach the appliance or the home network.
func TestDefaultClientPublicOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(srv.Close)
	_, err := Test{}.withDefaults().Client.Get(srv.URL)
	if err == nil || !strings.Contains(err.Error(), "isn't a public address") {
		t.Errorf("default client reached %s: %v", srv.URL, err)
	}
	for addr, want := range map[string]bool{
		"8.8.8.8": true, "2001:4860:4860::8888": true,
		"127.0.0.1": false, "192.168.1.1": false, "10.0.0.1": false, "100.64.0.1": false,
		"169.254.169.254": false, "fd00::1": false, "fe80::1": false, "::ffff:192.168.1.1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v, want %v", addr, got, want)
		}
	}
}
