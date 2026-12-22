// Package speedtest measures the home internet connection from the
// appliance: latency, download and upload, against a LibreSpeed server
// (librespeed.org, open source and free to use without an account). By
// default it uses the public server with the lowest latency from LibreSpeed's
// list.
//
// It measures the way LibreSpeed's own clients do: three streams at once for
// 15 seconds per direction, downloading garbage.php in 100 MiB requests and
// uploading 1 MiB requests to empty.php, and the speed is the bytes moved
// over the time taken. Like LibreSpeed's web client, it leaves out the first
// moments of each direction (a "grace time"), while connections ramp up.
package speedtest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// DefaultList is LibreSpeed's list of public servers.
const DefaultList = "https://librespeed.org/backend-servers/servers.php"

// Result is one speed test.
type Result struct {
	Time         time.Time `json:"time"`
	DownloadMbps float64   `json:"download_mbps"`
	UploadMbps   float64   `json:"upload_mbps"`
	LatencyMs    float64   `json:"latency_ms"`
	// Server names the test server, e.g. "Denver, USA (Sharktech)".
	Server string `json:"server,omitempty"`
}

// Server is a LibreSpeed server, as LibreSpeed's server list describes it.
type Server struct {
	Name string `json:"name"`
	// Base is the server's URL; the other URLs are relative to it. A list
	// may give it without a scheme ("//host/"), meaning HTTPS here.
	Base     string `json:"server"`
	Download string `json:"dlURL"`
	Upload   string `json:"ulURL"`
	Ping     string `json:"pingURL"`
}

// url returns the absolute URL of p, one of the server's relative URLs.
func (s Server) url(p string) (string, error) {
	base := s.Base
	if strings.HasPrefix(base, "//") {
		base = "https:" + base
	}
	u, err := url.Parse(strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(p, "/"))
	if err != nil {
		return "", err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("server %q: not an http(s) URL", s.Name)
	}
	return u.String(), nil
}

// Test configures a speed test. The zero value tests against the public
// server with the lowest latency.
type Test struct {
	// Server, if set, is the server to test against, skipping the list.
	Server *Server
	List   string       // server list URL (default DefaultList)
	Client *http.Client // nil for one with sensible timeouts
	// Streams is how many requests run at once per direction (default 3).
	Streams int
	// Duration is how long each direction runs (default 15 s).
	Duration time.Duration
	// DownloadGrace and UploadGrace are left out at the start of each
	// direction (defaults 1.5 s and 3 s, as LibreSpeed's web client).
	DownloadGrace, UploadGrace time.Duration
	ChunkMiB                   int // size of each download request (default 100)
	UploadBytes                int // size of each upload request (default 1 MiB)
	Pings                      int // latency samples (default 6)
}

func (t Test) withDefaults() Test {
	if t.List == "" {
		t.List = DefaultList
	}
	if t.Client == nil {
		t.Client = publicClient()
	}
	if t.Streams <= 0 {
		t.Streams = 3
	}
	if t.Duration <= 0 {
		t.Duration = 15 * time.Second
	}
	if t.DownloadGrace == 0 {
		t.DownloadGrace = 1500 * time.Millisecond
	}
	if t.UploadGrace == 0 {
		t.UploadGrace = 3 * time.Second
	}
	if t.ChunkMiB <= 0 {
		t.ChunkMiB = 100
	}
	if t.UploadBytes <= 0 {
		t.UploadBytes = 1 << 20
	}
	if t.Pings <= 0 {
		t.Pings = 6
	}
	return t
}

// Run picks a server, then measures latency, download and upload.
func (t Test) Run(ctx context.Context) (Result, error) {
	t = t.withDefaults()
	r := Result{Time: time.Now().UTC()}
	srv := t.Server
	if srv == nil {
		var err error
		if srv, err = t.nearest(ctx); err != nil {
			return r, err
		}
	}
	r.Server = srv.Name
	ping, err := srv.url(srv.Ping)
	if err != nil {
		return r, err
	}
	pings, err := t.latency(ctx, ping)
	if err != nil {
		return r, fmt.Errorf("latency: %w", err)
	}
	r.LatencyMs = ms(median(pings))
	if r.DownloadMbps, err = t.measure(ctx, *srv, false); err != nil {
		return r, fmt.Errorf("download: %w", err)
	}
	if r.UploadMbps, err = t.measure(ctx, *srv, true); err != nil {
		return r, fmt.Errorf("upload: %w", err)
	}
	return r, nil
}

// probeTimeout bounds each server's answer when picking the nearest, and
// probeWorkers is how many servers are tried at once: few, as a burst of
// new connections can stall on a home network.
const (
	probeTimeout = 3 * time.Second
	probeWorkers = 4
)

// nearest fetches the server list and returns the server whose ping URL
// answers soonest on a warm connection.
func (t Test) nearest(ctx context.Context) (*Server, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.List, nil)
	if err != nil {
		return nil, err
	}
	resp, err := t.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the LibreSpeed server list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the LibreSpeed server list: %s", resp.Status)
	}
	var list []Server
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list); err != nil {
		return nil, fmt.Errorf("the LibreSpeed server list: %w", err)
	}
	var (
		mu   sync.Mutex
		best *Server
		bd   time.Duration
		wg   sync.WaitGroup
		sem  = make(chan struct{}, probeWorkers)
	)
	for i := range list {
		s := &list[i]
		u, err := s.url(s.Ping)
		if err != nil {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			defer cancel()
			// The first request sets up the connection; the second is the ping.
			d, err := t.latencyOnce(pctx, u, 2)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if best == nil || d < bd {
				best, bd = s, d
			}
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if best == nil {
		return nil, errors.New("no LibreSpeed server answered")
	}
	return best, nil
}

// latencyOnce sends n requests to u and returns the time to the last one's
// response headers.
func (t Test) latencyOnce(ctx context.Context, u string, n int) (time.Duration, error) {
	var d time.Duration
	for range n {
		var err error
		if d, err = t.ping(ctx, u); err != nil {
			return 0, err
		}
	}
	return d, nil
}

// latency returns the round-trip times of empty requests on a warm
// connection.
func (t Test) latency(ctx context.Context, u string) ([]time.Duration, error) {
	var times []time.Duration
	for i := 0; i <= t.Pings; i++ {
		d, err := t.ping(ctx, u)
		if err != nil {
			return nil, err
		}
		if i > 0 { // the first sets up the connection: not a ping
			times = append(times, d)
		}
	}
	return times, nil
}

func (t Test) ping(ctx context.Context, u string) (time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := t.Client.Do(req)
	if err != nil {
		return 0, err
	}
	d := time.Since(start) // time to the response headers
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s", resp.Status)
	}
	return d, nil
}

// measure runs t.Streams requests at once in one direction for t.Duration
// and returns the speed in Mbps after the grace time.
func (t Test) measure(parent context.Context, s Server, upload bool) (float64, error) {
	var target string
	var err error
	if upload {
		target, err = s.url(s.Upload)
	} else {
		target, err = s.url(s.Download)
		if err == nil {
			target += sep(target) + fmt.Sprintf("ckSize=%d", t.ChunkMiB)
		}
	}
	if err != nil {
		return 0, err
	}
	grace := t.DownloadGrace
	if upload {
		grace = t.UploadGrace
	}
	if grace >= t.Duration {
		grace = 0
	}
	ctx, cancel := context.WithTimeout(parent, t.Duration)
	defer cancel()

	// Random bytes, so nothing on the way can compress the upload.
	var payload []byte
	if upload {
		payload = make([]byte, t.UploadBytes)
		for i := range payload {
			payload[i] = byte(rand.Uint32())
		}
	}
	var moved atomic.Int64
	var failure atomic.Pointer[error]
	var wg sync.WaitGroup
	for range t.Streams {
		wg.Go(func() {
			for ctx.Err() == nil {
				if err := t.transfer(ctx, target, payload, &moved); err != nil && ctx.Err() == nil {
					failure.CompareAndSwap(nil, &err)
					cancel()
					return
				}
			}
		})
	}
	start := time.Now()
	var atGrace int64
	select {
	case <-time.After(grace):
		atGrace = moved.Load()
	case <-ctx.Done():
	}
	wg.Wait()
	if e := failure.Load(); e != nil {
		return 0, *e
	}
	if err := parent.Err(); err != nil {
		return 0, err // the caller's context ended, not the measurement's own time
	}
	elapsed := time.Since(start) - grace
	n := moved.Load() - atGrace
	if n <= 0 || elapsed <= 0 {
		return 0, errors.New("nothing was transferred")
	}
	return float64(n) * 8 / elapsed.Seconds() / 1e6, nil
}

// transfer makes one download (payload nil) or upload request, adding the
// bytes moved to moved as they go.
func (t Test) transfer(ctx context.Context, target string, payload []byte, moved *atomic.Int64) error {
	method, body := http.MethodGet, io.Reader(nil)
	if payload != nil {
		method, body = http.MethodPost, &counter{r: bytes.NewReader(payload), n: moved}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return err
	}
	if payload != nil {
		req.ContentLength = int64(len(payload))
		req.Header.Set("Content-Type", "application/octet-stream")
	} else {
		req.Header.Set("Accept-Encoding", "identity") // count the bytes on the wire
	}
	resp, err := t.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", resp.Status)
	}
	if payload != nil {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	} else {
		_, err = io.Copy(io.Discard, &counter{r: resp.Body, n: moved})
	}
	return err
}

// counter adds the bytes read through it to n.
type counter struct {
	r io.Reader
	n *atomic.Int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func sep(u string) string {
	if strings.Contains(u, "?") {
		return "&"
	}
	return "?"
}

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// publicClient is an HTTP client with sensible timeouts that connects only
// to public internet addresses. The test servers are listed by others, so
// one, or a redirect from it, mustn't reach the appliance's own services or
// the home network's.
func publicClient() *http.Client {
	d := &net.Dialer{Timeout: 10 * time.Second, Control: dialPublic}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = d.DialContext
	return &http.Client{Timeout: time.Minute, Transport: tr}
}

// dialPublic refuses a connection to anything but a public address.
func dialPublic(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !publicAddr(ap.Addr()) {
		return fmt.Errorf("speed test: %s isn't a public address", ap.Addr())
	}
	return nil
}

// publicAddr reports whether a is a public internet address.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// nonPublic is global unicast space that isn't the public internet.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
}
