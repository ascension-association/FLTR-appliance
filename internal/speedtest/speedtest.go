// Package speedtest measures the home internet connection from the
// appliance: latency, download and upload, against Cloudflare's public speed
// test (speed.cloudflare.com), which needs no account.
package speedtest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultBase is the speed test server.
const DefaultBase = "https://speed.cloudflare.com"

// Result is one speed test.
type Result struct {
	Time         time.Time `json:"time"`
	DownloadMbps float64   `json:"download_mbps"`
	UploadMbps   float64   `json:"upload_mbps"`
	LatencyMs    float64   `json:"latency_ms"`
	// Server names the test server's location, e.g. "DEN", if known.
	Server string `json:"server,omitempty"`
}

// Test configures a speed test. The zero value tests against DefaultBase.
type Test struct {
	Base    string       // server URL, without a trailing slash
	Client  *http.Client // nil for one with sensible timeouts
	Streams int          // parallel connections per direction (default 4)
	// Duration is how long each direction is measured, after Warmup, which
	// isn't counted (TCP is still speeding up).
	Duration, Warmup time.Duration
	Pings            int // latency samples (default 10)
}

const (
	downChunk = 25 << 20 // bytes per download request
	upChunk   = 8 << 20  // bytes per upload request
)

func (t Test) withDefaults() Test {
	if t.Base == "" {
		t.Base = DefaultBase
	}
	if t.Client == nil {
		t.Client = &http.Client{Timeout: time.Minute}
	}
	if t.Streams <= 0 {
		t.Streams = 4
	}
	if t.Duration <= 0 {
		t.Duration = 8 * time.Second
	}
	if t.Warmup <= 0 {
		t.Warmup = 2 * time.Second
	}
	if t.Pings <= 0 {
		t.Pings = 10
	}
	return t
}

// Run measures latency, then download, then upload.
func (t Test) Run(ctx context.Context) (Result, error) {
	t = t.withDefaults()
	r := Result{Time: time.Now().UTC()}
	var err error
	if r.LatencyMs, r.Server, err = t.latency(ctx); err != nil {
		return r, fmt.Errorf("latency: %w", err)
	}
	if r.DownloadMbps, err = t.measure(ctx, t.download); err != nil {
		return r, fmt.Errorf("download: %w", err)
	}
	if r.UploadMbps, err = t.measure(ctx, t.upload); err != nil {
		return r, fmt.Errorf("upload: %w", err)
	}
	return r, nil
}

// latency is the median time of empty requests on a warm connection, and
// the server's location from its cf-ray header ("...-DEN").
func (t Test) latency(ctx context.Context) (float64, string, error) {
	var times []time.Duration
	server := ""
	for i := 0; i <= t.Pings; i++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.Base+"/__down?bytes=0", nil)
		if err != nil {
			return 0, "", err
		}
		start := time.Now()
		resp, err := t.Client.Do(req)
		if err != nil {
			return 0, "", err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return 0, "", fmt.Errorf("%s", resp.Status)
		}
		if i == 0 { // sets up the connection: not a ping
			if ray := resp.Header.Get("cf-ray"); strings.Contains(ray, "-") {
				server = ray[strings.LastIndexByte(ray, '-')+1:]
			}
			continue
		}
		times = append(times, time.Since(start))
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	return float64(times[len(times)/2]) / float64(time.Millisecond), server, nil
}

// measure runs one direction's streams for Warmup+Duration and returns the
// megabits per second moved after the warmup.
func (t Test) measure(ctx context.Context, stream func(context.Context, *atomic.Int64) error) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, t.Warmup+t.Duration)
	defer cancel()
	var moved atomic.Int64
	var wg sync.WaitGroup
	errs := make(chan error, t.Streams)
	for range t.Streams {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				if err := stream(ctx, &moved); err != nil && ctx.Err() == nil {
					errs <- err
					return
				}
			}
		}()
	}
	var at int64
	select {
	case <-time.After(t.Warmup):
		at = moved.Load()
	case <-ctx.Done():
	}
	start := time.Now()
	wg.Wait()
	elapsed := time.Since(start)
	select {
	case err := <-errs:
		return 0, err
	default:
	}
	if elapsed <= 0 {
		return 0, fmt.Errorf("no time measured")
	}
	return float64(moved.Load()-at) * 8 / elapsed.Seconds() / 1e6, nil
}

func (t Test) download(ctx context.Context, moved *atomic.Int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", t.Base, downChunk), nil)
	if err != nil {
		return err
	}
	resp, err := t.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", resp.Status)
	}
	_, err = io.Copy(io.Discard, counter{resp.Body, moved})
	return err
}

func (t Test) upload(ctx context.Context, moved *atomic.Int64) error {
	body := counter{io.LimitReader(zeros{}, upChunk), moved}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Base+"/__up", body)
	if err != nil {
		return err
	}
	req.ContentLength = upChunk
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := t.Client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s", resp.Status)
	}
	return nil
}

// counter adds what passes through r to n.
type counter struct {
	r io.Reader
	n *atomic.Int64
}

func (c counter) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n.Add(int64(k))
	return k, err
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
