// Package speedtest measures the home internet connection from the
// appliance: latency, download and upload, against Cloudflare's public speed
// test (speed.cloudflare.com), which needs no account.
//
// It measures the way Cloudflare's own open source client
// (github.com/cloudflare/speedtest) does: one request at a time, growing in
// size per direction until a request takes long enough to measure the line,
// and the speed of the faster requests (90th percentile) as the result. It
// sends fewer requests than that client, spaced out, because the server
// limits how many requests a network may send in a short time.
package speedtest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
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

// Step is a set of same-size requests in one direction.
type Step struct {
	Upload bool
	Bytes  int64
	Count  int
}

// DefaultSteps follows Cloudflare's client's sizes with fewer requests of
// each, and without its largest downloads (250 MB): enough for lines up to
// about a gigabit.
var DefaultSteps = []Step{
	{false, 100_000, 3},
	{false, 1_000_000, 3},
	{true, 100_000, 3},
	{true, 1_000_000, 3},
	{false, 10_000_000, 3},
	{true, 10_000_000, 3},
	{false, 25_000_000, 3},
	{true, 25_000_000, 3},
	{false, 100_000_000, 2},
	{true, 50_000_000, 2},
}

// ErrLimited is returned when the server keeps answering 429 Too Many
// Requests: it limits how much a network may test in a while. The error
// returned is a *LimitedError, which says when to try again if the server
// told.
var ErrLimited = errors.New("the speed test server is limiting tests from this network for now")

// LimitedError is ErrLimited with the wait the server asked for.
type LimitedError struct {
	RetryAfter time.Duration // 0 if the server didn't say
}

func (e *LimitedError) Error() string {
	// Round to whole hours: the server's waits (often most of an hour) are
	// rough, and an exact count of minutes suggests more than it means.
	hours := int((e.RetryAfter + time.Hour - 1) / time.Hour)
	if hours <= 1 {
		return ErrLimited.Error() + "; try again in an hour"
	}
	return fmt.Sprintf("%s; try again in %d hours", ErrLimited, hours)
}

func (e *LimitedError) Is(target error) bool { return target == ErrLimited }

// Test configures a speed test. The zero value tests against DefaultBase.
type Test struct {
	Base   string       // server URL, without a trailing slash
	Client *http.Client // nil for one with sensible timeouts
	Steps  []Step       // nil for DefaultSteps
	Pings  int          // latency samples (default 6)
	// Gap is the pause before each request (default 250 ms), so requests
	// don't arrive in a burst.
	Gap time.Duration
	// Enough is how long a request must take for a direction to stop
	// growing (default 1 s).
	Enough time.Duration
	// sleep waits between retries; tests replace it.
	sleep func(context.Context, time.Duration) error
}

func (t Test) withDefaults() Test {
	if t.Base == "" {
		t.Base = DefaultBase
	}
	if t.Client == nil {
		t.Client = &http.Client{Timeout: time.Minute}
	}
	if t.Steps == nil {
		t.Steps = DefaultSteps
	}
	if t.Pings <= 0 {
		t.Pings = 6
	}
	if t.Gap == 0 {
		t.Gap = 250 * time.Millisecond
	}
	if t.Enough <= 0 {
		t.Enough = time.Second
	}
	if t.sleep == nil {
		t.sleep = sleep
	}
	return t
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Run measures latency, then download and upload with growing requests.
func (t Test) Run(ctx context.Context) (Result, error) {
	t = t.withDefaults()
	r := Result{Time: time.Now().UTC()}
	pings, server, err := t.latency(ctx)
	if err != nil {
		return r, fmt.Errorf("latency: %w", err)
	}
	r.Server = server
	r.LatencyMs = ms(median(pings))
	var down, up []float64  // Mbps per request
	done := map[bool]bool{} // direction -> took long enough already
	for _, s := range t.Steps {
		if done[s.Upload] {
			continue
		}
		for range s.Count {
			d, err := t.transfer(ctx, s.Upload, s.Bytes)
			if err != nil {
				return r, fmt.Errorf("%s: %w", direction(s.Upload), err)
			}
			// Leave out the round trip: it isn't the line's speed.
			d -= median(pings)
			if d < 10*time.Millisecond {
				continue // too quick to measure
			}
			mbps := float64(s.Bytes) * 8 / d.Seconds() / 1e6
			if s.Upload {
				up = append(up, mbps)
			} else {
				down = append(down, mbps)
			}
			if d >= t.Enough {
				done[s.Upload] = true
			}
		}
	}
	if len(down) == 0 || len(up) == 0 {
		return r, errors.New("no measurement took long enough")
	}
	r.DownloadMbps, r.UploadMbps = percentile(down, 0.9), percentile(up, 0.9)
	return r, nil
}

func direction(upload bool) string {
	if upload {
		return "upload"
	}
	return "download"
}

// latency returns the round-trip times of empty requests on a warm
// connection, and the server's location from its cf-ray header ("...-DEN").
func (t Test) latency(ctx context.Context) ([]time.Duration, string, error) {
	var times []time.Duration
	server := ""
	for i := 0; i <= t.Pings; i++ {
		var ray string
		d, err := t.retry(ctx, func() (time.Duration, *http.Response, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.Base+"/__down?bytes=0", nil)
			if err != nil {
				return 0, nil, err
			}
			start := time.Now()
			resp, err := t.Client.Do(req)
			if err != nil {
				return 0, nil, err
			}
			first := time.Since(start) // time to the response headers
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			ray = resp.Header.Get("cf-ray")
			return first, resp, nil
		})
		if err != nil {
			return nil, "", err
		}
		if i == 0 { // sets up the connection: not a ping
			if strings.Contains(ray, "-") {
				server = ray[strings.LastIndexByte(ray, '-')+1:]
			}
			continue
		}
		times = append(times, d)
	}
	return times, server, nil
}

// transfer downloads or uploads n bytes and returns how long it took, from
// sending the request to the end of the body.
func (t Test) transfer(ctx context.Context, upload bool, n int64) (time.Duration, error) {
	return t.retry(ctx, func() (time.Duration, *http.Response, error) {
		var req *http.Request
		var err error
		if upload {
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, t.Base+"/__up", io.LimitReader(zeros{}, n))
			if err == nil {
				req.ContentLength = n
				req.Header.Set("Content-Type", "application/octet-stream")
			}
		} else {
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", t.Base, n), nil)
		}
		if err != nil {
			return 0, nil, err
		}
		start := time.Now()
		resp, err := t.Client.Do(req)
		if err != nil {
			return 0, nil, err
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return time.Since(start), resp, err
	})
}

// maxRetries is how often a request the server limited (429) is tried
// again, after waiting as it asks (Retry-After) or 10, 20, then 30 seconds.
// When the server asks for a longer wait than maxWait, the test stops at
// once and says when to try again.
const (
	maxRetries = 3
	maxWait    = 30 * time.Second
)

// retry runs do until it succeeds, waiting and trying again when the server
// answers 429.
func (t Test) retry(ctx context.Context, do func() (time.Duration, *http.Response, error)) (time.Duration, error) {
	for attempt := 0; ; attempt++ {
		if t.Gap > 0 {
			if err := t.sleep(ctx, t.Gap); err != nil {
				return 0, err
			}
		}
		d, resp, err := do()
		if err != nil {
			return 0, err
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			return d, nil
		case resp.StatusCode == http.StatusTooManyRequests:
			var asked time.Duration
			if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
				asked = time.Duration(s) * time.Second
			}
			if attempt >= maxRetries || asked > maxWait {
				return 0, &LimitedError{RetryAfter: asked}
			}
			wait := asked
			if wait == 0 {
				wait = time.Duration(attempt+1) * 10 * time.Second
			}
			if err := t.sleep(ctx, wait); err != nil {
				return 0, err
			}
		default:
			return 0, fmt.Errorf("%s", resp.Status)
		}
	}
}

func median(ds []time.Duration) time.Duration {
	if len(ds) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// percentile returns the p-th percentile of vs (0 <= p <= 1), interpolated.
func percentile(vs []float64, p float64) float64 {
	s := append([]float64(nil), vs...)
	sort.Float64s(s)
	if len(s) == 1 {
		return s[0]
	}
	x := p * float64(len(s)-1)
	i := int(x)
	if i+1 >= len(s) {
		return s[len(s)-1]
	}
	return s[i] + (x-float64(i))*(s[i+1]-s[i])
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
