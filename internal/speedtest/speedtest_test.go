package speedtest

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// server is a fake speed test server that sends and takes bytes at about
// rate bytes a second, and answers 429 to the first limit requests.
func server(t *testing.T, rate int, limit int64) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) <= limit {
			io.Copy(io.Discard, r.Body)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("cf-ray", "8a1b2c3d4e5f6789-DEN")
		pace := func(n int) { time.Sleep(time.Duration(n) * time.Second / time.Duration(rate)) }
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			buf := make([]byte, 16<<10)
			for n > 0 {
				k := min(n, len(buf))
				if _, err := w.Write(buf[:k]); err != nil {
					return
				}
				pace(k)
				n -= k
			}
		case "/__up":
			buf := make([]byte, 16<<10)
			for {
				k, err := r.Body.Read(buf)
				pace(k)
				if err != nil {
					break
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

var small = []Step{
	{false, 20_000, 3},
	{true, 20_000, 3},
	{false, 200_000, 3},
	{true, 200_000, 3},
}

func TestRun(t *testing.T) {
	srv, _ := server(t, 4_000_000, 0) // 32 Mbps
	r, err := Test{Base: srv.URL, Steps: small, Pings: 3, Gap: time.Millisecond, Enough: 20 * time.Millisecond}.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.DownloadMbps < 5 || r.DownloadMbps > 100 || r.UploadMbps < 5 || r.UploadMbps > 100 || r.LatencyMs <= 0 || r.Server != "DEN" {
		t.Errorf("Run = %+v (want about 32 Mbps each way, a latency, server DEN)", r)
	}
}

func TestRunWaitsWhenLimited(t *testing.T) {
	srv, requests := server(t, 4_000_000, 2)
	var waited []time.Duration
	tt := Test{Base: srv.URL, Steps: small, Pings: 2, Enough: 20 * time.Millisecond}
	tt.Gap = -1 // no pauses, so only the waits for the 429s are recorded
	tt.sleep = func(_ context.Context, d time.Duration) error { waited = append(waited, d); return nil }
	if _, err := tt.Run(context.Background()); err != nil {
		t.Fatalf("Run after two 429s = %v, want it to wait and carry on", err)
	}
	if len(waited) != 2 || waited[0] != time.Second {
		t.Errorf("waited %v, want twice, 1 s as Retry-After asks", waited)
	}
	if requests.Load() < 5 {
		t.Errorf("%d requests, want the test to go on after the waits", requests.Load())
	}
}

func TestRunGivesUpWhenStillLimited(t *testing.T) {
	srv, _ := server(t, 4_000_000, 1<<40)
	tt := Test{Base: srv.URL, Steps: small, Pings: 2}
	tt.sleep = func(context.Context, time.Duration) error { return nil }
	if _, err := tt.Run(context.Background()); !errors.Is(err, ErrLimited) {
		t.Errorf("Run against a server that always limits = %v, want ErrLimited", err)
	}
}

func TestRunStopsWhenAskedToWaitLong(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Retry-After", "2580")
		http.Error(w, "slow down", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	slept := 0
	tt := Test{Base: srv.URL, Pings: 1, Gap: -1}
	tt.sleep = func(context.Context, time.Duration) error { slept++; return nil }
	_, err := tt.Run(context.Background())
	var le *LimitedError
	if !errors.Is(err, ErrLimited) || !errors.As(err, &le) || le.RetryAfter != 2580*time.Second || slept != 0 {
		t.Fatalf("Run = %v (slept %d times), want ErrLimited at once with the 43 minute wait", err, slept)
	}
	if want := "try again in an hour"; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q, want it to say %q", err, want)
	}
}

func TestRunReportsServerErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer srv.Close()
	if _, err := (Test{Base: srv.URL, Pings: 1}).Run(context.Background()); err == nil {
		t.Error("Run against a failing server: want an error")
	}
}

func TestLimitedErrorRoundsToHours(t *testing.T) {
	for wait, want := range map[time.Duration]string{
		0:                "try again in an hour",
		90 * time.Second: "try again in an hour",
		time.Hour:        "try again in an hour",
		61 * time.Minute: "try again in 2 hours",
	} {
		if got := (&LimitedError{RetryAfter: wait}).Error(); !strings.HasSuffix(got, want) {
			t.Errorf("wait %v: %q, want it to end %q", wait, got, want)
		}
	}
}

func TestPercentile(t *testing.T) {
	if got := percentile([]float64{10, 20, 30, 40, 50}, 0.9); got != 46 {
		t.Errorf("90th percentile = %v, want 46", got)
	}
	if got := percentile([]float64{7}, 0.9); got != 7 {
		t.Errorf("one value = %v, want 7", got)
	}
}
