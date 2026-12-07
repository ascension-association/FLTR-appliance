package speedtest

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cf-ray", "8a1b2c3d4e5f6789-DEN")
		switch r.URL.Path {
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			buf := make([]byte, 32<<10)
			for n > 0 {
				k := min(n, len(buf))
				if _, err := w.Write(buf[:k]); err != nil {
					return
				}
				n -= k
			}
		case "/__up":
			io.Copy(io.Discard, r.Body)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	r, err := Test{Base: srv.URL, Duration: 300 * time.Millisecond, Warmup: 100 * time.Millisecond, Pings: 3}.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.DownloadMbps <= 0 || r.UploadMbps <= 0 || r.LatencyMs <= 0 || r.Server != "DEN" {
		t.Errorf("Run = %+v (want positive speeds and latency, server DEN)", r)
	}
}

func TestRunReportsServerErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusForbidden)
	}))
	defer srv.Close()
	if _, err := (Test{Base: srv.URL, Pings: 1}).Run(context.Background()); err == nil {
		t.Error("Run against a failing server: want an error")
	}
}
