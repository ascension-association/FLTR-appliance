package api

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/speedtest"
)

func TestMetrics(t *testing.T) {
	f := newFixture(t)
	var m Metrics
	if code := f.do("GET", "/api/v1/metrics", "", &m); code != http.StatusOK || m.BlockedDomains != nil || m.SpeedTest.Available {
		t.Fatalf("GET /metrics before anything = %d %+v (want no counts, no speed test)", code, m)
	}
	if code := f.do("POST", "/api/v1/speedtest", "", nil); code != http.StatusNotImplemented {
		t.Errorf("POST /speedtest without one = %d, want 501", code)
	}

	f.srv.cfg.BlockedDomains = func() map[string]int { return map[string]int{"Ads": 3, "Adult content": 4} }
	release := make(chan struct{})
	f.srv.cfg.SpeedTest = func(context.Context) (speedtest.Result, error) {
		<-release
		return speedtest.Result{DownloadMbps: 300, UploadMbps: 20, LatencyMs: 12, Server: "DEN"}, nil
	}
	var st SpeedTestState
	if code := f.do("POST", "/api/v1/speedtest", "", &st); code != http.StatusAccepted || !st.Running {
		t.Fatalf("POST /speedtest = %d %+v, want 202 running", code, st)
	}
	if code := f.do("POST", "/api/v1/speedtest", "", nil); code != http.StatusConflict {
		t.Errorf("a second POST /speedtest while running = %d, want 409", code)
	}
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		m = Metrics{}
		f.do("GET", "/api/v1/metrics", "", &m)
		if !m.SpeedTest.Running || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if m.BlockedDomainsTotal != 7 || m.BlockedDomains["Ads"] != 3 {
		t.Errorf("blocked domains = %v, total %d (want Ads 3, total 7)", m.BlockedDomains, m.BlockedDomainsTotal)
	}
	if l := m.SpeedTest.Last; m.SpeedTest.Running || l == nil || l.DownloadMbps != 300 || l.Server != "DEN" {
		t.Errorf("speed test = %+v, last %+v (want done, 300 Mbps from DEN)", m.SpeedTest, l)
	}
}
