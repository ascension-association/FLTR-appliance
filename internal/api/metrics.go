package api

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/speedtest"
)

// Metrics is the body of GET /metrics: what's blocked and how fast the
// internet is. Use over time is in GET /history (bytes and app_seconds).
type Metrics struct {
	// BlockedDomains counts the domains network protection blocks, by kind of
	// site (e.g. "Ads", "Adult content"); null until its lists have loaded.
	BlockedDomains      map[string]int `json:"blocked_domains"`
	BlockedDomainsTotal int            `json:"blocked_domains_total"`
	SpeedTest           SpeedTestState `json:"speed_test"`
}

// SpeedTestState is the last speed test, and whether one is running.
type SpeedTestState struct {
	Available bool              `json:"available"`
	Running   bool              `json:"running"`
	Last      *speedtest.Result `json:"last"`
	// Error is why the last test that failed did, if it's newer than Last.
	Error string `json:"error,omitempty"`
}

// speedTestTimeout bounds one speed test: normally about 20 seconds.
const speedTestTimeout = 2 * time.Minute

// speed holds the speed test's state.
type speed struct {
	mu      sync.Mutex
	running bool
	last    *speedtest.Result
	err     string
}

func (s *Server) speedState() SpeedTestState {
	s.speed.mu.Lock()
	defer s.speed.mu.Unlock()
	return SpeedTestState{Available: s.cfg.SpeedTest != nil, Running: s.speed.running, Last: s.speed.last, Error: s.speed.err}
}

// getMetrics is GET /metrics.
func (s *Server) getMetrics(w http.ResponseWriter, r *http.Request) {
	m := Metrics{SpeedTest: s.speedState()}
	if s.cfg.BlockedDomains != nil {
		m.BlockedDomains = s.cfg.BlockedDomains()
		for _, n := range m.BlockedDomains {
			m.BlockedDomainsTotal += n
		}
	}
	writeJSON(w, http.StatusOK, m)
}

// postSpeedTest is POST /speedtest: starts a speed test from the appliance
// and answers 202 at once; GET /metrics shows it running, then its result.
// One runs at a time: 409 while one is.
func (s *Server) postSpeedTest(w http.ResponseWriter, r *http.Request) {
	if s.cfg.SpeedTest == nil {
		writeError(w, http.StatusNotImplemented, "this appliance can't run a speed test")
		return
	}
	s.speed.mu.Lock()
	if s.speed.running {
		s.speed.mu.Unlock()
		writeError(w, http.StatusConflict, "a speed test is already running")
		return
	}
	s.speed.running = true
	s.speed.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), speedTestTimeout)
		defer cancel()
		res, err := s.cfg.SpeedTest(ctx)
		s.speed.mu.Lock()
		defer s.speed.mu.Unlock()
		s.speed.running = false
		if err != nil {
			s.speed.err = err.Error()
			return
		}
		s.speed.last, s.speed.err = &res, ""
	}()
	writeJSON(w, http.StatusAccepted, s.speedState())
}
