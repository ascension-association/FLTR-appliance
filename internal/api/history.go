package api

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/history"
)

const (
	defaultHistory = 1000
	maxHistory     = 10000
)

// getHistory is GET /history: the long-term record (changes, and hourly
// block and use metrics), oldest first. Query: since and until (RFC 3339;
// until defaults to now), type ("change" or "hour"), limit (the oldest this
// many, 1 to 10000, default 1000). Page by passing the last entry's time as
// the next since.
func (s *Server) getHistory(w http.ResponseWriter, r *http.Request) {
	if s.cfg.History == nil {
		writeJSON(w, http.StatusOK, []history.Entry{})
		return
	}
	q := r.URL.Query()
	parse := func(k string) (time.Time, error) {
		v := q.Get(k)
		if v == "" {
			return time.Time{}, nil
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return t, fmt.Errorf("%s: want an RFC 3339 time", k)
		}
		return t, nil
	}
	since, err := parse("since")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	until, err := parse("until")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if until.IsZero() {
		until = s.cfg.Now().Add(time.Second)
	}
	typ := q.Get("type")
	if typ != "" && typ != history.TypeChange && typ != history.TypeHour {
		writeError(w, http.StatusBadRequest, "type: want change or hour")
		return
	}
	limit := defaultHistory
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxHistory {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit: 1 to %d", maxHistory))
			return
		}
		limit = n
	}
	es, err := s.cfg.History.Read(since, until, typ, limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, es)
}
