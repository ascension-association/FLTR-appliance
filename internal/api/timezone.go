package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// putTimeZone is PUT /timezone: {"timezone": "America/Denver"} sets the
// appliance's timezone, used for the daily reset and every time of day FLTR
// keeps; {"timezone": ""} goes back to -timezone. Only the appliance's own clock
// and this setting count: what a device says its time or timezone is never
// does.
func (s *Server) putTimeZone(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TimeZone *string `json:"timezone"`
	}
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.TimeZone == nil {
		writeError(w, http.StatusBadRequest, "timezone: missing")
		return
	}
	name := strings.TrimSpace(*body.TimeZone)
	if name != "" {
		if strings.EqualFold(name, "local") {
			writeError(w, http.StatusBadRequest, "timezone: use a name such as America/Denver")
			return
		}
		if _, err := time.LoadLocation(name); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("timezone: unknown %q", name))
			return
		}
	}
	if s.cfg.SetTimeZone == nil {
		writeError(w, http.StatusInternalServerError, "this FLTR can't change its timezone")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cur.TimeZone == name {
		writeJSON(w, http.StatusOK, s.cfg.Status())
		return
	}
	next := cur.Clone()
	next.TimeZone = name
	if err := s.cfg.SetTimeZone(name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := next.Save(s.cfg.SettingsPath); err != nil {
		s.cfg.SetTimeZone(cur.TimeZone)
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("saving settings: %v", err))
		return
	}
	from, to := cur.TimeZone, name
	if from == "" {
		from = "the appliance's own"
	}
	if to == "" {
		to = "the appliance's own"
	}
	s.audit(r, blocklog.ChangeTimeZone, "", "timezone changed from "+from+" to "+to)
	writeJSON(w, http.StatusOK, s.cfg.Status())
}

// loc is the appliance's timezone.
func (s *Server) loc() *time.Location {
	if s.cfg.Location != nil {
		if l := s.cfg.Location(); l != nil {
			return l
		}
	}
	return time.UTC
}
