package api

import (
	"net/http"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// getOISD is GET /oisd: whether ads, trackers and malware are blocked with
// OISD Big rather than OISD Small, the default (settings.OISDBig).
func (s *Server) getOISD(w http.ResponseWriter, r *http.Request) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"big": set.OISDBig})
}

// putOISD is PUT /oisd, {"big": bool}. Network protection picks the change
// up from the settings file within seconds, and blocks with the other list
// once it has downloaded it.
func (s *Server) putOISD(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Big *bool `json:"big"`
	}
	if err := decode(r, &body); err != nil || body.Big == nil {
		writeError(w, http.StatusBadRequest, "want {\"big\": true or false}")
		return
	}
	s.mu.Lock()
	changed := false
	code, err := s.changeSettings(func(set *settings.Settings) error {
		changed = set.OISDBig != *body.Big
		set.OISDBig = *body.Big
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if changed {
		which := "OISD Small (the default)"
		if *body.Big {
			which = "OISD Big"
		}
		s.audit(r, "oisd", "", "ads, trackers and malware blocked with "+which)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"big": *body.Big})
}
