package api

import (
	"net/http"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// getIPv6 is GET /ipv6: whether IPv6 is blocked on the home network (the
// app's "Block IPv6" switch, settings.IPv6Blocked); IPv6 is blocked unless a parent allowed it.
func (s *Server) getIPv6(w http.ResponseWriter, r *http.Request) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"blocked": set.IPv6Blocked()})
}

// putIPv6 is PUT /ipv6, {"blocked": bool}. Network protection picks the
// change up from the settings file within seconds.
func (s *Server) putIPv6(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Blocked *bool `json:"blocked"`
	}
	if err := decode(r, &body); err != nil || body.Blocked == nil {
		writeError(w, http.StatusBadRequest, "want {\"blocked\": true or false}")
		return
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		set.AllowIPv6 = !*body.Blocked
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	how := "allowed (and filtered)"
	if *body.Blocked {
		how = "blocked"
	}
	s.audit(r, "ipv6", "", "IPv6 on the home network "+how)
	writeJSON(w, http.StatusOK, map[string]bool{"blocked": *body.Blocked})
}
