package api

import (
	"net/http"
)

// postReset is POST /reset, {"confirm": "reset"}: a factory reset, for an
// appliance sold or given away. Like the RST button, it forgets every
// paired app, the people, rules, names and allowed sites, the allowance use
// and the block log. Config.Reset arranges it and restarts fltr, which
// then starts as a new appliance, ready to pair.
func (s *Server) postReset(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Reset == nil {
		writeError(w, http.StatusNotImplemented, "this appliance can't be reset from the app; hold its RST button while it powers on")
		return
	}
	var body struct {
		Confirm string `json:"confirm"`
	}
	if err := decode(r, &body); err != nil || body.Confirm != "reset" {
		writeError(w, http.StatusBadRequest, "want {\"confirm\": \"reset\"}")
		return
	}
	s.mu.Lock() // no settings change lands after the reset is arranged
	defer s.mu.Unlock()
	if err := s.cfg.Reset(); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]bool{"resetting": true})
}
