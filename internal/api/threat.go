package api

import (
	"net/http"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Threat alerts (from FLTR 0.4.11): a device trying to reach many internet
// addresses ("many_addresses" events). A smart home device that does is
// kept to the addresses its lookups give it (Device.KeptSince).

// Kinds of threat alert a parent can say were expected (PUT
// /devices/{mac}/expected).
const KindManyAddresses = "many_addresses"

// Change kinds for the activity log.
const (
	ChangeThreatAlerts  = "threat_alerts"  // the threat alerts switch
	ChangeAlertExpected = "alert_expected" // "That was expected"
	ChangeDeviceRelease = "device_released"
)

// ThreatHooks connect the API to the threat alerts.
type ThreatHooks struct {
	// Kept returns the devices kept to their looked-up addresses, by MAC,
	// and since when.
	Kept func() map[string]time.Time
	// Release lets a kept device reach any address again, reporting
	// whether it was kept.
	Release func(mac string) bool
	// Expect turns the device's alerts of kind off for a while.
	Expect func(mac, kind string)
}

// getThreatAlerts is GET /threat-alerts: {"on": bool}.
func (s *Server) getThreatAlerts(w http.ResponseWriter, r *http.Request) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"on": !set.ThreatAlertsOff})
}

// putThreatAlerts is PUT /threat-alerts, {"on": bool}.
func (s *Server) putThreatAlerts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		On *bool `json:"on"`
	}
	if err := decode(r, &body); err != nil || body.On == nil {
		writeError(w, http.StatusBadRequest, "want {\"on\": true or false}")
		return
	}
	s.mu.Lock()
	changed := false
	code, err := s.changeSettings(func(set *settings.Settings) error {
		changed = set.ThreatAlertsOff == *body.On
		set.ThreatAlertsOff = !*body.On
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if changed {
		what := "threat alerts turned off"
		if *body.On {
			what = "threat alerts turned on"
		}
		s.audit(r, ChangeThreatAlerts, "", what)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"on": *body.On})
}

// putExpected is PUT /devices/{mac}/expected, {"kind": "many_addresses"}:
// "That was expected". The device's alerts of that kind stop for 7 days,
// and a kept device may reach any address again.
func (s *Server) putExpected(w http.ResponseWriter, r *http.Request) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var body struct {
		Kind string `json:"kind"`
	}
	if err := decode(r, &body); err != nil || body.Kind != KindManyAddresses {
		writeError(w, http.StatusBadRequest, "want {\"kind\": \"many_addresses\"}")
		return
	}
	if s.cfg.Threat.Expect != nil {
		s.cfg.Threat.Expect(mac, body.Kind)
	}
	s.audit(r, ChangeAlertExpected, "", "said "+s.deviceWho(mac)+" reaching many addresses was expected; no such alerts for it for 7 days")
	writeJSON(w, http.StatusOK, map[string]string{"mac": mac, "kind": body.Kind})
}

// deleteKept is DELETE /devices/{mac}/kept: a device kept to its
// looked-up addresses may reach any address again. 404 if it wasn't kept.
func (s *Server) deleteKept(w http.ResponseWriter, r *http.Request) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.cfg.Threat.Release == nil || !s.cfg.Threat.Release(mac) {
		writeError(w, http.StatusNotFound, "that device isn't kept to its usual sites")
		return
	}
	s.audit(r, ChangeDeviceRelease, "", "let "+s.deviceWho(mac)+" reach any site again")
	writeJSON(w, http.StatusOK, map[string]any{"mac": mac, "kept": false})
}

// keptInfo sets d.KeptSince.
func (s *Server) keptInfo(d *Device) {
	if s.cfg.Threat.Kept == nil {
		return
	}
	mac, err := policy.Normalize("mac", d.MAC)
	if err != nil {
		return
	}
	if since, ok := s.cfg.Threat.Kept()[mac]; ok {
		d.KeptSince = &since
	}
}
