package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Threat alerts (from FLTR 0.4.11): a device trying to reach many internet
// addresses ("many_addresses" events). A smart home device that does is
// kept to the addresses its lookups give it (Device.KeptSince). From
// 0.4.12, connections with one of nDPI's flow risks ("risky_connection");
// from 0.4.14, a smart home device sending far more than its usual hour
// (Device.UploadBaseline) to the internet ("large_upload").

// Kinds of threat alert a parent can say were expected (PUT
// /devices/{mac}/expected).
const (
	KindManyAddresses   = "many_addresses"
	KindRiskyConnection = "risky_connection"
	KindLargeUpload     = "large_upload"
)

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
	// RiskKnown reports whether risk names a flow risk that alerts;
	// ExpectRisk stops its alerts for these sites on the device.
	RiskKnown  func(risk string) bool
	ExpectRisk func(mac, risk string, sites []string)
	// FlowRisks returns the flow risks seen, for GET /flow-risks.
	FlowRisks func() any
	// UploadBaselines returns the usual hour's upload of each smart home
	// device that learned it, in bytes, by MAC.
	UploadBaselines func() map[string]int64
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

// putExpected is PUT /devices/{mac}/expected: "That was expected".
// {"kind": "many_addresses"}: the device's alerts of that kind stop for 7
// days, and a kept device may reach any address again. {"kind":
// "large_upload"}: the device's latest unusual hour becomes its usual one. {"kind":
// "risky_connection", "risk": ..., "sites": [...]}: that risk never alerts
// again for those sites on the device.
func (s *Server) putExpected(w http.ResponseWriter, r *http.Request) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var body struct {
		Kind  string   `json:"kind"`
		Risk  string   `json:"risk"`
		Sites []string `json:"sites"`
	}
	const want = `want {"kind": "many_addresses"}, {"kind": "large_upload"} or {"kind": "risky_connection", "risk": ..., "sites": [...]}`
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, want)
		return
	}
	switch body.Kind {
	case KindManyAddresses:
		if s.cfg.Threat.Expect != nil {
			s.cfg.Threat.Expect(mac, body.Kind)
		}
		s.audit(r, ChangeAlertExpected, "", "said "+s.deviceWho(mac)+" reaching many addresses was expected; no such alerts for it for 7 days")
		writeJSON(w, http.StatusOK, map[string]string{"mac": mac, "kind": body.Kind})
	case KindLargeUpload:
		if s.cfg.Threat.Expect != nil {
			s.cfg.Threat.Expect(mac, body.Kind)
		}
		s.audit(r, ChangeAlertExpected, "", "said "+s.deviceWho(mac)+" sending more than usual was expected; FLTR takes that much as usual for it now")
		writeJSON(w, http.StatusOK, map[string]string{"mac": mac, "kind": body.Kind})
	case KindRiskyConnection:
		sites := slices.DeleteFunc(slices.Clone(body.Sites), func(s string) bool { return strings.TrimSpace(s) == "" })
		if len(sites) == 0 || s.cfg.Threat.RiskKnown == nil || !s.cfg.Threat.RiskKnown(body.Risk) {
			writeError(w, http.StatusBadRequest, want)
			return
		}
		if s.cfg.Threat.ExpectRisk != nil {
			s.cfg.Threat.ExpectRisk(mac, body.Risk, sites)
		}
		s.audit(r, ChangeAlertExpected, "", fmt.Sprintf("said the %s connection from %s to %s was expected; no such alerts for them again", riskWords(body.Risk), s.deviceWho(mac), strings.Join(sites, ", ")))
		writeJSON(w, http.StatusOK, map[string]any{"mac": mac, "kind": body.Kind, "risk": body.Risk, "sites": sites})
	default:
		writeError(w, http.StatusBadRequest, want)
	}
}

// riskWords names a flow risk for the activity log.
func riskWords(risk string) string {
	switch risk {
	case "possible_exploit":
		return "exploit-pattern"
	case "clear_text_password":
		return "unencrypted password"
	case "dga_domain":
		return "machine-made name"
	case "known_malware":
		return "known-malware fingerprint"
	case "testing_tool":
		return "testing-tool fingerprint"
	}
	return strings.ReplaceAll(risk, "_", " ")
}

// getFlowRisks is GET /flow-risks: the flow risks seen, how often, and the
// latest flows with each.
func (s *Server) getFlowRisks(w http.ResponseWriter, r *http.Request) {
	var risks any = []any{}
	if s.cfg.Threat.FlowRisks != nil {
		risks = s.cfg.Threat.FlowRisks()
	}
	writeJSON(w, http.StatusOK, map[string]any{"risks": risks})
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

// keptInfo sets d.KeptSince and d.UploadBaseline.
func (s *Server) keptInfo(d *Device) {
	mac, err := policy.Normalize("mac", d.MAC)
	if err != nil {
		return
	}
	if s.cfg.Threat.Kept != nil {
		if since, ok := s.cfg.Threat.Kept()[mac]; ok {
			d.KeptSince = &since
		}
	}
	if s.cfg.Threat.UploadBaselines != nil {
		if n, ok := s.cfg.Threat.UploadBaselines()[mac]; ok {
			d.UploadBaseline = &n
		}
	}
}
