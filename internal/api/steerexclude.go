package api

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// maxSteerExclude bounds the devices kept out of steering.
const maxSteerExclude = 256

// getSteerExclude is GET /steer-exclude: the devices network protection never
// steers through FLTR (settings.SteerExclude).
func (s *Server) getSteerExclude(w http.ResponseWriter, r *http.Request) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string][]string{"devices": nonNil(set.SteerExclude)})
}

// putSteerExclude is PUT /steer-exclude, {"devices": ["192.168.1.3",
// "aa:bb:cc:dd:ee:ff"]}: IP or MAC addresses, replacing the list. Network
// protection picks the change up from the settings file within seconds.
func (s *Server) putSteerExclude(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Devices *[]string `json:"devices"`
	}
	if err := decode(r, &body); err != nil || body.Devices == nil {
		writeError(w, http.StatusBadRequest, `want {"devices": [IP or MAC addresses]}`)
		return
	}
	devices, err := normalizeExclude(*body.Devices)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		set.SteerExclude = devices
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	what := "none"
	if len(devices) > 0 {
		what = strings.Join(devices, ", ")
	}
	s.audit(r, "steer_exclude", "", "devices not steered through FLTR: "+what)
	writeJSON(w, http.StatusOK, map[string][]string{"devices": nonNil(devices)})
}

// normalizeExclude checks each entry is an IPv4 or MAC address and writes it
// the one way, without duplicates.
func normalizeExclude(in []string) ([]string, error) {
	var out []string
	for _, v := range in {
		v = strings.TrimSpace(v)
		if ip, err := netip.ParseAddr(v); err == nil && ip.Unmap().Is4() {
			v = ip.Unmap().String()
		} else if mac, err := net.ParseMAC(v); err == nil && len(mac) == 6 {
			v = mac.String()
		} else {
			return nil, fmt.Errorf("%q is not an IPv4 or MAC address", v)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(out) > maxSteerExclude {
		return nil, fmt.Errorf("at most %d devices", maxSteerExclude)
	}
	return out, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
