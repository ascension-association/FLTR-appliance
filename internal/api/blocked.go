package api

import (
	"net"
	"net/http"
	"net/netip"
	"slices"

	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Blocked devices: a parent can cut a device off from the internet
// entirely (an unknown device on the network, say), by MAC address. They
// share the firewall set with bedtimes and devices waiting to sign in, so
// all their traffic through FLTR is refused, open connections included;
// FLTR's page still opens and says so.

// putBlocked is PUT /api/v1/blocked/{mac}: block the device.
func (s *Server) putBlocked(w http.ResponseWriter, r *http.Request) { s.setBlocked(w, r, true) }

// deleteBlocked is DELETE /api/v1/blocked/{mac}: let it back online.
func (s *Server) deleteBlocked(w http.ResponseWriter, r *http.Request) { s.setBlocked(w, r, false) }

func (s *Server) setBlocked(w http.ResponseWriter, r *http.Request, on bool) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if on {
		if s.cfg.Gateway != nil {
			if _, gw := s.cfg.Gateway(); gw != nil && gw.String() == mac {
				writeError(w, http.StatusBadRequest, "that's your router: blocking it would cut off every device")
				return
			}
		}
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			if own := s.deviceMAC(ap.Addr().Unmap()); own != nil && own.String() == mac {
				writeError(w, http.StatusBadRequest, "that's this phone: blocking it would cut it off from the internet")
				return
			}
		}
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		set.Blocked = slices.DeleteFunc(set.Blocked, func(m string) bool { return m == mac })
		if on {
			set.Blocked = append(set.Blocked, mac)
			slices.Sort(set.Blocked)
		}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	who := mac
	if set, err := settings.Load(s.cfg.SettingsPath); err == nil {
		if n := deviceName(set.Names, "", mac); n != "" {
			who = n + " (" + mac + ")"
		}
	}
	if on {
		s.audit(r, "device_blocked", "", "blocked "+who+" from the internet")
	} else {
		s.audit(r, "device_unblocked", "", "let "+who+" back online")
	}
	s.kickSignIn()
	writeJSON(w, http.StatusOK, map[string]any{"mac": mac, "blocked": on})
}

// BlockedMACs returns the devices a parent blocked, for the firewall.
func (s *Server) BlockedMACs() []net.HardwareAddr {
	var out []net.HardwareAddr
	for _, m := range s.blockedSet() {
		if hw, err := net.ParseMAC(m); err == nil {
			out = append(out, hw)
		}
	}
	return out
}

// blockedSet is the blocked devices' normalized MAC addresses.
func (s *Server) blockedSet() []string {
	if s.cfg.SettingsPath == "" {
		return nil
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return nil
	}
	return set.Blocked
}

// isBlocked reports whether a parent blocked the device with this MAC.
func (s *Server) isBlocked(mac string) bool {
	if mac == "" {
		return false
	}
	m, err := policy.Normalize("mac", mac)
	return err == nil && slices.Contains(s.blockedSet(), m)
}
