package api

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Smart home devices: a parent can mark a device (a thermostat, a camera, a
// doorbell) as smart home gear, by MAC address. It's nobody's, so it's
// taken off anyone it belonged to and signed out; it's never held at
// sign-in; and the app shows it, and its use, apart from people's.
//
// Sites allowed for one device: a parent can unblock a domain a list blocks
// for a single device, by MAC address, without the device asking first
// (a smart home device can't open FLTR's page to ask).

const maxDeviceAllows = 100 // domains per device

// putSmartHome is PUT /api/v1/smart-home/{mac}.
func (s *Server) putSmartHome(w http.ResponseWriter, r *http.Request) { s.setSmartHome(w, r, true) }

// deleteSmartHome is DELETE /api/v1/smart-home/{mac}: an ordinary device again.
func (s *Server) deleteSmartHome(w http.ResponseWriter, r *http.Request) { s.setSmartHome(w, r, false) }

func (s *Server) setSmartHome(w http.ResponseWriter, r *http.Request, on bool) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if on {
		if s.cfg.Gateway != nil {
			if _, gw := s.cfg.Gateway(); gw != nil && gw.String() == mac {
				writeError(w, http.StatusBadRequest, "that's your router")
				return
			}
		}
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			if own := s.deviceMAC(ap.Addr().Unmap()); own != nil && own.String() == mac {
				writeError(w, http.StatusBadRequest, "that's this phone, not a smart home device")
				return
			}
		}
	}
	// Its current IP address, in case a person has it by IP.
	var ip string
	s.seenMu.Lock()
	if d, ok := s.seen[mac]; ok {
		ip = d.IP
	}
	s.seenMu.Unlock()
	var from []string // people it was taken off
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		set.SmartHome = slices.DeleteFunc(set.SmartHome, func(m string) bool { return m == mac })
		if !on {
			if len(set.SmartHome) == 0 {
				set.SmartHome = nil
			}
			return nil
		}
		for name, u := range set.Users {
			n := len(u.Devices)
			u.Devices = slices.DeleteFunc(u.Devices, func(d settings.Device) bool {
				return (d.Type == "mac" && d.Value == mac) || (d.Type == "ip" && ip != "" && d.Value == ip)
			})
			if len(u.Devices) == n {
				continue
			}
			if len(u.Devices) == 0 && u.AllowanceSeconds == nil {
				return fmt.Errorf("it's %s's only device: give them another first, or set their allowance", name)
			}
			set.Users[name] = u
			from = append(from, name)
		}
		set.SmartHome = append(set.SmartHome, mac)
		slices.Sort(set.SmartHome)
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	who := s.deviceWho(mac)
	if on {
		s.smart.marked(mac, s.cfg.Now())
	} else {
		s.smart.unmarked(mac)
	}
	s.SyncAllows()
	if on {
		if se, ok := s.signin.sessions.byMAC(mac, s.cfg.Now()); ok {
			if se, err := s.signin.sessions.remove(se.ID); err == nil {
				s.sessionsChanged(se)
			}
		}
		s.release(mac)
		detail := "marked " + who + " as a smart home device"
		slices.Sort(from)
		for _, name := range from {
			detail += ", taking it off " + name
		}
		s.audit(r, "smart_home", "", detail)
	} else {
		s.audit(r, "smart_home", "", who+" is no longer marked as a smart home device")
	}
	s.kickSignIn()
	writeJSON(w, http.StatusOK, map[string]any{"mac": mac, "smart_home": on})
}

// smartHomeSet is the smart home devices' normalized MAC addresses.
func (s *Server) smartHomeSet() []string {
	if s.cfg.SettingsPath == "" {
		return nil
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return nil
	}
	return set.SmartHome
}

// SmartHome reports whether a parent marked the device with this MAC
// address as smart home gear.
func (s *Server) SmartHome(mac string) bool {
	if mac == "" {
		return false
	}
	m, err := policy.Normalize("mac", mac)
	return err == nil && slices.Contains(s.smartHomeSet(), m)
}

// SmartHomeMACs returns the MAC addresses of the devices a parent marked as
// smart home gear.
func (s *Server) SmartHomeMACs() []string {
	var out []string
	for _, mac := range s.smartHomeSet() {
		if m, err := policy.Normalize("mac", mac); err == nil {
			out = append(out, m)
		}
	}
	return out
}

// deviceWho names a device by MAC address for the activity log: "Thermostat
// (aa:bb:…)", or just the address.
func (s *Server) deviceWho(mac string) string {
	if set, err := settings.Load(s.cfg.SettingsPath); err == nil {
		if n := deviceName(set.Names, "", mac); n != "" {
			return n + " (" + mac + ")"
		}
	}
	return mac
}

// putTrust is PUT /api/v1/devices/{mac}/trust: a parent says the smart home
// or shared device with this MAC address is really itself (after a reset or
// update changed what it says about itself), so FLTR stops reporting an
// impostor and listens afresh.
func (s *Server) putTrust(w http.ResponseWriter, r *http.Request) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.smart.trust(mac)
	s.audit(r, "device_trusted", "", "said "+s.deviceWho(mac)+" is really itself")
	w.WriteHeader(http.StatusNoContent)
}

// putDeviceAllow is PUT /api/v1/devices/{mac}/allow/{domain}: allows it, with
// its subdomains, on that device only.
func (s *Server) putDeviceAllow(w http.ResponseWriter, r *http.Request) {
	s.changeDeviceAllow(w, r, true)
}

// deleteDeviceAllow is DELETE /api/v1/devices/{mac}/allow/{domain}.
func (s *Server) deleteDeviceAllow(w http.ResponseWriter, r *http.Request) {
	s.changeDeviceAllow(w, r, false)
}

func (s *Server) changeDeviceAllow(w http.ResponseWriter, r *http.Request, allow bool) {
	mac, err := policy.Normalize("mac", r.PathValue("mac"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "a site can be allowed for a device by its MAC address only: "+err.Error())
		return
	}
	domain, err := cleanAllowDomain(r.PathValue("domain"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var list []string
	changed := false
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		cur := set.DeviceAllow[mac]
		i := slices.Index(cur, domain)
		changed = (allow && i < 0) || (!allow && i >= 0)
		switch {
		case allow && i < 0:
			if len(cur) >= maxDeviceAllows {
				return fmt.Errorf("at most %d allowed sites per device", maxDeviceAllows)
			}
			cur = append(slices.Clone(cur), domain)
			slices.Sort(cur)
		case !allow && i >= 0:
			cur = slices.Delete(slices.Clone(cur), i, i+1)
		}
		if set.DeviceAllow == nil {
			set.DeviceAllow = map[string][]string{}
		}
		if len(cur) == 0 {
			delete(set.DeviceAllow, mac)
		} else {
			set.DeviceAllow[mac] = cur
		}
		if len(set.DeviceAllow) == 0 {
			set.DeviceAllow = nil
		}
		list = cur
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if changed {
		who := s.deviceWho(mac)
		if allow {
			s.audit(r, blocklog.ChangeSiteAllowed, domain, "allowed "+domain+" on "+who+" until taken back")
		} else {
			s.audit(r, blocklog.ChangeSiteDisallowed, domain, "stopped allowing "+domain+" on "+who)
		}
	}
	s.SyncAllows()
	writeJSON(w, http.StatusOK, map[string]any{"mac": mac, "domains": orEmpty(list)})
}

// notSmartAndSomeones drops from set.SmartHome any device that is a
// person's by MAC address: given to someone, it's no longer smart home gear.
func notSmartAndSomeones(set *settings.Settings) {
	if len(set.SmartHome) == 0 {
		return
	}
	set.SmartHome = slices.DeleteFunc(set.SmartHome, func(mac string) bool {
		for _, u := range set.Users {
			if slices.Contains(u.Devices, settings.Device{Type: "mac", Value: mac}) {
				return true
			}
		}
		return false
	})
	if len(set.SmartHome) == 0 {
		set.SmartHome = nil
	}
}
