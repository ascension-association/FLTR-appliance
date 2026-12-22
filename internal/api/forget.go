package api

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"

	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// deleteDevice is DELETE /api/v1/devices/{id}: forget a device seen, by its
// MAC address, or by its IP address for one seen without a MAC address.
// It's for devices that came by once, such as a guest's phone: the device
// and the name given to it go. If it comes back, it's listed again as new.
//
// A device that is someone's, or that a parent blocked, isn't forgotten:
// it would vanish from the list while its person or block still applied.
func (s *Server) deleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	typ := "mac"
	v, err := policy.Normalize("mac", id)
	if err != nil {
		a, err := netip.ParseAddr(id)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%q: want a MAC or IP address", id))
			return
		}
		typ, v = "ip", a.Unmap().String()
	}

	s.seenMu.Lock()
	var key string
	var dev Device
	for k, d := range s.seen {
		if (typ == "mac" && d.MAC == v) || (typ == "ip" && d.MAC == "" && d.IP == v) {
			key, dev = k, *d
			break
		}
	}
	s.seenMu.Unlock()
	if key == "" {
		writeError(w, http.StatusNotFound, "no such device")
		return
	}

	ip, _ := netip.ParseAddr(dev.IP)
	mac, _ := net.ParseMAC(dev.MAC)
	if m, ok := s.cfg.Policy().Match(ip, mac, dev.JA4); ok && m.User != "" {
		writeError(w, http.StatusConflict, "it's "+m.User+"'s device: take it from them first")
		return
	}
	if s.isBlocked(dev.MAC) {
		writeError(w, http.StatusConflict, "it's blocked: let it back online first, or it would stay blocked out of sight")
		return
	}

	// Its name, under whichever address it was given by.
	v4 := s.preferIPv4(dev.IP, dev.MAC)
	var keys []string
	if dev.MAC != "" {
		keys = append(keys, settings.NameKey("mac", dev.MAC))
	}
	for _, a := range []string{dev.IP, v4} {
		if n, err := policy.Normalize("ip", a); err == nil {
			keys = append(keys, settings.NameKey("ip", n))
		}
	}
	s.mu.Lock()
	var who string
	set, err := settings.Load(s.cfg.SettingsPath)
	code := http.StatusInternalServerError
	if err == nil {
		who = deviceName(set.Names, v4, dev.MAC)
		_, allowed := set.DeviceAllow[dev.MAC]
		if allowed || slices.Contains(set.SmartHome, dev.MAC) ||
			slices.ContainsFunc(keys, func(k string) bool { _, ok := set.Names[k]; return ok }) {
			code, err = s.changeSettings(func(set *settings.Settings) error {
				for _, k := range keys {
					delete(set.Names, k)
				}
				// And what was set for it alone: it comes back as new.
				if dev.MAC != "" {
					set.SmartHome = slices.DeleteFunc(set.SmartHome, func(m string) bool { return m == dev.MAC })
					if len(set.SmartHome) == 0 {
						set.SmartHome = nil
					}
					delete(set.DeviceAllow, dev.MAC)
					if len(set.DeviceAllow) == 0 {
						set.DeviceAllow = nil
					}
				}
				return nil
			})
		}
	}
	if err == nil && dev.MAC != "" {
		// Sites allowed when it asked go too, with its other requests.
		if _, ferr := s.requests.forget(dev.MAC); ferr != nil {
			err, code = ferr, http.StatusInternalServerError
		}
	}
	if err == nil {
		if dev.MAC != "" {
			s.smart.unmarked(dev.MAC)
		}
		s.seenMu.Lock()
		delete(s.seen, key)
		s.seenDirty = true
		s.seenMu.Unlock()
	}
	s.mu.Unlock()
	s.SyncAllows() // even if saving failed: what's gone from memory stops now
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if who == "" {
		who = v4
	} else {
		who += " (" + v4 + ")"
	}
	s.audit(r, "device_forgotten", "", "removed "+who+" from the devices list")
	w.WriteHeader(http.StatusNoContent)
}
