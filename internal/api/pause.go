package api

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Pausing the home: a parent can pause the internet for the whole home at
// once (dinner time, say), for a while or until they resume it. Every
// device is cut off but those that must stay on: the phones the app is
// used on (so a parent can resume it, and their phones don't give up on the
// home Wi-Fi), smart home devices (cameras, doorbells) and the router.

// maxPause is the longest pause with an end; longer, a parent resumes it.
const maxPause = 24 * time.Hour

// pauseState is GET, PUT and DELETE /api/v1/pause's answer.
type pauseState struct {
	Paused bool       `json:"paused"`
	From   *time.Time `json:"from,omitempty"`
	Until  *time.Time `json:"until,omitempty"`
}

// pauseBody is PUT /api/v1/pause's body: how long, or until resumed when
// missing or 0.
type pauseBody struct {
	Seconds int64 `json:"seconds"`
}

// getPause is GET /api/v1/pause.
func (s *Server) getPause(w http.ResponseWriter, r *http.Request) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pauseOf(set, s.cfg.Now()))
}

// putPause is PUT /api/v1/pause: pause the home, again from now if it
// was paused already.
func (s *Server) putPause(w http.ResponseWriter, r *http.Request) {
	var body pauseBody
	if err := decode(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Seconds < 0 || time.Duration(body.Seconds)*time.Second > maxPause {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("seconds %d out of range (0 to %d)", body.Seconds, int64(maxPause/time.Second)))
		return
	}
	now := s.cfg.Now()
	p := &settings.Pause{From: now.UTC().Truncate(time.Second)}
	if body.Seconds > 0 {
		u := p.From.Add(time.Duration(body.Seconds) * time.Second)
		p.Until = &u
	}
	s.setPause(w, r, p)
}

// deletePause is DELETE /api/v1/pause: resume the internet.
func (s *Server) deletePause(w http.ResponseWriter, r *http.Request) { s.setPause(w, r, nil) }

func (s *Server) setPause(w http.ResponseWriter, r *http.Request, p *settings.Pause) {
	// The phone resuming it is surely one the app is used on; pausing it,
	// note it now rather than at its next call.
	s.notePhone(clientIP(r))
	var set *settings.Settings
	s.mu.Lock()
	code, err := s.changeSettings(func(next *settings.Settings) error {
		next.Pause = p
		set = next
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if p == nil {
		s.audit(r, "home_resumed", "", "resumed the internet for the whole home")
	} else if p.Until == nil {
		s.audit(r, "home_paused", "", "paused the internet for the whole home until resumed")
	} else {
		s.audit(r, "home_paused", "", "paused the internet for the whole home until "+p.Until.In(s.loc()).Format("3:04 PM"))
	}
	s.kickSignIn() // fltr puts it in effect at once
	writeJSON(w, http.StatusOK, pauseOf(set, s.cfg.Now()))
}

func pauseOf(set *settings.Settings, now time.Time) pauseState {
	p, ok := set.Paused(now)
	if !ok {
		return pauseState{}
	}
	return pauseState{Paused: true, From: &p.From, Until: p.Until}
}

// Pause reports whether the home is paused now, and if it is, the devices
// that stay online (by MAC address) for the firewall: the router, the
// phones the app was used on within the last 30 days and smart home
// devices.
func (s *Server) Pause() (on bool, exempt []net.HardwareAddr) {
	if s.cfg.SettingsPath == "" {
		return false, nil
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return false, nil
	}
	if _, ok := set.Paused(s.cfg.Now()); !ok {
		return false, nil
	}
	add := func(m string) {
		if hw, err := net.ParseMAC(m); err == nil {
			exempt = append(exempt, hw)
		}
	}
	if s.cfg.Gateway != nil {
		if _, gw := s.cfg.Gateway(); gw != nil {
			exempt = append(exempt, gw)
		}
	}
	for _, m := range set.SmartHome {
		add(m)
	}
	now := s.cfg.Now()
	s.seenMu.Lock()
	for _, d := range s.seen {
		if appRecent(d.AppSeen, now) && d.MAC != "" {
			add(d.MAC)
		}
	}
	s.seenMu.Unlock()
	return true, exempt
}

// pausedNow reports whether the home is paused now, for FLTR's page.
func (s *Server) pausedNow() (settings.Pause, bool) {
	if s.cfg.SettingsPath == "" {
		return settings.Pause{}, false
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return settings.Pause{}, false
	}
	return set.Paused(s.cfg.Now())
}

// staysOnline reports whether the device with this MAC address stays
// online while the home is paused: a phone the app was used on within the
// last 30 days, or a smart home device.
func (s *Server) staysOnline(mac string) bool {
	if mac == "" {
		return false
	}
	s.seenMu.Lock()
	d, ok := s.seen[mac]
	app := ok && appRecent(d.AppSeen, s.cfg.Now())
	s.seenMu.Unlock()
	return app || s.SmartHome(mac)
}

// appExempt is how long after the app was last used on a phone the phone
// stays online while the home is paused.
const appExempt = 30 * 24 * time.Hour

// appRecent reports whether the app was used on a phone (last at seen)
// within appExempt of now.
func appRecent(seen, now time.Time) bool {
	return !seen.IsZero() && now.Sub(seen) <= appExempt
}

// appSeenEvery is how often a phone's use of the app is written down.
const appSeenEvery = time.Hour

// notePhone records that the phone at ip used the app API: it stays
// online while the home is paused.
func (s *Server) notePhone(ip netip.Addr) {
	mac := s.deviceMAC(ip)
	if mac == nil {
		return
	}
	now := s.cfg.Now()
	m := mac.String()
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	d, ok := s.seen[m]
	if !ok {
		if len(s.seen) >= maxSeen {
			return // seen devices are Seen's to evict
		}
		d = &Device{IP: ip.String(), MAC: m, LastSeen: now, Since: now}
		s.seen[m] = d
	}
	if now.Sub(d.AppSeen) < appSeenEvery {
		return
	}
	d.AppSeen = now
	s.seenDirty = true
}
