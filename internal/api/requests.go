package api

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Request is something someone asked a parent for on FLTR's page: a site a
// domain list blocks, more time today, to come online as a guest, or to
// have the device set up as theirs.
type Request struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`   // RequestSite, RequestTime, RequestGuest or RequestDevice
	Status string    `json:"status"` // StatusPending, StatusAllowed or StatusDenied
	// The device that asked: its address, MAC address if known, name given
	// in the app, and the user it belongs to.
	IP   string `json:"ip"`
	MAC  string `json:"mac,omitempty"`
	Name string `json:"name,omitempty"`
	User string `json:"user,omitempty"`
	// For RequestSite: the name that was blocked, the listed domain that
	// allowing unblocks (Host or a parent, with its subdomains), the list
	// and category, and how often the device was blocked from it that day.
	Host     string `json:"host,omitempty"`
	Domain   string `json:"domain,omitempty"`
	List     string `json:"list,omitempty"`
	Category string `json:"category,omitempty"`
	Blocked  int    `json:"blocked,omitempty"`
	// For RequestTime: the minutes asked for.
	Minutes int `json:"minutes,omitempty"`
	// For RequestGuest: the name the guest typed. Once let in, Until is
	// when their stay ends.
	Guest string `json:"guest,omitempty"`
	// For RequestDevice: the person the device says it belongs to. Allowed,
	// the device becomes theirs, by MAC address.
	For     string `json:"for,omitempty"`
	Message string `json:"message,omitempty"` // in the asker's words
	// Set once decided. Until bounds an allowed site; nil means until the
	// parent takes it back.
	Decided  *time.Time `json:"decided,omitempty"`
	Decision string     `json:"decision,omitempty"`
	Until    *time.Time `json:"until,omitempty"`
}

const (
	RequestSite  = "site"
	RequestTime  = "time"
	RequestGuest = "guest"
	// RequestDevice: "this device is mine", from an unassigned device.
	RequestDevice = "device"

	StatusPending = "pending"
	StatusAllowed = "allowed"
	StatusDenied  = "denied"

	DecisionAllowHour   = "allow_hour"   // site, for an hour
	DecisionAllowToday  = "allow_today"  // site, until the daily reset
	DecisionAllowAlways = "allow_always" // site, until taken back
	DecisionAllow       = "allow"        // time: the minutes asked for; guest: until a time; device: theirs
	DecisionDeny        = "deny"         // either; also takes back an allowed site
)

const (
	maxRequests    = 200 // kept, newest; decided ones go first
	maxMessage     = 300 // characters
	requestsPerDay = 10  // per device, so no one floods the parent's phone
)

// requestStore keeps the requests in requests.json in the API directory.
type requestStore struct {
	path      string
	allowPath string // filter.DeviceAllow file for network protection

	mu        sync.Mutex
	reqs      []Request // oldest first
	lastAllow []byte    // last written allow file
}

func newRequestStore(path, allowPath string) *requestStore {
	st := &requestStore{path: path, allowPath: allowPath}
	if path == "" {
		return st
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &st.reqs); err != nil {
			log.Printf("api: %s: %v (starting over)", path, err)
			st.reqs = nil
		}
	}
	return st
}

// forget drops every request the device with this MAC address made, as
// it's forgotten: a site allowed for it isn't allowed any more. It
// returns how many went.
func (st *requestStore) forget(mac string) (int, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	n := len(st.reqs)
	st.reqs = slices.DeleteFunc(st.reqs, func(r Request) bool { return r.MAC == mac })
	if len(st.reqs) == n {
		return 0, nil
	}
	return n - len(st.reqs), st.saveLocked()
}

// saveLocked writes the requests. The caller holds st.mu.
func (st *requestStore) saveLocked() error {
	if st.path == "" {
		return nil
	}
	b, err := json.Marshal(st.reqs)
	if err != nil {
		return err
	}
	return atomicfile.Write(st.path, b, 0o600)
}

// add stores r, dropping the oldest decided requests (then the oldest) past
// maxRequests.
func (st *requestStore) add(r Request) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.reqs = append(st.reqs, r)
	for len(st.reqs) > maxRequests {
		i := slices.IndexFunc(st.reqs, func(r Request) bool { return r.Status != StatusPending })
		if i < 0 {
			i = 0
		}
		st.reqs = slices.Delete(st.reqs, i, i+1)
	}
	return st.saveLocked()
}

// list returns the requests, newest first.
func (st *requestStore) list() []Request {
	st.mu.Lock()
	defer st.mu.Unlock()
	rs := slices.Clone(st.reqs)
	slices.Reverse(rs)
	return rs
}

// forDevice returns the requests from the device with ip or mac since
// since, newest first.
func (st *requestStore) forDevice(ip, mac string, since time.Time) []Request {
	var out []Request
	for _, r := range st.list() {
		if r.Time.After(since) && sameDevice(r.IP, r.MAC, ip, mac) {
			out = append(out, r)
		}
	}
	return out
}

// sameDevice matches by MAC address when both have one, else by IP.
func sameDevice(ip1, mac1, ip2, mac2 string) bool {
	if mac1 != "" && mac2 != "" {
		return mac1 == mac2
	}
	return ip1 == ip2
}

func newRequestID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// decide applies decision to the request id and returns it. until is when
// a guest's stay ends (nil: midnight).
func (s *Server) decide(id, decision string, until *time.Time) (Request, int, error) {
	st := s.requests
	now := s.cfg.Now()
	st.mu.Lock()
	i := slices.IndexFunc(st.reqs, func(r Request) bool { return r.ID == id })
	if i < 0 {
		st.mu.Unlock()
		return Request{}, http.StatusNotFound, fmt.Errorf("no request %q", id)
	}
	r := st.reqs[i]
	switch {
	case decision == DecisionDeny && (r.Status == StatusPending || (r.Kind == RequestSite && r.Status == StatusAllowed)):
		r.Status, r.Until = StatusDenied, nil
	case r.Status != StatusPending:
		st.mu.Unlock()
		return r, http.StatusConflict, fmt.Errorf("request %s is already %s", id, r.Status)
	case r.Kind == RequestSite && decision == DecisionAllowHour:
		until := now.Add(time.Hour)
		r.Status, r.Until = StatusAllowed, &until
	case r.Kind == RequestSite && decision == DecisionAllowToday:
		until := s.cfg.Tracker.PeriodStart(now).AddDate(0, 0, 1)
		r.Status, r.Until = StatusAllowed, &until
	case r.Kind == RequestSite && decision == DecisionAllowAlways:
		r.Status, r.Until = StatusAllowed, nil
	case r.Kind == RequestGuest && decision == DecisionAllow:
		end := s.nextMidnight(now)
		if until != nil {
			end = *until
		}
		if err := checkGuestUntil(now, end, now); err != nil {
			st.mu.Unlock()
			return r, http.StatusBadRequest, err
		}
		r.Status, r.Until = StatusAllowed, &end
	case r.Kind == RequestDevice && decision == DecisionAllow:
		if r.MAC == "" || r.For == "" {
			st.mu.Unlock()
			return r, http.StatusConflict, errors.New("the request doesn't say which device or whose")
		}
		if !s.appUser(r.For) {
			st.mu.Unlock()
			return r, http.StatusConflict, fmt.Errorf("%s isn't in FLTR any more", r.For)
		}
		r.Status = StatusAllowed
	case r.Kind == RequestTime && decision == DecisionAllow:
		if r.User == "" {
			st.mu.Unlock()
			return r, http.StatusConflict, errors.New("the device that asked doesn't belong to anyone, so there's no time to add")
		}
		r.Status = StatusAllowed
	default:
		st.mu.Unlock()
		return r, http.StatusBadRequest, fmt.Errorf("decision %q doesn't fit a %s request", decision, r.Kind)
	}
	r.Decided, r.Decision = &now, decision
	st.reqs[i] = r
	err := st.saveLocked()
	st.mu.Unlock()
	if err != nil {
		return r, http.StatusInternalServerError, err
	}
	if r.Kind == RequestGuest {
		s.decidedGuest(r, now)
	}
	if r.Kind == RequestDevice && r.Status == StatusAllowed {
		if err := s.giveDevice(r.For, r.MAC); err != nil {
			return r, http.StatusInternalServerError, err
		}
	}
	if r.Kind == RequestTime && r.Status == StatusAllowed {
		s.mu.Lock()
		s.cfg.Tracker.AddExtra("user:"+r.User, time.Duration(r.Minutes)*time.Minute, now)
		s.saveTracker()
		s.mu.Unlock()
		s.screenTimeChanged()
	}
	s.SyncAllows()
	return r, http.StatusOK, nil
}

// SyncAllows writes the allowed sites for network protection: those allowed
// for every device (the settings' Allow), and requests allowed, with each
// device's current address (from the devices seen, by MAC address), if
// that changed. fltr calls it now and then, since addresses change and
// allows expire.
func (s *Server) SyncAllows() {
	st := s.requests
	if st.allowPath == "" && s.cfg.LockFile == "" {
		return
	}
	now := s.cfg.Now()
	current := s.currentIPs() // MAC -> IP
	// addrOf is the device's address now, if it still holds it.
	addrOf := func(mac string) (netip.Addr, bool) {
		ip, err := netip.ParseAddr(current[mac])
		if err != nil || !s.holds(mac, ip) {
			return netip.Addr{}, false
		}
		return ip, true
	}

	// Sites allowed for every device (GET /allowlist).
	var everyone []string
	perDevice := map[string][]string{}
	if s.cfg.SettingsPath != "" {
		if set, err := settings.Load(s.cfg.SettingsPath); err != nil {
			log.Printf("api: reading the allowed sites: %v", err)
			return // keep the allow file as it is rather than drop them
		} else {
			everyone, perDevice = set.Allow, set.DeviceAllow
			s.syncLocks(set, current)
		}
	}
	if st.allowPath == "" {
		return
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	var allows []filter.DeviceAllow
	for _, d := range everyone {
		allows = append(allows, filter.DeviceAllow{Domain: d, All: true})
	}
	// Sites allowed for one device (PUT /devices/{mac}/allow/{domain}), at
	// its current addresses.
	macs := slices.Sorted(maps.Keys(perDevice))
	for _, mac := range macs {
		var clients []netip.Addr
		if ip, ok := addrOf(mac); ok {
			clients = append(clients, ip)
		}
		if s.cfg.IPv4ForMAC != nil {
			if hw, err := net.ParseMAC(mac); err == nil {
				if v4 := s.cfg.IPv4ForMAC(hw); v4.IsValid() && !slices.Contains(clients, v4) {
					clients = append(clients, v4)
				}
			}
		}
		if len(clients) == 0 {
			continue
		}
		for _, d := range perDevice[mac] {
			allows = append(allows, filter.DeviceAllow{Domain: d, Clients: clients})
		}
	}
	for _, r := range st.reqs {
		if r.Kind != RequestSite || r.Status != StatusAllowed || (r.Until != nil && !now.Before(*r.Until)) {
			continue
		}
		var addr netip.Addr
		if r.MAC != "" {
			// The device that asked, wherever it is now; nowhere if it
			// isn't around, rather than whoever has its old address.
			var ok bool
			if addr, ok = addrOf(r.MAC); !ok {
				// Not seen yet: the address it asked from, if the
				// neighbor table says it's still there.
				ip, err := netip.ParseAddr(r.IP)
				if err != nil || !s.at(r.MAC, ip) {
					continue
				}
				addr = ip
			}
		} else {
			// Asked from an address alone: only while no other device
			// is known to hold it.
			var err error
			if addr, err = netip.ParseAddr(r.IP); err != nil || s.ownerOf(addr) != "" {
				continue
			}
		}
		allows = append(allows, filter.DeviceAllow{Domain: r.Domain, Clients: []netip.Addr{addr}, Until: r.Until})
	}
	b, _ := json.Marshal(allows)
	if bytes.Equal(b, st.lastAllow) {
		return
	}
	if err := filter.WriteDeviceAllows(st.allowPath, allows); err != nil {
		log.Printf("api: writing %s: %v", st.allowPath, err)
		return
	}
	st.lastAllow = b
}

// listRequests is GET /requests.
func (s *Server) listRequests(w http.ResponseWriter, r *http.Request) {
	rs := s.requests.list()
	if rs == nil {
		rs = []Request{}
	}
	writeJSON(w, http.StatusOK, rs)
}

// decideRequest is POST /requests/{id}.
func (s *Server) decideRequest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Decision string     `json:"decision"`
		Until    *time.Time `json:"until"` // for a guest: when their stay ends
	}
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	wasAllowed := false
	for _, rq := range s.requests.list() {
		if rq.ID == r.PathValue("id") {
			wasAllowed = rq.Status == StatusAllowed
		}
	}
	req, code, err := s.decide(r.PathValue("id"), body.Decision, body.Until)
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	log.Printf("app API: %s request %s from %s: %s", req.Kind, req.ID, req.IP, req.Decision)
	if req.Kind == RequestGuest {
		if req.Status == StatusAllowed {
			s.audit(r, "guest", "", fmt.Sprintf("let in guest %s until %s", req.Guest, req.Until.In(s.loc()).Format("Mon Jan 2 3:04 PM")))
		} else {
			s.audit(r, "guest", "", "turned away guest "+req.Guest)
		}
	}
	if req.Kind == RequestDevice {
		what := req.Name
		if what == "" {
			what = req.MAC
		}
		if req.Status == StatusAllowed {
			s.audit(r, "device_claimed", "", "gave "+what+" to "+req.For+", as asked from the device")
		} else {
			s.audit(r, "device_claimed", "", "said no to "+what+" being "+req.For+"'s")
		}
	}
	if req.Kind == RequestSite {
		who := req.Name
		if who == "" {
			who = req.IP
		}
		if req.User != "" {
			who = req.User + "'s " + who
		}
		switch {
		case req.Status == StatusAllowed:
			how := map[string]string{DecisionAllowHour: "for an hour", DecisionAllowToday: "until the daily reset", DecisionAllowAlways: "until taken back"}[req.Decision]
			s.audit(r, blocklog.ChangeSiteAllowed, req.Domain, "allowed "+req.Domain+" on "+who+" "+how)
		case req.Decided != nil && req.Until == nil && req.Decision == DecisionDeny && wasAllowed:
			s.audit(r, blocklog.ChangeSiteDisallowed, req.Domain, "took back "+req.Domain+" on "+who)
		}
	}
	writeJSON(w, http.StatusOK, req)
}

// deviceMAC returns the MAC address of the device that holds ip now (see
// ownerOf), or nil.
func (s *Server) deviceMAC(ip netip.Addr) net.HardwareAddr {
	mac, _ := net.ParseMAC(s.ownerOf(ip))
	return mac
}

// giveDevice makes the device with this MAC address user's, as an allowed
// RequestDevice asks: it leaves anyone else it belonged to.
func (s *Server) giveDevice(user, mac string) error {
	v, err := policy.Normalize("mac", mac)
	if err != nil {
		return err
	}
	dev := settings.Device{Type: "mac", Value: v}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.changeSettings(func(set *settings.Settings) error {
		u, ok := set.Users[user]
		if !ok {
			return fmt.Errorf("%s isn't in FLTR's settings", user)
		}
		for name, other := range set.Users {
			if name != user && slices.Contains(other.Devices, dev) {
				other.Devices = slices.DeleteFunc(slices.Clone(other.Devices), func(d settings.Device) bool { return d == dev })
				set.Users[name] = other
			}
		}
		if !slices.Contains(u.Devices, dev) {
			u.Devices = append(slices.Clone(u.Devices), dev)
		}
		set.Users[user] = u
		return nil
	})
	return err
}

// appUser reports whether name is a person set up in the app (the settings
// file), who devices can be given to.
func (s *Server) appUser(name string) bool {
	if name == "" {
		return false
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return false
	}
	_, ok := set.Users[name]
	return ok
}
