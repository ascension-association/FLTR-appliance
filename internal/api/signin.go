package api

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Sign-in for new devices (settings.SignIn): a device with a random
// (private) MAC address that no rule matches is held at FLTR's page until
// someone signs it in as a person, with that person's PIN, or asks to come
// in as a guest and a parent lets them in. Held devices get no internet
// (fltr puts them in the firewall's curfew set) and every name they look up
// answers with FLTR's address (the resolver's held profile), so phones show
// their sign-in prompt. Devices with a factory MAC address (consoles, TVs,
// thermostats) are never held.
//
// A sign-in is a session: a person's devices count as theirs until the
// daily reset; a guest's are let in until midnight or a later time a parent
// picks, at most a week, with only the locked categories blocked. A paired
// phone talking to the app API is never held: it's a parent's.

// Session kinds.
const (
	SessionPerson = "person"
	SessionGuest  = "guest"
	SessionParent = "parent"
)

// Session is a sign-in.
type Session struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`            // SessionPerson, SessionGuest or SessionParent
	User  string `json:"user,omitempty"`  // for a person
	Guest string `json:"guest,omitempty"` // a guest's name, as they typed it
	// MACs are the devices signed in with it: one, or more when a device
	// came back with a new random address and the page's cookie.
	MACs      []string  `json:"macs"`
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	RequestID string    `json:"request_id,omitempty"` // a guest's request
	// TokenHash is the SHA-256 of the secret in the page's cookie.
	TokenHash string `json:"token_hash,omitempty"`
}

const (
	sessionCookie = "fltr_signin"
	maxSessions   = 200
	maxSessionMAC = 8
	// maxGuestStay is how long after being let in a guest can stay.
	maxGuestStay = 7 * 24 * time.Hour
	// parentStay is how long a parent's phone stays known after its last
	// call to the app API.
	parentStay = 30 * 24 * time.Hour
	// heldFor is how long a held device stays held after it was last seen:
	// held, its traffic no longer reaches FLTR, so it isn't seen again.
	heldFor      = 24 * time.Hour
	maxHeld      = 256
	recentlySeen = 10 * time.Minute
	// Guest requests: per device a day, appliance-wide pending, and how long one
	// waits for an answer.
	guestRequestsPerDay = 3
	maxPendingGuests    = 10
	guestRequestTTL     = 30 * time.Minute
	maxGuestName        = 40
	// PIN guessing: this many wrong PINs for a person locks their sign-in.
	maxPINFails = 5
	pinLockout  = 15 * time.Minute
)

// sessionStore keeps the sessions in sessions.json in the API directory.
type sessionStore struct {
	path string
	mu   sync.Mutex
	list []Session
	// people is whether add changed or dropped a person's session since
	// expire last reported it, so whose devices are whose is rebuilt.
	people bool
}

func newSessionStore(path string) *sessionStore {
	st := &sessionStore{path: path}
	if path == "" {
		return st
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &st.list); err != nil {
			log.Printf("api: %s: %v (starting over)", path, err)
			st.list = nil
		}
	}
	return st
}

func (st *sessionStore) saveLocked() error {
	if st.path == "" {
		return nil
	}
	b, err := json.Marshal(st.list)
	if err != nil {
		return err
	}
	return atomicfile.Write(st.path, b, 0o600)
}

// all returns the sessions that haven't ended at now.
func (st *sessionStore) all(now time.Time) []Session {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []Session
	for _, s := range st.list {
		if now.Before(s.End) {
			s.MACs = slices.Clone(s.MACs)
			out = append(out, s)
		}
	}
	return out
}

// byMAC returns the session mac is signed in with at now.
func (st *sessionStore) byMAC(mac string, now time.Time) (Session, bool) {
	for _, s := range st.all(now) {
		if slices.Contains(s.MACs, mac) {
			return s, true
		}
	}
	return Session{}, false
}

// add stores s, first taking its MACs off any other session, and drops
// ended sessions and, past maxSessions, the oldest.
func (st *sessionStore) add(s Session, now time.Time) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.list = slices.DeleteFunc(st.list, func(o Session) bool {
		ended := !now.Before(o.End)
		st.people = st.people || (ended && o.Kind == SessionPerson)
		return ended
	})
	for i := range st.list {
		n := len(st.list[i].MACs)
		st.list[i].MACs = slices.DeleteFunc(st.list[i].MACs, func(m string) bool { return slices.Contains(s.MACs, m) })
		st.people = st.people || (len(st.list[i].MACs) != n && st.list[i].Kind == SessionPerson)
	}
	st.list = append(st.list, s)
	if len(st.list) > maxSessions {
		for _, o := range st.list[:len(st.list)-maxSessions] {
			st.people = st.people || o.Kind == SessionPerson
		}
		st.list = slices.Clone(st.list[len(st.list)-maxSessions:])
	}
	return st.saveLocked()
}

// update changes the session id with f and saves it.
func (st *sessionStore) update(id string, f func(*Session) error) (Session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := slices.IndexFunc(st.list, func(s Session) bool { return s.ID == id })
	if i < 0 {
		return Session{}, errNoSession
	}
	s := st.list[i]
	s.MACs = slices.Clone(s.MACs)
	if err := f(&s); err != nil {
		return Session{}, err
	}
	st.list[i] = s
	return s, st.saveLocked()
}

// remove deletes the session id.
func (st *sessionStore) remove(id string) (Session, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	i := slices.IndexFunc(st.list, func(s Session) bool { return s.ID == id })
	if i < 0 {
		return Session{}, errNoSession
	}
	s := st.list[i]
	st.list = slices.Delete(st.list, i, i+1)
	return s, st.saveLocked()
}

// macs returns the devices in any session, ended or not.
func (st *sessionStore) macs() map[string]bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[string]bool{}
	for _, s := range st.list {
		for _, m := range s.MACs {
			out[m] = true
		}
	}
	return out
}

// expire drops ended sessions and reports whether any was a person's, or
// add changed one since the last call.
func (st *sessionStore) expire(now time.Time) (people bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	people, st.people = st.people, false
	n := len(st.list)
	st.list = slices.DeleteFunc(st.list, func(s Session) bool {
		if now.Before(s.End) {
			return false
		}
		people = people || s.Kind == SessionPerson
		return true
	})
	if len(st.list) != n {
		if err := st.saveLocked(); err != nil {
			log.Printf("api: saving sessions: %v", err)
		}
	}
	return people
}

var errNoSession = errors.New("no such session")

// heldDevice is a device waiting to sign in.
type heldDevice struct {
	IP       string
	LastSeen time.Time
}

// signin is the Server's sign-in state besides the stored sessions.
type signin struct {
	sessions    *sessionStore
	profilePath string // filter.DeviceProfiles for the resolver; "" writes none

	mu          sync.Mutex
	held        map[string]*heldDevice // by MAC
	pinFails    map[string]*pinFail    // by user
	lastProfile []byte
	kick        chan struct{} // something changed: sync soon
	// signedIn is the devices in a session at the last sync: one that
	// isn't any more (it ended, or a parent ended it) is held again
	// however long ago it was last seen.
	signedIn map[string]bool
}

type pinFail struct {
	n       int // wrong PINs so far
	pending int // PINs being checked now
	until   time.Time
}

func newSignin(dir, profilePath string) *signin {
	path := ""
	if dir != "" {
		path = dir + "/sessions.json"
	}
	return &signin{
		sessions: newSessionStore(path), profilePath: profilePath,
		held: map[string]*heldDevice{}, pinFails: map[string]*pinFail{},
		kick: make(chan struct{}, 1),
	}
}

// SignInKick is signalled when sign-in changed (a sign-in, a new device
// that may need holding): fltr calls SyncSignIn soon after.
func (s *Server) SignInKick() <-chan struct{} { return s.signin.kick }

func (s *Server) kickSignIn() {
	select {
	case s.signin.kick <- struct{}{}:
	default:
	}
}

func (s *Server) signInEnabled() bool {
	if s.cfg.SettingsPath == "" {
		return false
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	return err == nil && set.SignIn
}

// SessionDevices returns the MAC addresses of each person's signed-in
// devices, for the policy: they count as that person's until the session
// ends.
func (s *Server) SessionDevices() map[string][]string {
	out := map[string][]string{}
	for _, se := range s.signin.sessions.all(s.cfg.Now()) {
		if se.Kind == SessionPerson {
			out[se.User] = append(out[se.User], se.MACs...)
		}
	}
	return out
}

// SyncSignIn brings sign-in up to date: it ends sessions that are over,
// works out which devices to hold, and writes the resolver's profiles. It
// returns the MAC addresses to hold (for the firewall), and whether a
// person's session ended, so the policy must be rebuilt.
func (s *Server) SyncSignIn() (held []net.HardwareAddr, peopleChanged bool) {
	now := s.cfg.Now()
	wasIn := s.signin.sessions.macs() // ended ones too, before expire drops them
	peopleChanged = s.signin.sessions.expire(now)
	sessions := s.signin.sessions.all(now)
	inSession := map[string]Session{}
	for _, se := range sessions {
		for _, m := range se.MACs {
			inSession[m] = se
		}
	}

	// Each device's latest address, by MAC.
	s.seenMu.Lock()
	type seenDev struct {
		ip   string
		last time.Time
	}
	seen := make(map[string]seenDev, len(s.seen))
	for _, d := range s.seen {
		if d.MAC != "" {
			seen[d.MAC] = seenDev{d.IP, d.LastSeen}
		}
	}
	current := s.currentIPsLocked()
	s.seenMu.Unlock()

	enabled := s.signInEnabled()
	var gwMAC net.HardwareAddr
	if s.cfg.Gateway != nil {
		_, gwMAC = s.cfg.Gateway()
	}
	pol := s.cfg.Policy()
	smart := s.smartHomeSet()

	sg := s.signin
	sg.mu.Lock()
	for m := range sg.signedIn {
		wasIn[m] = true
	}
	sg.signedIn = map[string]bool{}
	for m := range inSession {
		sg.signedIn[m] = true
	}
	if !enabled {
		clear(sg.held)
	} else {
		for mac, d := range seen {
			_, in := inSession[mac]
			signedOut := wasIn[mac] && !in
			if now.Sub(d.last) > recentlySeen && !signedOut {
				continue
			}
			if signedOut && now.Sub(d.last) > recentlySeen {
				d.last = now // held from now, however quiet it has been
			}
			hw, err := net.ParseMAC(mac)
			if err != nil || !devinfo.Private(hw) || (len(gwMAC) > 0 && mac == gwMAC.String()) {
				continue
			}
			if _, ok := inSession[mac]; ok || slices.Contains(smart, mac) {
				continue
			}
			ip, _ := netip.ParseAddr(d.ip)
			if _, ok := pol.Match(ip, hw, ""); ok {
				continue
			}
			if h := sg.held[mac]; h != nil {
				h.IP = d.ip
				if d.last.After(h.LastSeen) {
					h.LastSeen = d.last
				}
			} else if len(sg.held) < maxHeld || sg.dropOldestHeld(d.last) {
				sg.held[mac] = &heldDevice{IP: d.ip, LastSeen: d.last}
				log.Printf("sign-in: holding %s (%s) at FLTR's page", mac, d.ip)
			}
		}
	}
	var profile filter.DeviceProfiles
	for mac, h := range sg.held {
		hw, _ := net.ParseMAC(mac)
		_, signedIn := inSession[mac]
		ip, _ := netip.ParseAddr(h.IP)
		_, ruled := pol.Match(ip, hw, "")
		if signedIn || ruled || now.Sub(h.LastSeen) > heldFor {
			delete(sg.held, mac) // signed in, given to someone, or gone
			continue
		}
		held = append(held, hw)
		if ip.IsValid() {
			profile.Held = append(profile.Held, ip)
		}
	}
	for _, se := range sessions {
		if se.Kind != SessionGuest {
			continue
		}
		for _, m := range se.MACs {
			// The guest's address while it holds it: not one another
			// device has taken since.
			if ip, err := netip.ParseAddr(current[m]); err == nil && s.holds(m, ip) {
				profile.Guests = append(profile.Guests, ip)
			}
		}
	}
	slices.SortFunc(profile.Held, netip.Addr.Compare)
	slices.SortFunc(profile.Guests, netip.Addr.Compare)
	if sg.profilePath != "" {
		b, _ := json.Marshal(profile)
		if !slices.Equal(b, sg.lastProfile) {
			if err := filter.WriteDeviceProfiles(sg.profilePath, profile); err != nil {
				log.Printf("api: writing %s: %v", sg.profilePath, err)
			} else {
				sg.lastProfile = b
			}
		}
	}
	sg.mu.Unlock()
	return held, peopleChanged
}

// isHeld reports whether the device at ip (with mac, if known) is waiting
// to sign in.
func (s *Server) isHeld(ip netip.Addr, mac string) bool {
	sg := s.signin
	sg.mu.Lock()
	defer sg.mu.Unlock()
	if mac != "" {
		return sg.held[mac] != nil
	}
	for _, h := range sg.held {
		if h.IP == ip.String() {
			return true
		}
	}
	return false
}

// release stops holding mac (it just signed in), without waiting for the
// next SyncSignIn.
func (s *Server) release(mac string) {
	s.signin.mu.Lock()
	delete(s.signin.held, mac)
	s.signin.mu.Unlock()
	s.kickSignIn()
}

// noteParent records that the phone at ip called the app API with the
// token: it's a parent's, and never held.
func (s *Server) noteParent(ip netip.Addr) {
	mac := s.deviceMAC(ip)
	if mac == nil || !devinfo.Private(mac) {
		return
	}
	m, now := mac.String(), s.cfg.Now()
	if se, ok := s.signin.sessions.byMAC(m, now); ok {
		if se.Kind == SessionParent && se.End.Sub(now) < parentStay-24*time.Hour {
			s.signin.sessions.update(se.ID, func(se *Session) error { se.End = now.Add(parentStay); return nil })
		}
		return
	}
	if _, ok := s.cfg.Policy().Match(ip, mac, ""); ok {
		return
	}
	se := Session{ID: newRequestID(), Kind: SessionParent, MACs: []string{m}, Start: now, End: now.Add(parentStay)}
	if err := s.signin.sessions.add(se, now); err != nil {
		log.Printf("api: saving sessions: %v", err)
	}
	s.release(m)
}

// nextMidnight is the next midnight in the appliance's timezone after t.
func (s *Server) nextMidnight(t time.Time) time.Time {
	l := t.In(s.loc())
	return time.Date(l.Year(), l.Month(), l.Day()+1, 0, 0, 0, 0, s.loc())
}

// newSessionToken returns a cookie secret and its hash.
func newSessionToken() (secret, hash string) {
	b := make([]byte, 16)
	rand.Read(b)
	secret = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(secret))
	return secret, hex.EncodeToString(sum[:])
}

// setSessionCookie gives the browser the session's cookie. One set over
// HTTPS is never sent over HTTP.
func setSessionCookie(w http.ResponseWriter, r *http.Request, se Session, secret string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: se.ID + "." + secret, Path: "/",
		Expires: se.End, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
}

// cookieSession returns the session the request's cookie names, if it's
// valid and not over.
func (s *Server) cookieSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return Session{}, false
	}
	id, secret, ok := strings.Cut(c.Value, ".")
	if !ok {
		return Session{}, false
	}
	sum := sha256.Sum256([]byte(secret))
	for _, se := range s.signin.sessions.all(s.cfg.Now()) {
		if se.ID == id && se.TokenHash != "" && subtle.ConstantTimeCompare([]byte(se.TokenHash), []byte(hex.EncodeToString(sum[:]))) == 1 {
			return se, true
		}
	}
	return Session{}, false
}

// bindMAC adds mac to the session id (a device back with a new random
// address), keeping the last maxSessionMAC.
func (s *Server) bindMAC(id, mac string) (Session, error) {
	now := s.cfg.Now()
	// Off any other session first.
	if other, ok := s.signin.sessions.byMAC(mac, now); ok && other.ID != id {
		s.signin.sessions.update(other.ID, func(o *Session) error {
			o.MACs = slices.DeleteFunc(o.MACs, func(m string) bool { return m == mac })
			return nil
		})
	}
	se, err := s.signin.sessions.update(id, func(se *Session) error {
		if !slices.Contains(se.MACs, mac) {
			se.MACs = append(se.MACs, mac)
		}
		if len(se.MACs) > maxSessionMAC {
			se.MACs = se.MACs[len(se.MACs)-maxSessionMAC:]
		}
		return nil
	})
	if err == nil {
		s.release(mac)
		s.sessionsChanged(se)
	}
	return se, err
}

// sessionsChanged rebuilds the policy when a person's devices changed.
func (s *Server) sessionsChanged(se Session) {
	if se.Kind == SessionPerson && s.cfg.SessionsChanged != nil {
		s.cfg.SessionsChanged()
	}
}

// pinTry reserves a PIN attempt for user, before the PIN is checked: it
// reports false while sign-in is locked, or while the attempts being
// checked could lock it. Every reserved attempt ends with pinDone, so
// attempts made at once count as if made one by one.
func (s *Server) pinTry(user string, now time.Time) bool {
	sg := s.signin
	sg.mu.Lock()
	defer sg.mu.Unlock()
	f := sg.pinFails[user]
	if f == nil {
		f = &pinFail{}
		sg.pinFails[user] = f
	}
	if now.Before(f.until) || f.n+f.pending >= maxPINFails {
		return false
	}
	f.pending++
	return true
}

// pinCancel ends an attempt pinTry reserved without checking the PIN.
func (s *Server) pinCancel(user string) {
	sg := s.signin
	sg.mu.Lock()
	defer sg.mu.Unlock()
	if f := sg.pinFails[user]; f != nil && f.pending > 0 {
		f.pending--
	}
}

// pinDone ends an attempt pinTry reserved: a right PIN clears the wrong
// ones (but not a lockout other attempts caused meanwhile); a wrong one
// counts, and pinDone reports whether it locked sign-in.
func (s *Server) pinDone(user string, right bool, now time.Time) (locked bool) {
	sg := s.signin
	sg.mu.Lock()
	defer sg.mu.Unlock()
	f := sg.pinFails[user]
	if f == nil {
		f = &pinFail{}
		sg.pinFails[user] = f
	}
	if f.pending > 0 {
		f.pending--
	}
	if right {
		if !now.Before(f.until) {
			f.n = 0
		}
		return false
	}
	f.n++
	if f.n >= maxPINFails {
		f.n, f.until = 0, now.Add(pinLockout)
		return true
	}
	return false
}

func (s *Server) pinOK(user string) {
	s.signin.mu.Lock()
	delete(s.signin.pinFails, user)
	s.signin.mu.Unlock()
}

// signInPeople returns the people offered on the sign-in page: those with
// a PIN, sorted.
func (s *Server) signInPeople() []string {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return nil
	}
	var names []string
	for name, u := range set.Users {
		if u.PIN != "" {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// event tells the parent about a sign-in (a protection event).
func (s *Server) event(kind, message string) {
	if s.cfg.Event != nil {
		s.cfg.Event(kind, message)
	}
}

// Event kinds for sign-in.
const (
	EventSignIn    = "signin"     // someone signed in a new device as a person
	EventPINLocked = "pin_locked" // too many wrong PINs for a person
)

func capitalized(name string) string {
	if name == "" {
		return name
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

// --- App API ---

// getSignIn is GET /signin.
func (s *Server) getSignIn(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": s.signInEnabled()})
}

// putSignIn is PUT /signin, {"enabled": bool}.
func (s *Server) putSignIn(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &body); err != nil || body.Enabled == nil {
		writeError(w, http.StatusBadRequest, "want {\"enabled\": true or false}")
		return
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		set.SignIn = *body.Enabled
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	how := "turned off"
	if *body.Enabled {
		how = "turned on"
	}
	s.audit(r, "signin", "", "sign-in for new devices "+how)
	s.kickSignIn()
	writeJSON(w, http.StatusOK, map[string]bool{"enabled": *body.Enabled})
}

// putPIN is PUT /users/{name}/pin, {"pin": "1234"}.
func (s *Server) putPIN(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PIN string `json:"pin"`
	}
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, err := settings.HashPIN(body.PIN)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.changePIN(w, r, hash)
}

// deletePIN is DELETE /users/{name}/pin.
func (s *Server) deletePIN(w http.ResponseWriter, r *http.Request) { s.changePIN(w, r, "") }

func (s *Server) changePIN(w http.ResponseWriter, r *http.Request, hash string) {
	name := r.PathValue("name")
	if _, ok, err := s.user(name); err != nil || !ok {
		s.respondUser(w, name)
		return
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		u := set.Users[name]
		if u.Shared && hash != "" {
			return errors.New("a shared device has no PIN: no one signs in as it")
		}
		u.PIN = hash
		set.Users[name] = u
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	s.pinOK(name)
	what := "sign-in PIN for " + name + " set"
	if hash == "" {
		what = "sign-in PIN for " + name + " removed"
	}
	s.audit(r, "pin", "", what)
	s.respondUser(w, name)
}

// SessionView is a session in GET /sessions.
type SessionView struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	User  string    `json:"user,omitempty"`
	Guest string    `json:"guest,omitempty"`
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
	// Latest is how late a guest's End may be set.
	Latest  *time.Time      `json:"latest,omitempty"`
	Devices []SessionDevice `json:"devices"`
}

// SessionDevice is a device signed in with a session.
type SessionDevice struct {
	MAC  string `json:"mac"`
	IP   string `json:"ip,omitempty"`
	Name string `json:"name,omitempty"`
}

func (s *Server) sessionView(se Session, names map[string]string) SessionView {
	v := SessionView{ID: se.ID, Kind: se.Kind, User: se.User, Guest: se.Guest, Start: se.Start, End: se.End, Devices: []SessionDevice{}}
	if se.Kind == SessionGuest {
		latest := se.Start.Add(maxGuestStay)
		v.Latest = &latest
	}
	for _, m := range se.MACs {
		d := SessionDevice{MAC: m}
		s.seenMu.Lock()
		if sd := s.seen[m]; sd != nil {
			d.IP = sd.IP
		}
		s.seenMu.Unlock()
		d.Name = deviceName(names, d.IP, m)
		v.Devices = append(v.Devices, d)
	}
	return v
}

// listSessions is GET /sessions.
func (s *Server) listSessions(w http.ResponseWriter, r *http.Request) {
	names := map[string]string{}
	if set, err := settings.Load(s.cfg.SettingsPath); err == nil {
		names = set.Names
	}
	out := []SessionView{}
	for _, se := range s.signin.sessions.all(s.cfg.Now()) {
		out = append(out, s.sessionView(se, names))
	}
	slices.SortFunc(out, func(a, b SessionView) int { return b.Start.Compare(a.Start) })
	writeJSON(w, http.StatusOK, out)
}

// putSession is PUT /sessions/{id}, {"until": time}: a guest's new end.
func (s *Server) putSession(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Until *time.Time `json:"until"`
	}
	if err := decode(r, &body); err != nil || body.Until == nil {
		writeError(w, http.StatusBadRequest, "want {\"until\": time}")
		return
	}
	now := s.cfg.Now()
	se, err := s.signin.sessions.update(r.PathValue("id"), func(se *Session) error {
		if se.Kind != SessionGuest {
			return fmt.Errorf("only a guest's time can be changed")
		}
		if err := checkGuestUntil(se.Start, *body.Until, now); err != nil {
			return err
		}
		se.End = *body.Until
		return nil
	})
	switch {
	case errors.Is(err, errNoSession):
		writeError(w, http.StatusNotFound, err.Error())
		return
	case err != nil:
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "guest", "", fmt.Sprintf("guest %s can stay until %s", se.Guest, se.End.In(s.loc()).Format("Mon Jan 2 3:04 PM")))
	writeJSON(w, http.StatusOK, s.sessionView(se, nil))
}

// checkGuestUntil checks a guest's end: after now, and at most a week after
// they were let in.
func checkGuestUntil(start, until, now time.Time) error {
	if !until.After(now) {
		return errors.New("until must be in the future")
	}
	if until.Sub(start) > maxGuestStay {
		return errors.New("a guest can stay at most 7 days after being let in")
	}
	return nil
}

// deleteSession is DELETE /sessions/{id}: sign out; its devices are held
// again (if sign-in is on).
func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	se, err := s.signin.sessions.remove(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	who := se.User
	if se.Kind == SessionGuest {
		who = "guest " + se.Guest
	}
	s.audit(r, "signout", "", "signed out "+who)
	s.sessionsChanged(se)
	s.kickSignIn()
	w.WriteHeader(http.StatusNoContent)
}

// dropOldestHeld makes room for a device seen at last when the held devices
// are at maxHeld, by dropping the one seen longest ago, if that was before
// last. A device that isn't held isn't stopped, so a new device must take a
// place: many made-up addresses can't fill the list and let real ones by.
// A dropped device that's still around is held again when next seen.
func (sg *signin) dropOldestHeld(last time.Time) bool {
	var oldest string
	for mac, h := range sg.held {
		if oldest == "" || h.LastSeen.Before(sg.held[oldest].LastSeen) {
			oldest = mac
		}
	}
	if oldest == "" || !sg.held[oldest].LastSeen.Before(last) {
		return false
	}
	delete(sg.held, oldest)
	return true
}
