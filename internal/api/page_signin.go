package api

import (
	"crypto/hmac"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// FLTR's sign-in page (http://my.fltr.us/signin), for devices held to sign
// in (see signin.go).

var signinTmpl = template.Must(template.ParseFS(pageFiles, "page/signin.html"))

var signinNotices = map[string]string{
	"pin":     "That PIN isn't right. Please try again.",
	"locked":  "Too many wrong PINs. Please wait a few minutes, or ask a parent.",
	"who":     "Please pick who you are.",
	"name":    "Please type your name.",
	"limit":   "This device has asked a lot today. Please talk to a parent.",
	"busy":    "A lot of guests are waiting already. Please talk to a parent.",
	"token":   "That form was too old. Please try again.",
	"notheld": "This device doesn't need to sign in.",
	"bad":     "Something went wrong. Please try again.",
}

type signinPerson struct{ Name, Display string }

type signinData struct {
	Logo     template.HTML
	PageName string
	State    string // form, in, wait, denied, expired, or none
	Notice   string
	Token    string
	People   []signinPerson
	Who      string
	Until    string
	Refresh  bool
}

func (s *Server) renderSignIn(w http.ResponseWriter, d signinData) {
	d.Logo, d.PageName = pageLogo, s.pageName()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := signinTmpl.Execute(w, d); err != nil {
		log.Printf("page: %v", err)
	}
}

// untilText says when t is, for the page: a time today, else the day too.
func (s *Server) untilText(t, now time.Time) string {
	if t.Sub(now) > 20*time.Hour {
		return t.In(s.loc()).Format("Mon 3:04 PM")
	}
	return s.clock(t)
}

func (s *Server) sessionWho(se Session) string {
	if se.Kind == SessionGuest {
		return "Welcome, " + se.Guest + " (guest)"
	}
	if se.Kind == SessionParent {
		return "This is a parent's phone"
	}
	return "Signed in as " + capitalized(se.User)
}

// pageSignIn is GET /signin.
func (s *Server) pageSignIn(w http.ResponseWriter, r *http.Request) {
	d := s.pageVisitor(r)
	now := s.cfg.Now()
	if d.MAC != "" {
		if se, ok := s.signin.sessions.byMAC(d.MAC, now); ok {
			s.renderSignIn(w, signinData{State: "in", Who: s.sessionWho(se), Until: s.untilText(se.End, now)})
			return
		}
	}
	held := s.isHeld(d.IP, d.MAC)
	// Back with a new random address: the cookie from earlier signs it in.
	if se, ok := s.cookieSession(r); ok && held && d.MAC != "" && se.Kind != SessionParent {
		if se, err := s.bindMAC(se.ID, d.MAC); err == nil {
			log.Printf("page: %s back in %s's sign-in", d.MAC, se.ID)
			s.renderSignIn(w, signinData{State: "in", Who: s.sessionWho(se), Until: s.untilText(se.End, now)})
			return
		}
	}
	if !held {
		s.renderSignIn(w, signinData{State: "none"})
		return
	}
	if rq, ok := s.latestGuestRequest(d, now); ok && rq.Status == StatusPending && now.Sub(rq.Time) < guestRequestTTL {
		http.Redirect(w, r, "/signin/wait", http.StatusSeeOther)
		return
	}
	data := signinData{State: "form", Notice: signinNotices[r.URL.Query().Get("n")], Token: s.pageToken(d.IP)}
	for _, name := range s.signInPeople() {
		data.People = append(data.People, signinPerson{Name: name, Display: capitalized(name)})
	}
	s.renderSignIn(w, data)
}

// latestGuestRequest returns the device's newest guest request of the last
// day.
func (s *Server) latestGuestRequest(d pageDevice, now time.Time) (Request, bool) {
	for _, rq := range s.requests.forDevice(d.IP.String(), d.MAC, now.Add(-24*time.Hour)) {
		if rq.Kind == RequestGuest {
			return rq, true
		}
	}
	return Request{}, false
}

// pagePostSignIn is POST /signin: sign in as a person, or ask as a guest.
func (s *Server) pagePostSignIn(w http.ResponseWriter, r *http.Request) {
	back := func(notice string) { http.Redirect(w, r, "/signin?n="+notice, http.StatusSeeOther) }
	if err := r.ParseForm(); err != nil {
		back("bad")
		return
	}
	d := s.pageVisitor(r)
	if !hmac.Equal([]byte(r.PostForm.Get("token")), []byte(s.pageToken(d.IP))) {
		back("token")
		return
	}
	if d.MAC == "" || !s.isHeld(d.IP, d.MAC) {
		back("notheld")
		return
	}
	now := s.cfg.Now()
	switch r.PostForm.Get("kind") {
	case "person":
		user := r.PostForm.Get("user")
		if !slices.Contains(s.signInPeople(), user) {
			back("who")
			return
		}
		if !s.pinTry(user, now) {
			back("locked")
			return
		}
		set, err := settings.Load(s.cfg.SettingsPath)
		if err != nil {
			s.pinCancel(user)
			back("bad")
			return
		}
		right := settings.MatchPIN(set.Users[user].PIN, r.PostForm.Get("pin"))
		if s.pinDone(user, right, now) {
			log.Printf("page: %d wrong PINs for %s; locked for %s", maxPINFails, user, pinLockout)
			s.event(EventPINLocked, fmt.Sprintf("Someone typed a wrong PIN for %s %d times on a new device, so signing in as %s is locked for 15 minutes.", capitalized(user), maxPINFails, capitalized(user)))
			back("locked")
			return
		}
		if !right {
			back("pin")
			return
		}
		secret, hash := newSessionToken()
		se := Session{
			ID: newRequestID(), Kind: SessionPerson, User: user, MACs: []string{d.MAC},
			Start: now, End: s.cfg.Tracker.PeriodStart(now).AddDate(0, 0, 1), TokenHash: hash,
		}
		if err := s.signin.sessions.add(se, now); err != nil {
			log.Printf("page: saving sessions: %v", err)
			back("bad")
			return
		}
		setSessionCookie(w, r, se, secret)
		s.release(d.MAC)
		s.sessionsChanged(se)
		log.Printf("page: %s signed in as %s", d.MAC, user)
		s.event(EventSignIn, fmt.Sprintf("%s signed in on a new device (%s).", capitalized(user), s.seenLabel(d)))
		http.Redirect(w, r, "/signin", http.StatusSeeOther)

	case "guest":
		name := cleanMessage(r.PostForm.Get("guest"))
		if r := []rune(name); len(r) > maxGuestName {
			name = strings.TrimSpace(string(r[:maxGuestName]))
		}
		if name == "" {
			back("name")
			return
		}
		mine := 0
		for _, rq := range s.requests.forDevice(d.IP.String(), d.MAC, now.Add(-24*time.Hour)) {
			if rq.Kind == RequestGuest {
				mine++
			}
		}
		if mine >= guestRequestsPerDay {
			back("limit")
			return
		}
		pending := 0
		for _, rq := range s.requests.list() {
			if rq.Kind == RequestGuest && rq.Status == StatusPending && now.Sub(rq.Time) < guestRequestTTL {
				pending++
			}
		}
		if pending >= maxPendingGuests {
			back("busy")
			return
		}
		req := Request{
			ID: newRequestID(), Time: now, Kind: RequestGuest, Status: StatusPending,
			IP: s.preferIPv4(d.IP.String(), d.MAC), MAC: d.MAC, Guest: name, Name: s.seenLabel(d),
			Message: cleanMessage(r.PostForm.Get("message")),
		}
		if err := s.requests.add(req); err != nil {
			log.Printf("page: saving request: %v", err)
			back("bad")
			return
		}
		log.Printf("page: guest request %s from %s (%s)", req.ID, req.IP, req.MAC)
		if s.cfg.Notify != nil {
			s.cfg.Notify(requestMessage(req), req.ID)
		}
		http.Redirect(w, r, "/signin/wait", http.StatusSeeOther)

	default:
		back("bad")
	}
}

// pageSignInWait is GET /signin/wait: a guest waiting for a parent.
func (s *Server) pageSignInWait(w http.ResponseWriter, r *http.Request) {
	d := s.pageVisitor(r)
	now := s.cfg.Now()
	rq, ok := s.latestGuestRequest(d, now)
	if !ok {
		http.Redirect(w, r, "/signin", http.StatusSeeOther)
		return
	}
	switch {
	case rq.Status == StatusPending && now.Sub(rq.Time) < guestRequestTTL:
		s.renderSignIn(w, signinData{State: "wait", Who: rq.Guest, Refresh: true})
	case rq.Status == StatusPending:
		s.renderSignIn(w, signinData{State: "expired"})
	case rq.Status == StatusDenied:
		s.renderSignIn(w, signinData{State: "denied"})
	default:
		se, ok := s.guestSession(rq.ID, now)
		if !ok {
			// Let in, and the stay is over (or a parent ended it).
			http.Redirect(w, r, "/signin", http.StatusSeeOther)
			return
		}
		// The page's cookie lets this device back in with a new address.
		secret, hash := newSessionToken()
		if se2, err := s.signin.sessions.update(se.ID, func(se *Session) error {
			se.TokenHash = hash
			if d.MAC != "" && !slices.Contains(se.MACs, d.MAC) {
				se.MACs = append(se.MACs, d.MAC)
			}
			return nil
		}); err == nil {
			se = se2
			setSessionCookie(w, r, se, secret)
			if d.MAC != "" {
				s.release(d.MAC)
			}
		}
		s.renderSignIn(w, signinData{State: "in", Who: s.sessionWho(se), Until: s.untilText(se.End, now)})
	}
}

// guestSession returns the session a guest request started.
func (s *Server) guestSession(requestID string, now time.Time) (Session, bool) {
	for _, se := range s.signin.sessions.all(now) {
		if se.Kind == SessionGuest && se.RequestID == requestID {
			return se, true
		}
	}
	return Session{}, false
}

// decidedGuest starts a guest's session once a parent let them in.
func (s *Server) decidedGuest(r Request, now time.Time) {
	if r.Status != StatusAllowed || r.Until == nil {
		return
	}
	se := Session{
		ID: newRequestID(), Kind: SessionGuest, Guest: r.Guest, Start: now, End: *r.Until,
		RequestID: r.ID, MACs: []string{},
	}
	if r.MAC != "" {
		se.MACs = append(se.MACs, r.MAC)
	}
	if err := s.signin.sessions.add(se, now); err != nil {
		log.Printf("api: saving sessions: %v", err)
		return
	}
	if r.MAC != "" {
		s.release(r.MAC)
	}
}

// heldRedirect sends a held device's requests for any other site to the
// sign-in page, so its connection check finds a sign-in page.
func (s *Server) heldRedirect(w http.ResponseWriter, r *http.Request) bool {
	d := s.pageVisitor(r)
	if !s.isHeld(d.IP, d.MAC) {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, s.pageURL()+"/signin", http.StatusFound)
	return true
}
