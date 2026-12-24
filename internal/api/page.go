package api

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// FLTR's page (http://my.fltr.us) is for anyone on the home network: it
// shows the device it's opened on what FLTR does for it (protection, screen
// time, what was blocked today), and lets it ask a parent to unblock a site
// or for more time. A device sees only its own blocks and requests; nothing
// about other devices, people, or pairing. It's HTTP, and HTTPS for
// my.fltr.us once the appliance has its certificate (ListenPageTLS), which
// signing in then requires (signInTLS). It guards
// against other sites using it through the
// visitor's browser: it answers only to its own name or address (against
// DNS rebinding) and requires a token in forms (against cross-site posts).

//go:embed page/page.html page/signin.html page/logo.svg
var pageFiles embed.FS

var (
	pageTmpl = template.Must(template.ParseFS(pageFiles, "page/page.html"))
	pageLogo = func() template.HTML {
		b, _ := pageFiles.ReadFile("page/logo.svg")
		return template.HTML(b)
	}()
)

const pageWindow = 24 * time.Hour // how far back "today" looks

var pageNotices = map[string]string{
	"sent-site":   "Sent. A parent will see your request in the FLTR app.",
	"sent-time":   "Sent. A parent will see your request in the FLTR app.",
	"sent-device": "Sent. A parent will confirm it in the FLTR app.",
	"assigned":    "This device is already set up for someone in FLTR.",
	"token":       "That form was too old. Please try again.",
	"limit":       "This device has asked for a lot today. Please talk to a parent.",
	"already":     "You've already asked for that. A parent will see it in the FLTR app.",
	"unknown":     "That site wasn't blocked on this device today, so there's nothing to ask for.",
	"nouser":      "This device isn't set up for anyone in FLTR, so there's no screen time to ask for.",
	"bad":         "Something was wrong with that request. Please try again.",
}

// ListenPage serves FLTR's page on addr (e.g. ":80"), for the home network
// only.
func (s *Server) ListenPage(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("page: %w", err)
	}
	hs := &http.Server{
		Handler:           s.PageHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	s.servers = append(s.servers, hs)
	go func() {
		if err := hs.Serve(homeListener{ln, s.cfg.Home}); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("page %s: %v", addr, err)
		}
	}()
	return nil
}

// ListenPageTLS serves FLTR's page over HTTPS on addr (e.g. ":443"), for
// the home network only, with the certificate from Config.PageCert. Without
// one, or for a name it isn't for, the handshake fails, as if nothing
// answered: browsers then fall back to http://.
func (s *Server) ListenPageTLS(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("page: %w", err)
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := s.pageCert()
			if c == nil {
				return nil, errors.New("no certificate yet")
			}
			if c.Leaf == nil || c.Leaf.VerifyHostname(hello.ServerName) != nil {
				return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
			}
			return c, nil
		},
	}
	hs := &http.Server{
		Handler:           s.PageHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // failed handshakes: no certificate yet, or another name
	}
	s.servers = append(s.servers, hs)
	go func() {
		if err := hs.Serve(tls.NewListener(homeListener{ln, s.cfg.Home}, cfg)); !errors.Is(err, http.ErrServerClosed) {
			log.Printf("page %s: %v", addr, err)
		}
	}()
	return nil
}

// pageCert is the page's certificate, or nil.
func (s *Server) pageCert() *tls.Certificate {
	if s.cfg.PageCert == nil {
		return nil
	}
	return s.cfg.PageCert()
}

// pageURL is the page's address for links that leave the page (the
// sign-in redirect): https:// when its certificate covers the page's name.
func (s *Server) pageURL() string {
	name := s.pageName()
	if c := s.pageCert(); c != nil && c.Leaf != nil && c.Leaf.VerifyHostname(name) == nil {
		return "https://" + name
	}
	return "http://" + name
}

// PageHandler serves FLTR's page.
func (s *Server) PageHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("POST /request", s.pageRequest)
	mux.HandleFunc("GET /signin", s.signInTLS(s.pageSignIn))
	mux.HandleFunc("POST /signin", s.signInTLS(s.pagePostSignIn))
	mux.HandleFunc("GET /signin/wait", s.signInTLS(s.pageSignInWait))
	return s.pageGuard(mux)
}

// signInTLS keeps PINs and session cookies off plain HTTP: while the page
// has its certificate, a sign-in request over HTTP is only sent on to
// https://. Without one, signing in over HTTP still works, as a held device
// would otherwise have no way in.
//
// The redirect must stay temporary: browsers remember a permanent one, and
// the public my.fltr.us, or an appliance with no certificate, needs HTTP.
func (s *Server) signInTLS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		base := s.pageURL()
		if r.TLS != nil || !strings.HasPrefix(base, "https://") {
			next(w, r)
			return
		}
		if r.Method == http.MethodPost {
			// A form opened before the certificate came: start again there.
			http.Redirect(w, r, base+"/signin?n=token", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, base+r.URL.RequestURI(), http.StatusFound)
	}
}

// pageGuard answers only requests for the page's own name or the address
// it was reached on, and sets headers that keep the page to itself.
func (s *Server) pageGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.ownHost(r, r.Host) {
			// A device waiting to sign in opened another site (or its
			// connection check did): off to the sign-in page.
			if s.heldRedirect(w, r) {
				return
			}
			http.Error(w, "Open http://"+s.pageName()+"/ to see FLTR's page.", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodPost {
			if o := r.Header.Get("Origin"); o != "" {
				u, err := url.Parse(o)
				if err != nil || !s.ownHost(r, u.Host) {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			}
			if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" && sf != "same-origin" && sf != "none" {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		next.ServeHTTP(w, r)
	})
}

// DefaultPageNames are the names FLTR's page answers to by default.
// my.fltr.us is the one to tell people: it's under a real top-level domain,
// so browsers open it when it's typed bare instead of searching for it.
// Off a FLTR network it reaches a page on fltr.us saying the network isn't
// protected. fltr.home, fltr.internal (reserved by ICANN for private
// networks) and fltr.local (multicast DNS) work too.
var DefaultPageNames = []string{"my.fltr.us", "fltr.home", "fltr.internal", "fltr.local"}

func (s *Server) pageNames() []string {
	var names []string
	for _, n := range s.cfg.PageNames {
		if n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")); n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return DefaultPageNames
	}
	return names
}

// pageName is the name to tell people: the first of pageNames.
func (s *Server) pageName() string { return s.pageNames()[0] }

// ownHost reports whether host (a Host header or Origin host) names the
// page: its name, or the address the connection came in on.
func (s *Server) ownHost(r *http.Request, host string) bool {
	h := strings.ToLower(host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if slices.Contains(s.pageNames(), h) {
		return true
	}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(la.String()); err == nil {
			if a, err := netip.ParseAddr(h); err == nil && a.Unmap() == ap.Addr().Unmap() {
				return true
			}
		}
	}
	return false
}

// pageToken is the form token for a device: it ties a form to the address
// that loaded it, and changes when fltr restarts.
func (s *Server) pageToken(ip netip.Addr) string {
	m := hmac.New(sha256.New, s.pageSecret)
	m.Write([]byte(ip.String()))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// pageDevice is who opened the page.
type pageDevice struct {
	IP   netip.Addr
	MAC  string
	User string
}

func (s *Server) pageVisitor(r *http.Request) pageDevice {
	ip := clientIP(r)
	d := pageDevice{IP: ip}
	mac := s.deviceMAC(ip)
	if mac != nil {
		d.MAC = mac.String()
	}
	if m, ok := s.cfg.Policy().Match(ip, mac, ""); ok {
		d.User = m.User
	}
	return d
}

// pageBlock is one blocked site or app on the page.
type pageBlock struct {
	Index       int
	Host        string
	Why, Detail string
	At          string
	Count       int
	entry, list string
	category    string
	fromList    bool
	Request     *pageRequestView
	CanAsk      bool
}

type pageRequestView struct {
	Status    string
	Minutes   int
	At        string
	UntilText string
}

type pageTime struct {
	Apps          string
	Paused        bool
	AlwaysBlocked bool
	Left, Total   string
	Percent       int
	Reset         string
	Request       *pageRequestView
	CanAsk        bool
}

// recentBlocks returns the device's blocks within pageWindow, one per site
// or app, newest first.
func (s *Server) recentBlocks(d pageDevice) []pageBlock {
	if s.cfg.BlockLog == "" {
		return nil
	}
	now := s.cfg.Now()
	es, err := readBlocks(s.cfg.BlockLog, now.Add(-pageWindow), time.Time{}, "", maxBlocks)
	if err != nil {
		log.Printf("page: reading the block log: %v", err)
		return nil
	}
	var out []pageBlock
	index := map[string]int{}
	for i := len(es) - 1; i >= 0; i-- {
		e := es[i]
		if e.Routine || e.Reason == blocklog.ReasonAllowed || e.Reason == blocklog.ReasonChange || !sameDevice(e.Client, e.MAC, d.IP.String(), d.MAC) {
			continue
		}
		b := blockView(e)
		key := b.Host
		if b.fromList {
			key = "site " + b.entry
		}
		if j, ok := index[key]; ok {
			out[j].Count++
			continue
		}
		if len(out) == 20 {
			continue
		}
		index[key] = len(out)
		b.Index, b.Count, b.At = len(out), 1, s.clock(e.Time)
		out = append(out, b)
	}
	return out
}

func blockView(e blocklog.Entry) pageBlock {
	if e.Reason == blocklog.ReasonBlocklist {
		b := pageBlock{Host: e.Host, Why: e.Category, entry: e.Entry, list: e.List, category: e.Category, fromList: true}
		if b.entry == "" {
			b.entry = e.Host
		}
		if b.Why == "" {
			b.Why = "Blocked site"
		}
		if e.List != "" {
			b.Detail = "on the " + e.List + " list"
		}
		return b
	}
	app := e.Class
	if i := strings.LastIndexByte(app, '.'); i >= 0 {
		app = app[i+1:]
	}
	b := pageBlock{Host: app}
	switch e.Reason {
	case "allowance_exhausted":
		b.Why = "Out of screen time"
	case "paused":
		b.Why = "Paused by a parent"
	default:
		b.Why = "Not allowed on this device"
	}
	if e.Host != "" {
		b.Detail = e.Host
	}
	return b
}

func (s *Server) clock(t time.Time) string { return t.In(s.loc()).Format("3:04 PM") }

func (s *Server) requestView(r Request, now time.Time) *pageRequestView {
	v := &pageRequestView{Status: r.Status, Minutes: r.Minutes, At: s.clock(r.Time)}
	if r.Status == StatusAllowed && r.Until != nil {
		if !now.Before(*r.Until) {
			return nil // expired: may ask again
		}
		v.UntilText = s.clock(*r.Until)
		if r.Until.Sub(now) > 20*time.Hour {
			v.UntilText = r.Until.In(s.loc()).Format("Mon 3:04 PM")
		}
	}
	return v
}

// page is GET /.
func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.Now()
	d := s.pageVisitor(r)
	if s.isHeld(d.IP, d.MAC) {
		http.Redirect(w, r, "/signin", http.StatusSeeOther)
		return
	}
	data := struct {
		Logo              template.HTML
		Protected         bool
		Starting          bool
		ProtectionMessage string
		Uptime            string
		DevicesActive     int
		Notice            string
		DeviceTitle       string
		Unnamed           bool
		IP, MAC           string
		User              string
		Time              *pageTime
		Blocks            []pageBlock
		Token             string
		// "This is mine": an unassigned device can ask a parent to make it
		// one person's. People to choose from, or who it already asked for.
		People       []pagePerson
		ClaimPending string
	}{
		Logo:   pageLogo,
		Uptime: friendlyDuration(now.Sub(s.cfg.Status().Started)),
		Notice: pageNotices[r.URL.Query().Get("n")],
		IP:     d.IP.String(), MAC: d.MAC, User: d.User,
		Token: s.pageToken(d.IP),
	}
	if p, ok := s.pausedNow(); ok && !s.staysOnline(d.MAC) {
		data.Notice = "A parent paused the internet for the whole home until they resume it."
		if p.Until != nil {
			data.Notice = "A parent paused the internet for the whole home until " + p.Until.In(s.loc()).Format("3:04 PM") + "."
		}
	}
	if s.isBlocked(d.MAC) {
		data.Notice = "A parent blocked this device from the internet. Ask them to let it back online in the FLTR app."
	}
	data.Protected = true
	if s.cfg.Protection != nil {
		p, _ := s.cfg.Protection()
		data.Protected = p.State == "steering" || p.State == "bridge" || p.State == "manual"
		data.Starting = p.State == "starting"
		data.ProtectionMessage = p.Message
		data.DevicesActive = s.activeDevices(now)
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err == nil {
		data.DeviceTitle = deviceName(set.Names, d.IP.String(), d.MAC)
	}
	if data.DeviceTitle == "" {
		data.DeviceTitle, data.Unnamed = s.seenLabel(d), true
	}

	reqs := s.requests.forDevice(d.IP.String(), d.MAC, now.Add(-pageWindow))
	if d.User == "" && d.MAC != "" && !s.isBlocked(d.MAC) && err == nil {
		for _, rq := range reqs {
			if rq.Kind == RequestDevice && rq.Status == StatusPending {
				data.ClaimPending = titleName(rq.For)
			}
		}
		if data.ClaimPending == "" {
			for _, name := range slices.Sorted(maps.Keys(set.Users)) {
				data.People = append(data.People, pagePerson{Value: name, Label: titleName(name)})
			}
		}
	}
	if d.User != "" {
		if u, ok, _ := s.user(d.User); ok {
			data.Time = s.timeView(u, reqs, now)
		}
	}
	data.Blocks = s.recentBlocks(d)
	for i := range data.Blocks {
		b := &data.Blocks[i]
		if !b.fromList {
			continue
		}
		// Locked categories (adult content, malware, VPNs ...) can't be allowed: nothing to ask for.
		b.CanAsk = !filter.LockedCategory(b.category)
		for _, rq := range reqs {
			if rq.Kind == RequestSite && rq.Domain == b.entry {
				b.Request = s.requestView(rq, now)
				b.CanAsk = b.CanAsk && (b.Request == nil || rq.Status == StatusDenied)
				break
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pageTmpl.Execute(w, data); err != nil {
		log.Printf("page: %v", err)
	}
}

// seenLabel is what to call a device without a name: the name it gives
// itself on the home network, or its host name, or the software FLTR
// recognized on it, if any.
func (s *Server) seenLabel(d pageDevice) string {
	if s.cfg.DeviceInfo != nil {
		mac, _ := net.ParseMAC(d.MAC)
		if info := s.cfg.DeviceInfo(mac, d.IP); info.Name != "" {
			return info.Name
		} else if info.Hostname != "" {
			return info.Hostname
		}
	}
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	for _, dev := range s.seen {
		if sameDevice(dev.IP, dev.MAC, d.IP.String(), d.MAC) && dev.Label != "" {
			return dev.Label
		}
	}
	return "No name yet"
}

func (s *Server) timeView(u User, reqs []Request, now time.Time) *pageTime {
	t := &pageTime{
		Apps:          strings.Join(s.cfg.Status().Protocols, ", "),
		Paused:        u.Paused,
		AlwaysBlocked: u.AllowanceSeconds == 0,
		Total:         friendlyDuration(time.Duration(u.AllowanceSeconds+u.ExtraSeconds) * time.Second),
		Reset:         s.clock(s.cfg.Tracker.PeriodStart(now).AddDate(0, 0, 1)),
		CanAsk:        true,
	}
	if u.RemainingSeconds > 0 {
		t.Left = friendlyDuration(time.Duration(u.RemainingSeconds) * time.Second)
	}
	if total := u.AllowanceSeconds + u.ExtraSeconds; total > 0 {
		t.Percent = int(100 * u.RemainingSeconds / total)
	}
	for _, rq := range reqs {
		if rq.Kind == RequestTime {
			t.Request = s.requestView(rq, now)
			t.CanAsk = rq.Status != StatusPending
			break
		}
	}
	return t
}

// pageRequest is POST /request: ask a parent to unblock a site or for more
// time.
func (s *Server) pageRequest(w http.ResponseWriter, r *http.Request) {
	back := func(notice string) { http.Redirect(w, r, "/?n="+notice, http.StatusSeeOther) }
	if err := r.ParseForm(); err != nil {
		back("bad")
		return
	}
	d := s.pageVisitor(r)
	if !hmac.Equal([]byte(r.PostForm.Get("token")), []byte(s.pageToken(d.IP))) {
		back("token")
		return
	}
	now := s.cfg.Now()
	reqs := s.requests.forDevice(d.IP.String(), d.MAC, now.Add(-24*time.Hour))
	if len(reqs) >= requestsPerDay {
		back("limit")
		return
	}
	req := Request{
		ID: newRequestID(), Time: now, Status: StatusPending,
		IP: s.preferIPv4(d.IP.String(), d.MAC), MAC: d.MAC, User: d.User,
		Message: cleanMessage(r.PostForm.Get("message")),
	}
	if set, err := settings.Load(s.cfg.SettingsPath); err == nil {
		req.Name = deviceName(set.Names, req.IP, req.MAC)
	}

	switch r.PostForm.Get("kind") {
	case RequestSite:
		host := strings.ToLower(strings.TrimSpace(r.PostForm.Get("host")))
		var found *pageBlock
		blocks := s.recentBlocks(d)
		for i := range blocks {
			b := blocks[i]
			if b.fromList && !filter.LockedCategory(b.category) && (host == b.Host || host == b.entry || strings.HasSuffix(host, "."+b.entry)) {
				found = &blocks[i]
				break
			}
		}
		if found == nil {
			back("unknown")
			return
		}
		for _, rq := range reqs {
			if rq.Kind == RequestSite && rq.Domain == found.entry && rq.Status == StatusPending {
				back("already")
				return
			}
		}
		req.Kind, req.Host, req.Domain = RequestSite, found.Host, found.entry
		req.List, req.Category, req.Blocked = found.list, found.category, found.Count
	case RequestTime:
		if d.User == "" {
			back("nouser")
			return
		}
		m, err := strconv.Atoi(r.PostForm.Get("minutes"))
		if err != nil || (m != 15 && m != 30 && m != 60) {
			back("bad")
			return
		}
		for _, rq := range reqs {
			if rq.Kind == RequestTime && rq.Status == StatusPending {
				back("already")
				return
			}
		}
		req.Kind, req.Minutes = RequestTime, m
	case RequestDevice:
		// Only a device that's nobody's yet, by its MAC address.
		if d.User != "" {
			back("assigned")
			return
		}
		if d.MAC == "" || s.isBlocked(d.MAC) {
			back("bad")
			return
		}
		who := r.PostForm.Get("for")
		if !s.appUser(who) {
			back("bad")
			return
		}
		for _, rq := range reqs {
			if rq.Kind == RequestDevice && rq.Status == StatusPending {
				back("already")
				return
			}
		}
		req.Kind, req.For = RequestDevice, who
	default:
		back("bad")
		return
	}
	if err := s.requests.add(req); err != nil {
		log.Printf("page: saving request: %v", err)
		back("bad")
		return
	}
	log.Printf("page: %s request %s from %s", req.Kind, req.ID, req.IP)
	if s.cfg.Notify != nil {
		s.cfg.Notify(requestMessage(req), req.ID)
	}
	back("sent-" + req.Kind)
}

// requestMessage is the notification for a new request.
func requestMessage(r Request) string {
	who := r.User
	if who != "" {
		who = strings.ToUpper(who[:1]) + who[1:]
	} else if r.Name != "" {
		who = r.Name
	} else {
		who = "A device (" + r.IP + ")"
	}
	var msg string
	if r.Kind == RequestGuest {
		msg = fmt.Sprintf("%s wants to go online as a guest", r.Guest)
		if r.Name != "" && r.Name != "No name yet" {
			msg += " on " + r.Name
		}
	} else if r.Kind == RequestDevice {
		what := r.Name
		if what == "" {
			what = "A device (" + r.IP + ")"
		}
		msg = fmt.Sprintf("%s says it's %s's", what, strings.ToUpper(r.For[:1])+r.For[1:])
	} else if r.Kind == RequestSite {
		msg = fmt.Sprintf("%s asks to unblock %s", who, r.Host)
		if r.Category != "" {
			msg += " (" + r.Category + ")"
		}
	} else {
		msg = fmt.Sprintf("%s asks for %d more minutes", who, r.Minutes)
	}
	if r.Message != "" {
		msg += ": “" + r.Message + "”"
	}
	return msg
}

// cleanMessage trims a visitor's message to maxMessage characters of
// printable text on one line.
func cleanMessage(m string) string {
	var b strings.Builder
	n := 0
	for _, c := range strings.TrimSpace(m) {
		if n == maxMessage {
			break
		}
		switch {
		case c == '\n' || c == '\r' || c == '\t':
			c = ' '
		case !unicode.IsPrint(c):
			continue
		}
		b.WriteRune(c)
		n++
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// friendlyDuration says d in words, e.g. "45 minutes", "2 hours 5 minutes"
// or "3 days".
func friendlyDuration(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute")
	case d < 24*time.Hour:
		h, m := int(d/time.Hour), int(d%time.Hour/time.Minute)
		if m == 0 {
			return plural(h, "hour")
		}
		return plural(h, "hour") + " " + plural(m, "minute")
	default:
		return plural(int(d/(24*time.Hour)), "day")
	}
}

func newPageSecret() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

// pagePerson is a person to pick on FLTR's page.
type pagePerson struct{ Value, Label string }

// titleName is a person's name as people write it: "ben" is "Ben".
func titleName(name string) string {
	if name == "" {
		return ""
	}
	r, n := utf8.DecodeRuneInString(name)
	return string(unicode.ToUpper(r)) + name[n:]
}
