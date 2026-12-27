// Package api serves gk-fltr's HTTPS JSON API for the companion app.
//
// The API is for the home network only (see HomeNet): connections from
// elsewhere are closed before TLS, whatever address it listens on. Every
// request but /pair needs "Authorization: Bearer <token>". The server uses
// a self-signed certificate that apps trust by its pin. Apps get both by
// scanning the pairing QR code (see Credentials.PairingURI), or, until the
// first app pairs, from /pair (see Config.AutoPair). docs/API.md describes
// the endpoints.
package api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/history"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/quota"
	"github.com/ascension-association/FLTR-appliance/internal/remote"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
	"github.com/ascension-association/FLTR-appliance/internal/speedtest"
)

// Status is the part of GET /status that the caller knows about.
type Status struct {
	Version    string    `json:"version"` // fltr's release, e.g. "0.2.25"
	Mode       string    `json:"mode"`    // "queue" or "log"
	FailClosed bool      `json:"fail_closed"`
	Protocols  []string  `json:"protocols"`
	Started    time.Time `json:"started"`
	// SystemUptime is how long the appliance itself has been on (since it
	// booted), which a new release or a restart of fltr doesn't reset; 0 if
	// unknown. GET /status reports it as appliance_uptime_seconds.
	SystemUptime time.Duration `json:"-"`
	// LastReset is when the appliance was last reset to factory settings with
	// its RST button; left out if never.
	LastReset time.Time `json:"last_reset,omitzero"`
	// TimeZone is the appliance's timezone (IANA name, "UTC" when none was set),
	// and TimeZoneSource where it came from: "app" (PUT /timezone), "appliance"
	// (-timezone) or "default" (nothing set: UTC).
	TimeZone       string `json:"timezone"`
	TimeZoneSource string `json:"timezone_source"`
	// PageHTTPS is whether FLTR's page answers https://my.fltr.us now (it
	// has a trusted certificate); http:// always works.
	PageHTTPS bool `json:"page_https"`
	// TLSKeyExchange is the key exchange this request's connection used,
	// e.g. "X25519MLKEM768" (post-quantum) or "X25519".
	TLSKeyExchange string `json:"tls_key_exchange,omitempty"`
}

// OneWayDevice is a device whose replies the router sent straight back,
// around the appliance, so FLTR routes its traffic through itself both ways.
type OneWayDevice struct {
	IP    string    `json:"ip"`
	MAC   string    `json:"mac,omitempty"`
	Since time.Time `json:"since"`
}

// Protection is what network protection covers now, for GET /status.
type Protection struct {
	// State is "steering" (one cable: FLTR steers every device's traffic
	// through itself), "bridge" (in the wire between the router and the
	// devices), "waiting" (not protecting: the appliance doesn't look like it's
	// next to the router), "starting", "off" (turned off) or "manual"
	// (running with settings given to it).
	State   string    `json:"state"`
	Since   time.Time `json:"since"`
	Message string    `json:"message"` // for the parent, in plain words
	// DevicesActive counts devices FLTR saw traffic from within the last
	// activeWindow: a sudden drop means devices stopped going through it.
	DevicesActive int `json:"devices_active"`
	// IPv6 is set while the home router offers IPv6, which lets devices
	// reach the internet around FLTR (see v6watch).
	IPv6 *IPv6 `json:"ipv6,omitempty"`
	// OneWay lists devices whose replies the router was sending straight
	// back to them, around the appliance (its fast path or ARP protection
	// ignoring ARP steering): FLTR now masquerades their IPv4, so replies
	// come back through it, and port forwards on the router to them don't
	// work while it lasts.
	OneWay []OneWayDevice `json:"one_way,omitempty"`
}

// IPv6 is what FLTR heard of the router offering IPv6.
type IPv6 struct {
	Since      time.Time `json:"since"`       // when it started offering it
	LastAdvert time.Time `json:"last_advert"` // its latest advertisement
	Router     string    `json:"router,omitempty"`
	Prefixes   []string  `json:"prefixes"`
	DHCPv6     bool      `json:"dhcpv6,omitempty"`
	// Devices were seen with a global IPv6 address in the last day, most
	// recent first.
	Devices []IPv6Device `json:"devices"`
}

// IPv6Device is a device seen with a global IPv6 address.
type IPv6Device struct {
	MAC       string    `json:"mac"`
	Addresses []string  `json:"addresses"`
	LastSeen  time.Time `json:"last_seen"`
}

// Event is a change to the appliance's protection the parent should hear about.
type Event struct {
	ID      int64     `json:"id"` // increases with each event, across restarts
	Time    time.Time `json:"time"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
	// From and To bound a time without protection, for kind "offline".
	From *time.Time `json:"from,omitempty"`
	To   *time.Time `json:"to,omitempty"`
	// RequestID is the request (GET /requests) a kind "request" event is
	// about.
	RequestID string `json:"request_id,omitempty"`
	// For kind "night_activity", one event per person per night, updated
	// as the night goes on: the person, how many minutes their devices were
	// busy online between From and To, and which devices (by name).
	User    string   `json:"user,omitempty"`
	Minutes int      `json:"minutes,omitempty"`
	Devices []string `json:"devices,omitempty"`
	// Sites: for kind "bypass_attempt", the VPN or proxy services looked
	// up (also User, From and Devices, one event per person or device per
	// day).
	Sites []string `json:"sites,omitempty"`
	// For kind "many_addresses" (FLTR 0.4.11), one event per device per
	// day: the device ("mac ..." or "ip ...") and its MAC address, how many
	// internet addresses it tried in Minutes minutes, the worm ports among
	// them, and whether FLTR keeps it to the addresses it looked up.
	Device    string `json:"device,omitempty"`
	MAC       string `json:"mac,omitempty"`
	Addresses int    `json:"addresses,omitempty"`
	Ports     []int  `json:"ports,omitempty"`
	Held      bool   `json:"held,omitempty"`
	// For kind "risky_connection" (FLTR 0.4.12), one event per device,
	// risk and day: Device and MAC as above, the risk (one name), and the
	// sites it was seen with, in Sites.
	Risks []string `json:"risks,omitempty"`
	// Software: for risks "known_malware" and "testing_tool" (FLTR
	// 0.4.13), what the device's JA4 fingerprint is listed as.
	Software []string `json:"software,omitempty"`
	// For kind "large_upload" (FLTR 0.4.14), one event per device per day:
	// Device and MAC as above, what it sent to the internet in its unusual
	// hours that day (Bytes, over Minutes: 60 per hour), its usual hour
	// (UsualBytes), and the sites most of it went to (up to three).
	Bytes      int64    `json:"bytes,omitempty"`
	UsualBytes int64    `json:"usual_bytes,omitempty"`
	Servers    []string `json:"servers,omitempty"`
}

// activeWindow is how recent a device's traffic must be to count in
// Protection.DevicesActive.
const activeWindow = 15 * time.Minute

// Config configures a Server.
type Config struct {
	Credentials *Credentials
	// Remote is the libp2p host phones reach the API through away from
	// home (nil: remote access is off).
	Remote       *remote.Host
	SettingsPath string
	Tracker      *quota.Tracker
	// Policy returns the policy in effect.
	Policy func() *policy.Policy
	// Threat connects the threat alerts (zero: none).
	Threat ThreatHooks
	// Apply builds the policy with s in place of the settings file and puts
	// it into effect, or returns why it can't.
	Apply  func(s *settings.Settings) error
	Status func() Status
	// PageNames are the names FLTR's page answers to. The first is the one
	// it tells people to use (default: DefaultPageNames).
	PageNames []string
	// PageCert, if set, is the publicly trusted certificate for the page's
	// HTTPS (ListenPageTLS), or nil while there's none.
	PageCert func() *tls.Certificate
	// LookupMAC finds a device's MAC address from its IP address when the
	// devices seen don't have it (e.g. the neighbor table).
	LookupMAC func(netip.Addr) net.HardwareAddr
	// IPv4ForMAC, if set, finds a device's IPv4 address from its MAC
	// address (e.g. the ARP table), so devices that also use IPv6 are shown
	// by their IPv4 address, which people know.
	IPv4ForMAC func(net.HardwareAddr) netip.Addr
	// BlockedDomains, if set, counts the domains network protection blocks
	// by kind of site, nil until known (GET /metrics).
	BlockedDomains func() map[string]int
	// SpeedTest, if set, measures the internet connection (POST /speedtest).
	SpeedTest func(context.Context) (speedtest.Result, error)
	// CheckSite, if set, asks network protection what a device looking up a
	// site gets, and HostApp names the app nDPI knows a host name by, or
	// "" (GET /check/{domain}).
	CheckSite func(site string) (filter.SiteCheck, error)
	HostApp   func(host string) string
	// Notify, if set, tells the parent about a new request from FLTR's page,
	// in message (see Event.RequestID).
	Notify func(message, requestID string)
	// AllowFile is where the sites parents allowed are written for network
	// protection (see filter.DeviceAllow); "" doesn't write them.
	AllowFile string
	// LockFile is where smart home devices' locks are written for network
	// protection (see filter.DeviceLock); "" doesn't lock them.
	LockFile string
	// Gateway, if set, returns the router's IPv4 address and, if known,
	// its MAC address, to mark it in GET /devices.
	Gateway func() (netip.Addr, net.HardwareAddr)
	// Protection, if set, reports what network protection covers and its
	// recent events, newest first.
	Protection func() (Protection, []Event)
	BlockLog   string // block log path, if any
	// Home reports whether a client address is on the home network
	// (default: a HomeNet).
	Home func(netip.Addr) bool
	// Self, if set, reports whether an address or MAC address (either may
	// be unset) is this appliance's own. The appliance isn't listed in GET /devices: it
	// isn't anyone's device, and parents would only wonder what it is.
	Self func(netip.Addr, net.HardwareAddr) bool
	Now  func() time.Time
	// AutoPair lets the first app on the home network get the token from
	// POST /pair, without the QR code, until an app has paired.
	AutoPair bool
	// PairWindow, if set, closes AutoPair this long after a new token
	// (first start or a factory reset), for an appliance nobody pairs
	// with: someone who plugs it in only for network protection shouldn't
	// leave the first device on the home network free to take control
	// months later. The window starts once the clock is set.
	PairWindow time.Duration
	// Name is shown to apps looking for an appliance to pair with.
	Name string
	// DeviceInfo, if set, returns what a device said about itself on the
	// home network (see devinfo), for GET /devices and FLTR's page.
	DeviceInfo func(mac net.HardwareAddr, ip netip.Addr) devinfo.Info
	// Catalog lists the protocols nDPI can detect, for GET /protocols.
	Catalog []ProtocolInfo
	// DefaultProtocols is the appliance's own protocol list (-protocols), in
	// effect until the app sets one.
	DefaultProtocols []string
	// SetProtocols puts a protocol list (names, or "category:NAME") into
	// effect, or returns why it can't, e.g. an unknown name.
	SetProtocols func(list []string) error
	// Audit, if set, records a change a parent made to what FLTR blocks
	// (reason "change"), in the block log.
	Audit func(blocklog.Entry)
	// History, if set, is the long-term history, for GET /history.
	History *history.Log
	// Location returns the appliance's timezone, for FLTR's page (default: UTC).
	Location func() *time.Location
	// SetTimeZone puts a timezone into effect (an IANA name; "" goes back to
	// -timezone), or returns why it can't.
	SetTimeZone func(name string) error
	// ProfileFile is where the devices held to sign in and the guests are
	// written for network protection (see filter.DeviceProfiles); "" writes
	// none.
	ProfileFile string
	// SessionsChanged, if set, is called when a person's signed-in devices
	// changed, to rebuild the policy (which includes SessionDevices).
	SessionsChanged func()
	// ScreenTimeChanged, if set, is called after a user was given extra
	// time, paused or resumed, so a user cut off for being out of time gets
	// the internet back now (or loses it), not at the next tick.
	ScreenTimeChanged func()
	// Event, if set, records an event for the parent (see Event).
	Event func(kind, message string)
	// Reset, if set, factory-resets the appliance (POST /reset): it records
	// the reset durably, for fltr to do at its next start, and returns, then
	// stops fltr soon after, so the answer gets out first.
	Reset func() error
}

// Server is the API server.
type Server struct {
	cfg     Config
	handler http.Handler
	// remoteHandler serves phones away from home; phones are those that
	// may (see remote.go).
	remoteHandler http.Handler
	phones        *phoneStore
	apps          *phoneTokens // the paired admin phones (see phones.go)
	companions    *companionStore

	closeOnce sync.Once
	closing   chan struct{} // closed by Close, to end waiting syncs

	mu sync.Mutex // serializes changes to settings and the tracker

	seenMu    sync.Mutex
	seen      map[string]*Device
	seenPath  string // devices.json in the API directory; "" keeps them in memory
	seenDirty bool

	speed speed

	failMu sync.Mutex
	fails  map[string]*failWindow // by failKey

	pairMu   sync.Mutex
	pairOpen atomic.Bool // no app has paired with the token yet
	// pairStart is when the pairing window started (zero: not yet). Guarded by pairMu.
	pairStart time.Time

	servers []*http.Server

	requests   *requestStore
	smart      *smartStore
	signin     *signin
	pageSecret []byte
}

const (
	maxSeen       = 512
	maxFails      = 10 // failed authentications per address per minute
	maxBody       = 64 << 10
	maxBlocks     = 1000
	blockLogChunk = 256 << 10
)

type failWindow struct {
	start time.Time
	n     int
}

// New returns a Server.
func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Home == nil {
		cfg.Home = (&HomeNet{}).Contains
	}
	s := &Server{cfg: cfg, seen: map[string]*Device{}, fails: map[string]*failWindow{}, pageSecret: newPageSecret(), closing: make(chan struct{})}
	reqPath := ""
	if cfg.SettingsPath != "" {
		reqPath = filepath.Join(filepath.Dir(cfg.SettingsPath), "requests.json")
	}
	s.requests = newRequestStore(reqPath, cfg.AllowFile)
	sessDir := ""
	if cfg.SettingsPath != "" {
		sessDir = filepath.Dir(cfg.SettingsPath)
	}
	s.signin = newSignin(sessDir, cfg.ProfileFile)
	smartPath := ""
	if sessDir != "" {
		smartPath = filepath.Join(sessDir, "smarthome.json")
	}
	s.smart = newSmartStore(smartPath)
	if sessDir != "" {
		s.seenPath = filepath.Join(sessDir, "devices.json")
		s.loadSeen()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/status", s.status)
	mux.HandleFunc("GET /api/v1/users", s.listUsers)
	mux.HandleFunc("GET /api/v1/users/{name}", s.getUser)
	mux.HandleFunc("PUT /api/v1/users/{name}", s.putUser)
	mux.HandleFunc("DELETE /api/v1/users/{name}", s.deleteUser)
	mux.HandleFunc("POST /api/v1/users/{name}/extra", s.addExtra)
	mux.HandleFunc("PUT /api/v1/users/{name}/pause", s.pause)
	mux.HandleFunc("PUT /api/v1/users/{name}/bedtime", s.putBedtime)
	mux.HandleFunc("DELETE /api/v1/users/{name}/bedtime", s.deleteBedtime)
	mux.HandleFunc("DELETE /api/v1/users/{name}/pause", s.pause)
	mux.HandleFunc("PUT /api/v1/users/{name}/pin", s.putPIN)
	mux.HandleFunc("DELETE /api/v1/users/{name}/pin", s.deletePIN)
	mux.HandleFunc("GET /api/v1/pause", s.getPause)
	mux.HandleFunc("PUT /api/v1/pause", s.putPause)
	mux.HandleFunc("DELETE /api/v1/pause", s.deletePause)
	mux.HandleFunc("GET /api/v1/signin", s.getSignIn)
	mux.HandleFunc("PUT /api/v1/signin", s.putSignIn)
	mux.HandleFunc("GET /api/v1/ipv6", s.getIPv6)
	mux.HandleFunc("PUT /api/v1/ipv6", s.putIPv6)
	mux.HandleFunc("GET /api/v1/oisd", s.getOISD)
	mux.HandleFunc("PUT /api/v1/oisd", s.putOISD)
	mux.HandleFunc("GET /api/v1/threat-alerts", s.getThreatAlerts)
	mux.HandleFunc("PUT /api/v1/threat-alerts", s.putThreatAlerts)
	mux.HandleFunc("PUT /api/v1/devices/{mac}/expected", s.putExpected)
	mux.HandleFunc("DELETE /api/v1/devices/{mac}/kept", s.deleteKept)
	mux.HandleFunc("GET /api/v1/flow-risks", s.getFlowRisks)
	mux.HandleFunc("GET /api/v1/steer-exclude", s.getSteerExclude)
	mux.HandleFunc("PUT /api/v1/steer-exclude", s.putSteerExclude)
	mux.HandleFunc("GET /api/v1/sessions", s.listSessions)
	mux.HandleFunc("PUT /api/v1/sessions/{id}", s.putSession)
	mux.HandleFunc("DELETE /api/v1/sessions/{id}", s.deleteSession)
	mux.HandleFunc("GET /api/v1/devices", s.devices)
	mux.HandleFunc("DELETE /api/v1/devices/{id}", s.deleteDevice)
	mux.HandleFunc("GET /api/v1/blocks", s.blocks)
	mux.HandleFunc("PUT /api/v1/blocked/{mac}", s.putBlocked)
	mux.HandleFunc("DELETE /api/v1/blocked/{mac}", s.deleteBlocked)
	mux.HandleFunc("PUT /api/v1/smart-home/{mac}", s.putSmartHome)
	mux.HandleFunc("DELETE /api/v1/smart-home/{mac}", s.deleteSmartHome)
	mux.HandleFunc("PUT /api/v1/devices/{mac}/allow/{domain}", s.putDeviceAllow)
	mux.HandleFunc("PUT /api/v1/devices/{mac}/trust", s.putTrust)
	mux.HandleFunc("DELETE /api/v1/devices/{mac}/allow/{domain}", s.deleteDeviceAllow)
	mux.HandleFunc("GET /api/v1/names", s.getNames)
	mux.HandleFunc("PUT /api/v1/names", s.putName)
	mux.HandleFunc("GET /api/v1/requests", s.listRequests)
	mux.HandleFunc("POST /api/v1/requests/{id}", s.decideRequest)
	mux.HandleFunc("GET /api/v1/protocols", s.getProtocols)
	mux.HandleFunc("PUT /api/v1/protocols", s.putProtocols)
	mux.HandleFunc("PUT /api/v1/timezone", s.putTimeZone)
	mux.HandleFunc("GET /api/v1/history", s.getHistory)
	mux.HandleFunc("GET /api/v1/metrics", s.getMetrics)
	mux.HandleFunc("POST /api/v1/speedtest", s.postSpeedTest)
	mux.HandleFunc("GET /api/v1/allowlist", s.getAllowlist)
	mux.HandleFunc("PUT /api/v1/allowlist/{domain}", s.putAllowed)
	mux.HandleFunc("DELETE /api/v1/allowlist/{domain}", s.deleteAllowed)
	mux.HandleFunc("GET /api/v1/check/{domain}", s.getSiteCheck)
	mux.HandleFunc("POST /api/v1/reset", s.postReset)
	mux.HandleFunc("GET /api/v1/phones", s.listPhones)
	mux.HandleFunc("POST /api/v1/phones", s.postPhone)
	mux.HandleFunc("DELETE /api/v1/phones/{id}", s.deletePhone)
	mux.HandleFunc("POST /api/v1/phones/invite", s.postInvite)
	mux.HandleFunc("GET /api/v1/companions", s.listCompanions)
	mux.HandleFunc("DELETE /api/v1/companions/{id}", s.deleteCompanion)
	mux.HandleFunc("POST /api/v1/users/{name}/companions", s.postCompanionCode)
	mux.HandleFunc("POST /api/v1/companion/link", s.postLink)
	mux.HandleFunc("POST /api/v1/companion/sync", s.postSync)
	mux.HandleFunc("GET /api/v1/remote", s.getRemote)
	mux.HandleFunc("PUT /api/v1/remote/phones/{peer_id}", s.putRemotePhone)
	mux.HandleFunc("DELETE /api/v1/remote/phones/{peer_id}", s.deleteRemotePhone)
	s.pairOpen.Store(cfg.Credentials.PairOpen())
	s.pairStart = cfg.Credentials.pairWindowStart()
	root := http.NewServeMux()
	root.HandleFunc("GET /api/v1/pair", s.pairGet)
	root.HandleFunc("POST /api/v1/pair", s.pairPost)
	authed := s.auth(mux)
	root.Handle("/", authed)
	s.handler = gzipJSON(s.homeOnly(root))
	s.remoteHandler = gzipJSON(s.remoteOnly(authed))
	if cfg.Credentials != nil {
		s.phones = newPhoneStore(cfg.Credentials.Dir, cfg.Credentials.Token)
		s.apps = newPhoneTokens(cfg.Credentials.Dir, cfg.Credentials.Token)
		s.companions = newCompanionStore(cfg.Credentials.Dir)
	} else {
		s.phones = newPhoneStore("", "")
		s.apps = newPhoneTokens("", "")
		s.companions = newCompanionStore("")
	}
	return s
}

// clockSetAfter is a time the appliance's clock is past once it's set: an
// appliance without a battery-backed clock starts far earlier, until it
// reaches a time server.
var clockSetAfter = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// PairOpen reports whether an app can pair now without the QR code.
func (s *Server) PairOpen() bool {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	return s.pairOpenLocked()
}

// pairOpenLocked is PairOpen with pairMu held.
func (s *Server) pairOpenLocked() bool {
	return s.cfg.AutoPair && s.pairOpen.Load() && !s.pairExpiredLocked()
}

// pairExpiredLocked reports whether the pairing window (Config.PairWindow)
// has passed. The first time it sees the clock set while pairing is open,
// it starts the window and records when, so the window survives restarts.
func (s *Server) pairExpiredLocked() bool {
	if s.cfg.PairWindow <= 0 || !s.pairOpen.Load() {
		return false
	}
	now := s.cfg.Now()
	if s.pairStart.IsZero() {
		if now.Before(clockSetAfter) {
			return false // the window hasn't started: the clock isn't set yet
		}
		// The window starts now even if saving when fails: it still closes
		// on time, only a restart would start it over.
		if err := s.cfg.Credentials.startPairWindow(now); err != nil {
			log.Printf("api: saving when the pairing window started: %v", err)
		}
		s.pairStart = now
		log.Printf("app API: pairing without the QR code closes at %s unless an app pairs first (-auto-pair-window=%s)",
			now.Add(s.cfg.PairWindow).Local().Format(time.RFC1123), s.cfg.PairWindow)
		return false
	}
	return !now.Before(s.pairStart.Add(s.cfg.PairWindow))
}

// WatchPairWindow starts the pairing window as soon as the clock is set,
// rather than when an app first asks, and logs when it closes. It returns
// once pairing without the QR code has closed, either way.
func (s *Server) WatchPairWindow(ctx context.Context) {
	if !s.cfg.AutoPair || s.cfg.PairWindow <= 0 {
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.pairMu.Lock()
		paired, expired := !s.pairOpen.Load(), s.pairExpiredLocked()
		s.pairMu.Unlock()
		if paired {
			return
		}
		if expired {
			log.Printf("app API: no app paired within %s, so pairing without the QR code has closed. "+
				"Pair with the QR code, or factory-reset the appliance to open it again", s.cfg.PairWindow)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Handler returns the API's HTTP handler, without TLS.
func (s *Server) Handler() http.Handler { return s.handler }

// Listen serves the API over TLS on each address. Listening errors are
// returned at once; later errors are logged.
func (s *Server) Listen(addrs []string) error {
	var lns []net.Listener
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return fmt.Errorf("api: %w", err)
		}
		lns = append(lns, homeListener{ln, s.cfg.Home})
	}
	for _, ln := range lns {
		hs := s.newHTTPServer(s.handler)
		s.servers = append(s.servers, hs)
		go func() {
			if err := hs.ServeTLS(ln, "", ""); !errors.Is(err, http.ErrServerClosed) {
				log.Printf("api %s: %v", ln.Addr(), err)
			}
		}()
	}
	return nil
}

// newHTTPServer is the API's HTTPS server for h.
func (s *Server) newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{s.cfg.Credentials.Cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(io.Discard, "", 0), // TLS handshake noise from scanners
	}
}

// Close stops the servers.
func (s *Server) Close() error {
	s.closeOnce.Do(func() { close(s.closing) })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, hs := range s.servers {
		hs.Shutdown(ctx)
	}
	return nil
}

// homeOnly refuses requests from outside the home network.
func (s *Server) homeOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.Home(clientIP(r)) {
			writeError(w, http.StatusForbidden, "the API is only available on the home network")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// failKey is who failed attempts are counted for: a phone away from home by
// its peer ID (its requests have no IP address), anyone else by address, so
// one phone's failures can't lock the others out.
func failKey(r *http.Request) string {
	if p := remotePeer(r); p != "" {
		return "peer " + p.String()
	}
	return "ip " + clientIP(r).String()
}

func clientIP(r *http.Request) netip.Addr {
	ap, _ := netip.ParseAddrPort(r.RemoteAddr)
	return ap.Addr().Unmap()
}

// auth checks the bearer token, refusing addresses with too many failures.
// A paired phone's own token may do everything, but a linked phone's only
// syncs (see companions.go); the appliance's token and
// an invitation code only pair a phone (POST /phones, see phones.go). Away
// from home, a phone's token works only over its own libp2p connection.
func (s *Server) auth(next http.Handler) http.Handler {
	setup := []byte(s.cfg.Credentials.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, key := clientIP(r), failKey(r)
		now := s.cfg.Now()

		s.failMu.Lock()
		f := s.fails[key]
		if f != nil && now.Sub(f.start) > time.Minute {
			delete(s.fails, key)
			f = nil
		}
		limited := f != nil && f.n >= maxFails
		s.failMu.Unlock()
		if limited {
			w.Header().Set("Retry-After", "60")
			writeError(w, http.StatusTooManyRequests, "too many failed attempts")
			return
		}

		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var c credential
		ok := false
		switch {
		case token == "":
		case subtle.ConstantTimeCompare([]byte(token), setup) == 1:
			c, ok = credential{token: token}, true
		default:
			if id, found := s.apps.lookup(token, now); found {
				c, ok = credential{phone: id, token: token}, true
			} else if s.apps.invited(token, now) {
				c, ok = credential{token: token, invite: true}, true
			} else if id, found := s.companions.lookup(token); found {
				c, ok = credential{companion: id, token: token}, true
			} else if user, found := s.companions.codeFor(token, now); found {
				c, ok = credential{linkUser: user, token: token}, true
			}
		}
		if ok && c.phone != "" && remotePeer(r) != "" && !s.phones.ownedBy(remotePeer(r), c.phone) {
			ok = false // another phone's token, or a removed phone's connection
		}
		if !ok {
			s.failMu.Lock()
			if f = s.fails[key]; f == nil {
				if len(s.fails) > 4096 {
					clear(s.fails)
				}
				f = &failWindow{start: now}
				s.fails[key] = f
			}
			f.n++
			if f.n == maxFails {
				log.Printf("api: %d failed authentications from %s; refusing it for a minute", f.n, key)
			}
			s.failMu.Unlock()
			writeError(w, http.StatusUnauthorized, "missing or wrong token")
			return
		}
		if c.companion != "" || c.linkUser != "" {
			// A linked phone, not a parent's: it may link or sync, and
			// gets none of what's noted for a parent's phone below.
			switch {
			case remotePeer(r) != "":
				writeError(w, http.StatusForbidden, "sync on the home network")
			case !c.mayUse(r):
				writeError(w, http.StatusForbidden, "a linked phone can't do that")
			default:
				next.ServeHTTP(w, withCred(r, c))
			}
			return
		}
		if c.phone == "" && !pairsOnly(r) {
			// An app from before FLTR 0.6.0 still uses the appliance's token.
			writeError(w, http.StatusUnauthorized, "this token only pairs a phone: update the FLTR app, or pair it again")
			return
		}
		if c.phone == "" && !c.invite && s.pairOpen.Load() {
			// An app paired with the QR code: nobody else may pair
			// without it.
			s.closePairing(ip, "the QR code")
		}
		if c.phone != "" {
			s.notePhoneMAC(r, c.phone)
		}
		s.noteParent(ip) // a paired phone is a parent's: never held to sign in
		s.notePhone(ip)  // and stays online while the home is paused
		next.ServeHTTP(w, withCred(r, c))
	})
}

// pairGet tells an app looking for an appliance whether it can pair without the
// QR code.
func (s *Server) pairGet(w http.ResponseWriter, r *http.Request) {
	s.pairMu.Lock()
	open, expired := s.pairOpenLocked(), s.cfg.AutoPair && s.pairExpiredLocked()
	s.pairMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"fltr": true, "name": s.cfg.Name, "open": open, "expired": expired})
}

// pairPost gives the token to the first app that asks while no app has
// paired, then closes pairing for good: only a new token (-unpair) opens
// it again. The app learns the certificate pin from this connection.
func (s *Server) pairPost(w http.ResponseWriter, r *http.Request) {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	if !s.pairOpenLocked() {
		msg := "an app has already paired; scan the QR code from fltr's log instead"
		if s.cfg.AutoPair && s.pairExpiredLocked() {
			msg = fmt.Sprintf("no app paired within %s of setup, so pairing without the QR code has closed; "+
				"scan the QR code, or factory-reset the appliance to open it again", s.cfg.PairWindow)
		}
		writeError(w, http.StatusConflict, msg)
		return
	}
	if err := s.closePairingLocked(clientIP(r), "auto-pairing"); err != nil {
		writeError(w, http.StatusInternalServerError, "can't record the pairing: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": s.cfg.Credentials.Token})
}

func (s *Server) closePairing(ip netip.Addr, how string) {
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	if err := s.closePairingLocked(ip, how); err != nil {
		log.Printf("api: %v", err)
	}
}

// closePairingLocked records that the app at ip paired, before anything
// else learns so, so a crash can't let a second app pair.
func (s *Server) closePairingLocked(ip netip.Addr, how string) error {
	if !s.pairOpen.Load() {
		return nil
	}
	if err := s.cfg.Credentials.closePairing(); err != nil {
		return fmt.Errorf("closing pairing: %w", err)
	}
	s.pairOpen.Store(false)
	log.Printf("app API: the app at %s paired using %s; apps can now pair only with the QR code", ip, how)
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.Now()
	st := s.cfg.Status()
	st.PageHTTPS = s.pageCert() != nil
	if r.TLS != nil {
		st.TLSKeyExchange = r.TLS.CurveID.String()
	}
	p := s.cfg.Policy()
	var prot *Protection
	events := []Event{}
	if s.cfg.Protection != nil {
		pr, evs := s.cfg.Protection()
		pr.DevicesActive = s.activeDevices(now)
		prot = &pr
		if evs != nil {
			events = evs
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Status
		Time          time.Time `json:"time"`
		UptimeSeconds int64     `json:"uptime_seconds"`
		// ApplianceUptimeSeconds is left out when unknown.
		ApplianceUptimeSeconds int64          `json:"appliance_uptime_seconds,omitempty"`
		NextReset              time.Time      `json:"next_reset"`
		Rules                  map[string]int `json:"rules"`
		Users                  int            `json:"users"`
		Protection             *Protection    `json:"protection,omitempty"`
		Events                 []Event        `json:"events"`
	}{
		Status:                 st,
		Time:                   now,
		UptimeSeconds:          int64(now.Sub(st.Started) / time.Second),
		ApplianceUptimeSeconds: int64(st.SystemUptime / time.Second),
		NextReset:              s.cfg.Tracker.PeriodStart(now).AddDate(0, 0, 1),
		Rules:                  p.Counts(),
		Users:                  len(p.Users()),
		Protection:             prot,
		Events:                 events,
	})
}

// activeDevices counts the devices seen within activeWindow of now.
func (s *Server) activeDevices(now time.Time) int {
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	n := 0
	for _, d := range s.seen {
		if now.Sub(d.LastSeen) < activeWindow {
			n++
		}
	}
	return n
}

// User is a user as the API reports it.
type User struct {
	Name string `json:"name"`
	// AllowanceSeconds is today's allowance; AllowanceDays, when days of
	// the week have their own, each day's ("mon" ... "sun").
	AllowanceSeconds int64            `json:"allowance_seconds"`
	AllowanceDays    map[string]int64 `json:"allowance_days,omitempty"`
	UsedSeconds      int64            `json:"used_seconds"`
	// AllSeconds is today's time with any activity, not only what the
	// allowance counts. Nothing is cut off by it (from FLTR 0.6.16).
	AllSeconds       int64        `json:"all_seconds"`
	ExtraSeconds     int64        `json:"extra_seconds"`
	RemainingSeconds int64        `json:"remaining_seconds"`
	Paused           bool         `json:"paused"`
	Managed          bool         `json:"managed"` // has an entry in the settings file
	Devices          []UserDevice `json:"devices"`
	// Bedtime is when the user's devices get no internet at all (appliance time),
	// if set; BedtimeNow whether it's bedtime now, and BedtimeEnds when it
	// ends.
	Bedtime     *settings.Bedtime `json:"bedtime,omitempty"`
	BedtimeNow  bool              `json:"bedtime_now"`
	BedtimeEnds *time.Time        `json:"bedtime_ends,omitempty"`
	// HasPIN: the user can sign in a new device on FLTR's page.
	HasPIN bool `json:"has_pin"`
	// Shared: a device the household shares, not a person (PUT with
	// "shared": true, from FLTR 0.3.12).
	Shared bool `json:"shared,omitempty"`
}

// UserDevice is one of a user's devices.
type UserDevice struct {
	Type   string `json:"type"` // "ip" or "mac"
	Value  string `json:"value"`
	Source string `json:"source"` // "settings" (the app), "rules" (the rules file) or "signin" (signed in on FLTR's page)
	Name   string `json:"name,omitempty"`
}

func (s *Server) users() ([]User, error) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	signedIn := s.SessionDevices()
	var us []User
	for _, pu := range s.cfg.Policy().Users() {
		g := "user:" + pu.Name
		use := s.cfg.Tracker.Usage(g, now)
		su, managed := set.Users[pu.Name]
		u := User{
			Name:             pu.Name,
			AllowanceSeconds: secs(pu.Allowance),
			UsedSeconds:      secs(use.Used),
			AllSeconds:       secs(use.All),
			ExtraSeconds:     secs(use.Extra),
			RemainingSeconds: secs(s.cfg.Tracker.Remaining(g, pu.Allowance, now)),
			Paused:           use.Paused,
			Managed:          managed,
			Devices:          []UserDevice{},
			HasPIN:           su.PIN != "",
			Shared:           su.Shared,
		}
		if week, own := s.cfg.Policy().DayAllowances(pu.Name); own {
			u.AllowanceDays = map[string]int64{}
			for d, a := range week {
				u.AllowanceDays[policy.DayKey(time.Weekday(d))] = secs(a)
			}
		}
		if bt, ok := s.cfg.Policy().Bedtime(pu.Name); ok {
			u.Bedtime = settings.BedtimeOf(bt)
			if bt.Active(now, s.loc()) {
				end := bt.End(now, s.loc())
				u.BedtimeNow, u.BedtimeEnds = true, &end
			}
		}
		for _, rule := range pu.Rules {
			kind, value, _ := strings.Cut(rule, " ")
			src := "rules"
			if slices.Contains(su.Devices, settings.Device{Type: kind, Value: value}) {
				src = "settings"
			} else if kind == "mac" && slices.Contains(signedIn[pu.Name], value) {
				src = "signin"
			}
			u.Devices = append(u.Devices, UserDevice{kind, value, src, set.Names[settings.NameKey(kind, value)]})
		}
		us = append(us, u)
	}
	return us, nil
}

func secs(d time.Duration) int64 { return int64(d / time.Second) }

func (s *Server) user(name string) (User, bool, error) {
	us, err := s.users()
	if err != nil {
		return User{}, false, err
	}
	for _, u := range us {
		if u.Name == name {
			return u, true, nil
		}
	}
	return User{}, false, nil
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	us, err := s.users()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if us == nil {
		us = []User{}
	}
	writeJSON(w, http.StatusOK, us)
}

func (s *Server) getUser(w http.ResponseWriter, r *http.Request) {
	s.respondUser(w, r.PathValue("name"))
}

func (s *Server) respondUser(w http.ResponseWriter, name string) {
	u, ok, err := s.user(name)
	switch {
	case err != nil:
		writeError(w, http.StatusInternalServerError, err.Error())
	case !ok:
		writeError(w, http.StatusNotFound, "no user "+strconv.Quote(name))
	default:
		writeJSON(w, http.StatusOK, u)
	}
}

// changeSettings applies change to the settings file and puts the result
// into effect. Called with s.mu held.
func (s *Server) changeSettings(change func(*settings.Settings) error) (code int, err error) {
	cur, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	next := cur.Clone()
	if err := change(next); err != nil {
		return http.StatusBadRequest, err
	}
	notSmartAndSomeones(next)
	if err := s.cfg.Apply(next); err != nil {
		return http.StatusBadRequest, err
	}
	if err := next.Save(s.cfg.SettingsPath); err != nil {
		if aerr := s.cfg.Apply(cur); aerr != nil {
			log.Printf("api: restoring previous settings: %v", aerr)
		}
		return http.StatusInternalServerError, fmt.Errorf("saving settings: %w", err)
	}
	return http.StatusOK, nil
}

func (s *Server) putUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body settings.User
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		if err := policy.CheckUser(name); err != nil {
			return err
		}
		if a := body.AllowanceSeconds; a != nil && (*a < 0 || *a > 86400) {
			return fmt.Errorf("allowance_seconds %d out of range (0 to 86400)", *a)
		}
		for k, a := range body.AllowanceDays {
			if _, err := policy.ParseDay(k); err != nil {
				return fmt.Errorf("allowance_days: %w", err)
			}
			if a < 0 || a > 86400 {
				return fmt.Errorf("allowance_days %s: %d out of range (0 to 86400)", k, a)
			}
		}
		if body.AllowanceSeconds == nil && len(body.Devices) == 0 {
			return errors.New("a user needs allowance_seconds or at least one device")
		}
		// Keep what this call doesn't set (bedtime, PIN, days left out of
		// an older app's call); shared, once set,
		// stays until the user is deleted.
		u := set.Users[name]
		if body.Shared {
			u.Shared, u.PIN = true, ""
		}
		u.AllowanceSeconds, u.Devices = body.AllowanceSeconds, []settings.Device{}
		if body.AllowanceDays != nil { // left out: kept; {}: none
			u.AllowanceDays = body.AllowanceDays
			if len(u.AllowanceDays) == 0 {
				u.AllowanceDays = nil
			}
		}
		for _, d := range body.Devices {
			if d.Type != "ip" && d.Type != "mac" {
				return fmt.Errorf("invalid device type %q (want ip or mac)", d.Type)
			}
			v, err := policy.Normalize(d.Type, d.Value)
			if err != nil {
				return err
			}
			if nd := (settings.Device{Type: d.Type, Value: v}); !slices.Contains(u.Devices, nd) {
				u.Devices = append(u.Devices, nd)
			}
		}
		set.Users[name] = u
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	s.respondUser(w, name)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.companions.of(name) {
		writeError(w, http.StatusConflict, "release "+name+"'s phone with Roam Companion first")
		return
	}
	s.mu.Lock()
	missing := false
	code, err := s.changeSettings(func(set *settings.Settings) error {
		if _, ok := set.Users[name]; !ok {
			missing = true
			return nil
		}
		delete(set.Users, name)
		return nil
	})
	s.mu.Unlock()
	switch {
	case err != nil:
		writeError(w, code, err.Error())
	case missing:
		writeError(w, http.StatusNotFound, "no settings for user "+strconv.Quote(name))
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) addExtra(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var body struct {
		Seconds int64 `json:"seconds"`
	}
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Seconds == 0 || body.Seconds < -86400 || body.Seconds > 86400 {
		writeError(w, http.StatusBadRequest, "seconds must be non-zero, between -86400 and 86400")
		return
	}
	if _, ok, err := s.user(name); err != nil || !ok {
		s.respondUser(w, name)
		return
	}
	s.mu.Lock()
	s.cfg.Tracker.AddExtra("user:"+name, time.Duration(body.Seconds)*time.Second, s.cfg.Now())
	s.saveTracker()
	s.mu.Unlock()
	s.screenTimeChanged()
	s.respondUser(w, name)
}

func (s *Server) pause(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok, err := s.user(name); err != nil || !ok {
		s.respondUser(w, name)
		return
	}
	s.mu.Lock()
	s.cfg.Tracker.SetPaused("user:"+name, r.Method == http.MethodPut, s.cfg.Now())
	s.saveTracker()
	s.mu.Unlock()
	s.screenTimeChanged()
	s.respondUser(w, name)
}

func (s *Server) screenTimeChanged() {
	if s.cfg.ScreenTimeChanged != nil {
		s.cfg.ScreenTimeChanged()
	}
}

func (s *Server) saveTracker() {
	if err := s.cfg.Tracker.Save(); err != nil {
		log.Printf("api: saving allowance state: %v", err)
	}
}

// Device is a client seen on the network.
type Device struct {
	IP       string    `json:"ip"`
	MAC      string    `json:"mac,omitempty"`
	Label    string    `json:"client_label,omitempty"` // client software of its last flow
	JA4      string    `json:"ja4,omitempty"`
	Host     string    `json:"host,omitempty"` // host name of its last flow
	LastSeen time.Time `json:"last_seen"`
	// Since is when its current stretch of activity began: when it was
	// first seen, or came back after more than 15 minutes without traffic.
	// Turning a device's Wi-Fi off and on shows which one it is.
	Since time.Time `json:"since,omitzero"`
	User  string    `json:"user,omitempty"` // user it currently belongs to
	Rule  string    `json:"rule,omitempty"` // rule it currently matches
	Name  string    `json:"name,omitempty"` // given in the app, by MAC or else IP
	// What the device says about itself on the home network, and its MAC
	// address's manufacturer (see devinfo.Info).
	Manufacturer    string `json:"manufacturer,omitempty"`
	Model           string `json:"model,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	DeviceName      string `json:"device_name,omitempty"`
	OS              string `json:"os,omitempty"`
	PrivateMAC      bool   `json:"private_mac,omitempty"`
	DHCPVendorClass string `json:"dhcp_vendor_class,omitempty"`
	DHCPFingerprint string `json:"dhcp_fingerprint,omitempty"`
	// Router is true for the home network's router (this host's default
	// gateway), which the app shows but doesn't offer to manage.
	Router bool `json:"router,omitempty"`
	// Active: FLTR saw its traffic within the last 15 minutes. Devices are
	// listed for 30 days after they were last seen, across restarts.
	Active bool `json:"active"`
	// Held: waiting to sign in on FLTR's page, with no internet. Session
	// is the sign-in it belongs to (GET /sessions), if any.
	Held    bool   `json:"held,omitempty"`
	Session string `json:"session,omitempty"`
	// Blocked: a parent cut it off from the internet (PUT /blocked/{mac}).
	Blocked bool `json:"blocked,omitempty"`
	// SmartHome: a parent marked it as smart home gear (PUT
	// /smart-home/{mac}). It learns the sites it uses (LearnedSites) until
	// LockFrom, then is Locked to them and AllowedSites (sooner if it's
	// held, KeptSince, with sites learned). Impostor:
	// something using its address says different things about itself.
	SmartHome    bool       `json:"smart_home,omitempty"`
	LockFrom     *time.Time `json:"lock_from,omitempty"`
	Locked       bool       `json:"locked,omitempty"`
	LearnedSites []string   `json:"learned_sites,omitempty"`
	Impostor     bool       `json:"impostor,omitempty"`
	// KeptSince: FLTR keeps it to the addresses its own lookups give it,
	// since then, after it tried to reach many internet addresses (FLTR
	// 0.4.11; DELETE /devices/{mac}/kept lets it go).
	KeptSince *time.Time `json:"kept_since,omitempty"`
	// UploadBaseline: a smart home device's usual hour of sending to the
	// internet, in bytes, once it learned it in its first week (FLTR 0.4.14);
	// an hour far above it is a "large_upload" event.
	UploadBaseline *int64 `json:"upload_baseline,omitempty"`
	// AllowedSites: domains a parent allowed on this device only (PUT
	// /devices/{mac}/allow/{domain}).
	AllowedSites []string `json:"allowed_sites,omitempty"`
	// AppSeen: when the FLTR app was last used on it (to within an hour).
	// Such a phone stays online while the home is paused (PUT /pause).
	AppSeen time.Time `json:"app_seen,omitzero"`
}

// Seen records a flow from a client, for GET /devices.
func (s *Server) Seen(ip netip.Addr, mac net.HardwareAddr, label, ja4, host string, t time.Time) {
	// Only devices on the home network. A flow's first packet can be the
	// server's reply when steering starts mid-conversation (the request
	// went straight to the router), so the "client" is a server on the
	// internet, with the router's MAC address.
	if !s.cfg.Home(ip.Unmap()) || s.isSelf(ip, mac) {
		return
	}
	d := Device{IP: ip.Unmap().String(), Label: label, JA4: ja4, Host: host, LastSeen: t}
	key := d.IP
	if mac != nil {
		d.MAC = mac.String()
		key = d.MAC
	}
	s.seenMu.Lock()
	defer s.seenMu.Unlock()
	// A device using IPv6 too keeps the IPv4 address it was seen with.
	if prev, ok := s.seen[key]; ok && ip.Unmap().Is6() && isIPv4(prev.IP) {
		d.IP = prev.IP
	}
	if prev, ok := s.seen[key]; ok && d.JA4 == "" {
		// Keep what we know from TLS/QUIC flows over flows without a JA4.
		d.Label, d.JA4 = prev.Label, prev.JA4
	}
	d.Since = t
	if prev, ok := s.seen[key]; ok {
		d.AppSeen = prev.AppSeen
	}
	if prev, ok := s.seen[key]; ok && t.Sub(prev.LastSeen) <= activeWindow && !prev.Since.IsZero() {
		d.Since = prev.Since
	}
	if _, ok := s.seen[key]; !ok && mac != nil && devinfo.Private(mac) {
		s.kickSignIn() // new, with a random address: it may need holding
	}
	if _, ok := s.seen[key]; !ok && len(s.seen) >= maxSeen {
		var oldest string
		for k, v := range s.seen {
			if oldest == "" || v.LastSeen.Before(s.seen[oldest].LastSeen) {
				oldest = k
			}
		}
		delete(s.seen, oldest)
	}
	s.seen[key] = &d
	s.seenDirty = true
}

// seenFor is how long a device stays listed after it was last seen.
const seenFor = 30 * 24 * time.Hour

// loadSeen reads the devices seen before a restart.
func (s *Server) loadSeen() {
	b, err := os.ReadFile(s.seenPath)
	if err != nil {
		return
	}
	var ds []Device
	if err := json.Unmarshal(b, &ds); err != nil {
		log.Printf("api: %s: %v (starting over)", s.seenPath, err)
		return
	}
	now := s.cfg.Now()
	for _, d := range ds {
		if d.IP == "" || now.Sub(d.LastSeen) > seenFor {
			continue
		}
		key := d.IP
		if d.MAC != "" {
			key = d.MAC
		}
		// Only what Seen records; the rest is worked out when listed.
		d := Device{IP: d.IP, MAC: d.MAC, Label: d.Label, JA4: d.JA4, Host: d.Host, LastSeen: d.LastSeen, Since: d.Since, AppSeen: d.AppSeen}
		s.seen[key] = &d
	}
}

// SaveSeen writes the devices seen, if they changed, dropping those not
// seen for 30 days, so they're listed across restarts. fltr calls it now
// and then: Seen runs for every new flow.
func (s *Server) SaveSeen() {
	if s.seenPath == "" {
		return
	}
	now := s.cfg.Now()
	s.seenMu.Lock()
	if !s.seenDirty {
		s.seenMu.Unlock()
		return
	}
	ds := make([]Device, 0, len(s.seen))
	for k, d := range s.seen {
		if now.Sub(d.LastSeen) > seenFor {
			delete(s.seen, k)
			continue
		}
		ds = append(ds, *d)
	}
	s.seenDirty = false
	s.seenMu.Unlock()
	sort.Slice(ds, func(i, j int) bool { return ds[i].LastSeen.After(ds[j].LastSeen) })
	b, err := json.Marshal(ds)
	if err == nil {
		err = atomicfile.Write(s.seenPath, b, 0o600)
	}
	if err != nil {
		log.Printf("api: saving devices: %v", err)
	}
}

func (s *Server) devices(w http.ResponseWriter, r *http.Request) {
	p := s.cfg.Policy()
	s.seenMu.Lock()
	now := s.cfg.Now()
	ds := make([]Device, 0, len(s.seen))
	for _, d := range s.seen {
		if now.Sub(d.LastSeen) > seenFor || s.isSelfDevice(d) {
			continue
		}
		dev := *d
		dev.Active = now.Sub(d.LastSeen) <= activeWindow
		dev.IP = s.preferIPv4(dev.IP, dev.MAC)
		ds = append(ds, dev)
	}
	s.seenMu.Unlock()
	for i := range ds {
		ip, _ := netip.ParseAddr(ds[i].IP)
		mac, _ := net.ParseMAC(ds[i].MAC)
		if m, ok := p.Match(ip, mac, ds[i].JA4); ok {
			ds[i].User, ds[i].Rule = m.User, m.Rule
		}
	}
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var gwIP netip.Addr
	var gwMAC net.HardwareAddr
	if s.cfg.Gateway != nil {
		gwIP, gwMAC = s.cfg.Gateway()
	}
	for i := range ds {
		ds[i].Name = deviceName(set.Names, ds[i].IP, ds[i].MAC)
		ip, _ := netip.ParseAddr(ds[i].IP)
		mac, _ := net.ParseMAC(ds[i].MAC)
		ds[i].Router = (gwIP.IsValid() && ip == gwIP) || (len(gwMAC) > 0 && bytes.Equal(mac, gwMAC))
		if s.cfg.DeviceInfo != nil {
			ds[i].setInfo(s.cfg.DeviceInfo(mac, ip))
		}
		if ds[i].MAC != "" {
			ds[i].Blocked = s.isBlocked(ds[i].MAC)
			s.smartHomeInfo(&ds[i], set)
			s.keptInfo(&ds[i])
			if v, err := policy.Normalize("mac", ds[i].MAC); err == nil {
				ds[i].AllowedSites = set.DeviceAllow[v]
			}
			ds[i].Held = s.isHeld(ip, ds[i].MAC)
			if se, ok := s.signin.sessions.byMAC(ds[i].MAC, s.cfg.Now()); ok {
				ds[i].Session = se.ID
			}
		}
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].LastSeen.After(ds[j].LastSeen) })
	writeJSON(w, http.StatusOK, ds)
}

func (d *Device) setInfo(info devinfo.Info) {
	d.Manufacturer, d.Model, d.Hostname, d.DeviceName, d.OS = info.Manufacturer, info.Model, info.Hostname, info.Name, info.OS
	d.PrivateMAC, d.DHCPVendorClass, d.DHCPFingerprint = info.PrivateMAC, info.DHCPVendor, info.DHCPParams
}

// deviceName is the name given to the device with this IP and MAC: by MAC,
// which survives a new address, or else by IP.
func deviceName(names map[string]string, ip, mac string) string {
	if mac != "" {
		if v, err := policy.Normalize("mac", mac); err == nil && names[settings.NameKey("mac", v)] != "" {
			return names[settings.NameKey("mac", v)]
		}
	}
	if v, err := policy.Normalize("ip", ip); err == nil {
		return names[settings.NameKey("ip", v)]
	}
	return ""
}

// DeviceName is a name given to a device in the app.
type DeviceName struct {
	Type  string `json:"type"` // "ip" or "mac"
	Value string `json:"value"`
	Name  string `json:"name"`
}

const maxNameLen = 64 // characters

func (s *Server) getNames(w http.ResponseWriter, r *http.Request) {
	set, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ns := []DeviceName{}
	for key, name := range set.Names {
		typ, value, _ := strings.Cut(key, " ")
		ns = append(ns, DeviceName{typ, value, name})
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i].Type+ns[i].Value < ns[j].Type+ns[j].Value })
	writeJSON(w, http.StatusOK, ns)
}

// putName names a device, or with an empty name removes its name.
func (s *Server) putName(w http.ResponseWriter, r *http.Request) {
	var body DeviceName
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Name = strings.TrimSpace(body.Name)
	if body.Type != "ip" && body.Type != "mac" {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid device type %q (want ip or mac)", body.Type))
		return
	}
	v, err := policy.Normalize(body.Type, body.Value)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body.Value = v
	if err := checkName(body.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		if body.Name == "" {
			delete(set.Names, settings.NameKey(body.Type, body.Value))
		} else {
			set.Names[settings.NameKey(body.Type, body.Value)] = body.Name
		}
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func checkName(name string) error {
	if !utf8.ValidString(name) {
		return errors.New("name: not valid UTF-8")
	}
	if n := utf8.RuneCountInString(name); n > maxNameLen {
		return fmt.Errorf("name: %d characters, at most %d allowed", n, maxNameLen)
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			return errors.New("name: control characters aren't allowed")
		}
	}
	return nil
}

// blocks returns recent block log entries, oldest first.
func (s *Server) blocks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var since time.Time
	if v := q.Get("since"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "since: want an RFC 3339 time")
			return
		}
		since = t
	}
	var until time.Time
	if v := q.Get("until"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "until: want an RFC 3339 time")
			return
		}
		until = t
	}
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxBlocks {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit: want 1 to %d", maxBlocks))
			return
		}
		limit = n
	}
	user := q.Get("user")

	es := []blocklog.Entry{}
	if s.cfg.BlockLog != "" {
		var err error
		if es, err = readBlocks(s.cfg.BlockLog, since, until, user, limit); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	// Entries from before client_v4 was recorded, or written while the
	// device's IPv4 address wasn't known yet.
	for i := range es {
		if es[i].ClientV4 == "" && !isIPv4(es[i].Client) {
			if v4 := s.preferIPv4(es[i].Client, es[i].MAC); v4 != es[i].Client {
				es[i].ClientV4 = v4
			} else if v4 := s.seenIPv4(es[i].MAC); v4 != "" {
				es[i].ClientV4 = v4
			}
		}
	}
	// The device's name as it is now, for people: names come and go after
	// the entry was written.
	if set, err := settings.Load(s.cfg.SettingsPath); err == nil && len(set.Names) > 0 {
		for i := range es {
			ip := es[i].ClientV4
			if ip == "" {
				ip = es[i].Client
			}
			es[i].ClientName = deviceName(set.Names, ip, es[i].MAC)
		}
	}
	writeJSON(w, http.StatusOK, es)
}

// readBlocks returns the last limit entries of the block log after since and
// before until (zero: no end), oldest first. It reads the log backwards, then
// the one rotated before it, only as far as it needs to.
func readBlocks(path string, since, until time.Time, user string, limit int) ([]blocklog.Entry, error) {
	es := []blocklog.Entry{} // newest first until the end
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	var last os.FileInfo
	old := 0 // entries in a row from before since
	for _, p := range []string{path, path + ".1"} {
		f, err := os.Open(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files = append(files, f)
		fi, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if last != nil && os.SameFile(last, fi) {
			continue // rotated since the first was opened: the same entries
		}
		last = fi
		more, err := linesBackwards(f, fi.Size(), func(line []byte) bool {
			var e blocklog.Entry
			if json.Unmarshal(line, &e) != nil {
				return true
			}
			if !e.Time.After(since) {
				// The rest is older too, except where the clock was set.
				old++
				return old < maxBlocks
			}
			old = 0
			if (!until.IsZero() && !e.Time.Before(until)) || (user != "" && e.User != user) {
				return true
			}
			e.Routine = blocklog.IsRoutine(e)
			es = append(es, e)
			return len(es) < limit
		})
		if err != nil {
			return nil, err
		}
		if !more {
			break
		}
	}
	slices.Reverse(es)
	return es, nil
}

// linesBackwards calls line with each line of the first size bytes of f, last
// one first, until it returns false. It reports whether it got to the start.
func linesBackwards(f io.ReaderAt, size int64, line func([]byte) bool) (bool, error) {
	var rest []byte // the end of a line that starts in an earlier chunk
	for size > 0 {
		n := min(size, blockLogChunk)
		size -= n
		buf := make([]byte, n, n+int64(len(rest)))
		if _, err := f.ReadAt(buf, size); err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		buf = append(buf, rest...)
		for {
			i := bytes.LastIndexByte(buf, '\n')
			if i < 0 {
				break
			}
			if l := buf[i+1:]; len(l) > 0 && !line(l) {
				return false, nil
			}
			buf = buf[:i]
		}
		rest = buf
	}
	return len(rest) == 0 || line(rest), nil
}

// audit records a change to what FLTR blocks, made from the phone that sent
// r, so it can't be made and undone without a trace.
func (s *Server) audit(r *http.Request, change, host, detail string) {
	var client, mac, v4 string
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		addr := ap.Addr().Unmap()
		client = addr.String()
		// The phone's MAC address, so the entry can show its name, and
		// its IPv4 address when it called over IPv6: both mean more to
		// people than an IPv6 address.
		if hw := s.deviceMAC(addr); hw != nil {
			mac = hw.String()
			if !addr.Is4() {
				if v4 = s.preferIPv4(client, mac); v4 == client {
					v4 = s.seenIPv4(mac)
				}
			}
		}
	}
	if p := remotePeer(r); p != "" {
		detail += " (away from home)"
	}
	log.Printf("app API: %s from %s: %s", change, client, oneLine(detail))
	if s.cfg.Audit == nil {
		return
	}
	s.cfg.Audit(blocklog.Entry{
		Time: s.cfg.Now().UTC(), Proto: "app", Client: client, ClientV4: v4, MAC: mac, Class: "Settings", Host: host,
		Reason: blocklog.ReasonChange, Change: change, Detail: detail,
	})
}

// oneLine escapes the control characters in s (a phone's name, a site), so
// what it puts in the process log stays on one line and can't pass for a
// line of its own.
func oneLine(s string) string {
	if !strings.ContainsFunc(s, unicode.IsControl) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1]) // '\n' -> \n
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
