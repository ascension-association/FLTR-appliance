package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/network"
)

// Protection states, as GET /status reports them (see api.Protection).
const (
	protStarting = "starting"
	protSteering = "steering"
	protBridge   = "bridge"
	protWaiting  = "waiting"
	protOff      = "off"
	protManual   = "manual"
)

// Event kinds besides the states above.
const (
	eventRouterSide = "router_side"
	eventOffline    = "offline"
	eventRequest    = "request"
	eventNight      = "night_activity" // a person's device was busy late at night
	eventIPv6       = "ipv6"           // the router offers IPv6, a way around FLTR
	eventIPv6Off    = "ipv6_off"       // and stopped
)

var protMessages = map[string]string{
	protStarting: "FLTR is starting up.",
	protSteering: "FLTR is protecting the devices on your home network.",
	protBridge:   "FLTR sits between your router and your devices, and protects every device connected through it.",
	protWaiting:  "FLTR isn't protecting your home network. Check that its cable goes to your router.",
	protOff:      "Network protection is turned off in FLTR's settings.",
	protManual:   "Network protection is running with the settings FLTR was given.",
}

const (
	maxEvents = 50
	// aliveEvery is how often the heartbeat file is rewritten, and
	// offlineMin how long a gap in it must be to report the appliance was off:
	// longer than a restart for an update takes.
	aliveEvery = time.Minute
	offlineMin = 5 * time.Minute
)

// protection keeps what network protection covers, and the events worth
// telling the parent about, for the app API. With a directory, events
// survive restarts, and a heartbeat file there shows how long the appliance was
// off or unplugged.
type protection struct {
	dir string // "" keeps everything in memory
	now func() time.Time

	mu        sync.Mutex
	cur       api.Protection
	events    []api.Event // oldest first
	nextID    int64
	placed    bool      // network protection has run somewhere since start
	aliveAt   time.Time // when the heartbeat was last written
	offSince  time.Time // the heartbeat from before this start, until checked
	routerMsg bool      // a router_side event was sent and the appliance hasn't been in bridge mode since
	steer6    bool      // network protection steers IPv6 too (-steer6); see ipv6
}

// state returns the state network protection is in.
func (p *protection) state() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cur.State
}

// eventOneWay is a device found with one-way traffic (see oneWay).
const eventOneWay = "one_way"

// network turns what network protection reports about the home network
// into an event. It restarts now and then and reports the same again, so
// an event already there with the same message is kept as it is, not
// repeated.
func (p *protection) network(e network.NetEvent) {
	var msg string
	switch e.Kind {
	case network.EventSteerConflict:
		msg = "Another device on your home network (" + e.MAC + ") is also redirecting devices' traffic through itself, the way FLTR does: " +
			"perhaps another filtering or parental-control device, or a router or extender feature. " +
			"FLTR leaves that device alone and keeps protecting the others, but devices it steers may go around FLTR. " +
			"Turn off the other device's filtering, or connect FLTR between your router and your devices."
	case network.EventLargeNetwork:
		if e.Full {
			msg = fmt.Sprintf("FLTR is protecting %d devices, the most it can. Devices that join beyond that aren't protected.", e.Hosts)
			break
		}
		msg = fmt.Sprintf("Your home network (%s) has %d addresses, more than FLTR searches for devices. "+
			"FLTR protects each device once it joins the network or reconnects, so some may go unprotected until then. "+
			"Setting your router's network to 255.255.255.0 (254 addresses), or connecting FLTR between your router and your devices, protects every device at once.",
			e.Subnet, e.Hosts)
	default:
		log.Printf("network protection reported an unknown event %q", e.Kind)
		return
	}
	p.update(e.Kind, func(old api.Event) bool { return old.Message == msg }, func(ev *api.Event) { ev.Message = msg })
}

// setSteer6 records that network protection steers IPv6 too when steering
// (network -steer6), so ipv6's device count is then the devices that get
// around it (see steer6Check), not all the devices using IPv6.
func (p *protection) setSteer6(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.steer6 = on
}

func newProtection(dir string, now func() time.Time) *protection {
	p := &protection{dir: dir, now: now, nextID: 1}
	p.cur = api.Protection{State: protStarting, Since: now(), Message: protMessages[protStarting]}
	if dir == "" {
		return p
	}
	if b, err := os.ReadFile(p.eventsPath()); err == nil {
		if err := json.Unmarshal(b, &p.events); err != nil {
			log.Printf("protection events: %v (starting over)", err)
			p.events = nil
		}
	}
	for _, e := range p.events {
		p.nextID = max(p.nextID, e.ID+1)
	}
	if b, err := os.ReadFile(p.alivePath()); err == nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b))); err == nil {
			p.offSince = t
		}
	}
	return p
}

func (p *protection) eventsPath() string { return filepath.Join(p.dir, "events.json") }
func (p *protection) alivePath() string  { return filepath.Join(p.dir, "alive") }

// set records the state network protection is in. A change after it first
// ran somewhere is an event.
func (p *protection) set(state string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if state == p.cur.State {
		return
	}
	prev, wasPlaced := p.cur.State, p.placed
	p.cur = api.Protection{State: state, Since: p.now(), Message: protMessages[state]}
	switch state {
	case protSteering, protBridge:
		p.placed = true
	}
	if state == protBridge {
		p.routerMsg = false
	}
	if !wasPlaced && state != protWaiting {
		return // starting up: nothing changed for the parent
	}
	msg := protMessages[state]
	switch {
	case state == protSteering && prev == protBridge:
		msg = "One of FLTR's cables was unplugged or devices were connected straight to your router, so FLTR now steers your devices' traffic through itself. They're still protected."
	case state == protSteering && prev == protWaiting:
		msg = "FLTR is protecting your home network again."
	case state == protBridge:
		msg = "FLTR now sits between your router and your devices, and protects every device connected through it."
	case state == protWaiting && wasPlaced:
		msg = "FLTR stopped protecting your home network. Check that its cable goes to your router."
	}
	p.addLocked(api.Event{Kind: state, Message: msg})
}

// routerSide records that both ports are in use while devices are
// connected straight to the router, once until the appliance is next in bridge
// mode.
func (p *protection) routerSide(s bridgeState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.routerMsg {
		return
	}
	p.routerMsg = true
	p.addLocked(api.Event{
		Kind: eventRouterSide,
		Message: "Both of FLTR's ports are in use, but some devices are connected straight to your router (by cable or its Wi-Fi). " +
			"FLTR keeps protecting all of them, including any on its second port.",
	})
}

// request records a request from FLTR's page for the parent (api.Config.Notify).
func (p *protection) request(message, requestID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.addLocked(api.Event{Kind: eventRequest, Message: message, RequestID: requestID})
}

// ipv6 records whether the router offers IPv6 (on), and how many devices
// were seen using it: an event when that lets devices around FLTR, and when
// it stops. In bridge mode it doesn't: IPv6 crosses the appliance and is filtered
// like IPv4 (see the network -ipv6 flag). Whether it was last reported comes
// from the saved events, so a restart doesn't repeat it.
func (p *protection) ipv6(on bool, devices int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	reported := false
	for _, e := range slices.Backward(p.events) {
		if e.Kind == eventIPv6 || e.Kind == eventIPv6Off {
			reported = e.Kind == eventIPv6
			break
		}
	}
	bridged := p.cur.State == protBridge
	// Steering IPv6, devices counts the ones that get around it: none, and
	// IPv6 goes through FLTR.
	steered := p.steer6 && !bridged && devices == 0
	around := on && !bridged && !steered
	if around == reported {
		return
	}
	if !around {
		msg := "Your router stopped offering IPv6, so devices can no longer use it to get around FLTR."
		switch {
		case on && bridged:
			msg = "FLTR now sits between your router and your devices, so their IPv6 traffic goes through FLTR too, and is filtered."
		case on:
			msg = "Your devices' IPv6 traffic now goes through FLTR too, and is filtered."
		}
		p.addLocked(api.Event{Kind: eventIPv6Off, Message: msg})
		return
	}
	msg := "Your router offers IPv6 on your home network. IPv6 doesn't go through FLTR, so devices can use it to get around FLTR."
	switch {
	case p.steer6 && devices == 1:
		msg = "Your router offers IPv6, and 1 device uses it without going through FLTR, so it can get around FLTR."
	case p.steer6:
		msg = fmt.Sprintf("Your router offers IPv6, and %d devices use it without going through FLTR, so they can get around FLTR.", devices)
	case devices == 1:
		msg = "Your router offers IPv6, and 1 device is using it. IPv6 doesn't go through FLTR, so that device can get around FLTR."
	case devices > 1:
		msg = fmt.Sprintf("Your router offers IPv6, and %d devices are using it. IPv6 doesn't go through FLTR, so they can get around FLTR.", devices)
	}
	p.addLocked(api.Event{Kind: eventIPv6, Message: msg + " Turn off IPv6 in your router's settings, or connect FLTR between your router and your devices."})
}

// notice records an event of kind with message.
func (p *protection) notice(kind, message string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.addLocked(api.Event{Kind: kind, Message: message})
}

// heartbeat keeps the heartbeat file current, and on the first call after
// a start, reports how long the appliance was off. A clock behind the last
// heartbeat (not yet set after boot) defers both until it catches up.
func (p *protection) heartbeat() {
	if p.dir == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if !p.offSince.IsZero() {
		if !now.After(p.offSince) {
			return
		}
		if gap := now.Sub(p.offSince); gap >= offlineMin {
			from, to := p.offSince, now
			p.addLocked(api.Event{
				Kind:    eventOffline,
				Message: fmt.Sprintf("FLTR was off or unplugged for %s, so your devices weren't protected during that time.", roughly(gap)),
				From:    &from,
				To:      &to,
			})
		}
		p.offSince = time.Time{}
	}
	if now.Sub(p.aliveAt) < aliveEvery {
		return
	}
	if err := writeFileAtomic(p.alivePath(), []byte(now.UTC().Format(time.RFC3339)+"\n")); err != nil {
		log.Printf("protection heartbeat: %v", err)
		return
	}
	p.aliveAt = now
}

// addLocked appends e, keeping the last maxEvents, and saves them.
func (p *protection) addLocked(e api.Event) {
	e.ID, e.Time = p.nextID, p.now()
	p.nextID++
	p.events = append(p.events, e)
	if len(p.events) > maxEvents {
		p.events = slices.Clone(p.events[len(p.events)-maxEvents:])
	}
	log.Printf("protection event: %s: %s", e.Kind, e.Message)
	p.saveLocked()
}

// update changes the newest event of kind that match accepts, keeping its
// ID and time (so the app doesn't alert about it again), or adds a new one
// that update fills in.
func (p *protection) update(kind string, match func(api.Event) bool, update func(*api.Event)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := len(p.events) - 1; i >= 0; i-- {
		if p.events[i].Kind == kind && match(p.events[i]) {
			update(&p.events[i])
			p.saveLocked()
			return
		}
	}
	e := api.Event{Kind: kind}
	update(&e)
	p.addLocked(e)
}

func (p *protection) saveLocked() {
	if p.dir == "" {
		return
	}
	b, err := json.Marshal(p.events)
	if err == nil {
		err = writeFileAtomic(p.eventsPath(), b)
	}
	if err != nil {
		log.Printf("saving protection events: %v", err)
	}
}

// report is api.Config.Protection: the state, and the events newest first.
func (p *protection) report() (api.Protection, []api.Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	evs := slices.Clone(p.events)
	slices.Reverse(evs)
	return p.cur, evs
}

// roughly says how long d is, for the parent.
func roughly(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "about 1 " + unit
		}
		return fmt.Sprintf("about %d %ss", n, unit)
	}
	switch {
	case d < time.Hour:
		return plural(max(1, int(d.Round(time.Minute)/time.Minute)), "minute")
	case d < 48*time.Hour:
		return plural(int(d.Round(time.Hour)/time.Hour), "hour")
	default:
		return plural(int(d.Round(24*time.Hour)/(24*time.Hour)), "day")
	}
}

func writeFileAtomic(path string, b []byte) error {
	return atomicfile.Write(path, b, 0o600)
}
