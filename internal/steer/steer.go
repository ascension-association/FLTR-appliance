// Package steer implements targeted ARP steering: it redirects selected
// client devices' traffic through this host (which then forwards it on to the
// real gateway) so that filtering rules can be applied in-path.
//
// This is the non-destructive, "inline filter" model. It deliberately does NOT
// exhaust or disable the existing DHCP server or gateway; the real router keeps
// running and this host forwards every packet it receives. If forwarding is
// off, do not run this: steering without forwarding would black-hole the
// managed clients.
package steer

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/mdlayher/arp"
)

// MaxClients is the most clients a Steerer manages. Each costs two ARP
// packets every interval; a home network rarely has a tenth as many.
const MaxClients = 1024

const (
	// gwProbeEvery is how often the gateway is asked for its own address,
	// so its MAC is known to still be in use (see Steerer.fromGateway).
	gwProbeEvery = 30 * time.Second
	// gwFresh is how recently the gateway must have answered for another
	// MAC claiming its address to be a rival rather than a new router.
	gwFresh = 90 * time.Second
	// gwVerify is how long a new MAC claiming the gateway's address waits
	// for the known gateway to answer before it's taken as a new router.
	gwVerify = 5 * time.Second
)

// Target is a client device to steer through this host.
type Target struct {
	IP  netip.Addr
	MAC net.HardwareAddr // resolved at startup
}

// Steerer maintains ARP cache entries on managed clients and on the gateway so
// that both believe this host owns the other end's IP. Clients can be added
// while it runs (Add, Watch).
type Steerer struct {
	iface   *net.Interface
	selfMAC net.HardwareAddr
	selfIP  netip.Addr
	subnet  netip.Prefix
	gateway netip.Addr
	gwMAC   net.HardwareAddr
	targets []*Target
	every   time.Duration
	exclude *Exclusions

	// Seen, if set, is told every client this steers or hears announce
	// itself (see Known).
	Seen func(ip netip.Addr, mac net.HardwareAddr)
	// Rival, if set, is told about each device found claiming the
	// gateway's address while the gateway still answers: another device
	// steering traffic the way this one does (see fromGateway).
	Rival func(mac net.HardwareAddr)
	// Full, if set, is told once that a client wasn't steered because
	// MaxClients are.
	Full func()
	// PinGateway and UnpinGateway, if set, fix this host's own neighbor
	// entry for the gateway at its MAC, and undo that. A rival steering
	// this host too would otherwise point it at the rival, which forwards
	// back here: a loop.
	PinGateway   func(ip netip.Addr, mac net.HardwareAddr) error
	UnpinGateway func(ip netip.Addr) error

	client *arp.Client
	// write sends an ARP packet; it is client.WriteTo except in tests.
	write func(p *arp.Packet, to net.HardwareAddr) error
	// now is time.Now, except in tests.
	now func() time.Time
	mu  sync.Mutex

	gwHeard   time.Time // when the gateway's MAC last claimed its address
	gwProbed  time.Time // when the gateway was last asked
	candidate *gwClaim  // another MAC claiming the gateway's address, being checked
	rivals    map[string]bool
	pinned    bool
	full      bool
}

// gwClaim is a MAC other than the gateway's that claimed its address.
type gwClaim struct {
	mac net.HardwareAddr
	at  time.Time
}

func (s *Steerer) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// Config configures a Steerer.
type Config struct {
	Interface string        // e.g. "eth0"
	Gateway   netip.Addr    // the real router this host forwards to
	Targets   []netip.Addr  // client IPs to manage; resolved by New
	Known     []Target      // clients to manage whose MACs are already known
	Interval  time.Duration // re-assertion interval (0 => 2s)
	// Exclude are devices never steered. Known clients among them are
	// handed back to the gateway at once, in case they were steered
	// before a restart.
	Exclude *Exclusions
}

// New resolves the interface and the MACs of the gateway and every target.
func New(cfg Config) (*Steerer, error) {
	ifi, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", cfg.Interface, err)
	}
	c, err := arp.Dial(ifi)
	if err != nil {
		return nil, fmt.Errorf("arp dial: %w", err)
	}
	interval := cfg.Interval
	if interval == 0 {
		interval = 2 * time.Second
	}
	subnet, self, err := ifaceIPv4Prefix(ifi)
	if err != nil {
		c.Close()
		return nil, err
	}
	s := &Steerer{
		iface:   ifi,
		selfMAC: ifi.HardwareAddr,
		selfIP:  self,
		subnet:  subnet.Masked(),
		gateway: cfg.Gateway,
		every:   interval,
		exclude: cfg.Exclude,
		client:  c,
		write:   c.WriteTo,
	}

	s.client.SetDeadline(time.Now().Add(5 * time.Second))
	s.gwMAC, err = s.client.Resolve(cfg.Gateway)
	if err != nil {
		return nil, fmt.Errorf("resolve gateway %s: %w", cfg.Gateway, err)
	}
	s.gwHeard = s.clock()

	for _, ip := range cfg.Targets {
		if s.exclude.Has(ip, nil) {
			log.Printf("steer: not steering %s: excluded", ip)
			continue
		}
		s.client.SetDeadline(time.Now().Add(5 * time.Second))
		mac, err := s.client.Resolve(ip)
		if err != nil {
			log.Printf("steer: skipping %s: resolve failed: %v", ip, err)
			continue
		}
		if s.exclude.Has(ip, mac) {
			log.Printf("steer: not steering %s (%s): excluded", ip, mac)
			continue
		}
		s.targets = append(s.targets, &Target{IP: ip, MAC: mac})
		log.Printf("steer: managing %s (%s)", ip, mac)
	}
	s.client.SetDeadline(time.Time{})
	if len(cfg.Targets) > 0 && len(s.targets) == 0 {
		return nil, fmt.Errorf("no reachable targets")
	}
	for _, t := range cfg.Known {
		if s.exclude.Has(t.IP, t.MAC) {
			// It may still be steered from before a restart.
			s.release(&t)
			log.Printf("steer: not steering %s (%s): excluded", t.IP, t.MAC)
			continue
		}
		if len(s.targets) >= MaxClients {
			s.noteFull()
			break
		}
		s.targets = append(s.targets, &Target{IP: t.IP, MAC: t.MAC})
		log.Printf("steer: managing %s (%s)", t.IP, t.MAC)
	}
	return s, nil
}

// Len returns the number of managed clients.
func (s *Steerer) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.targets)
}

// Add starts managing the client ip at mac, or updates its MAC, and steers
// it at once. It ignores addresses outside the interface's subnet, this
// host, the gateway and excluded devices, and reports whether anything
// changed.
func (s *Steerer) Add(ip netip.Addr, mac net.HardwareAddr) bool {
	if !s.manageable(ip) || len(mac) != 6 || bytes.Equal(mac, s.selfMAC) {
		return false
	}
	s.mu.Lock()
	if bytes.Equal(mac, s.gwMAC) {
		s.mu.Unlock()
		return false
	}
	t := s.find(ip)
	if s.exclude.Has(ip, mac) || s.rivals[mac.String()] {
		if t != nil {
			// Its MAC changed to an excluded one, or it was excluded since.
			s.drop(t)
			log.Printf("steer: no longer steering %s (%s): excluded", ip, mac)
		}
		s.mu.Unlock()
		return false
	}
	switch {
	case t == nil && len(s.targets) >= MaxClients:
		s.mu.Unlock()
		s.noteFull()
		return false
	case t == nil:
		t = &Target{IP: ip, MAC: slices.Clone(mac)}
		s.targets = append(s.targets, t)
		log.Printf("steer: managing new client %s (%s)", ip, mac)
	case !bytes.Equal(t.MAC, mac):
		log.Printf("steer: client %s moved from %s to %s", ip, t.MAC, mac)
		t.MAC = slices.Clone(mac)
	default:
		s.mu.Unlock()
		return false
	}
	s.assertOne(t)
	s.mu.Unlock()
	return true
}

// noteFull logs and reports once that MaxClients are steered.
func (s *Steerer) noteFull() {
	s.mu.Lock()
	first := !s.full
	s.full = true
	s.mu.Unlock()
	if !first {
		return
	}
	log.Printf("steer: already steering %d clients, the most it does; more aren't steered", MaxClients)
	if s.Full != nil {
		s.Full()
	}
}

func (s *Steerer) seen(ip netip.Addr, mac net.HardwareAddr) {
	if s.Seen != nil {
		s.Seen(ip, mac)
	}
}

func (s *Steerer) isTarget(ip netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.find(ip) != nil
}

// manageable reports whether ip is a client address on this subnet.
func (s *Steerer) manageable(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Is4() && s.subnet.Contains(ip) && isUnicastHost(ip, s.subnet) && ip != s.selfIP && ip != s.gateway
}

// find returns the target with ip. Called with s.mu held.
func (s *Steerer) find(ip netip.Addr) *Target {
	for _, t := range s.targets {
		if t.IP == ip {
			return t
		}
	}
	return nil
}

// drop stops steering t and hands it back to the gateway. Called with s.mu held.
func (s *Steerer) drop(t *Target) {
	s.targets = slices.DeleteFunc(s.targets, func(x *Target) bool { return x == t })
	s.release(t)
}

// SetExclude replaces the devices never steered, and hands back to the
// gateway any steered client now among them. One no longer excluded is
// steered again when it next announces itself or answers a scan.
func (s *Steerer) SetExclude(e *Exclusions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.exclude = e
	for _, t := range slices.Clone(s.targets) {
		if e.Has(t.IP, t.MAC) {
			s.drop(t)
			log.Printf("steer: no longer steering %s (%s): excluded", t.IP, t.MAC)
		}
	}
}

// Watch adds clients as they announce themselves: devices joining the
// network broadcast ARP for their own address (RFC 5227) and for the
// gateway, which this reads. It also watches who claims the gateway's
// address. It returns when the Steerer is closed.
func (s *Steerer) Watch() {
	for {
		p, f, err := s.client.Read()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(100 * time.Millisecond) // e.g. a malformed packet
			continue
		}
		// The socket can also see what this host sends.
		if f != nil && bytes.Equal(f.Source, s.selfMAC) {
			continue
		}
		s.handle(p)
	}
}

// handle acts on one ARP packet heard on the network.
func (s *Steerer) handle(p *arp.Packet) {
	// Probes (sender 0.0.0.0) only ask whether an address is free;
	// the announcement that follows has the sender's address.
	if p.SenderIP.IsUnspecified() {
		return
	}
	if p.SenderIP == s.gateway {
		// Only the gateway's own questions, and its answers to this
		// host, show it's there: release sends replies to clients in its
		// name, which the socket may see.
		s.fromGateway(p.SenderHardwareAddr, p.Operation == arp.OperationRequest || p.TargetIP == s.selfIP)
		return
	}
	if s.Add(p.SenderIP, p.SenderHardwareAddr) || s.isTarget(p.SenderIP) {
		s.seen(p.SenderIP, p.SenderHardwareAddr)
	}
}

// fromGateway handles an ARP packet that claims the gateway's address from
// mac. From the gateway's own MAC, it shows the gateway is still there. From
// another MAC, it's either a new router or a rival: another device steering
// traffic the way this one does, which claims the gateway's address to the
// devices it steers, this host included if it steers everything.
//
// A claim while the gateway answered recently is a rival: it's no longer
// steered, this host keeps using the gateway directly (PinGateway), and
// Rival hears about it. Otherwise the gateway is asked once more, and if
// it stays silent for gwVerify (see checkClaim), the new MAC is the router.
//
// alive says the packet is one the gateway itself would send (see handle).
func (s *Steerer) fromGateway(mac net.HardwareAddr, alive bool) {
	if len(mac) != 6 || bytes.Equal(mac, s.selfMAC) {
		return
	}
	s.mu.Lock()
	now := s.clock()
	switch {
	case bytes.Equal(mac, s.gwMAC):
		if alive {
			s.gwHeard = now
		}
	case s.rivals[mac.String()]:
	case now.Sub(s.gwHeard) < gwFresh:
		s.mu.Unlock()
		s.rival(mac)
		return
	case s.candidate == nil:
		s.candidate = &gwClaim{mac: slices.Clone(mac), at: now}
		s.probeGateway(true)
	}
	s.mu.Unlock()
}

// checkClaim settles a pending claim on the gateway's address: a rival if the
// gateway answered since, the new router if it didn't within gwVerify.
func (s *Steerer) checkClaim() {
	s.mu.Lock()
	c := s.candidate
	if c == nil {
		s.mu.Unlock()
		return
	}
	now := s.clock()
	switch {
	case s.gwHeard.After(c.at):
		s.candidate = nil
		s.mu.Unlock()
		s.rival(c.mac)
	case now.Sub(c.at) >= gwVerify:
		s.candidate = nil
		log.Printf("steer: the gateway %s moved from %s to %s (a new router?)", s.gateway, s.gwMAC, c.mac)
		s.gwMAC, s.gwHeard = c.mac, now
		// Clients steered so far are told about the new MAC on the next
		// round, which goes to it.
		pinned := s.pinned
		s.mu.Unlock()
		if pinned && s.PinGateway != nil {
			if err := s.PinGateway(s.gateway, c.mac); err != nil {
				log.Printf("steer: pinning the gateway: %v", err)
			}
		}
	default:
		s.mu.Unlock()
	}
}

// rival records a device steering traffic itself: stop steering it, keep
// this host pointed at the real gateway, and report it.
func (s *Steerer) rival(mac net.HardwareAddr) {
	s.mu.Lock()
	if s.rivals[mac.String()] {
		s.mu.Unlock()
		return
	}
	if s.rivals == nil {
		s.rivals = map[string]bool{}
	}
	s.rivals[mac.String()] = true
	for _, t := range slices.Clone(s.targets) {
		if bytes.Equal(t.MAC, mac) {
			s.drop(t)
		}
	}
	pin := !s.pinned && s.PinGateway != nil
	s.pinned = s.pinned || pin
	gwMAC := slices.Clone(s.gwMAC)
	s.mu.Unlock()

	log.Printf("steer: %s also claims the gateway %s (at %s): another device is steering traffic; not steering it, and forwarding straight to the gateway", mac, s.gateway, gwMAC)
	if pin {
		if err := s.PinGateway(s.gateway, gwMAC); err != nil {
			log.Printf("steer: pinning the gateway: %v", err)
		}
	}
	if s.Rival != nil {
		s.Rival(mac)
	}
}

// probeGateway asks the gateway for its own address, so its answer shows it's
// still there: at its MAC directly, or by broadcast to anyone who has it.
// Called with s.mu held.
func (s *Steerer) probeGateway(broadcast bool) {
	s.gwProbed = s.clock()
	to := s.gwMAC
	if broadcast {
		to = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}
	p, err := arp.NewPacket(arp.OperationRequest, s.selfMAC, s.selfIP, net.HardwareAddr{0, 0, 0, 0, 0, 0}, s.gateway)
	if err != nil {
		return
	}
	if err := s.write(p, to); err != nil {
		log.Printf("steer: asking the gateway: %v", err)
	}
}

// reply sends an unsolicited ARP reply claiming senderIP lives at s.selfMAC,
// delivered to dstHW/dstIP.
func (s *Steerer) reply(senderIP netip.Addr, dstHW net.HardwareAddr, dstIP netip.Addr) error {
	p, err := arp.NewPacket(arp.OperationReply, s.selfMAC, senderIP, dstHW, dstIP)
	if err != nil {
		return err
	}
	return s.write(p, dstHW)
}

// assert pushes one round of ARP entries to every managed client and the
// gateway, and checks on the gateway.
func (s *Steerer) assert() {
	s.checkClaim()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.targets {
		s.assertOne(t)
	}
	if s.clock().Sub(s.gwProbed) >= gwProbeEvery {
		s.probeGateway(false)
	}
}

// assertOne pushes the ARP entries for one client. Called with s.mu held.
func (s *Steerer) assertOne(t *Target) {
	// Tell the client: gateway is at our MAC.
	if err := s.reply(s.gateway, t.MAC, t.IP); err != nil {
		log.Printf("steer: client %s: %v", t.IP, err)
	}
	// Tell the gateway: client is at our MAC.
	if err := s.reply(t.IP, s.gwMAC, s.gateway); err != nil {
		log.Printf("steer: gateway for %s: %v", t.IP, err)
	}
}

// Run asserts steering entries every interval until stop is closed.
func (s *Steerer) Run(stop <-chan struct{}) {
	t := time.NewTicker(s.every)
	defer t.Stop()
	s.assert()
	for {
		select {
		case <-stop:
			s.restore()
			return
		case <-t.C:
			s.assert()
		}
	}
}

// release sends correct ARP mappings for one client: the client learns the
// gateway's real MAC, and the gateway the client's. Called with s.mu held,
// or before the Steerer runs.
func (s *Steerer) release(t *Target) {
	if p, err := arp.NewPacket(arp.OperationReply, s.gwMAC, s.gateway, t.MAC, t.IP); err == nil {
		_ = s.write(p, t.MAC)
	}
	if p, err := arp.NewPacket(arp.OperationReply, t.MAC, t.IP, s.gwMAC, s.gateway); err == nil {
		_ = s.write(p, s.gwMAC)
	}
}

// restore sends correct ARP mappings so clients and gateway recover quickly
// instead of waiting for their caches to time out when we stop, and undoes
// PinGateway.
func (s *Steerer) restore() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.targets {
		s.release(t)
	}
	log.Printf("steer: restored %d client(s)", len(s.targets))
	if s.pinned && s.UnpinGateway != nil {
		if err := s.UnpinGateway(s.gateway); err != nil {
			log.Printf("steer: unpinning the gateway: %v", err)
		}
		s.pinned = false
	}
}

// Close releases the ARP socket.
func (s *Steerer) Close() error { return s.client.Close() }
