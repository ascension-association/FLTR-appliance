package steer

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/mdlayher/arp"
)

type packet struct {
	op       arp.Operation
	senderHW string
	senderIP netip.Addr
	to       string
}

// clockSteerer is testSteerer with a clock the test moves, keeping every
// packet sent.
func clockSteerer(t *testing.T) (*Steerer, *[]packet, *time.Time) {
	t.Helper()
	s, _ := testSteerer(t)
	var out []packet
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	s.write = func(p *arp.Packet, to net.HardwareAddr) error {
		out = append(out, packet{p.Operation, p.SenderHardwareAddr.String(), p.SenderIP, to.String()})
		return nil
	}
	return s, &out, &now
}

var (
	gwIP   = netip.MustParseAddr("192.168.1.1")
	gwHW   = mustMAC("02:00:00:00:00:01")
	rivalH = mustMAC("02:00:00:00:00:99")
)

func gwPacket(mac net.HardwareAddr) *arp.Packet {
	p, _ := arp.NewPacket(arp.OperationReply, mac, gwIP, mustMAC("02:00:00:00:00:fe"), netip.MustParseAddr("192.168.1.2"))
	return p
}

func TestAddExcluded(t *testing.T) {
	s, out, _ := clockSteerer(t)
	s.exclude, _ = ParseExclusions("192.168.1.20,02:00:00:00:00:21")
	if s.Add(netip.MustParseAddr("192.168.1.20"), mustMAC("02:00:00:00:00:20")) ||
		s.Add(netip.MustParseAddr("192.168.1.21"), mustMAC("02:00:00:00:00:21")) || s.Len() != 0 || len(*out) != 0 {
		t.Fatalf("excluded devices steered: %d, sent %v", s.Len(), *out)
	}

	// A steered device excluded later is handed back to the gateway.
	phone := netip.MustParseAddr("192.168.1.10")
	s.Add(phone, mustMAC("02:00:00:00:00:10"))
	*out = nil
	e, _ := ParseExclusions("02:00:00:00:00:10")
	s.SetExclude(e)
	if s.Len() != 0 {
		t.Fatal("excluded client still steered")
	}
	// The phone hears the gateway's real MAC, the gateway the phone's.
	want := []packet{
		{arp.OperationReply, gwHW.String(), gwIP, "02:00:00:00:00:10"},
		{arp.OperationReply, "02:00:00:00:00:10", phone, gwHW.String()},
	}
	if len(*out) != 2 || (*out)[0] != want[0] || (*out)[1] != want[1] {
		t.Errorf("released with %v, want %v", *out, want)
	}
	// No longer excluded: steered when it next shows up.
	s.SetExclude(nil)
	if !s.Add(phone, mustMAC("02:00:00:00:00:10")) {
		t.Error("client not steered again once no longer excluded")
	}
}

func TestAddFull(t *testing.T) {
	s, _, _ := clockSteerer(t)
	s.subnet = netip.MustParsePrefix("10.0.0.0/20")
	s.selfIP, s.gateway = netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1")
	full := 0
	s.Full = func() { full++ }
	ip := netip.MustParseAddr("10.0.0.10")
	for i := range MaxClients + 5 {
		s.Add(ip, net.HardwareAddr{2, 0, 0, 0, byte(i >> 8), byte(i)})
		ip = ip.Next()
	}
	if s.Len() != MaxClients || full != 1 {
		t.Errorf("steering %d clients, Full called %d times; want %d, once", s.Len(), full, MaxClients)
	}
	// Clients already steered still follow a MAC change.
	if !s.Add(netip.MustParseAddr("10.0.0.10"), mustMAC("02:00:00:00:ff:ff")) {
		t.Error("MAC change ignored when full")
	}
}

func TestRival(t *testing.T) {
	s, out, now := clockSteerer(t)
	var pinned []string
	var rivals []string
	s.PinGateway = func(ip netip.Addr, mac net.HardwareAddr) error {
		pinned = append(pinned, ip.String()+" "+mac.String())
		return nil
	}
	s.UnpinGateway = func(ip netip.Addr) error {
		pinned = append(pinned, "unpin "+ip.String())
		return nil
	}
	s.Rival = func(mac net.HardwareAddr) { rivals = append(rivals, mac.String()) }
	// The rival was steered as an ordinary client, by its own address.
	s.Add(netip.MustParseAddr("192.168.1.99"), rivalH)
	s.Add(netip.MustParseAddr("192.168.1.10"), mustMAC("02:00:00:00:00:10"))

	s.handle(gwPacket(gwHW)) // the gateway answers
	*now = now.Add(time.Minute)
	*out = nil
	s.handle(gwPacket(rivalH)) // and the rival claims its address

	if len(rivals) != 1 || rivals[0] != rivalH.String() {
		t.Fatalf("rivals %v", rivals)
	}
	if len(pinned) != 1 || pinned[0] != "192.168.1.1 "+gwHW.String() {
		t.Errorf("pinned %v, want the gateway at its MAC", pinned)
	}
	if s.Len() != 1 || s.isTarget(netip.MustParseAddr("192.168.1.99")) {
		t.Error("the rival is still steered")
	}
	if len(*out) != 2 || (*out)[0].to != rivalH.String() {
		t.Errorf("rival not released: sent %v", *out)
	}
	// Once only, and the rival isn't steered again.
	s.handle(gwPacket(rivalH))
	if s.Add(netip.MustParseAddr("192.168.1.99"), rivalH) || len(rivals) != 1 || len(pinned) != 1 {
		t.Errorf("rival reported %d times, pinned %v, or steered again", len(rivals), pinned)
	}
	// Our own claims on the gateway's address are ignored.
	s.handle(gwPacket(s.selfMAC))
	if len(rivals) != 1 {
		t.Error("own MAC taken for a rival")
	}

	s.every = time.Hour
	stop := make(chan struct{})
	close(stop)
	s.Run(stop)
	if pinned[len(pinned)-1] != "unpin 192.168.1.1" {
		t.Errorf("gateway not unpinned on stop: %v", pinned)
	}
}

func TestGatewayChanged(t *testing.T) {
	s, out, now := clockSteerer(t)
	s.Rival = func(mac net.HardwareAddr) { t.Errorf("new router %s taken for a rival", mac) }
	s.gwHeard = *now
	newHW := mustMAC("02:00:00:00:00:aa")

	// The router was replaced: the old one hasn't answered in a while.
	*now = now.Add(gwFresh + time.Second)
	*out = nil
	s.handle(gwPacket(newHW))
	if len(*out) != 1 || (*out)[0].op != arp.OperationRequest || (*out)[0].to != "ff:ff:ff:ff:ff:ff" {
		t.Fatalf("gateway not asked by broadcast: %v", *out)
	}
	s.checkClaim()
	if s.gwMAC.String() != gwHW.String() {
		t.Fatal("new MAC adopted before the old gateway had time to answer")
	}
	*now = now.Add(gwVerify)
	s.checkClaim()
	if s.gwMAC.String() != newHW.String() {
		t.Errorf("gateway MAC %s, want the new router's %s", s.gwMAC, newHW)
	}
	// Steering now tells the new router.
	s.Add(netip.MustParseAddr("192.168.1.10"), mustMAC("02:00:00:00:00:10"))
	if last := (*out)[len(*out)-1]; last.to != newHW.String() {
		t.Errorf("steered the gateway at %s", last.to)
	}
}

func TestStaleGatewayRival(t *testing.T) {
	s, _, now := clockSteerer(t)
	var rivals []string
	s.Rival = func(mac net.HardwareAddr) { rivals = append(rivals, mac.String()) }
	*now = now.Add(time.Hour) // nothing heard from the gateway for long

	s.handle(gwPacket(rivalH))
	*now = now.Add(time.Second)
	s.handle(gwPacket(gwHW)) // the gateway answers the broadcast
	s.checkClaim()
	if len(rivals) != 1 || s.gwMAC.String() != gwHW.String() {
		t.Errorf("rivals %v, gateway %s: want the claim taken for a rival", rivals, s.gwMAC)
	}
}

// Replies in the gateway's name to clients, as release sends them, don't
// show the gateway is there.
func TestGatewayHeard(t *testing.T) {
	s, _, now := clockSteerer(t)
	toClient, _ := arp.NewPacket(arp.OperationReply, gwHW, gwIP, mustMAC("02:00:00:00:00:10"), netip.MustParseAddr("192.168.1.10"))
	s.handle(toClient)
	if !s.gwHeard.IsZero() {
		t.Error("a reply to a client counted as the gateway answering")
	}
	ask, _ := arp.NewPacket(arp.OperationRequest, gwHW, gwIP, net.HardwareAddr{0, 0, 0, 0, 0, 0}, netip.MustParseAddr("192.168.1.10"))
	s.handle(ask)
	if !s.gwHeard.Equal(*now) {
		t.Error("the gateway's own request not counted")
	}
	*now = now.Add(time.Minute)
	s.handle(gwPacket(gwHW)) // its answer to this host
	if !s.gwHeard.Equal(*now) {
		t.Error("the gateway's answer to this host not counted")
	}
}

func TestProbeGateway(t *testing.T) {
	s, out, now := clockSteerer(t)
	s.assert()
	s.assert()
	*now = now.Add(gwProbeEvery)
	s.assert()
	n := 0
	for _, p := range *out {
		if p.op == arp.OperationRequest {
			n++
			if p.to != gwHW.String() {
				t.Errorf("probe sent to %s, want the gateway", p.to)
			}
		}
	}
	if n != 2 {
		t.Errorf("gateway asked %d times, want 2 (at start and after %s)", n, gwProbeEvery)
	}
}
