package filter

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// IPv6 steering on one cable (see package ra): devices send their IPv6
// traffic to this host because its router advertisements win, and it
// forwards that traffic on to the router out of the same interface. Two
// things keep the traffic here:
//
//   - The kernel would send each device an ICMPv6 redirect pointing it
//     straight at the router (Linux has no send_redirects for IPv6), so
//     redirects are dropped on output.
//   - Replies would go straight from the router to the device, past this
//     host, and connection tracking would then lose TCP flows before their
//     TLS ClientHello. So forwarded IPv6 is masqueraded to this host's own
//     address, and replies come back here (scripts/netns-ra-experiment.sh).
//     Filtering happens in the forward hook, before the rewrite, so per-
//     device rules still see each device's own address.
//
// Masquerading breaks incoming connections to a device (through a port
// opened on the router): its replies leave through this host and come out
// from the wrong address. Devices that need them, such as a NAS or a game
// console, can be exempted from masquerading. Their incoming connections
// then work, but their own outgoing TCP over IPv6 is no longer filtered:
// replies to it go straight from the router to them again.

// EnableIPv6Forwarding turns on IPv6 and IPv6 forwarding for iface, while
// still accepting the router's advertisements there (accept_ra=2), so this
// host keeps its own address and default route.
func EnableIPv6Forwarding(iface string) error {
	writes := []struct{ path, val string }{
		{"net/ipv6/conf/all/disable_ipv6", "0"},
		{"net/ipv6/conf/default/disable_ipv6", "0"},
		{"net/ipv6/conf/" + iface + "/disable_ipv6", "0"},
		{"net/ipv6/conf/" + iface + "/accept_ra", "2"},
		{"net/ipv6/conf/all/forwarding", "1"},
	}
	for _, w := range writes {
		p := filepath.Join(procSys, w.path)
		if err := os.WriteFile(p, []byte(w.val+"\n"), 0o644); err != nil {
			return fmt.Errorf("enable IPv6 forwarding (%s): %w", w.path, err)
		}
	}
	for _, w := range writes {
		b, err := os.ReadFile(filepath.Join(procSys, w.path))
		if err != nil || strings.TrimSpace(string(b)) != w.val {
			return fmt.Errorf("enable IPv6 forwarding: %s did not take effect", w.path)
		}
	}
	return nil
}

// exemptMark marks forwarded IPv6 from devices exempted from masquerading.
const exemptMark = 0x5636

// SteerIPv6 adds the rules IPv6 steering on iface needs: no ICMPv6
// redirects out of this host, and forwarded IPv6 that leaves iface after
// arriving on it masqueraded to this host's address, except from the
// devices in exempt.
func (b *IPBlocker) SteerIPv6(iface string, exempt []net.HardwareAddr) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	set := &nftables.Set{Table: b.table, Name: "steer6_exempt", KeyType: nftables.TypeEtherAddr}
	var elems []nftables.SetElement
	for _, m := range exempt {
		if len(m) == 6 {
			elems = append(elems, nftables.SetElement{Key: []byte(m)})
		}
	}
	if err := b.conn.AddSet(set, elems); err != nil {
		return fmt.Errorf("add set steer6_exempt: %w", err)
	}
	mark := binary.NativeEndian.AppendUint32(nil, exemptMark)
	// meta nfproto ipv6 ether saddr @steer6_exempt meta mark set exemptMark
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 6, Len: 6},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Immediate{Register: 1, Data: mark},
		&expr.Meta{Key: expr.MetaKeyMARK, SourceRegister: true, Register: 1},
	}})
	accept := nftables.ChainPolicyAccept
	out := b.conn.AddChain(&nftables.Chain{
		Name:     "output",
		Table:    b.table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityFilter,
		Policy:   &accept,
	})
	// meta nfproto ipv6 meta l4proto ipv6-icmp icmpv6 type nd-redirect drop
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: out, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10}}, // NFPROTO_IPV6
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{58}}, // ICMPv6
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{137}}, // redirect
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}})

	post := b.conn.AddChain(&nftables.Chain{
		Name:     "postrouting",
		Table:    b.table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	})
	// meta mark exemptMark return
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: post, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: mark},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictReturn},
	}})
	// meta nfproto ipv6 iifname iface oifname iface masquerade
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: post, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10}},
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(iface)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(iface)},
		&expr.Counter{},
		&expr.Masq{},
	}})
	// Neighbor discovery is never to be forwarded: a device's solicitation
	// for the router's DNS address (package dnssteer) would otherwise reach
	// the router, which would answer it. Routers and hosts reject forwarded
	// ones anyway, since their hop limit is no longer 255.
	// meta nfproto ipv6 meta l4proto ipv6-icmp icmpv6 type 133-137 drop
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{58}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 0, Len: 1},
		&expr.Range{Op: expr.CmpOpEq, Register: 1, FromData: []byte{133}, ToData: []byte{137}},
		&expr.Counter{},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}})
	if err := b.conn.Flush(); err != nil {
		return fmt.Errorf("add IPv6 steering rules: %w", err)
	}
	return nil
}

// ifname is an interface name as nftables compares it: NUL-padded to
// IFNAMSIZ.
func ifname(n string) []byte {
	b := make([]byte, 16)
	copy(b, n)
	return b
}
