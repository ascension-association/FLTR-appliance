package filter

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
)

// Routers that skip ARP steering on the way back. With ARP steering, a
// device sends its IPv4 through this host, and the router is told the
// device is at this host too, so replies come back the same way. Some
// routers don't go along: their fast path (NAT acceleration, Express
// Forwarding) keeps the device's real MAC address, or they refuse ARP
// changes for devices they know. Replies then go straight to the device,
// connection tracking loses the flows (it never sees a reply), and TCP goes
// unfiltered. fltr notices (see oneway.go in package main) and puts such
// devices in the set snat4, whose forwarded IPv4 is masqueraded to this
// host's address, so the router has to send the replies here. Each entry
// times out unless fltr renews it.

// SNAT4Set is the set, in network protection's table, of the devices whose
// forwarded IPv4 is masqueraded.
const SNAT4Set = "snat4"

// AddSNAT4 adds the set snat4, empty, and the postrouting rule that
// masquerades forwarded IPv4 from its addresses that arrived and leaves on
// iface.
func (b *IPBlocker) AddSNAT4(iface string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	set := &nftables.Set{Table: b.table, Name: SNAT4Set, KeyType: nftables.TypeIPAddr, HasTimeout: true}
	if err := b.conn.AddSet(set, nil); err != nil {
		return fmt.Errorf("add set %s: %w", SNAT4Set, err)
	}
	post := b.conn.AddChain(&nftables.Chain{
		Name:     "postrouting4",
		Table:    b.table,
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPostrouting,
		Priority: nftables.ChainPriorityNATSource,
	})
	// meta nfproto ipv4 iifname iface oifname iface ip saddr @snat4 masquerade
	b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: post, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{2}}, // NFPROTO_IPV4
		&expr.Meta{Key: expr.MetaKeyIIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(iface)},
		&expr.Meta{Key: expr.MetaKeyOIFNAME, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: ifname(iface)},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Counter{},
		&expr.Masq{},
	}})
	if err := b.conn.Flush(); err != nil {
		return fmt.Errorf("add SNAT for one-way devices: %w", err)
	}
	return nil
}

// AddSNAT4Host masquerades addr's forwarded IPv4 for d (see AddSNAT4),
// renewing the time if it's already there. It works from any process, on
// network protection's table tableName.
func AddSNAT4Host(tableName string, addr netip.Addr, d time.Duration) error {
	addr = addr.Unmap()
	if !addr.Is4() {
		return fmt.Errorf("%s isn't an IPv4 address", addr)
	}
	c, err := nftables.New()
	if err != nil {
		return err
	}
	set, err := c.GetSetByName(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName}, SNAT4Set)
	if err != nil {
		return err
	}
	a := addr.As4()
	// Delete first, so the new timeout applies (adding an element that's
	// there keeps its old one).
	_ = c.SetDeleteElements(set, []nftables.SetElement{{Key: a[:]}})
	_ = c.Flush()
	if err := c.SetAddElements(set, []nftables.SetElement{{Key: a[:], Timeout: d}}); err != nil {
		return err
	}
	return c.Flush()
}
