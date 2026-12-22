package firewall

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// A held device (a smart home device that tried to reach many addresses)
// may only reach the internet addresses its own lookups gave it:
//
//	set held4 { type ipv4_addr; }  # held devices' addresses
//	set held6 { type ipv6_addr; }
//	set heldok4 { type ipv4_addr . ipv4_addr; flags timeout; }  # device . server it looked up
//	set heldok6 { type ipv6_addr . ipv6_addr; flags timeout; }
//	chain held {
//		ip daddr 10.0.0.0/8 return  # home and private addresses (and the rest below)
//		...
//		ip saddr . ip daddr @heldok4 return
//		ip6 saddr . ip6 daddr @heldok6 return
//		meta l4proto tcp counter reject with tcp reset
//		counter reject with icmpx admin-prohibited
//	}
//	chain forward {
//		... (after bedtime)
//		ip saddr @held4 jump held
//		ip6 saddr @held6 jump held
//	}

// localPrefixes are never internet addresses: a held device still reaches
// its home network, the router and multicast.
var localPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
	netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
}

// heldSets makes the held sets. Called from Setup.
func (fw *Firewall) heldSets(t *nftables.Table) {
	fw.held4 = &nftables.Set{Table: t, Name: "held4", KeyType: nftables.TypeIPAddr}
	fw.held6 = &nftables.Set{Table: t, Name: "held6", KeyType: nftables.TypeIP6Addr}
	fw.heldOK4 = &nftables.Set{Table: t, Name: "heldok4", Concatenation: true, HasTimeout: true,
		KeyType: nftables.MustConcatSetType(nftables.TypeIPAddr, nftables.TypeIPAddr)}
	fw.heldOK6 = &nftables.Set{Table: t, Name: "heldok6", Concatenation: true, HasTimeout: true,
		KeyType: nftables.MustConcatSetType(nftables.TypeIP6Addr, nftables.TypeIP6Addr)}
	fw.held = map[*nftables.Set][][]byte{}
	fw.elems[fw.heldOK4] = map[string]time.Time{}
	fw.elems[fw.heldOK6] = map[string]time.Time{}
}

// installHeld adds the held sets and chain, and the forward chain's jumps
// to it (rule adds them to forward). Called from install with fw.mu held,
// after the timeout sets (heldok4, heldok6) were restored.
func (fw *Firewall) installHeld(rule func(...expr.Any)) error {
	c, t := fw.conn, fw.table
	for _, s := range []*nftables.Set{fw.held4, fw.held6} {
		var elems []nftables.SetElement
		for _, k := range fw.held[s] {
			elems = append(elems, nftables.SetElement{Key: k})
		}
		if err := c.AddSet(s, elems); err != nil {
			return fmt.Errorf("adding set %s: %w", s.Name, err)
		}
	}
	chain := c.AddChain(&nftables.Chain{Name: "held", Table: t})
	held := func(exprs ...expr.Any) { c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: exprs}) }
	ret := &expr.Verdict{Kind: expr.VerdictReturn}
	for _, p := range localPrefixes {
		nfproto, off, n := byte(unix.NFPROTO_IPV4), uint32(16), uint32(4)
		if p.Addr().Is6() {
			nfproto, off, n = unix.NFPROTO_IPV6, 24, 16
		}
		mask := netip.PrefixFrom(p.Addr(), p.Bits()).Masked().Addr().AsSlice()
		for i := range mask {
			bits := p.Bits() - 8*i
			switch {
			case bits >= 8:
				mask[i] = 0xff
			case bits <= 0:
				mask[i] = 0
			default:
				mask[i] = byte(0xff << (8 - bits))
			}
		}
		held(
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: n},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: n, Mask: mask, Xor: make([]byte, n)},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: p.Masked().Addr().AsSlice()},
			ret,
		)
	}
	for _, v := range []struct {
		set                   *nftables.Set
		nfproto               byte
		saddr, daddr, addrLen uint32
	}{
		{fw.heldOK4, unix.NFPROTO_IPV4, 12, 16, 4},
		{fw.heldOK6, unix.NFPROTO_IPV6, 8, 24, 16},
	} {
		next := uint32(unix.NFT_REG32_00) + v.addrLen/4
		held(
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{v.nfproto}},
			&expr.Payload{DestRegister: unix.NFT_REG32_00, Base: expr.PayloadBaseNetworkHeader, Offset: v.saddr, Len: v.addrLen},
			&expr.Payload{DestRegister: next, Base: expr.PayloadBaseNetworkHeader, Offset: v.daddr, Len: v.addrLen},
			&expr.Lookup{SourceRegister: unix.NFT_REG32_00, SetName: v.set.Name, SetID: v.set.ID},
			ret,
		)
	}
	held(
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Counter{},
		&expr.Reject{Type: unix.NFT_REJECT_TCP_RST},
	)
	held(&expr.Counter{}, &expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED})

	for _, v := range []struct {
		set     *nftables.Set
		nfproto byte
		saddr   uint32
		addrLen uint32
	}{
		{fw.held4, unix.NFPROTO_IPV4, 12, 4},
		{fw.held6, unix.NFPROTO_IPV6, 8, 16},
	} {
		rule(
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{v.nfproto}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: v.saddr, Len: v.addrLen},
			&expr.Lookup{SourceRegister: 1, SetName: v.set.Name, SetID: v.set.ID},
			&expr.Verdict{Kind: expr.VerdictJump, Chain: "held"},
		)
	}
	return nil
}

// SetHeld replaces the held devices' addresses: they may only reach the
// internet addresses AllowHeld lets them. It does nothing when they didn't
// change.
func (fw *Firewall) SetHeld(addrs []netip.Addr) error {
	want := map[*nftables.Set][][]byte{}
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() {
			want[fw.held4] = append(want[fw.held4], a.AsSlice())
		} else if a.Is6() {
			want[fw.held6] = append(want[fw.held6], a.AsSlice())
		}
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	changed := false
	for _, s := range []*nftables.Set{fw.held4, fw.held6} {
		if sameKeys(fw.held[s], want[s]) {
			continue
		}
		changed = true
		fw.conn.FlushSet(s)
		if len(want[s]) > 0 {
			elems := make([]nftables.SetElement, len(want[s]))
			for i, k := range want[s] {
				elems[i] = nftables.SetElement{Key: k}
			}
			if err := fw.conn.SetAddElements(s, elems); err != nil {
				return err
			}
		}
	}
	if !changed {
		return nil
	}
	if err := fw.conn.Flush(); err != nil {
		return fmt.Errorf("setting held devices: %w", err)
	}
	fw.held = want
	return nil
}

// AllowHeld lets a held device at client reach server, an address its
// lookups gave it, for d (renewed by calling again).
func (fw *Firewall) AllowHeld(client netip.Addr, servers []netip.Addr, d time.Duration) error {
	client = client.Unmap()
	var elems4, elems6 []nftables.SetElement
	for _, s := range servers {
		s = s.Unmap()
		switch {
		case client.Is4() && s.Is4():
			elems4 = append(elems4, nftables.SetElement{Key: append(client.AsSlice(), s.AsSlice()...), Timeout: d})
		case client.Is6() && s.Is6():
			elems6 = append(elems6, nftables.SetElement{Key: append(client.AsSlice(), s.AsSlice()...), Timeout: d})
		}
	}
	if len(elems4)+len(elems6) == 0 {
		return nil
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	for _, x := range []struct {
		set   *nftables.Set
		elems []nftables.SetElement
	}{{fw.heldOK4, elems4}, {fw.heldOK6, elems6}} {
		if len(x.elems) == 0 {
			continue
		}
		if err := fw.conn.SetAddElements(x.set, x.elems); err != nil {
			return err
		}
	}
	if err := fw.conn.Flush(); err != nil {
		return fmt.Errorf("allowing held device: %w", err)
	}
	exp := time.Now().Add(d)
	for _, x := range []struct {
		set   *nftables.Set
		elems []nftables.SetElement
	}{{fw.heldOK4, elems4}, {fw.heldOK6, elems6}} {
		for _, e := range x.elems {
			fw.elems[x.set][string(e.Key)] = exp
		}
	}
	return nil
}

// RevokeHeld takes back what AllowHeld let the device at client reach:
// the address passed to another device, which mustn't inherit it.
func (fw *Firewall) RevokeHeld(client netip.Addr) error {
	client = client.Unmap()
	set := fw.heldOK4
	if client.Is6() {
		set = fw.heldOK6
	}
	prefix := string(client.AsSlice())
	fw.mu.Lock()
	defer fw.mu.Unlock()
	var gone []nftables.SetElement
	for k := range fw.elems[set] {
		if len(k) == 2*len(prefix) && k[:len(prefix)] == prefix {
			gone = append(gone, nftables.SetElement{Key: []byte(k)})
		}
	}
	if len(gone) == 0 {
		return nil
	}
	if err := fw.conn.SetDeleteElements(set, gone); err != nil {
		return err
	}
	if err := fw.conn.Flush(); err != nil {
		return fmt.Errorf("revoking held device's sites: %w", err)
	}
	for _, e := range gone {
		delete(fw.elems[set], string(e.Key))
	}
	return nil
}
