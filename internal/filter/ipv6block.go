package filter

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Blocking IPv6 on the whole home network (the app's setting, see
// settings.IPv6Blocked) can be switched on and off while network protection
// runs: the forward chain jumps to the chain ipv6block, which is empty
// while IPv6 is allowed and rejects all forwarded IPv6 while it's blocked:
// TCP with a reset, the rest with "administratively prohibited", so
// devices fall back to IPv4 at once rather than after a timeout.
//
// Rejected packets never make it into the conntrack table, where fltr
// looks for devices' IPv6 to tell that IPv6 steering works. So the chain
// also notes each sender's address in the set ipv6_seen for a while
// (IPv6SeenSet), which fltr reads instead.

const (
	ipv6BlockChain = "ipv6block"
	// IPv6SeenSet is the set, in network protection's table, of the
	// addresses forwarded IPv6 was rejected from, while IPv6 is blocked.
	IPv6SeenSet = "ipv6_seen"
	// ipv6SeenFor is how long an address stays in IPv6SeenSet after its
	// last rejected packet.
	ipv6SeenFor = 15 * time.Minute
)

// AddIPv6Switch adds the ipv6block chain, empty (IPv6 allowed), and the
// rule jumping to it at the start of the forward chain.
func (b *IPBlocker) AddIPv6Switch() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ipv6Chain = b.conn.AddChain(&nftables.Chain{Name: ipv6BlockChain, Table: b.table})
	b.ipv6Seen = &nftables.Set{
		Table: b.table, Name: IPv6SeenSet, KeyType: nftables.TypeIP6Addr,
		Dynamic: true, HasTimeout: true, Timeout: ipv6SeenFor,
	}
	if err := b.conn.AddSet(b.ipv6Seen, nil); err != nil {
		return fmt.Errorf("add set %s: %w", IPv6SeenSet, err)
	}
	// meta nfproto ipv6 jump ipv6block, first in the forward chain.
	b.conn.InsertRule(&nftables.Rule{Table: b.table, Chain: b.chain, Exprs: []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{10}},
		&expr.Verdict{Kind: expr.VerdictJump, Chain: ipv6BlockChain},
	}})
	if err := b.conn.Flush(); err != nil {
		return fmt.Errorf("add IPv6 switch: %w", err)
	}
	return nil
}

// SetIPv6Blocked blocks forwarded IPv6 (on) or lets it through again.
func (b *IPBlocker) SetIPv6Blocked(on bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ipv6Chain == nil {
		return fmt.Errorf("IPv6 switch not added")
	}
	b.conn.FlushChain(b.ipv6Chain)
	if on {
		// update @ipv6_seen { ip6 saddr }
		b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.ipv6Chain, Exprs: []expr.Any{
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
			&expr.Dynset{SrcRegKey: 1, SetName: b.ipv6Seen.Name, SetID: b.ipv6Seen.ID,
				Operation: uint32(unix.NFT_DYNSET_OP_UPDATE), Timeout: ipv6SeenFor},
		}})
		// meta l4proto tcp reject with tcp reset
		b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.ipv6Chain, Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{protoTCP}},
			&expr.Counter{},
			&expr.Reject{Type: unix.NFT_REJECT_TCP_RST},
		}})
		// reject with icmpx admin-prohibited
		b.conn.AddRule(&nftables.Rule{Table: b.table, Chain: b.ipv6Chain, Exprs: []expr.Any{
			&expr.Counter{},
			&expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED},
		}})
	}
	if err := b.conn.Flush(); err != nil {
		return fmt.Errorf("switch IPv6 blocking: %w", err)
	}
	return nil
}

// IPv6Seen returns the addresses in network protection's table's
// IPv6SeenSet: those forwarded IPv6 was rejected from lately. It reads the
// table named tableName from any process.
func IPv6Seen(tableName string) ([]netip.Addr, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, err
	}
	set, err := c.GetSetByName(&nftables.Table{Family: nftables.TableFamilyINet, Name: tableName}, IPv6SeenSet)
	if err != nil {
		return nil, err
	}
	elems, err := c.GetSetElements(set)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(elems))
	for _, e := range elems {
		if a, ok := netip.AddrFromSlice(e.Key); ok {
			out = append(out, a)
		}
	}
	return out, nil
}
