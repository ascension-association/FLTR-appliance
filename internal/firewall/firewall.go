// Package firewall installs gk-fltr's nftables table and blocks flows in it.
//
// The table is self-contained and does not touch other tables:
//
//	table inet <name> {
//		set block4 { type inet_proto . ipv4_addr . inet_service . ipv4_addr . inet_service; flags timeout; }
//		set block6 { type inet_proto . ipv6_addr . inet_service . ipv6_addr . inet_service; flags timeout; }
//		set meter4 { ...; flags timeout; counter; }  # flows admitted under an allowance
//		set meter6 { ...; flags timeout; counter; }
//		set allow4 { ... }  # queue mode only
//		set allow6 { ... }  # queue mode only
//		set curfew_mac { type ether_addr; counter; }  # devices at bedtime
//		set curfew4 { type ipv4_addr; }
//		set curfew6 { type ipv6_addr; }
//		set pause_on { type ct_dir; }  # "original" while the home is paused
//		set pause_exempt { type ether_addr; }  # router, parents' phones, smart home
//		chain forward {
//			type filter hook forward priority <prio>; policy accept;
//			# Bedtime: no internet at all for these devices, open connections
//			# included (rejected before anything else can accept them).
//			ether saddr @curfew_mac counter reject with icmpx admin-prohibited
//			ip saddr @curfew4 reject with icmpx admin-prohibited
//			ip daddr @curfew4 drop
//			... (same for ipv6 / @curfew6)
//			# Held devices (see held.go).
//			ip saddr @held4 jump held
//			ip6 saddr @held6 jump held
//			# Home paused: no device but the exempt ones starts or keeps a
//			# connection going (replies still come back to exempt devices).
//			# TCP gets a reset, so open connections end at once rather than hang.
//			meta l4proto tcp  ct direction @pause_on ether saddr != @pause_exempt counter reject with tcp reset
//			meta l4proto != tcp ct direction @pause_on ether saddr != @pause_exempt counter reject with icmpx admin-prohibited
//			# client -> server packets of blocked flows
//			meta l4proto tcp  meta l4proto . ip saddr . th sport . ip daddr . th dport @block4 counter reject with tcp reset
//			meta l4proto != tcp meta l4proto . ip saddr . th sport . ip daddr . th dport @block4 counter reject with icmpx admin-prohibited
//			# server -> client packets of blocked flows
//			meta l4proto tcp  meta l4proto . ip daddr . th dport . ip saddr . th sport @block4 counter reject with tcp reset
//			meta l4proto != tcp meta l4proto . ip daddr . th dport . ip saddr . th sport @block4 counter drop
//			... (same for ipv6 / @block6)
//
//			# Metered flows are counted per flow and skip classification.
//			meta l4proto . ip saddr . th sport . ip daddr . th dport @meter4 accept
//			meta l4proto . ip daddr . th dport . ip saddr . th sport @meter4 accept
//			... (same for ipv6 / @meter6)
//
//			# Queue mode: flows already allowed skip the queue ...
//			meta l4proto . ip saddr . th sport . ip daddr . th dport @allow4 accept
//			meta l4proto . ip daddr . th dport . ip saddr . th sport @allow4 accept
//			... (same for ipv6 / @allow6)
//			# ... and the first packets of every other connection wait for gk-fltr.
//			# With FailOpen the queue rules also get "bypass".
//			ct packets < <n> ct direction original queue num <q>
//			ct packets < <n> ct direction reply    queue num <q+1>
//
//			# Log mode: the first packets are copied to gk-fltr instead.
//			ct packets < <n> ct direction original log group <g> prefix "o"
//			ct packets < <n> ct direction reply    log group <g> prefix "r"
//		}
//	}
package firewall

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// Log prefixes marking a packet's conntrack direction (log mode).
const (
	PrefixOriginal = "o"
	PrefixReply    = "r"
)

// Mode selects how packets reach gk-fltr.
type Mode int

const (
	// ModeQueue holds the first packets of each connection in NFQUEUE until
	// gk-fltr issues a verdict (needs CONFIG_NFT_QUEUE).
	ModeQueue Mode = iota
	// ModeLog copies the first packets of each connection to gk-fltr via
	// NFLOG and lets them pass (needs CONFIG_NETFILTER_NETLINK_LOG).
	ModeLog
)

func (m Mode) String() string {
	if m == ModeQueue {
		return "queue"
	}
	return "log"
}

// Options configures the nftables table.
type Options struct {
	Table        string        // table name (family inet)
	Priority     int32         // forward chain priority
	Mode         Mode          // how packets reach gk-fltr
	Queue        uint16        // queue mode: original direction uses Queue, reply Queue+1
	Group        uint16        // log mode: NFLOG group
	Packets      uint64        // hand packets to gk-fltr while ct packets < Packets
	BlockTimeout time.Duration // how long a blocked flow stays in the block set
	AllowTimeout time.Duration // queue mode: how long an allowed flow skips the queue
	MeterTimeout time.Duration // how long a metered flow stays in the meter set (default 24h)
	// FailOpen makes the queue rules accept packets while no gk-fltr is
	// listening ("bypass"). Otherwise they are dropped (fail closed).
	FailOpen bool
}

// Firewall is an installed gk-fltr table.
type Firewall struct {
	mu        sync.Mutex
	opts      Options
	conn      *nftables.Conn
	table     *nftables.Table
	block4    *nftables.Set
	block6    *nftables.Set
	allow4    *nftables.Set
	allow6    *nftables.Set
	meter4    *nftables.Set
	meter6    *nftables.Set
	curfewMAC *nftables.Set
	curfew4   *nftables.Set
	curfew6   *nftables.Set
	// curfew is what SetCurfew put in the curfew sets, to restore them.
	curfew map[*nftables.Set][][]byte
	// pauseOn and pauseExempt pause the whole home; pause is what SetPause
	// put in them, to restore them.
	pauseOn, pauseExempt *nftables.Set
	pause                map[*nftables.Set][][]byte
	// held4, held6, heldOK4 and heldOK6 keep held devices to the addresses
	// their lookups gave them (see held.go); held is what SetHeld put in
	// held4 and held6, to restore them.
	held4, held6, heldOK4, heldOK6 *nftables.Set
	held                           map[*nftables.Set][][]byte
	keyV4, keyV6                   nftables.SetDatatype
	// elems remembers the block and meter set elements and when they expire,
	// so that install can restore them after the table was flushed.
	elems map[*nftables.Set]map[string]time.Time
}

// Setup enables conntrack accounting (needed for "ct packets") and
// (re)creates the table.
func Setup(o Options) (*Firewall, error) {
	c, err := nftables.New()
	if err != nil {
		return nil, err
	}
	t := &nftables.Table{Family: nftables.TableFamilyINet, Name: o.Table}
	fw := &Firewall{
		opts:  o,
		conn:  c,
		table: t,
		keyV4: nftables.MustConcatSetType(nftables.TypeInetProto, nftables.TypeIPAddr,
			nftables.TypeInetService, nftables.TypeIPAddr, nftables.TypeInetService),
		keyV6: nftables.MustConcatSetType(nftables.TypeInetProto, nftables.TypeIP6Addr,
			nftables.TypeInetService, nftables.TypeIP6Addr, nftables.TypeInetService),
	}
	set := func(name string, key nftables.SetDatatype, timeout time.Duration) *nftables.Set {
		return &nftables.Set{Table: t, Name: name, Concatenation: true, HasTimeout: true, Timeout: timeout, KeyType: key}
	}
	fw.block4 = set("block4", fw.keyV4, o.BlockTimeout)
	fw.block6 = set("block6", fw.keyV6, o.BlockTimeout)
	if o.Mode == ModeQueue {
		fw.allow4 = set("allow4", fw.keyV4, o.AllowTimeout)
		fw.allow6 = set("allow6", fw.keyV6, o.AllowTimeout)
	}
	if fw.opts.MeterTimeout <= 0 {
		fw.opts.MeterTimeout = 24 * time.Hour
	}
	fw.meter4 = set("meter4", fw.keyV4, fw.opts.MeterTimeout)
	fw.meter6 = set("meter6", fw.keyV6, fw.opts.MeterTimeout)
	fw.meter4.Counter, fw.meter6.Counter = true, true
	fw.curfewMAC = &nftables.Set{Table: t, Name: "curfew_mac", KeyType: nftables.TypeEtherAddr, Counter: true}
	fw.curfew4 = &nftables.Set{Table: t, Name: "curfew4", KeyType: nftables.TypeIPAddr}
	fw.curfew6 = &nftables.Set{Table: t, Name: "curfew6", KeyType: nftables.TypeIP6Addr}
	fw.curfew = map[*nftables.Set][][]byte{}
	fw.pauseOn = &nftables.Set{Table: t, Name: "pause_on", KeyType: nftables.TypeCTDir}
	fw.pauseExempt = &nftables.Set{Table: t, Name: "pause_exempt", KeyType: nftables.TypeEtherAddr}
	fw.pause = map[*nftables.Set][][]byte{}
	fw.elems = map[*nftables.Set]map[string]time.Time{
		fw.block4: {}, fw.block6: {}, fw.meter4: {}, fw.meter6: {},
	}
	fw.heldSets(t)

	fw.mu.Lock()
	defer fw.mu.Unlock()
	if err := fw.install(); err != nil {
		return nil, err
	}
	return fw, nil
}

// Ensure reinstalls the table if something removed it, such as another
// program flushing the whole ruleset. It reports whether the table had to be
// reinstalled.
func (fw *Firewall) Ensure() (bool, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	tables, err := fw.conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	for _, t := range tables {
		if t.Name == fw.table.Name {
			return false, nil
		}
	}
	return true, fw.install()
}

// install (re)creates the table. Called with fw.mu held.
func (fw *Firewall) install() error {
	if err := os.WriteFile("/proc/sys/net/netfilter/nf_conntrack_acct", []byte("1\n"), 0o644); err != nil {
		return fmt.Errorf("enabling conntrack accounting: %w", err)
	}

	c, t, o := fw.conn, fw.table, fw.opts
	// Add-then-delete removes a stale table left behind by a crash.
	c.AddTable(t)
	c.DelTable(t)
	c.AddTable(t)

	now := time.Now()
	for _, s := range []*nftables.Set{fw.block4, fw.block6, fw.meter4, fw.meter6, fw.allow4, fw.allow6, fw.heldOK4, fw.heldOK6} {
		if s == nil {
			continue
		}
		// Restore remembered elements (none on first install).
		var elems []nftables.SetElement
		for k, exp := range fw.elems[s] {
			if left := exp.Sub(now); left > time.Second {
				elems = append(elems, nftables.SetElement{Key: []byte(k), Timeout: left.Truncate(time.Millisecond)})
			} else {
				delete(fw.elems[s], k)
			}
		}
		if err := c.AddSet(s, elems); err != nil {
			return fmt.Errorf("adding set %s: %w", s.Name, err)
		}
	}

	for _, s := range []*nftables.Set{fw.curfewMAC, fw.curfew4, fw.curfew6} {
		var elems []nftables.SetElement
		for _, k := range fw.curfew[s] {
			elems = append(elems, nftables.SetElement{Key: k})
		}
		if err := c.AddSet(s, elems); err != nil {
			return fmt.Errorf("adding set %s: %w", s.Name, err)
		}
	}
	for _, s := range []*nftables.Set{fw.pauseOn, fw.pauseExempt} {
		var elems []nftables.SetElement
		for _, k := range fw.pause[s] {
			elems = append(elems, nftables.SetElement{Key: k})
		}
		if err := c.AddSet(s, elems); err != nil {
			return fmt.Errorf("adding set %s: %w", s.Name, err)
		}
	}

	policy := nftables.ChainPolicyAccept
	chain := c.AddChain(&nftables.Chain{
		Name:     "forward",
		Table:    t,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookForward,
		Priority: nftables.ChainPriorityRef(nftables.ChainPriority(o.Priority)),
		Policy:   &policy,
	})
	rule := func(exprs ...expr.Any) {
		c.AddRule(&nftables.Rule{Table: t, Chain: chain, Exprs: exprs})
	}

	// Bedtime comes first, so no allowed or metered flow gets past it.
	adminProhibited := &expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED}
	rule(
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 6, Len: 6},
		&expr.Lookup{SourceRegister: 1, SetName: fw.curfewMAC.Name, SetID: fw.curfewMAC.ID},
		&expr.Counter{},
		adminProhibited,
	)
	for _, v := range []struct {
		set                   *nftables.Set
		nfproto               byte
		saddr, daddr, addrLen uint32
	}{
		{fw.curfew4, unix.NFPROTO_IPV4, 12, 16, 4},
		{fw.curfew6, unix.NFPROTO_IPV6, 8, 24, 16},
	} {
		for _, dst := range []bool{false, true} {
			off := v.saddr
			var verdict expr.Any = adminProhibited
			if dst {
				off, verdict = v.daddr, &expr.Verdict{Kind: expr.VerdictDrop}
			}
			rule(
				&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
				&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{v.nfproto}},
				&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: off, Len: v.addrLen},
				&expr.Lookup{SourceRegister: 1, SetName: v.set.Name, SetID: v.set.ID},
				verdict,
			)
		}
	}

	// Held devices: only to the addresses their lookups gave them.
	if err := fw.installHeld(rule); err != nil {
		return err
	}

	// The home paused: right after bedtime, so no allowed or metered flow
	// gets past it either. The directions paused are in pause_on (see
	// SetPause): a packet from a device not exempt is stopped. TCP gets a
	// reset: an ICMP error leaves an open connection hanging rather than
	// ending it.
	for _, tcp := range []bool{true, false} {
		l4op, verdict := expr.CmpOpEq, expr.Any(&expr.Reject{Type: unix.NFT_REJECT_TCP_RST})
		if !tcp {
			l4op, verdict = expr.CmpOpNeq, adminProhibited
		}
		rule(
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: l4op, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
			&expr.Lookup{SourceRegister: 1, SetName: fw.pauseOn.Name, SetID: fw.pauseOn.ID},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseLLHeader, Offset: 6, Len: 6},
			&expr.Lookup{SourceRegister: 1, SetName: fw.pauseExempt.Name, SetID: fw.pauseExempt.ID, Invert: true},
			&expr.Counter{},
			verdict,
		)
	}

	for _, set := range []*nftables.Set{fw.block4, fw.block6} {
		for _, reply := range []bool{false, true} {
			for _, tcp := range []bool{true, false} {
				l4op := expr.CmpOpEq
				if !tcp {
					l4op = expr.CmpOpNeq
				}
				exprs := []expr.Any{
					&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
					&expr.Cmp{Op: l4op, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
				}
				exprs = append(exprs, lookup(set == fw.block6, set, reply)...)
				exprs = append(exprs, &expr.Counter{})
				switch {
				case tcp:
					exprs = append(exprs, &expr.Reject{Type: unix.NFT_REJECT_TCP_RST})
				case !reply:
					exprs = append(exprs, &expr.Reject{Type: unix.NFT_REJECT_ICMPX_UNREACH, Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED})
				default:
					exprs = append(exprs, &expr.Verdict{Kind: expr.VerdictDrop})
				}
				rule(exprs...)
			}
		}
	}

	// Metered flows: counted by the sets' per-element counters.
	for _, set := range []*nftables.Set{fw.meter4, fw.meter6} {
		for _, reply := range []bool{false, true} {
			exprs := lookup(set == fw.meter6, set, reply)
			rule(append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})...)
		}
	}

	for _, dir := range []struct {
		ct     byte
		queue  uint16
		prefix string
	}{
		{0, o.Queue, PrefixOriginal},  // IP_CT_DIR_ORIGINAL
		{1, o.Queue + 1, PrefixReply}, // IP_CT_DIR_REPLY
	} {
		exprs := firstPackets(o.Packets, dir.ct)
		if o.Mode == ModeQueue {
			q := &expr.Queue{Num: dir.queue}
			if o.FailOpen {
				q.Flag = expr.QueueFlagBypass
			}
			exprs = append(exprs, q)
		} else {
			exprs = append(exprs, &expr.Log{
				Key:   1<<unix.NFTA_LOG_GROUP | 1<<unix.NFTA_LOG_PREFIX,
				Group: o.Group,
				Data:  []byte(dir.prefix),
			})
		}
		if o.Mode == ModeQueue && dir.ct == 0 {
			// Allowed flows skip the queue, in both directions.
			// Not a connection's first packet, though: a new connection
			// with an allowed one's addresses and ports is classified
			// afresh, not let through on the old one's say.
			for _, set := range []*nftables.Set{fw.allow4, fw.allow6} {
				for _, reply := range []bool{false, true} {
					exprs := append(notNew(), lookup(set == fw.allow6, set, reply)...)
					rule(append(exprs, &expr.Verdict{Kind: expr.VerdictAccept})...)
				}
			}
		}
		rule(exprs...)
	}

	if err := c.Flush(); err != nil {
		return fmt.Errorf("installing nftables table %q in %s mode: %w", o.Table, o.Mode, err)
	}
	return nil
}

// lookup matches packets of flows in set. Set keys are oriented from client
// to server, so reply packets are looked up with addresses swapped.
func lookup(v6 bool, set *nftables.Set, reply bool) []expr.Any {
	nfproto, addrLen, saddr, daddr := byte(unix.NFPROTO_IPV4), uint32(4), uint32(12), uint32(16)
	if v6 {
		nfproto, addrLen, saddr, daddr = unix.NFPROTO_IPV6, 16, 8, 24
	}
	clientAddr, clientPort, serverAddr, serverPort := saddr, uint32(0), daddr, uint32(2)
	if reply {
		clientAddr, clientPort, serverAddr, serverPort = daddr, 2, saddr, 0
	}

	reg := uint32(unix.NFT_REG32_00)
	start := reg
	load := func(base expr.PayloadBase, off, n uint32) expr.Any {
		e := &expr.Payload{DestRegister: reg, Base: base, Offset: off, Len: n}
		reg += (n + 3) / 4
		return e
	}
	exprs := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{nfproto}},
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: reg},
	}
	reg++
	return append(exprs,
		load(expr.PayloadBaseNetworkHeader, clientAddr, addrLen),
		load(expr.PayloadBaseTransportHeader, clientPort, 2),
		load(expr.PayloadBaseNetworkHeader, serverAddr, addrLen),
		load(expr.PayloadBaseTransportHeader, serverPort, 2),
		&expr.Lookup{SourceRegister: start, SetName: set.Name, SetID: set.ID},
	)
}

// firstPackets matches packets in conntrack direction ctDir while the
// connection has seen fewer than n packets (both directions).
// notNew matches packets of connections conntrack has seen before: not
// the first.
func notNew() []expr.Any {
	mask := make([]byte, 4)
	binary.NativeEndian.PutUint32(mask, ctStateNew)
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeySTATE, Register: 1},
		&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mask, Xor: make([]byte, 4)},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: make([]byte, 4)},
	}
}

// ctStateNew is conntrack's NEW state bit (NF_CT_STATE_BIT(IP_CT_NEW)).
const ctStateNew = 1 << 3

func firstPackets(n uint64, ctDir byte) []expr.Any {
	limit := make([]byte, 8)
	binary.BigEndian.PutUint64(limit, n)
	return []expr.Any{
		&expr.Ct{Key: expr.CtKeyPKTS, Register: 1},
		&expr.Byteorder{SourceRegister: 1, DestRegister: 1, Op: expr.ByteorderHton, Len: 8, Size: 8},
		&expr.Cmp{Op: expr.CmpOpLt, Register: 1, Data: limit},
		&expr.Ct{Key: expr.CtKeyDIRECTION, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{ctDir}},
	}
}

func key(proto uint8, client, server netip.AddrPort) []byte {
	k := []byte{proto, 0, 0, 0}
	k = append(k, client.Addr().AsSlice()...)
	k = binary.BigEndian.AppendUint16(k, client.Port())
	k = append(k, 0, 0)
	k = append(k, server.Addr().AsSlice()...)
	k = binary.BigEndian.AppendUint16(k, server.Port())
	return append(k, 0, 0)
}

func (fw *Firewall) add(v4, v6 *nftables.Set, timeout time.Duration, proto uint8, client, server netip.AddrPort) error {
	set := v4
	if client.Addr().Is6() {
		set = v6
	}
	k := key(proto, client, server)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if err := fw.conn.SetAddElements(set, []nftables.SetElement{{Key: k, Timeout: timeout}}); err != nil {
		return err
	}
	if err := fw.conn.Flush(); err != nil {
		return err
	}
	if m := fw.elems[set]; m != nil {
		m[string(k)] = time.Now().Add(timeout)
	}
	return nil
}

func (fw *Firewall) del(v4, v6 *nftables.Set, proto uint8, client, server netip.AddrPort) error {
	set := v4
	if client.Addr().Is6() {
		set = v6
	}
	k := key(proto, client, server)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if _, ok := fw.elems[set][string(k)]; !ok {
		return nil
	}
	delete(fw.elems[set], string(k))
	if err := fw.conn.SetDeleteElements(set, []nftables.SetElement{{Key: k}}); err != nil {
		return err
	}
	return fw.conn.Flush()
}

// Meter lets a flow (oriented client -> server) pass while counting its
// bytes; see MeterCounters.
func (fw *Firewall) Meter(proto uint8, client, server netip.AddrPort) error {
	return fw.add(fw.meter4, fw.meter6, fw.opts.MeterTimeout, proto, client, server)
}

// Unmeter removes a flow from the meter set.
func (fw *Firewall) Unmeter(proto uint8, client, server netip.AddrPort) error {
	return fw.del(fw.meter4, fw.meter6, proto, client, server)
}

// Metered is a metered flow and the bytes it has moved (both directions).
type Metered struct {
	Proto          uint8
	Client, Server netip.AddrPort
	Bytes          uint64
}

// MeterCounters returns all metered flows with their byte counters.
func (fw *Firewall) MeterCounters() ([]Metered, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	var ms []Metered
	for _, set := range []*nftables.Set{fw.meter4, fw.meter6} {
		elems, err := fw.conn.GetSetElements(set)
		if err != nil {
			return nil, fmt.Errorf("reading set %s: %w", set.Name, err)
		}
		for _, e := range elems {
			m, ok := parseKey(e.Key)
			if !ok {
				continue
			}
			if e.Counter != nil {
				m.Bytes = e.Counter.Bytes
			}
			ms = append(ms, m)
		}
	}
	return ms, nil
}

// parseKey decodes a set key built by key.
func parseKey(k []byte) (Metered, bool) {
	var m Metered
	switch len(k) {
	case 20:
		m.Client = netip.AddrPortFrom(netip.AddrFrom4([4]byte(k[4:8])), binary.BigEndian.Uint16(k[8:10]))
		m.Server = netip.AddrPortFrom(netip.AddrFrom4([4]byte(k[12:16])), binary.BigEndian.Uint16(k[16:18]))
	case 44:
		m.Client = netip.AddrPortFrom(netip.AddrFrom16([16]byte(k[4:20])), binary.BigEndian.Uint16(k[20:22]))
		m.Server = netip.AddrPortFrom(netip.AddrFrom16([16]byte(k[24:40])), binary.BigEndian.Uint16(k[40:42]))
	default:
		return m, false
	}
	m.Proto = k[0]
	return m, true
}

// Block adds a flow (oriented client -> server) to the block set. The block
// rules come first, so this also stops a metered flow.
func (fw *Firewall) Block(proto uint8, client, server netip.AddrPort) error {
	return fw.add(fw.block4, fw.block6, fw.opts.BlockTimeout, proto, client, server)
}

// Unblock lets a flow Block or BlockFor stopped through again.
func (fw *Firewall) Unblock(proto uint8, client, server netip.AddrPort) error {
	return fw.del(fw.block4, fw.block6, proto, client, server)
}

// BlockFor is Block for d rather than BlockTimeout: a flow cut off until
// an allowance resets stays cut off until then, since a connection past
// its first packets isn't classified again.
func (fw *Firewall) BlockFor(proto uint8, client, server netip.AddrPort, d time.Duration) error {
	return fw.add(fw.block4, fw.block6, max(d, fw.opts.BlockTimeout), proto, client, server)
}

// Allow lets the rest of a flow bypass the queue. It does nothing in log mode.
func (fw *Firewall) Allow(proto uint8, client, server netip.AddrPort) error {
	if fw.allow4 == nil {
		return nil
	}
	return fw.add(fw.allow4, fw.allow6, fw.opts.AllowTimeout, proto, client, server)
}

// SetCurfew replaces the devices at bedtime: by MAC address, and by IP
// address (their current addresses, and ip rules). Their traffic to and from
// the internet is rejected, open connections included. It does nothing when
// the devices didn't change.
func (fw *Firewall) SetCurfew(macs []net.HardwareAddr, addrs []netip.Addr) error {
	want := map[*nftables.Set][][]byte{}
	for _, m := range macs {
		if len(m) == 6 {
			want[fw.curfewMAC] = append(want[fw.curfewMAC], []byte(m))
		}
	}
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is4() {
			want[fw.curfew4] = append(want[fw.curfew4], a.AsSlice())
		} else if a.Is6() {
			want[fw.curfew6] = append(want[fw.curfew6], a.AsSlice())
		}
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	changed := false
	for _, s := range []*nftables.Set{fw.curfewMAC, fw.curfew4, fw.curfew6} {
		if sameKeys(fw.curfew[s], want[s]) {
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
		return fmt.Errorf("setting bedtime devices: %w", err)
	}
	fw.curfew = want
	return nil
}

// SetPause pauses the whole home's internet (on), or resumes it. While it's
// paused, every device's traffic through FLTR is refused, open connections
// included, but the exempt devices' (by MAC address): the router, the
// parents' phones, smart home devices. It does nothing when nothing changed.
//
// With router (its MAC is among exempt), replies are paused too: those
// from the internet come from the router, so they pass, while a paused
// device answering a connection made to it from outside is stopped.
// Without, only connections' original direction is, so that replies to
// exempt devices don't need the router's MAC.
func (fw *Firewall) SetPause(on bool, exempt []net.HardwareAddr, router bool) error {
	want := map[*nftables.Set][][]byte{}
	if on {
		want[fw.pauseOn] = [][]byte{{0}} // IP_CT_DIR_ORIGINAL
		if router {
			want[fw.pauseOn] = append(want[fw.pauseOn], []byte{1}) // IP_CT_DIR_REPLY
		}
		for _, m := range exempt {
			if len(m) == 6 {
				want[fw.pauseExempt] = append(want[fw.pauseExempt], []byte(m))
			}
		}
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	changed := false
	// One batch: both sets change at once.
	for _, s := range []*nftables.Set{fw.pauseExempt, fw.pauseOn} {
		if sameKeys(fw.pause[s], want[s]) {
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
		return fmt.Errorf("setting the pause: %w", err)
	}
	fw.pause = want
	return nil
}

// sameKeys reports whether a and b hold the same keys, in any order.
func sameKeys(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, k := range a {
		seen[string(k)]++
	}
	for _, k := range b {
		if seen[string(k)] == 0 {
			return false
		}
		seen[string(k)]--
	}
	return true
}

// CurfewCounters returns, per MAC address at bedtime, the bytes its devices
// tried to send since it was put in the set.
func (fw *Firewall) CurfewCounters() (map[string]uint64, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	elems, err := fw.conn.GetSetElements(fw.curfewMAC)
	if err != nil {
		return nil, fmt.Errorf("reading set %s: %w", fw.curfewMAC.Name, err)
	}
	out := map[string]uint64{}
	for _, e := range elems {
		if len(e.Key) < 6 {
			continue
		}
		var n uint64
		if e.Counter != nil {
			n = e.Counter.Bytes
		}
		out[net.HardwareAddr(e.Key[:6]).String()] = n
	}
	return out, nil
}

// Close removes the table.
func (fw *Firewall) Close() error {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	fw.conn.DelTable(fw.table)
	return fw.conn.Flush()
}

// Mode reports how packets reach gk-fltr.
func (fw *Firewall) Mode() Mode { return fw.opts.Mode }

// TableExists reports whether the inet table name is installed, for health
// checks run from a separate process.
func TableExists(name string) (bool, error) {
	c, err := nftables.New()
	if err != nil {
		return false, err
	}
	defer c.CloseLasting()
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return false, err
	}
	for _, t := range tables {
		if t.Name == name {
			return true, nil
		}
	}
	return false, nil
}
