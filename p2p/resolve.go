package p2p

import (
	"context"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	madns "github.com/multiformats/go-multiaddr-dns"
)

// Resolver looks up DNS names in relay addresses.
type Resolver interface {
	Resolve(ctx context.Context, a ma.Multiaddr) ([]ma.Multiaddr, error)
}

// ResolveRelays turns relay addresses into the relays they name, in the
// order first seen. Each address ends in /p2p/<peer ID>, or is a /dnsaddr/
// name whose TXT records list relay addresses. Names are resolved here, so
// the addresses relayed connections go through are IP addresses. A nil r
// uses madns.DefaultResolver.
func ResolveRelays(ctx context.Context, r Resolver, addrs ...string) ([]peer.AddrInfo, error) {
	if r == nil {
		r = madns.DefaultResolver
	}
	if len(addrs) == 0 {
		return nil, errors.New("no relay address given")
	}
	var relays []peer.AddrInfo
	index := map[peer.ID]int{}
	for _, s := range addrs {
		a, err := ma.NewMultiaddr(s)
		if err != nil {
			return nil, fmt.Errorf("relay address %q: %w", s, err)
		}
		resolved, err := resolve(ctx, r, a, 0)
		if err != nil {
			return nil, fmt.Errorf("relay address %s: %w", s, err)
		}
		for _, x := range resolved {
			info, err := peer.AddrInfoFromP2pAddr(x)
			if err != nil {
				return nil, fmt.Errorf("relay address %s: want it to end in /p2p/<peer ID>", x)
			}
			i, ok := index[info.ID]
			if !ok {
				i = len(relays)
				index[info.ID] = i
				relays = append(relays, peer.AddrInfo{ID: info.ID})
			}
			relays[i].Addrs = append(relays[i].Addrs, info.Addrs...)
		}
	}
	if len(relays) == 0 {
		return nil, fmt.Errorf("relay addresses %v: resolve to nothing", addrs)
	}
	return relays, nil
}

// resolve resolves a's DNS names until none are left; a /dnsaddr/ record
// may name another.
func resolve(ctx context.Context, r Resolver, a ma.Multiaddr, depth int) ([]ma.Multiaddr, error) {
	if !hasDNS(a) {
		return []ma.Multiaddr{a}, nil
	}
	if depth >= 4 {
		return nil, errors.New("DNS names nested too deep")
	}
	next, err := r.Resolve(ctx, a)
	if err != nil {
		return nil, err
	}
	var out []ma.Multiaddr
	for _, n := range next {
		more, err := resolve(ctx, r, n, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

func hasDNS(a ma.Multiaddr) bool {
	for _, c := range a {
		switch c.Protocol().Code {
		case ma.P_DNS, ma.P_DNS4, ma.P_DNS6, ma.P_DNSADDR:
			return true
		}
	}
	return false
}
