package p2p

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// CircuitAddrs returns the addresses that reach target through each relay.
func CircuitAddrs(relays []peer.AddrInfo, target peer.ID) peer.AddrInfo {
	out := peer.AddrInfo{ID: target}
	for _, r := range relays {
		circuit := ma.StringCast("/p2p/" + r.ID.String() + "/p2p-circuit")
		for _, a := range r.Addrs {
			out.Addrs = append(out.Addrs, a.Encapsulate(circuit))
		}
	}
	return out
}

// peerstoreTTL keeps relay addresses while the app runs.
const peerstoreTTL = 24 * time.Hour

// DialAPI opens a stream to the app API on target, the appliance: over a
// connection h already has (direct once hole punching worked), else
// through the relays. The stream may cross a relay, whose limits (time and
// bytes per connection) end it early; the caller dials again.
func DialAPI(ctx context.Context, h host.Host, relays []peer.AddrInfo, target peer.ID) (net.Conn, error) {
	ctx = network.WithAllowLimitedConn(ctx, "fltr api")
	if h.Network().Connectedness(target) != network.Connected {
		for _, r := range relays {
			h.Peerstore().AddAddrs(r.ID, r.Addrs, peerstoreTTL)
		}
		if err := h.Connect(ctx, CircuitAddrs(relays, target)); err != nil {
			return nil, fmt.Errorf("reaching the appliance through the relays: %w", err)
		}
	}
	s, err := h.NewStream(ctx, target, APIProtocol)
	if err != nil {
		return nil, fmt.Errorf("opening the app API stream: %w", err)
	}
	return Conn(s), nil
}
