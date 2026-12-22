// Package remote lets a parent's phone reach the app API away from home
// (FLTR 0.5.0). The appliance holds a reservation on every relay FLTR runs,
// so a phone can reach it through any of them however the home's router is
// set up; hole punching then often connects them directly. Each libp2p
// stream carries one TLS connection to the app API, which a Listener hands
// to the API's HTTPS server.
//
// Only phones registered on the home network (their peer IDs, see
// Host.SetPhones) may open streams, and they still need the app's token.
// The host runs only while at least one phone is registered, so an
// appliance whose parents never turned remote access on sends nothing to
// FLTR's relays.
package remote

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	ma "github.com/multiformats/go-multiaddr"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/p2p"
)

// Config sets up a Host.
type Config struct {
	// KeyPath is the appliance's libp2p identity key, created on first use.
	KeyPath string
	// Relays are the relay addresses (default p2p.Relays), resolved each
	// time the host starts.
	Relays []string
	// Port to listen on (0: any free port).
	Port int
	// Resolver looks up the relays' names (nil: the system's).
	Resolver p2p.Resolver
}

// Host is the appliance's libp2p host, started while phones are registered.
type Host struct {
	cfg Config
	key crypto.PrivKey
	id  peer.ID
	ln  *Listener

	mu     sync.Mutex
	h      host.Host
	cancel context.CancelFunc
	phones map[peer.ID]bool
	relays int // relays resolved when the host started
}

// New loads (or creates) the identity key. Nothing connects until
// SetPhones names a phone.
func New(cfg Config) (*Host, error) {
	if len(cfg.Relays) == 0 {
		cfg.Relays = []string{p2p.Relays}
	}
	key, err := loadKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &Host{cfg: cfg, key: key, id: id, ln: newListener(id), phones: map[peer.ID]bool{}}, nil
}

// ID is the appliance's peer ID, which phones dial.
func (h *Host) ID() peer.ID { return h.id }

// Listener yields the API streams of registered phones.
func (h *Host) Listener() net.Listener { return h.ln }

// SetPhones sets the phones allowed to connect. The host starts when the
// first is added and stops when the last is removed; a phone removed is
// cut off at once.
func (h *Host) SetPhones(phones []peer.ID) {
	h.mu.Lock()
	next := map[peer.ID]bool{}
	for _, p := range phones {
		next[p] = true
	}
	var cut []network.Conn
	if h.h != nil {
		for _, c := range h.h.Network().Conns() {
			if p := c.RemotePeer(); h.phones[p] && !next[p] {
				cut = append(cut, c)
			}
		}
	}
	h.phones = next
	var stopped host.Host
	switch {
	case len(next) > 0 && h.cancel == nil:
		// Not running or starting: start. (h.cancel is set from here
		// until it stops, so only one start runs at a time.)
		ctx, cancel := context.WithCancel(context.Background())
		h.cancel = cancel
		go h.start(ctx)
	case len(next) == 0 && h.cancel != nil:
		stopped = h.stopLocked()
	}
	h.mu.Unlock()
	// Closing waits for libp2p's callbacks, which take h.mu: not under it.
	for _, c := range cut {
		c.Close()
	}
	closeHost(stopped)
}

func (h *Host) allowed(p peer.ID) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.phones[p]
}

// start resolves the relays, retrying until it can (the appliance may have
// started before its network), then starts the libp2p host.
func (h *Host) start(ctx context.Context) {
	var relays []peer.AddrInfo
	for wait := 5 * time.Second; ; wait = min(2*wait, 5*time.Minute) {
		rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		rs, err := p2p.ResolveRelays(rctx, h.cfg.Resolver, h.cfg.Relays...)
		cancel()
		if err == nil {
			relays = rs
			break
		}
		log.Printf("remote access: finding the relays: %v (trying again in %s)", err, wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
	opts := append(p2p.HostOptions(),
		libp2p.Identity(h.key),
		libp2p.ListenAddrStrings(p2p.ListenAddrs(h.cfg.Port)...),
		// Behind the home's router: be reachable through the relays, and
		// let hole punching make direct connections.
		libp2p.ForceReachabilityPrivate(),
		libp2p.EnableAutoRelayWithStaticRelays(relays, autorelay.WithBootDelay(0), autorelay.WithNumRelays(len(relays))),
		libp2p.EnableHolePunching(),
		libp2p.UserAgent("fltr-appliance"),
	)
	lh, err := libp2p.New(opts...)
	if err != nil {
		log.Printf("remote access: %v", err)
		return
	}
	lh.SetStreamHandler(p2p.APIProtocol, func(s network.Stream) {
		if !h.allowed(s.Conn().RemotePeer()) {
			s.Reset()
			return
		}
		if !h.ln.deliver(p2p.Conn(s)) {
			s.Reset()
		}
	})
	// Connections from peers that aren't relays or registered phones are
	// closed; they could only be probing.
	relayIDs := map[peer.ID]bool{}
	for _, r := range relays {
		relayIDs[r.ID] = true
	}
	lh.Network().Notify(&network.NotifyBundle{ConnectedF: func(_ network.Network, c network.Conn) {
		if p := c.RemotePeer(); !relayIDs[p] && !h.allowed(p) {
			go c.Close()
		}
	}})
	h.mu.Lock()
	if ctx.Err() != nil || h.h != nil { // stopped meanwhile (or, never, started twice)
		h.mu.Unlock()
		lh.Close()
		return
	}
	h.h, h.relays = lh, len(relays)
	h.mu.Unlock()
	log.Printf("remote access: on, as %s, through %d relays", h.id, len(relays))
}

// stopLocked stops a running or starting host, and returns the libp2p
// host for the caller to close once it has let go of h.mu (see closeHost).
func (h *Host) stopLocked() host.Host {
	h.cancel()
	h.cancel = nil
	lh := h.h
	h.h = nil
	return lh
}

// closeHost closes a libp2p host stopLocked returned, if any. h.mu isn't
// held: closing waits for connection callbacks, which take it.
func closeHost(lh host.Host) {
	if lh != nil {
		lh.Close()
		log.Printf("remote access: off (no phone has it on)")
	}
}

// Close stops the host.
func (h *Host) Close() error {
	h.mu.Lock()
	var stopped host.Host
	if h.cancel != nil {
		stopped = h.stopLocked()
	}
	h.mu.Unlock()
	closeHost(stopped)
	return h.ln.Close()
}

// Status is what GET /remote reports.
type Status struct {
	On bool // running: some phone is registered
	// Relays the host holds a reservation on, of those FLTR runs.
	Reserved, Relays int
	// Phones connected now (directly or through a relay).
	Connected []peer.ID
}

// Status reports the host's state.
func (h *Host) Status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := Status{On: h.cancel != nil, Relays: h.relays}
	if h.h == nil {
		return st
	}
	through := map[string]bool{}
	for _, a := range h.h.Addrs() {
		if _, err := a.ValueForProtocol(ma.P_CIRCUIT); err == nil {
			if id, err := a.ValueForProtocol(ma.P_P2P); err == nil {
				through[id] = true
			}
		}
	}
	st.Reserved = len(through)
	for _, p := range h.h.Network().Peers() {
		if h.phones[p] {
			st.Connected = append(st.Connected, p)
		}
	}
	slices.Sort(st.Connected)
	return st
}

// loadKey reads the Ed25519 key at path, creating it (mode 0600) if the
// file doesn't exist yet.
func loadKey(path string) (crypto.PrivKey, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		k, err := crypto.UnmarshalPrivateKey(b)
		if err != nil {
			return nil, fmt.Errorf("reading the remote access key %s: %w", path, err)
		}
		return k, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	k, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}
	if b, err = crypto.MarshalPrivateKey(k); err != nil {
		return nil, err
	}
	if err := atomicfile.Write(path, b, 0o600); err != nil {
		return nil, err
	}
	return k, nil
}
