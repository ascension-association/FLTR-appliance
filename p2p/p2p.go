// Package p2p holds what the appliance and the app share to reach each
// other away from home over libp2p: the transports, the relays FLTR runs,
// and the protocol that carries the app API.
//
// The app API's own TLS connection runs inside a libp2p stream, so TLS stays
// end to end between the app and the appliance, pinned as on the home
// network, and the relays see only ciphertext. libp2p's own connection
// (TLS 1.3, with Go's hybrid X25519MLKEM768 key exchange) wraps it again.
package p2p

import (
	"net"
	"strconv"
	"time"

	"github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	libp2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	libp2pquic "github.com/libp2p/go-libp2p/p2p/transport/quic"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
)

// APIProtocol carries one TLS connection to the app API per stream.
const APIProtocol protocol.ID = "/fltr/api/1.0.0"

// Relays names every relay FLTR runs: TXT records under
// _dnsaddr.relay.fltr.us list each one's addresses and peer ID.
const Relays = "/dnsaddr/relay.fltr.us"

// HostOptions returns the options for QUIC and TCP, both secured with TLS
// 1.3. TLS rather than Noise: Go's crypto/tls offers the hybrid
// X25519MLKEM768 key exchange by default; libp2p's Noise is X25519 only.
func HostOptions() []libp2p.Option {
	return []libp2p.Option{
		libp2p.Transport(libp2pquic.NewTransport),
		libp2p.Transport(tcp.NewTCPTransport),
		libp2p.Security(libp2ptls.ID, libp2ptls.New),
		libp2p.Muxer(yamux.ID, yamux.DefaultTransport),
		libp2p.DisableMetrics(),
	}
}

// ListenAddrs returns QUIC and TCP listen addresses on every IPv4 and IPv6
// address, at port (0 picks a free one).
func ListenAddrs(port int) []string {
	p := strconv.Itoa(port)
	return []string{
		"/ip4/0.0.0.0/udp/" + p + "/quic-v1",
		"/ip6/::/udp/" + p + "/quic-v1",
		"/ip4/0.0.0.0/tcp/" + p,
		"/ip6/::/tcp/" + p,
	}
}

// Conn makes a stream a net.Conn, for an HTTP server or a local proxy.
func Conn(s network.Stream) net.Conn { return streamConn{s} }

type streamConn struct{ network.Stream }

func (c streamConn) LocalAddr() net.Addr  { return Addr(c.Conn().LocalPeer()) }
func (c streamConn) RemoteAddr() net.Addr { return Addr(c.Conn().RemotePeer()) }

// Close closes both directions.
func (c streamConn) Close() error { return c.Stream.Close() }

func (c streamConn) SetDeadline(t time.Time) error      { return c.Stream.SetDeadline(t) }
func (c streamConn) SetReadDeadline(t time.Time) error  { return c.Stream.SetReadDeadline(t) }
func (c streamConn) SetWriteDeadline(t time.Time) error { return c.Stream.SetWriteDeadline(t) }

// Addr is a peer as a net.Addr: network "p2p", the peer ID as its string.
type Addr peer.ID

func (a Addr) Network() string { return "p2p" }
func (a Addr) String() string  { return peer.ID(a).String() }
