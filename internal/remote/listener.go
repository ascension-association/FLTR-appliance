package remote

import (
	"net"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/ascension-association/FLTR-appliance/p2p"
)

// Listener hands phones' API streams to an HTTPS server, as a net.Listener
// that outlives the libp2p host's restarts.
type Listener struct {
	addr  net.Addr
	conns chan net.Conn

	once   sync.Once
	closed chan struct{}
}

func newListener(id peer.ID) *Listener {
	return &Listener{addr: p2p.Addr(id), conns: make(chan net.Conn), closed: make(chan struct{})}
}

// deliver passes c to Accept, reporting false once the listener is closed.
func (l *Listener) deliver(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.closed:
		return false
	}
}

func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *Listener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *Listener) Addr() net.Addr { return l.addr }
