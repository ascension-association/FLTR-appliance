package remote

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
)

// blockingResolver never resolves: the host stays starting until stopped.
type blockingResolver struct{ calls atomic.Int32 }

func (r *blockingResolver) Resolve(ctx context.Context, _ ma.Multiaddr) ([]ma.Multiaddr, error) {
	r.calls.Add(1)
	<-ctx.Done()
	return nil, ctx.Err()
}

// Registering phones again while the host is starting doesn't start it
// again: one start runs, and stopping stops it.
func TestOneStart(t *testing.T) {
	r := &blockingResolver{}
	h, err := New(Config{KeyPath: filepath.Join(t.TempDir(), "remote.key"), Relays: []string{"/dnsaddr/relay.example"}, Resolver: r})
	if err != nil {
		t.Fatal(err)
	}
	a, b := peer.ID("phone-a"), peer.ID("phone-b")
	h.SetPhones([]peer.ID{a})
	h.SetPhones([]peer.ID{a})
	h.SetPhones([]peer.ID{a, b})
	time.Sleep(100 * time.Millisecond)
	if n := r.calls.Load(); n != 1 {
		t.Errorf("%d starts, want 1", n)
	}
	h.SetPhones(nil)
	if st := h.Status(); st.On {
		t.Error("still on with no phone")
	}
	h.Close()
}
