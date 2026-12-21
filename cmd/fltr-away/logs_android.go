package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/libp2p/go-libp2p/gologshim"
)

// netlinkDenied is what go-libp2p logs, once a minute, when it can't list
// the machine's own addresses. Android forbids apps the netlink calls that
// Go's net.InterfaceAddrs uses. It's harmless: the phone learns its public
// address from the relay, which is what hole punching needs.
const netlinkDenied = "failed to resolve local interface addresses"

// dropNetlinkDenied passes go-libp2p's logs through, apart from that one.
type dropNetlinkDenied struct{ slog.Handler }

func (h dropNetlinkDenied) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == netlinkDenied {
		return nil
	}
	return h.Handler.Handle(ctx, r)
}

func (h dropNetlinkDenied) WithAttrs(attrs []slog.Attr) slog.Handler {
	return dropNetlinkDenied{h.Handler.WithAttrs(attrs)}
}

func (h dropNetlinkDenied) WithGroup(name string) slog.Handler {
	return dropNetlinkDenied{h.Handler.WithGroup(name)}
}

func init() {
	// gologshim picks up its handler at a logger's first message, so this
	// is early enough. go-libp2p's errors still print, as by default.
	gologshim.SetDefaultHandler(dropNetlinkDenied{
		slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}),
	})
}
