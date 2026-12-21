package main

import (
	"context"
	"net"
	"time"
)

// Android has no /etc/resolv.conf, which Go's own resolver reads when it's
// built without cgo, so /dnsaddr/relay.fltr.us would never resolve. Send
// lookups to Safe Surfer's resolvers instead, the appliance's defaults.
// go-multiaddr-dns holds on to net.DefaultResolver itself, so its fields
// are set in place.
var dnsServers = []string{"4.150.168.57:53", "104.197.28.121:53"}

func init() {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		var err error
		for _, s := range dnsServers {
			var c net.Conn
			if c, err = d.DialContext(ctx, network, s); err == nil {
				return c, nil
			}
		}
		return nil, err
	}
}
