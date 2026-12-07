package network

import (
	"fmt"
	"strconv"
	"strings"
)

// ipv6Flag is -ipv6: "auto", or a boolean to force IPv6 on or off. A bare
// -ipv6 means true, as when it was a boolean flag.
type ipv6Flag string

func (f *ipv6Flag) String() string   { return string(*f) }
func (f *ipv6Flag) IsBoolFlag() bool { return true }

func (f *ipv6Flag) Set(s string) error {
	if strings.EqualFold(s, "auto") {
		*f = "auto"
		return nil
	}
	b, err := strconv.ParseBool(s)
	if err != nil {
		return fmt.Errorf("want auto, true or false")
	}
	*f = ipv6Flag(strconv.FormatBool(b))
	return nil
}

// allowed reports whether IPv6 is let through. With auto, it is in bridge
// mode (not steering): every packet already crosses the appliance, IPv6 as well,
// and is filtered like IPv4. When steering, ARP brings only IPv4 traffic
// here and IPv6 would go straight to the router, around FLTR, so it's
// blocked (see the -ipv6 flag).
func (f ipv6Flag) allowed(steering bool) bool {
	if f == "auto" || f == "" {
		return !steering
	}
	return f == "true"
}
