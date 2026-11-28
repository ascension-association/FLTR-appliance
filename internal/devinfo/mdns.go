package devinfo

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

var mdnsGroup = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

// mdnsServices are the DNS-SD service types FLTR asks for: the ones whose
// announcements say what a device is.
var mdnsServices = []string{
	"_device-info._tcp.local.",    // Apple devices, and Samba: model=
	"_companion-link._tcp.local.", // iPhone, iPad, Mac, Apple TV
	"_airplay._tcp.local.",        // Apple TV, Macs, AirPlay TVs and speakers: model=, manufacturer=
	"_raop._tcp.local.",           // AirPlay audio: am=
	"_googlecast._tcp.local.",     // Chromecast, Google/Nest, Cast TVs: fn=, md=
	"_amzn-wplay._tcp.local.",     // Fire TV
	"_hap._tcp.local.",            // HomeKit accessories: md=
	"_ipp._tcp.local.",            // printers: ty=, usb_MFG=, usb_MDL=
	"_printer._tcp.local.",
	"_workstation._tcp.local.", // Linux hosts (Avahi)
	"_spotify-connect._tcp.local.",
}

// serveMDNS asks for mdnsServices every queryEvery and records the
// answers, and devices' own announcements, until ctx ends. The socket
// shares port 5353 with FLTR's own responder (for fltr.local).
func (l *Listener) serveMDNS(ctx context.Context, ifi *net.Interface) error {
	conn, err := net.ListenMulticastUDP("udp4", ifi, mdnsGroup)
	if err != nil {
		return err
	}
	closeOnDone(ctx, conn)
	go func() {
		q := new(dns.Msg)
		for _, s := range mdnsServices {
			q.Question = append(q.Question, dns.Question{Name: s, Qtype: dns.TypePTR, Qclass: dns.ClassINET})
		}
		b, err := q.Pack()
		if err != nil {
			return
		}
		for sleep(ctx, 2e9) {
			conn.WriteToUDP(b, mdnsGroup)
			if !sleep(ctx, queryEvery) {
				return
			}
		}
	}()
	buf := make([]byte, 9000)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		var m dns.Msg
		if m.Unpack(buf[:n]) != nil || !m.Response {
			continue
		}
		srcIP, _ := netip.AddrFromSlice(src.IP)
		for ip, a := range ParseMDNS(&m, srcIP.Unmap()) {
			if mac, ok := l.device(ip); ok {
				l.Store.AddMDNS(mac, ip, a)
			}
		}
	}
}

// ParseMDNS reads what an mDNS response says about the devices it
// describes, by IPv4 address. A service's host is found through the
// response's A records, so a sleep proxy answering for a sleeping Mac
// describes the Mac; without them it is src, the sender.
func ParseMDNS(m *dns.Msg, src netip.Addr) map[netip.Addr]Announcement {
	rrs := append(append([]dns.RR(nil), m.Answer...), m.Extra...)
	hostIPs := map[string][]netip.Addr{}
	srv := map[string]string{} // instance -> host
	txt := map[string]map[string]string{}
	instances := map[string]bool{}
	orig := map[string]string{} // lower case -> as sent, to show
	lower := func(n string) string {
		l := strings.ToLower(n)
		if _, ok := orig[l]; !ok {
			orig[l] = n
		}
		return l
	}
	for _, rr := range rrs {
		name := lower(rr.Header().Name)
		switch rr := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(rr.A.To4()); ok {
				hostIPs[name] = append(hostIPs[name], ip)
			}
		case *dns.SRV:
			srv[name] = lower(rr.Target)
			instances[name] = true
		case *dns.TXT:
			kv := map[string]string{}
			for _, s := range rr.Txt {
				k, v, _ := strings.Cut(s, "=")
				kv[strings.ToLower(k)] = v
			}
			txt[name] = kv
			instances[name] = true
		case *dns.PTR:
			if strings.HasPrefix(name, "_") && !strings.HasPrefix(name, "_services.") {
				instances[lower(rr.Ptr)] = true
			}
		}
	}
	out := map[netip.Addr]Announcement{}
	add := func(ips []netip.Addr, a Announcement) {
		for _, ip := range ips {
			cur := out[ip]
			merge(&cur, a)
			out[ip] = cur
		}
	}
	// Host names: A records name the host they belong to.
	for host, ips := range hostIPs {
		if h := hostLabel(orig[host]); h != "" {
			add(ips, Announcement{Hostname: h})
		}
	}
	// A device names all its services alike, and some (_device-info) have
	// no SRV record: those take the host of a sibling that does.
	labelHost := map[string]string{}
	for inst, host := range srv {
		if label, _, ok := splitInstance(orig[inst]); ok {
			labelHost[strings.ToLower(label)] = host
		}
	}
	for inst := range instances {
		label, service, ok := splitInstance(orig[inst])
		if !ok {
			continue
		}
		var ips []netip.Addr
		host := srv[inst]
		if host == "" {
			host = labelHost[strings.ToLower(label)]
		}
		if host != "" {
			ips = hostIPs[host]
		}
		if len(ips) == 0 {
			if !src.Is4() {
				continue
			}
			ips = []netip.Addr{src}
		}
		a := describe(service, label, txt[inst])
		if host != "" {
			a.Hostname = or(hostLabel(orig[host]), a.Hostname)
		}
		add(ips, a)
	}
	return out
}

// describe reads one DNS-SD service instance: label is its instance name,
// service its type (e.g. "_googlecast._tcp"), kv its TXT record.
func describe(service, label string, kv map[string]string) Announcement {
	var a Announcement
	switch service {
	case "_device-info._tcp":
		a.Name, a.Model = label, kv["model"]
	case "_companion-link._tcp":
		a.Name, a.Manufacturer, a.OS = label, "Apple", "Apple"
	case "_airplay._tcp":
		a.Name, a.Model, a.Manufacturer = label, kv["model"], kv["manufacturer"]
	case "_raop._tcp":
		// "<MAC address>@Living Room"
		if _, n, ok := strings.Cut(label, "@"); ok {
			a.Name = n
		}
		a.Model = kv["am"]
	case "_googlecast._tcp":
		a.Name, a.Model = kv["fn"], kv["md"]
		if m := strings.ToLower(a.Model); strings.HasPrefix(m, "chromecast") || strings.HasPrefix(m, "google") || strings.HasPrefix(m, "nest") {
			a.Manufacturer = "Google"
		}
	case "_amzn-wplay._tcp":
		a.Name, a.Manufacturer = kv["n"], "Amazon"
	case "_hap._tcp":
		a.Name, a.Model = label, kv["md"]
	case "_ipp._tcp", "_printer._tcp":
		a.Name, a.Manufacturer = label, kv["usb_mfg"]
		a.Model = or(kv["usb_mdl"], kv["ty"])
	case "_workstation._tcp":
		// "myhost [aa:bb:cc:dd:ee:ff]"
		h, _, _ := strings.Cut(label, " [")
		a.Hostname = h
	case "_spotify-connect._tcp":
		a.Name = label
	}
	if appleModel(a.Model) {
		a.Manufacturer, a.OS = "Apple", "Apple"
	}
	return a
}

// appleModelPrefixes start Apple's model identifiers ("iPhone15,2",
// "MacBookPro18,3", "AppleTV11,1", "AudioAccessory5,1" for a HomePod).
var appleModelPrefixes = []string{"iPhone", "iPad", "iPod", "Mac", "iMac", "AppleTV", "AudioAccessory", "Watch", "RealityDevice"}

func appleModel(m string) bool {
	if m == "" || !strings.Contains(m, ",") || strings.HasPrefix(m, "MacSamba") {
		return false
	}
	for _, p := range appleModelPrefixes {
		if rest, ok := strings.CutPrefix(m, p); ok && rest != "" && rest[0] >= '0' && rest[0] <= '9' {
			return true
		}
	}
	return false
}

// splitInstance splits "Living\ Room._googlecast._tcp.local." into its
// instance name ("Living Room") and service ("_googlecast._tcp").
func splitInstance(name string) (label, service string, ok bool) {
	labels := dns.SplitDomainName(name)
	n := len(labels)
	if n < 4 || !strings.EqualFold(labels[n-1], "local") || (!strings.EqualFold(labels[n-2], "_tcp") && !strings.EqualFold(labels[n-2], "_udp")) || !strings.HasPrefix(labels[n-3], "_") {
		return "", "", false
	}
	return unescape(strings.Join(labels[:n-3], ".")), strings.ToLower(labels[n-3] + "." + labels[n-2]), true
}

// hostLabel returns "bens-iphone" for "bens-iphone.local.", or "".
func hostLabel(host string) string {
	labels := dns.SplitDomainName(host)
	if len(labels) != 2 || !strings.EqualFold(labels[1], "local") {
		return ""
	}
	return unescape(labels[0])
}

// unescape undoes the escapes (\. and \DDD) in a presentation-format label.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b = append(b, s[i])
			continue
		}
		if i+3 < len(s) {
			if n, err := strconv.Atoi(s[i+1 : i+4]); err == nil && n < 256 {
				b = append(b, byte(n))
				i += 3
				continue
			}
		}
		b = append(b, s[i+1])
		i++
	}
	return string(b)
}
