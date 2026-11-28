package devinfo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/ipv4"
)

var ssdpGroup = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}

var mSearch = []byte("M-SEARCH * HTTP/1.1\r\n" +
	"HOST: 239.255.255.250:1900\r\n" +
	"MAN: \"ssdp:discover\"\r\n" +
	"MX: 2\r\n" +
	"ST: upnp:rootdevice\r\n\r\n")

// maxDescription bounds a UPnP description FLTR reads.
const maxDescription = 64 << 10

// fetchTimeout bounds reading one.
var fetchTimeout = 5 * time.Second

// serveSSDP listens for devices' SSDP announcements (NOTIFY) and, every
// queryEvery, asks for UPnP root devices (M-SEARCH, answered by unicast to
// a second socket), reading the descriptions they point to.
func (l *Listener) serveSSDP(ctx context.Context, ifi *net.Interface) error {
	group, err := net.ListenMulticastUDP("udp4", ifi, ssdpGroup)
	if err != nil {
		return err
	}
	closeOnDone(ctx, group)
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{})
	if err != nil {
		group.Close()
		return err
	}
	closeOnDone(ctx, uc)
	if err := ipv4.NewPacketConn(uc).SetMulticastInterface(ifi); err != nil {
		uc.Close()
		group.Close()
		return err
	}
	fetches := make(chan struct{}, 4) // concurrent description reads
	handle := func(b []byte, src *net.UDPAddr) {
		loc, ok := ParseSSDP(b)
		ip, _ := netip.AddrFromSlice(src.IP)
		ip = ip.Unmap()
		if !ok || !sameHost(loc, ip) {
			return
		}
		mac, ok := l.device(ip)
		if !ok || !l.Store.fetchUPnP(mac, ip, loc) {
			return
		}
		select {
		case fetches <- struct{}{}:
		default:
			return // busy; it will announce again
		}
		go func() {
			defer func() { <-fetches }()
			a, err := fetchDescription(ctx, loc)
			if err == nil {
				l.Store.AddUPnP(mac, ip, a)
			}
		}()
	}
	go func() {
		for sleep(ctx, 3e9) {
			uc.WriteToUDP(mSearch, ssdpGroup)
			if !sleep(ctx, queryEvery) {
				return
			}
		}
	}()
	go read(ctx, uc, handle)
	return read(ctx, group, handle)
}

func read(ctx context.Context, c *net.UDPConn, handle func([]byte, *net.UDPAddr)) error {
	buf := make([]byte, 4096)
	for {
		n, src, err := c.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		handle(buf[:n], src)
	}
}

// ParseSSDP returns the LOCATION of an SSDP NOTIFY (ssdp:alive) or M-SEARCH
// response, the URL of the device's UPnP description.
func ParseSSDP(b []byte) (location string, ok bool) {
	r := bufio.NewReader(bytes.NewReader(b))
	first, err := r.ReadString('\n')
	if err != nil {
		return "", false
	}
	first = strings.TrimSpace(first)
	if !strings.HasPrefix(first, "NOTIFY ") && !strings.HasPrefix(first, "HTTP/1.1 200") {
		return "", false
	}
	alive := !strings.HasPrefix(first, "NOTIFY ")
	for {
		line, err := r.ReadString('\n')
		k, v, found := strings.Cut(strings.TrimSpace(line), ":")
		if found {
			v = strings.TrimSpace(v)
			switch strings.ToUpper(strings.TrimSpace(k)) {
			case "LOCATION":
				location = v
			case "NTS":
				alive = strings.EqualFold(v, "ssdp:alive")
			}
		}
		if err != nil || strings.TrimSpace(line) == "" {
			break
		}
	}
	return location, alive && location != ""
}

// sameHost reports whether loc is an http URL on ip, the device that sent
// it: FLTR reads descriptions only from the device they describe.
func sameHost(loc string, ip netip.Addr) bool {
	u, err := url.Parse(loc)
	if err != nil || u.Scheme != "http" {
		return false
	}
	h, err := netip.ParseAddr(u.Hostname())
	return err == nil && h.Unmap() == ip
}

var upnpClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, ResponseHeaderTimeout: 3 * time.Second},
}

func fetchDescription(ctx context.Context, loc string) (Announcement, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc, nil)
	if err != nil {
		return Announcement{}, err
	}
	resp, err := upnpClient.Do(req)
	if err != nil {
		return Announcement{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Announcement{}, errors.New(resp.Status)
	}
	return ParseDescription(io.LimitReader(resp.Body, maxDescription))
}

// ParseDescription reads a UPnP device description's root device.
func ParseDescription(r io.Reader) (Announcement, error) {
	var d struct {
		Device struct {
			FriendlyName string `xml:"friendlyName"`
			Manufacturer string `xml:"manufacturer"`
			ModelName    string `xml:"modelName"`
			ModelNumber  string `xml:"modelNumber"`
		} `xml:"device"`
	}
	dec := xml.NewDecoder(r)
	dec.Strict = false
	if err := dec.Decode(&d); err != nil {
		return Announcement{}, err
	}
	dev := d.Device
	model := strings.TrimSpace(dev.ModelName)
	if n := strings.TrimSpace(dev.ModelNumber); n != "" && !strings.Contains(model, n) && len(n) <= 24 {
		model = strings.TrimSpace(model + " " + n)
	}
	return Announcement{Name: dev.FriendlyName, Manufacturer: ShortCompany(dev.Manufacturer), Model: model}, nil
}
