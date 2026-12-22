package devinfo

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mac(s string) net.HardwareAddr {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func TestVendor(t *testing.T) {
	for _, tc := range []struct{ mac, want string }{
		{"f0:18:98:00:00:01", "Apple"},
		{"b8:27:eb:12:34:56", "Raspberry Pi Foundation"},
		{"00:17:88:aa:bb:cc", "Philips Lighting"},
		{"f2:18:98:00:00:01", ""}, // private: locally administered
		{"00:00:00:00:00:00", "XEROX"},
	} {
		if got := Vendor(mac(tc.mac)); got != tc.want {
			t.Errorf("Vendor(%s) = %q, want %q", tc.mac, got, tc.want)
		}
	}
	// An MA-M (28-bit) assignment inside a block the IEEE split.
	if got := Vendor(mac("c8:5c:e2:70:00:01")); got == "" {
		t.Errorf("Vendor of an MA-M address = \"\", want its company")
	}
	if !Private(mac("da:a1:19:00:00:01")) || Private(mac("f0:18:98:00:00:01")) {
		t.Error("Private wrong")
	}
}

func TestShortCompany(t *testing.T) {
	for in, want := range map[string]string{
		"Apple, Inc.":                        "Apple",
		"Hon Hai Precision Ind. Co.,Ltd.":    "Hon Hai Precision Ind.",
		"Samsung Electronics Co.,Ltd":        "Samsung Electronics",
		"Raspberry Pi Trading Ltd":           "Raspberry Pi Trading",
		"Sonos, Inc.":                        "Sonos",
		"  Roku,   Inc  ":                    "Roku",
		"Inc.":                               "Inc.",
		"Agilent Technologies":               "Agilent Technologies",
		"Nintendo Co.,Ltd":                   "Nintendo",
		"Espressif Inc.":                     "Espressif",
		"Amazon Technologies Inc.":           "Amazon Technologies",
		"TP-LINK TECHNOLOGIES CO.,LTD.":      "TP-LINK TECHNOLOGIES",
		"Murata Manufacturing Co., Ltd.":     "Murata Manufacturing",
		"Google, Inc.":                       "Google",
		"Microsoft Corporation":              "Microsoft",
		"Intel Corporate":                    "Intel Corporate",
		"Sagemcom Broadband SAS":             "Sagemcom Broadband SAS",
		"Shenzhen Bilian Electronic Co.，Ltd": "Shenzhen Bilian Electronic Co.，Ltd",
	} {
		if got := ShortCompany(in); got != want {
			t.Errorf("ShortCompany(%q) = %q, want %q", in, got, want)
		}
	}
}

// dhcpPacket builds a client's DHCP message.
func dhcpPacket(msgType byte, hw net.HardwareAddr, opts ...[]byte) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	copy(b[28:], hw)
	copy(b[236:], dhcpMagic)
	b = append(b, 53, 1, msgType)
	for _, o := range opts {
		b = append(b, o...)
	}
	return append(b, 255)
}

func opt(code byte, v string) []byte { return append([]byte{code, byte(len(v))}, v...) }

func TestParseDHCP(t *testing.T) {
	hw := mac("f0:18:98:00:00:01")
	apple := "\x01\x79\x03\x06\x0f\x6c\x72\x77\xfc\x5f\x2c\x2e"
	d, ok := ParseDHCP(dhcpPacket(dhcpRequest, hw, opt(12, "Bens-iPhone"), opt(55, apple), opt(50, "\xc0\xa8\x01\x0a")))
	if !ok {
		t.Fatal("not parsed")
	}
	if d.MAC.String() != hw.String() || d.Hostname != "Bens-iPhone" || d.IP != netip.MustParseAddr("192.168.1.10") {
		t.Errorf("got %+v", d)
	}
	if params(d.Params) != "1,121,3,6,15,108,114,119,252,95,44,46" || d.OS() != "Apple" {
		t.Errorf("params %s, OS %q", params(d.Params), d.OS())
	}

	d, _ = ParseDHCP(dhcpPacket(dhcpDiscover, hw, opt(60, "MSFT 5.0"), opt(12, "DESKTOP-7F3K2")))
	if d.OS() != "Windows" || d.VendorClass != "MSFT 5.0" {
		t.Errorf("Windows: %+v %q", d, d.OS())
	}
	d, _ = ParseDHCP(dhcpPacket(dhcpDiscover, hw, opt(60, "android-dhcp-14")))
	if d.OS() != "Android" {
		t.Errorf("Android: %q", d.OS())
	}
	d, _ = ParseDHCP(dhcpPacket(dhcpDiscover, hw, opt(60, "udhcp 1.36.1")))
	if d.OS() != "Linux" {
		t.Errorf("udhcp: %q", d.OS())
	}

	// Not worth recording: server replies, other message types, junk.
	ack := dhcpPacket(5, hw)
	if _, ok := ParseDHCP(ack); ok {
		t.Error("ACK parsed")
	}
	reply := dhcpPacket(dhcpRequest, hw)
	reply[0] = 2
	if _, ok := ParseDHCP(reply); ok {
		t.Error("BOOTREPLY parsed")
	}
	if _, ok := ParseDHCP(dhcpPacket(dhcpRequest, make(net.HardwareAddr, 6))); ok {
		t.Error("zero chaddr parsed")
	}
	if _, ok := ParseDHCP([]byte("short")); ok {
		t.Error("junk parsed")
	}
	// A truncated option ends the options without panicking.
	trunc := dhcpPacket(dhcpRequest, hw, []byte{12, 200, 'x'})
	if d, ok := ParseDHCP(trunc[:len(trunc)-1]); !ok || d.Hostname != "" {
		t.Errorf("truncated: %+v %v", d, ok)
	}
}

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}

func TestParseMDNS(t *testing.T) {
	src := netip.MustParseAddr("192.168.1.20")
	m := new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{
		rr(`_googlecast._tcp.local. 120 IN PTR Chromecast-abc123._googlecast._tcp.local.`),
	}
	m.Extra = []dns.RR{
		rr(`Chromecast-abc123._googlecast._tcp.local. 120 IN TXT "id=abc" "md=Chromecast Ultra" "fn=Living Room TV"`),
		rr(`Chromecast-abc123._googlecast._tcp.local. 120 IN SRV 0 0 8009 abc123.local.`),
		rr(`abc123.local. 120 IN A 192.168.1.20`),
	}
	got := ParseMDNS(m, src)
	want := Announcement{Hostname: "abc123", Name: "Living Room TV", Model: "Chromecast Ultra", Manufacturer: "Google"}
	if got[src] != want || len(got) != 1 {
		t.Errorf("googlecast: %+v", got)
	}

	// A sleep proxy (an Apple TV at .30) answers for a sleeping Mac at .40.
	mac := netip.MustParseAddr("192.168.1.40")
	m.Answer = []dns.RR{
		rr(`Ben\226\128\153s\ MacBook\ Pro._device-info._tcp.local. 4500 IN TXT "model=MacBookPro18,3" "osxvers=24"`),
		rr(`Ben\226\128\153s\ MacBook\ Pro._companion-link._tcp.local. 4500 IN SRV 0 0 7000 Bens-MacBook-Pro.local.`),
		rr(`Bens-MacBook-Pro.local. 120 IN A 192.168.1.40`),
	}
	m.Extra = nil
	got = ParseMDNS(m, netip.MustParseAddr("192.168.1.30"))
	want = Announcement{Hostname: "Bens-MacBook-Pro", Name: "Ben’s MacBook Pro", Model: "MacBookPro18,3", Manufacturer: "Apple", OS: "Apple"}
	if got[mac] != want {
		t.Errorf("sleep proxy: %+v", got)
	}
	if _, ok := got[netip.MustParseAddr("192.168.1.30")]; ok {
		t.Errorf("sleep proxy described itself: %+v", got)
	}

	// Samba's _device-info isn't an Apple device.
	m.Answer = []dns.RR{rr(`nas._device-info._tcp.local. 120 IN TXT "model=MacSamba"`)}
	if a := ParseMDNS(m, src)[src]; a.Manufacturer != "" || a.Name != "nas" {
		t.Errorf("Samba: %+v", a)
	}

	// AirPlay audio names its instance "<MAC>@<name>"; printers give their
	// manufacturer.
	m.Answer = []dns.RR{
		rr(`AABBCCDDEEFF@Kitchen._raop._tcp.local. 120 IN TXT "am=AudioAccessory5,1"`),
		rr(`HP\ LaserJet._ipp._tcp.local. 120 IN TXT "ty=HP LaserJet Pro M404" "usb_MFG=HP" "usb_MDL=LaserJet Pro M404"`),
	}
	got = ParseMDNS(m, src)
	if a := got[src]; a.Name == "" || a.Model == "" || a.Manufacturer == "" {
		t.Errorf("raop+ipp: %+v", a)
	}
}

func TestParseMDNSIgnoresOthers(t *testing.T) {
	m := new(dns.Msg)
	m.Response = true
	m.Answer = []dns.RR{rr(`example.com. 60 IN A 1.2.3.4`), rr(`fltr.local. 120 IN A 192.168.1.2`)}
	got := ParseMDNS(m, netip.MustParseAddr("192.168.1.2"))
	if a := got[netip.MustParseAddr("1.2.3.4")]; a != (Announcement{}) {
		t.Errorf("non-.local A: %+v", a)
	}
}

func TestParseSSDP(t *testing.T) {
	notify := "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nLOCATION: http://192.168.1.50:8060/\r\nSERVER: Roku/12.0 UPnP/1.0\r\n\r\n"
	if loc, ok := ParseSSDP([]byte(notify)); !ok || loc != "http://192.168.1.50:8060/" {
		t.Errorf("notify: %q %v", loc, ok)
	}
	bye := strings.Replace(notify, "ssdp:alive", "ssdp:byebye", 1)
	if _, ok := ParseSSDP([]byte(bye)); ok {
		t.Error("byebye parsed")
	}
	resp := "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nlocation:http://192.168.1.51:49152/desc.xml\r\nST: upnp:rootdevice\r\n\r\n"
	if loc, ok := ParseSSDP([]byte(resp)); !ok || loc != "http://192.168.1.51:49152/desc.xml" {
		t.Errorf("response: %q %v", loc, ok)
	}
	if _, ok := ParseSSDP([]byte("M-SEARCH * HTTP/1.1\r\nLOCATION: http://x/\r\n\r\n")); ok {
		t.Error("M-SEARCH parsed")
	}

	ip := netip.MustParseAddr("192.168.1.50")
	for loc, want := range map[string]bool{
		"http://192.168.1.50:8060/":   true,
		"http://192.168.1.51:8060/":   false, // another host
		"https://192.168.1.50/":       false,
		"http://example.com/desc.xml": false,
		"file:///etc/passwd":          false,
		"http://192.168.1.50@evil/x":  false,
	} {
		if got := sameHost(loc, ip); got != want {
			t.Errorf("sameHost(%q) = %v", loc, got)
		}
	}
}

func TestParseDescription(t *testing.T) {
	x := `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
 <specVersion><major>1</major><minor>0</minor></specVersion>
 <device>
  <deviceType>urn:roku-com:device:player:1-0</deviceType>
  <friendlyName>Bedroom Roku</friendlyName>
  <manufacturer>Roku, Inc.</manufacturer>
  <modelName>Roku Ultra</modelName>
  <modelNumber>4800X</modelNumber>
  <deviceList><device><friendlyName>child</friendlyName></device></deviceList>
 </device>
</root>`
	a, err := ParseDescription(strings.NewReader(x))
	if err != nil {
		t.Fatal(err)
	}
	if want := (Announcement{Name: "Bedroom Roku", Manufacturer: "Roku", Model: "Roku Ultra 4800X"}); a != want {
		t.Errorf("got %+v", a)
	}
}

func TestStoreLookup(t *testing.T) {
	s := NewStore()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	hw := mac("f0:18:98:00:00:01")
	ip := netip.MustParseAddr("192.168.1.10")

	if info := s.Lookup(hw, ip); info.Manufacturer != "Apple" || info.Vendor != "Apple" || info.PrivateMAC {
		t.Errorf("OUI only: %+v", info)
	}
	// mDNS heard before the MAC address was known, by IP address.
	s.AddMDNS(nil, ip, Announcement{Hostname: "bens-iphone", Name: "Ben's iPhone", Model: "iPhone15,2"})
	s.AddDHCP(DHCP{MAC: hw, Hostname: "Bens-iPhone\x00\n", Params: []byte{1, 121, 3, 6, 15, 119, 252}})
	info := s.Lookup(hw, ip)
	want := Info{Manufacturer: "Apple", Vendor: "Apple", Hostname: "Bens-iPhone", Name: "Ben's iPhone", Model: "iPhone15,2",
		OS: "Apple", DHCPParams: "1,121,3,6,15,119,252", Updated: now}
	if info != want {
		t.Errorf("got  %+v\nwant %+v", info, want)
	}
	// UPnP's manufacturer wins over the MAC's vendor; a later mDNS
	// response missing a field keeps the earlier one.
	s.AddUPnP(hw, ip, Announcement{Manufacturer: "Acme", Model: "X1"})
	s.AddMDNS(hw, ip, Announcement{Hostname: "bens-iphone"})
	if info := s.Lookup(hw, ip); info.Manufacturer != "Acme" || info.Model != "X1" || info.Name != "Ben's iPhone" {
		t.Errorf("merged: %+v", info)
	}

	// A private address has no vendor.
	priv := mac("da:a1:19:00:00:01")
	if info := s.Lookup(priv, netip.MustParseAddr("192.168.1.11")); !info.PrivateMAC || info.Manufacturer != "" {
		t.Errorf("private: %+v", info)
	}
	// A nil store still names the vendor.
	if info := (*Store)(nil).Lookup(hw, ip); info.Manufacturer != "Apple" {
		t.Errorf("nil store: %+v", info)
	}
}

func TestStoreBounded(t *testing.T) {
	s := NewStore()
	base := time.Unix(0, 0)
	i := 0
	s.now = func() time.Time { i++; return base.Add(time.Duration(i) * time.Second) }
	for n := 0; n < maxRecords+10; n++ {
		s.AddMDNS(nil, netip.AddrFrom4([4]byte{10, 0, byte(n >> 8), byte(n)}), Announcement{Name: "x"})
	}
	if len(s.recs) != maxRecords {
		t.Errorf("%d records", len(s.recs))
	}
	if _, ok := s.recs["ip 10.0.0.0"]; ok {
		t.Error("oldest kept")
	}
}

func TestClean(t *testing.T) {
	if got := clean("  a\tb\x00\x1b[31m  c "); got != "a b[31m c" {
		t.Errorf("clean = %q", got)
	}
	if got := clean(strings.Repeat("é", 100)); len([]rune(got)) != maxText {
		t.Errorf("not truncated: %d", len([]rune(got)))
	}
}

func TestFetchUPnPOncePerLocation(t *testing.T) {
	s := NewStore()
	now := time.Unix(0, 0)
	s.now = func() time.Time { return now }
	ip := netip.MustParseAddr("192.168.1.50")
	if !s.fetchUPnP(nil, ip, "http://192.168.1.50/a") || s.fetchUPnP(nil, ip, "http://192.168.1.50/a") {
		t.Error("same location fetched twice")
	}
	if !s.fetchUPnP(nil, ip, "http://192.168.1.50/b") {
		t.Error("new location not fetched")
	}
	now = now.Add(7 * time.Hour)
	if !s.fetchUPnP(nil, ip, "http://192.168.1.50/b") {
		t.Error("not refetched after 6 hours")
	}
}

// A manufacturer name made of suffixes is cut to maxCompany first, so
// dropping them one by one stays cheap.
func TestShortCompanyLong(t *testing.T) {
	long := "Acme" + strings.Repeat(" ag", 20000)
	start := time.Now()
	if got := ShortCompany(long); got != "Acme" {
		t.Errorf("ShortCompany = %q, want Acme", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
}
