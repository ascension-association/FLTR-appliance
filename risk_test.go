package main

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/api"
	"github.com/ascension-association/FLTR-appliance/internal/engine"
	"github.com/ascension-association/FLTR-appliance/internal/ja4list"
	"github.com/ascension-association/FLTR-appliance/internal/ndpi"
)

type riskFixture struct {
	w       *riskWatch
	prot    *protection
	on      bool
	allowed []string
}

func newRiskFixture(t *testing.T, path string) *riskFixture {
	f := &riskFixture{prot: newProtection("", time.Now), on: true}
	w := newRiskWatch(f.prot, path)
	w.home = netip.MustParsePrefix("192.168.1.0/24").Contains
	w.loc = func() *time.Location { return time.UTC }
	w.whose = func(ip netip.Addr) (string, string) {
		switch ip.String() {
		case "192.168.1.20":
			return "", "mac " + plugMAC
		case "192.168.1.30":
			return "sam", "mac aa:bb:cc:dd:ee:30"
		}
		return "", "ip " + ip.String()
	}
	w.names = func() map[string]string {
		return map[string]string{"mac " + plugMAC: "Living room plug", "mac aa:bb:cc:dd:ee:30": "laptop"}
	}
	w.smart = func(mac string) bool { return mac == plugMAC }
	w.on = func() bool { return f.on }
	w.allowed = func(mac, host string) bool { return siteAllowed(f.allowed, host) }
	w.dga = func(name string) bool { return name == "tqnvmfhkqzbx.com" || name == "xjwqpzlkvbn.net" }
	f.w = w
	return f
}

func riskyFlow(client, host string, rs ...ndpi.Risk) engine.Decision {
	return engine.Decision{
		Tuple: engine.Tuple{Proto: 6, Client: netip.MustParseAddrPort(client + ":50000"), Server: netip.MustParseAddrPort("203.0.113.7:443")},
		Host:  host, Class: "TLS", Risk: ndpi.Of(rs...),
	}
}

func (f *riskFixture) events() []api.Event {
	_, evs := f.prot.report()
	var out []api.Event
	for _, e := range evs {
		if e.Kind == eventRiskyConnection {
			out = append(out, e)
		}
	}
	return out
}

func TestRiskAlert(t *testing.T) {
	f := newRiskFixture(t, "")
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	f.w.noted(riskyFlow("192.168.1.30", "tqnvmfhkqzbx.com", ndpi.RiskDGADomain), now)
	f.w.noted(riskyFlow("192.168.1.30", "xjwqpzlkvbn.net", ndpi.RiskDGADomain), now.Add(time.Minute))
	f.w.noted(riskyFlow("192.168.1.30", "tqnvmfhkqzbx.com", ndpi.RiskDGADomain), now.Add(2*time.Minute))
	evs := f.events()
	if len(evs) != 1 {
		t.Fatalf("events = %+v, want one", evs)
	}
	e := evs[0]
	if e.User != "sam" || e.MAC != "aa:bb:cc:dd:ee:30" || len(e.Risks) != 1 || e.Risks[0] != "dga_domain" ||
		strings.Join(e.Sites, " ") != "tqnvmfhkqzbx.com xjwqpzlkvbn.net" {
		t.Errorf("event = %+v", e)
	}
	if want := "Sam's laptop connected to tqnvmfhkqzbx.com, xjwqpzlkvbn.net, a machine-made name"; !strings.HasPrefix(e.Message, want) {
		t.Errorf("message = %q, want it to start %q", e.Message, want)
	}

	// Another risk on the same device is an event of its own; so is the next day.
	f.w.noted(riskyFlow("192.168.1.20", "cam.example", ndpi.RiskClearTextPassword), now)
	f.w.noted(riskyFlow("192.168.1.30", "tqnvmfhkqzbx.com", ndpi.RiskDGADomain), now.Add(24*time.Hour))
	if evs := f.events(); len(evs) != 3 {
		t.Fatalf("got %d events, want 3: %+v", len(evs), evs)
	}
	for _, e := range f.events() {
		for _, word := range []string{"attack", "hacked", "compromised", "infected"} {
			if strings.Contains(strings.ToLower(e.Message), word) {
				t.Errorf("message %q says %q", e.Message, word)
			}
		}
	}
}

func TestRiskQuiet(t *testing.T) {
	f := newRiskFixture(t, "")
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	// Only counted: a self-signed certificate.
	f.w.noted(riskyFlow("192.168.1.30", "nas.example", ndpi.RiskSelfSignedCert), now)
	// A random-looking name under someone else's domain isn't made up.
	f.w.noted(riskyFlow("192.168.1.30", "wwq3gdkf8x5z.blob.core.windows.net", ndpi.RiskDGADomain), now)
	// An allowed site.
	f.allowed = []string{"example.org"}
	f.w.noted(riskyFlow("192.168.1.30", "login.example.org", ndpi.RiskClearTextPassword), now)
	// Threat alerts off.
	f.on = false
	f.w.noted(riskyFlow("192.168.1.30", "shop.example", ndpi.RiskPossibleExploit), now)
	if evs := f.events(); len(evs) != 0 {
		t.Fatalf("events = %+v, want none", evs)
	}
	got := map[string]int{}
	for _, tl := range f.w.tally() {
		got[tl.Risk] = tl.Count
	}
	if got["self_signed_certificate"] != 1 || got["clear_text_password"] != 1 || got["possible_exploit"] != 1 || got["dga_domain"] != 0 {
		t.Errorf("tally = %v", got)
	}
}

func TestRiskExpected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "flow-risks.json")
	f := newRiskFixture(t, path)
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	f.w.noted(riskyFlow("192.168.1.20", "cam.example", ndpi.RiskClearTextPassword), now)
	f.w.expect(plugMAC, "clear_text_password", []string{"Cam.Example"})

	// Kept across a restart; only that site is quiet.
	f = newRiskFixture(t, path)
	f.w.noted(riskyFlow("192.168.1.20", "cam.example", ndpi.RiskClearTextPassword), now)
	if evs := f.events(); len(evs) != 0 {
		t.Fatalf("expected site still alerts: %+v", evs)
	}
	f.w.noted(riskyFlow("192.168.1.20", "other.example", ndpi.RiskClearTextPassword), now)
	evs := f.events()
	if len(evs) != 1 || !strings.HasPrefix(evs[0].Message, "Living room plug sent a password to other.example without encryption") {
		t.Fatalf("events = %+v", evs)
	}
	if tl := f.w.tally(); len(tl) != 1 || tl[0].Count != 3 {
		t.Errorf("tally after restart = %+v (the first flow was saved by expect)", tl)
	}
}

func TestRiskKnownMalware(t *testing.T) {
	f := newRiskFixture(t, "")
	f.w.malware = func(ja4 string) (ja4list.Entry, bool) {
		switch ja4 {
		case "t13i201100_2b729b4bf6f3_e24568c0d440":
			return ja4list.Entry{Names: []string{"Havoc"}}, true
		case "t13d9013h1_c6771aded2ed_57a60bdf03d1":
			return ja4list.Entry{Names: []string{"GraphSpy", "ROADtools"}, Testing: true}, true
		}
		return ja4list.Entry{}, false
	}
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	d := riskyFlow("192.168.1.20", "c2.example")
	d.JA4 = "t13i201100_2b729b4bf6f3_e24568c0d440"
	f.w.noted(d, now)
	d = riskyFlow("192.168.1.30", "graph.microsoft.com")
	d.JA4 = "t13d9013h1_c6771aded2ed_57a60bdf03d1"
	f.w.noted(d, now)
	d.JA4 = "t13d1516h2_8daaf6152771_02713d6af862" // a browser
	f.w.noted(d, now)
	evs := f.events()
	if len(evs) != 2 {
		t.Fatalf("events = %+v, want two", evs)
	}
	for _, e := range evs {
		switch e.Risks[0] {
		case "known_malware":
			if e.Software[0] != "Havoc" || e.Message != "Living room plug connected to c2.example the way Havoc does: FLTR's lists have its fingerprint as unwanted software. Check it for updates, or reset it." {
				t.Errorf("malware event = %+v", e)
			}
		case "testing_tool":
			if !strings.HasPrefix(e.Message, "Sam's laptop connected to graph.microsoft.com the way GraphSpy or ROADtools does, a security testing tool. That can be someone's IT") {
				t.Errorf("testing tool event = %+v", e)
			}
		default:
			t.Errorf("event %+v", e)
		}
	}
}

// Companies' names nDPI takes for machine-made don't alert, themselves or
// under a subdomain; a made-up name still does. Each on the list needs to be.
func TestRiskKnownNames(t *testing.T) {
	m, err := ndpi.New(ndpi.LicenseNotForProfit)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	w := &riskWatch{dga: m.DGA}
	for d := range knownNames {
		if !m.DGA(d) {
			t.Errorf("%s: nDPI doesn't take it for machine-made, so it needn't be listed", d)
		}
		if w.madeUp(d) || w.madeUp("www."+d) {
			t.Errorf("%s is taken for machine-made", d)
		}
	}
	for _, d := range []string{"tqnvmfhkqzbx.com", "www.tqnvmfhkqzbx.com", "myvzw.com.tqnvmfhkqzbx.com", "notmyvzwx.com"} {
		if m.DGA(d) && !w.madeUp(d) {
			t.Errorf("%s isn't taken for machine-made", d)
		}
	}
}
