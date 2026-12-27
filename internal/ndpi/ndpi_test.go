package ndpi

import "testing"

func TestProtocols(t *testing.T) {
	m, err := New(LicenseNotForProfit)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ps := m.Protocols()
	if len(ps) < 300 {
		t.Fatalf("only %d protocols", len(ps))
	}
	byName := map[string]ProtoInfo{}
	for _, p := range ps {
		byName[p.Name] = p
	}
	for _, name := range []string{"YouTube", "Instagram", "Facebook", "TikTok"} {
		p, ok := byName[name]
		if !ok {
			t.Errorf("%s not listed", name)
			continue
		}
		if id, _ := m.ProtoID(name); id != p.ID {
			t.Errorf("%s: listed id %d, ProtoID %d", name, p.ID, id)
		}
		if p.Category == "" || p.Breed == "" {
			t.Errorf("%s: missing category/breed: %+v", name, p)
		}
		t.Logf("%+v", p)
	}
}

func TestDGA(t *testing.T) {
	m, err := New(LicenseNotForProfit)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for name, want := range map[string]bool{
		"tqnvmfhkqzbx.com":                 true,
		"xjwqpzlkvbn.net":                  true,
		"r4---sn-q4fl6nsk.googlevideo.com": false,
		"d3k81ch9hvuctc.cloudfront.net":    false,
		"e1234.dscb.akamaiedge.net":        false,
		"mqtt.tuyaus.com":                  false,
	} {
		if got := m.DGA(name); got != want {
			t.Errorf("DGA(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestHostApp(t *testing.T) {
	m, err := New(LicenseNotForProfit)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for name, want := range map[string]string{
		"www.tiktok.com":    "TikTok",
		"tiktok.com":        "TikTok",
		"www.instagram.com": "Instagram",
		"school.example":    "",
		"example.com":       "",
	} {
		if got := m.HostApp(name); got != want {
			t.Errorf("HostApp(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestRisks(t *testing.T) {
	s := Of(RiskPossibleExploit, RiskDGADomain)
	if !s.Has(RiskDGADomain) || s.Has(RiskClearTextPassword) {
		t.Errorf("Has wrong for %b", s)
	}
	if l := s.List(); len(l) != 2 || l[0] != RiskDGADomain || l[1] != RiskPossibleExploit {
		t.Errorf("List = %v", l)
	}
	if RiskDGADomain.String() == "" {
		t.Error("no name for the DGA risk")
	}
}
