package ja4list

import (
	"strings"
	"testing"
)

const (
	dataset = "\ufeffName,Category,JA4,Timestamp\n" +
		"Havoc,implant|agent,t13i201100_2b729b4bf6f3_e24568c0d440,x\n" +
		"Sample Implant,implant|agent,t13i201100_0123456789ab_0123456789ab,x\n" +
		"Cobalt Strike,,t12d190800_d83cc789557e_7af1ed941c26,x\n" +
		"Mythic,agent,t12i180600_4b22cbed5bed_2dae41c691ec,x\n" +
		"Nettitude PoshC2,implant,t12i180600_4b22cbed5bed_2dae41c691ec,x\n" +
		"GraphSpy,Identity and Access Management (IAM),t13d9013h1_c6771aded2ed_57a60bdf03d1,x\n" +
		"Age of Empire,,,x\n"
	reference = "ThreatLabel,JA4\n" +
		"IcedID Malware,t13d201100_2b729b4bf6f3_9e7b989ebec8\n" +
		"Example Malware,t13d201100_0123456789ab_0123456789ab\n" +
		"SoftEther VPN,t13d880900_fcb5b95cb75a_b0d3b4ac2a14\n" +
		"trojan.msil,t12d210700_76e208dd3e22_2dae41c691ec\n" +
		"Some Bot,t13d1516h2_8daaf6152771_e5627efa2ab1\n" +
		"Lumma C2 Stealer,\n"
	foxio = "Application,Library,Device,OS,ja4,ja4s,Notes\n" +
		"Chromium Browser,,,,t13d1516h2_8daaf6152771_02713d6af862,,\n" +
		"Sliver Agent,GoLang,,,t13d190900_9dc949149365_97f8aa674fd9,,\n" +
		",GoLang,,,t13d190900_9dc949149365_97f8aa674fd9,,\n" +
		"Cobalt Strike v4.9.1 beacon,,,Windows 10,t12i190700_d83cc789557e_16bbda4055b2,,\n" +
		",WinINET,,Windows 10/11,t12d190800_d83cc789557e_7af1ed941c26,,\n" +
		",,Phillips Hue Bridge,,t12d350600_9d4c96c0953b_0a9c83bf8b96,,\n"
	ja4db = "application,library,device,os,user_agent_string,certificate_authority,verified,notes,observation_count,ja4_fingerprint\n" +
		"Chrome 41.0,,,Windows XP,,,true,,1,t12d0911ht_0a330963ad8f_c905abbc9856\n" +
		"Chrome 44.0,,,Windows XP,,,true,,1,t12d0911ht_0a330963ad8f_c905abbc9856\n" +
		"Edge 105.0,,,OS X Big Sur,,,true,,1,t13d1616h2_e72c3b3287f1_e5627efa2ab1\n" +
		"Edge 113.0,,,Windows 11,,,true,,1,t13d1616h2_e72c3b3287f1_e5627efa2ab1\n" +
		"Safari,,iPhone 7,ios 10 .3,,,true,,1,t12d1809ht_4b22cbed5bed_2cdefc264be7\n" +
		"IcedID,,,,,,true,,1,t13d201100_2b729b4bf6f3_9e7b989ebec8\n"
)

func TestBuild(t *testing.T) {
	// Ten unlabeled sightings make "Some Bot" ordinary.
	db := ja4db + strings.Repeat(",,,,,,false,,1,t13d1516h2_8daaf6152771_e5627efa2ab1\n", seenOften)
	names, err := MalwareNames(strings.NewReader(dataset), strings.NewReader(reference))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(names, " "), "empire") {
		t.Errorf("a name without a fingerprint made a key: %v", names)
	}
	d, err := ParseDB(strings.NewReader(db), names)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Build(Sources{Dataset: strings.NewReader(dataset), Reference: strings.NewReader(reference), FoxIO: strings.NewReader(foxio), DB: d})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Entry{
		"t13i201100_0123456789ab_0123456789ab": {Names: []string{"Sample Implant"}},
		"t12i180600_4b22cbed5bed_2dae41c691ec": {Names: []string{"Mythic", "Nettitude PoshC2"}, Testing: true},
		"t13d9013h1_c6771aded2ed_57a60bdf03d1": {Names: []string{"GraphSpy"}, Testing: true},
		"t13d201100_0123456789ab_0123456789ab": {Names: []string{"Example"}},
		"t12i190700_d83cc789557e_16bbda4055b2": {Names: []string{"Cobalt Strike v4.9.1 beacon"}},
	}
	if l.Len() != len(want) {
		t.Errorf("list = %v, want %d entries", l.Fingerprints(), len(want))
	}
	for f, w := range want {
		e, ok := l.Lookup(strings.ToUpper(f))
		if !ok || e.Name() != w.Name() || e.Testing != w.Testing {
			t.Errorf("%s = %+v %v, want %+v", f, e, ok, w)
		}
	}
	for _, f := range []string{"t12d190800_d83cc789557e_7af1ed941c26", "t13d880900_fcb5b95cb75a_b0d3b4ac2a14", "t12d210700_76e208dd3e22_2dae41c691ec", "t13d201100_2b729b4bf6f3_9e7b989ebec8", "t13i201100_2b729b4bf6f3_e24568c0d440", "t13d1516h2_8daaf6152771_e5627efa2ab1"} {
		if _, ok := l.Lookup(f); ok {
			t.Errorf("ordinary %s is on the list", f)
		}
	}

	for f, want := range map[string]string{
		"t12d0911ht_0a330963ad8f_c905abbc9856": "Chrome 41–44 (Windows XP)",
		"t13d1616h2_e72c3b3287f1_e5627efa2ab1": "Edge 105–113",
		"t12d1809ht_4b22cbed5bed_2cdefc264be7": "Safari (iOS 10.3)",
		"t13d201100_2b729b4bf6f3_9e7b989ebec8": "",
	} {
		if got := d.Label(f); got != want {
			t.Errorf("label %s = %q, want %q", f, got, want)
		}
	}

	fl, err := FoxIOLabels(strings.NewReader(foxio), names)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, x := range fl {
		got[x[0]] = x[1]
	}
	for f, want := range map[string]string{
		"t13d1516h2_8daaf6152771_02713d6af862": "Chromium Browser",
		"t13d190900_9dc949149365_97f8aa674fd9": "Go",
		"t12d190800_d83cc789557e_7af1ed941c26": "WinINET",
		"t12d350600_9d4c96c0953b_0a9c83bf8b96": "Philips Hue Bridge",
		"t12i190700_d83cc789557e_16bbda4055b2": "",
	} {
		if got[f] != want {
			t.Errorf("FoxIO label %s = %q, want %q", f, got[f], want)
		}
	}
}
