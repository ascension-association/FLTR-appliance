package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	testDataset   = "Name,Category,JA4\nSample Implant,implant,t13i201100_0123456789ab_0123456789ab\nCobalt Strike,,t12d190800_d83cc789557e_7af1ed941c26\n"
	testReference = "ThreatLabel,JA4\nExample Malware,t13d201100_0123456789ab_0123456789ab\n"
	testFoxIO     = "Application,Library,Device,OS,ja4\n,WinINET,,,t12d190800_d83cc789557e_7af1ed941c26\n"
	testJA4DB     = "application,library,device,os,ja4_fingerprint\nEdge 15.0,,,Windows 10,t12d1810h2_4b22cbed5bed_27793441e138\n" +
		"IcedID,,,,t13d201100_2b729b4bf6f3_9e7b989ebec8\n"
)

func TestJA4Feeds(t *testing.T) {
	files := map[string]string{"/d": testDataset, "/r": testReference, "/f": testFoxIO, "/db": testJA4DB}
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	defer srv.Close()
	sum := sha256.Sum256([]byte(testJA4DB))
	dir := t.TempDir()
	feeds := func() *ja4Feeds {
		f := newJA4Feeds(dir)
		f.dataset, f.reference, f.foxio, f.ja4db = srv.URL+"/d", srv.URL+"/r", srv.URL+"/f", srv.URL+"/db"
		f.ja4dbSum = "0000"
		return f
	}

	f := feeds()
	now := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	f.tick(now)
	if e, ok := f.malware("t13i201100_0123456789ab_0123456789ab"); !ok || e.Name() != "Sample Implant" {
		t.Errorf("Sample Implant: %+v %v", e, ok)
	}
	if _, ok := f.malware("t12d190800_d83cc789557e_7af1ed941c26"); ok {
		t.Error("WinINET's fingerprint is on the malware list")
	}
	if f.db.Load() != nil {
		t.Error("ja4db taken in despite a wrong checksum")
	}

	// The right checksum, an hour later: names, never a malware name.
	f.ja4dbSum = hex.EncodeToString(sum[:])
	f.tick(now.Add(time.Hour))
	if got := f.label("t12d1810h2_4b22cbed5bed_27793441e138"); got != "Edge 15 (Windows 10)" {
		t.Errorf("label = %q", got)
	}
	if got := f.label("t13d201100_2b729b4bf6f3_9e7b989ebec8"); got != "" {
		t.Errorf("malware labeled %q", got)
	}

	// A restart reads what was downloaded, and waits a day to refresh.
	hits = 0
	f = feeds()
	if _, ok := f.malware("t13d201100_0123456789ab_0123456789ab"); !ok || f.label("t12d1810h2_4b22cbed5bed_27793441e138") == "" {
		t.Error("cached lists not read")
	}
	f.tick(time.Now())
	if hits != 0 {
		t.Errorf("%d downloads right after a restart", hits)
	}
	var nilFeeds *ja4Feeds
	if _, ok := nilFeeds.malware("x"); ok || nilFeeds.label("x") != "" {
		t.Error("nil feeds")
	}
}

func TestSpliceLabels(t *testing.T) {
	fox := [][2]string{{"t13d1516h2_8daaf6152771_02713d6af862", "Chromium Browser"}}
	out, err := spliceLabels("# mine\nt13d_a_b  Mine\n", fox)
	if err != nil {
		t.Fatal(err)
	}
	out += "t13d_learned_x  Tablet app\n" // learned later, with inspect -learn
	again, err := spliceLabels(out, [][2]string{{"t13d1516h2_8daaf6152771_02713d6af862", "Chrome"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"t13d_a_b  Mine\n", "Chrome\n", "t13d_learned_x  Tablet app\n", "Censys scanner\n", "Copyright (c) 2026 FoxIO"} {
		if !strings.Contains(again, want) {
			t.Errorf("missing %q in\n%s", want, again)
		}
	}
	if strings.Contains(again, "Chromium Browser") || strings.Count(again, labelsBegin) != 1 {
		t.Errorf("old part kept:\n%s", again)
	}
	if !strings.HasPrefix(again, "# mine\n") {
		t.Errorf("hand-written part moved:\n%s", again)
	}
}
