package api

import (
	"encoding/json"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

func TestAllowlist(t *testing.T) {
	f := newPageFixture(t)

	var got Allowlist
	if code := f.do("GET", "/api/v1/allowlist", "", &got); code != http.StatusOK || got.Domains == nil || len(got.Domains) != 0 {
		t.Fatalf("GET empty: %d %+v", code, got)
	}
	// What a parent might type or pick is cleaned to a domain.
	for _, d := range []string{"School.Example.", "https%3A%2F%2Fwww.bet365.com%2Fsports", "school.example"} {
		if code := f.do("PUT", "/api/v1/allowlist/"+d, "", &got); code != http.StatusOK {
			t.Fatalf("PUT %s: %d", d, code)
		}
	}
	want := []string{"school.example", "www.bet365.com"}
	if !slices.Equal(got.Domains, want) {
		t.Fatalf("allowlist = %v, want %v", got.Domains, want)
	}

	// Network protection gets them, for every device.
	b, err := os.ReadFile(f.allows)
	if err != nil {
		t.Fatal(err)
	}
	var allows []filter.DeviceAllow
	if err := json.Unmarshal(b, &allows); err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, a := range allows {
		if a.All {
			all = append(all, a.Domain)
		}
	}
	if !slices.Equal(all, want) {
		t.Fatalf("allow file for everyone = %v, want %v", all, want)
	}

	for _, d := range []string{"192.168.1.1", "nodot", "bad_%21.example", "-x.example"} {
		if code := f.do("PUT", "/api/v1/allowlist/"+d, "", nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s: %d, want 400", d, code)
		}
	}

	if code := f.do("DELETE", "/api/v1/allowlist/www.bet365.com", "", &got); code != http.StatusOK || !slices.Equal(got.Domains, []string{"school.example"}) {
		t.Fatalf("DELETE: %d %v", code, got.Domains)
	}
	b, _ = os.ReadFile(f.allows)
	if strings.Contains(string(b), "bet365") {
		t.Errorf("allow file still has the removed site: %s", b)
	}

	// Each change leaves a trace; repeating one doesn't.
	var trail []string
	for _, e := range f.audits {
		trail = append(trail, e.Change+" "+e.Host)
	}
	want = []string{"allowlist_add school.example", "allowlist_add www.bet365.com", "allowlist_remove www.bet365.com"}
	if !slices.Equal(trail, want) {
		t.Errorf("audit trail = %v, want %v", trail, want)
	}
}

func TestPageLeavesOutAllowedLookups(t *testing.T) {
	f := newPageFixture(t)
	w, err := blocklog.Open(f.srv.cfg.BlockLog, 0)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(blocklog.Entry{Time: f.now.Add(-5 * time.Minute), Client: alicePhoneIP, MAC: alicePhoneMAC, Host: "allowed-now.example", Entry: "allowed-now.example", Reason: blocklog.ReasonAllowed, List: "HaGeZi Gambling", Category: "Gambling"})
	w.Close()
	_, body := f.get(alicePhoneIP, "fltr.local", "")
	if strings.Contains(body, "allowed-now.example") {
		t.Error("FLTR's page lists a lookup a parent allowed as blocked")
	}
}
