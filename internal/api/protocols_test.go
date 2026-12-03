package api

import (
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

func TestProtocols(t *testing.T) {
	f := newFixture(t)

	var got Protocols
	if code := f.do("GET", "/api/v1/protocols", "", &got); code != http.StatusOK {
		t.Fatalf("GET: %d", code)
	}
	if got.Custom || !slices.Equal(got.Protocols, []string{"YouTube", "YouTubeUpload", "YouTubeKids"}) {
		t.Fatalf("GET before any change = %+v, want the defaults", got)
	}
	want := []ProtocolCategory{
		{Name: "Children", Protocols: []string{"YouTubeKids"}},
		{Name: "Media", Protocols: []string{"YouTube", "YouTubeUpload"}},
		{Name: "SocialNetwork", Protocols: []string{"Facebook"}},
	}
	if len(got.Categories) != len(want) {
		t.Fatalf("categories = %+v, want %+v", got.Categories, want)
	}
	for i := range want {
		if got.Categories[i].Name != want[i].Name || !slices.Equal(got.Categories[i].Protocols, want[i].Protocols) {
			t.Fatalf("categories = %+v, want %+v", got.Categories, want)
		}
	}

	// Blanks and case-insensitive duplicates are dropped.
	if code := f.do("PUT", "/api/v1/protocols", `{"protocols": ["YouTube", " youtube ", "", "category:SocialNetwork"]}`, &got); code != http.StatusOK {
		t.Fatalf("PUT: %d", code)
	}
	wantList := []string{"YouTube", "category:SocialNetwork"}
	if !got.Custom || !slices.Equal(got.Protocols, wantList) || !slices.Equal(f.protocols, wantList) {
		t.Fatalf("after PUT: body %+v, in effect %v", got, f.protocols)
	}
	if len(f.audits) != 1 || f.audits[0].Reason != "change" || f.audits[0].Change != "protocols" || f.audits[0].Client != "192.168.1.50" ||
		f.audits[0].Detail != "now manages category:SocialNetwork; no longer manages YouTubeUpload, YouTubeKids" {
		t.Fatalf("audit after PUT = %+v", f.audits)
	}
	set, err := settings.Load(filepath.Join(f.dir, "api", "settings.json"))
	if err != nil || !slices.Equal(set.Protocols, wantList) {
		t.Fatalf("saved protocols = %v, %v", set.Protocols, err)
	}

	// A user change keeps the protocols.
	if code := f.do("PUT", "/api/v1/users/bob", `{"allowance_seconds": 600, "devices": []}`, nil); code != http.StatusOK {
		t.Fatalf("PUT user: %d", code)
	}
	if set, _ := settings.Load(filepath.Join(f.dir, "api", "settings.json")); !slices.Equal(set.Protocols, wantList) {
		t.Fatalf("protocols after a user change = %v", set.Protocols)
	}

	for _, body := range []string{`{"protocols": []}`, `{"protocols": [" "]}`, `{"protocols": ["Nope"]}`, `{"protocols": ["a,b"]}`, `{"nope": 1}`} {
		if code := f.do("PUT", "/api/v1/protocols", body, nil); code != http.StatusBadRequest {
			t.Errorf("PUT %s: %d, want 400", body, code)
		}
	}
	if !slices.Equal(f.protocols, wantList) {
		t.Fatalf("a refused PUT changed the protocols to %v", f.protocols)
	}

	// null goes back to the appliance's default.
	if code := f.do("PUT", "/api/v1/protocols", `{"protocols": null}`, &got); code != http.StatusOK {
		t.Fatalf("PUT null: %d", code)
	}
	if got.Custom || !slices.Equal(f.protocols, got.Default) {
		t.Fatalf("after reset: body %+v, in effect %v", got, f.protocols)
	}
	if n := len(f.audits); n != 2 || !strings.HasPrefix(f.audits[1].Detail, "back to the appliance's default") {
		t.Fatalf("audit after reset = %+v (refused PUTs mustn't be recorded)", f.audits)
	}
	if set, _ := settings.Load(filepath.Join(f.dir, "api", "settings.json")); set.Protocols != nil {
		t.Fatalf("saved protocols after reset = %v, want none", set.Protocols)
	}
}
