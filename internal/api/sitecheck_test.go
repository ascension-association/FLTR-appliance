package api

import (
	"errors"
	"net/http"
	"testing"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

func TestSiteCheck(t *testing.T) {
	f := newFixture(t)
	if code := f.do("GET", "/api/v1/check/example.com", "", nil); code != http.StatusServiceUnavailable {
		t.Errorf("without network protection: %d, want 503", code)
	}

	asked := ""
	var fail error
	f.srv.cfg.CheckSite = func(site string) (filter.SiteCheck, error) {
		asked = site
		if site == "bet365.com" {
			return filter.SiteCheck{Host: site, Blocked: true, List: "HaGeZi Gambling", Category: "Gambling", Entry: site}, fail
		}
		return filter.SiteCheck{Host: site}, fail
	}
	f.srv.cfg.HostApp = func(host string) string {
		return map[string]string{"www.youtube.com": "YouTube", "facebook.com": "Facebook"}[host]
	}

	var got SiteCheck
	if code := f.do("GET", "/api/v1/check/https%3A%2F%2FBet365.com%2Fsports", "", &got); code != http.StatusOK {
		t.Fatalf("GET: %d", code)
	}
	if asked != "bet365.com" || got.Domain != "bet365.com" || !got.Blocked || got.Category != "Gambling" || got.App != "" {
		t.Errorf("asked %q, got %+v", asked, got)
	}

	// Every site counts, but for apps a parent left out: here Facebook, as
	// its category isn't on the list.
	for _, c := range []struct {
		site, app string
		metered   bool
	}{{"www.youtube.com", "YouTube", true}, {"facebook.com", "Facebook", false}, {"school.example", "", true}} {
		got = SiteCheck{}
		f.do("GET", "/api/v1/check/"+c.site, "", &got)
		if got.App != c.app || got.ScreenTime != c.metered {
			t.Errorf("%s: %+v, want app %q, screen time %v", c.site, got, c.app, c.metered)
		}
	}
	f.do("PUT", "/api/v1/protocols", `{"protocols": ["category:SocialNetwork"]}`, nil)
	got = SiteCheck{}
	if f.do("GET", "/api/v1/check/facebook.com", "", &got); !got.ScreenTime {
		t.Errorf("facebook.com with its category on the list: %+v", got)
	}

	got = SiteCheck{}
	if f.do("GET", "/api/v1/check/www.youtube.com", "", &got); got.ScreenTime {
		t.Errorf("youtube.com with its category left out: %+v", got)
	}

	if code := f.do("GET", "/api/v1/check/nodot", "", nil); code != http.StatusBadRequest {
		t.Errorf("not a site: %d, want 400", code)
	}
	fail = errors.New("down")
	if code := f.do("GET", "/api/v1/check/example.com", "", nil); code != http.StatusServiceUnavailable {
		t.Errorf("network protection down: %d, want 503", code)
	}
	if len(f.audits) != 1 { // the protocols change
		t.Errorf("checking a site was logged: %+v", f.audits)
	}
}
