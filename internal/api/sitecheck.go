package api

import (
	"log"
	"net/http"
	"strings"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// SiteCheck is the body of GET /check/{domain}: whether an ordinary device
// can open a site, and if not, why.
type SiteCheck struct {
	Domain string `json:"domain"` // as asked, cleaned (see cleanAllowDomain)
	filter.SiteCheck
	// App is the app or service nDPI knows the site by, if any, and
	// ScreenTime whether using it uses up people's daily time: any site
	// does, unless a parent left its app out (see NotCounted).
	App        string `json:"app,omitempty"`
	ScreenTime bool   `json:"screen_time"`
}

// getSiteCheck is GET /check/{domain}. Nothing is logged or changed.
func (s *Server) getSiteCheck(w http.ResponseWriter, r *http.Request) {
	domain, err := cleanAllowDomain(r.PathValue("domain"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.cfg.CheckSite == nil {
		writeError(w, http.StatusServiceUnavailable, "network protection is off, so no sites are blocked by name")
		return
	}
	s.mu.Lock()
	set, err := settings.Load(s.cfg.SettingsPath)
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	res, err := s.cfg.CheckSite(domain)
	if err != nil {
		log.Printf("api: checking a site: %v", err)
		writeError(w, http.StatusServiceUnavailable, "network protection isn't answering; try again in a minute")
		return
	}
	out := SiteCheck{Domain: domain, SiteCheck: res}
	if s.cfg.HostApp != nil {
		out.App = s.cfg.HostApp(res.Host)
	}
	out.ScreenTime = !NotCounted(s.cfg.Catalog, s.protocolList(set))[strings.ToLower(out.App)]
	writeJSON(w, http.StatusOK, out)
}
