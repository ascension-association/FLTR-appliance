package api

import (
	"log"
	"net/http"
	"slices"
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
	// ScreenTime whether FLTR meters it against people's daily time.
	App        string `json:"app,omitempty"`
	ScreenTime bool   `json:"screen_time,omitempty"`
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
	out.ScreenTime = out.App != "" && s.metered(s.protocolList(set), out.App)
	writeJSON(w, http.StatusOK, out)
}

// metered reports whether list (see Protocols) covers the protocol app, by
// name or by its category.
func (s *Server) metered(list []string, app string) bool {
	category := ""
	for _, p := range s.cfg.Catalog {
		if strings.EqualFold(p.Name, app) {
			category = p.Category
		}
	}
	return slices.ContainsFunc(list, func(e string) bool {
		if c, ok := strings.CutPrefix(e, "category:"); ok {
			return category != "" && strings.EqualFold(c, category)
		}
		return strings.EqualFold(e, app)
	})
}
