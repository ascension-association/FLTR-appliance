package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// Allowlist is the body of GET /allowlist: domains a parent allowed for
// every device, although a domain list blocks them.
type Allowlist struct {
	Domains []string `json:"domains"`
}

const maxAllowed = 500

func (s *Server) getAllowlist(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	set, err := settings.Load(s.cfg.SettingsPath)
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, Allowlist{Domains: orEmpty(set.Allow)})
}

// putAllowed is PUT /allowlist/{domain}: allows it, with its subdomains, for
// every device.
func (s *Server) putAllowed(w http.ResponseWriter, r *http.Request) {
	s.changeAllowlist(w, r, true)
}

// deleteAllowed is DELETE /allowlist/{domain}.
func (s *Server) deleteAllowed(w http.ResponseWriter, r *http.Request) {
	s.changeAllowlist(w, r, false)
}

func (s *Server) changeAllowlist(w http.ResponseWriter, r *http.Request, allow bool) {
	domain, err := cleanAllowDomain(r.PathValue("domain"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var list []string
	changed := false
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		i := slices.Index(set.Allow, domain)
		changed = (allow && i < 0) || (!allow && i >= 0)
		switch {
		case allow && i < 0:
			if len(set.Allow) >= maxAllowed {
				return fmt.Errorf("at most %d allowed sites", maxAllowed)
			}
			set.Allow = append(set.Allow, domain)
			slices.Sort(set.Allow)
		case !allow && i >= 0:
			set.Allow = slices.Delete(set.Allow, i, i+1)
			if len(set.Allow) == 0 {
				set.Allow = nil
			}
		}
		list = set.Allow
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	if changed {
		if allow {
			s.audit(r, blocklog.ChangeAllowAdded, domain, "allowed "+domain+" on every device")
		} else {
			s.audit(r, blocklog.ChangeAllowRemoved, domain, "stopped allowing "+domain+" on every device")
		}
	}
	s.SyncAllows()
	writeJSON(w, http.StatusOK, Allowlist{Domains: orEmpty(list)})
}

// cleanAllowDomain turns what a parent typed or picked ("https://Example.com/x",
// "*.example.com.") into a domain name, or says why it isn't one.
func cleanAllowDomain(in string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(in))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return "", errors.New("domain: empty")
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", errors.New("domain: an IP address can't be allowed, only a name")
	}
	if len(d) > 253 || !strings.Contains(d, ".") {
		return "", fmt.Errorf("domain: %q isn't a domain name", in)
	}
	for _, label := range strings.Split(d, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("domain: %q isn't a domain name", in)
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("domain: %q isn't a domain name", in)
			}
		}
	}
	return d, nil
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
