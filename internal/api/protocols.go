package api

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// ProtocolInfo is a protocol nDPI can detect, for GET /protocols.
type ProtocolInfo struct {
	Name     string
	Category string
}

// ProtocolCategory groups the protocols of one nDPI category.
type ProtocolCategory struct {
	Name      string   `json:"name"`
	Protocols []string `json:"protocols"`
}

// Protocols is the body of GET and PUT /protocols.
type Protocols struct {
	// Protocols is what FLTR meters and blocks connection by connection now:
	// protocol names, or
	// "category:NAME" for a whole category.
	Protocols []string `json:"protocols"`
	// Default is the appliance's own list (-protocols), used until the app sets
	// one and again after a reset.
	Default []string `json:"default"`
	// Custom reports whether Protocols was set by the app.
	Custom     bool               `json:"custom"`
	Categories []ProtocolCategory `json:"categories"`
}

// optionalCategories are the nDPI categories a parent can leave out of
// screen time: the ones the app offers (its FAMILY_CATEGORIES). Everything
// else, such as websites and email, always counts.
var optionalCategories = []string{
	"Media", "SocialNetwork", "Streaming", "Video", "Game", "Chat", "VoIP", "Music", "Shopping",
	"ArtifIntelligence", "Children", "Download", "VPN", "Crypto_Currency",
}

// NotCounted returns the apps whose use doesn't count toward screen time,
// by lower-case name: those in optionalCategories that list (see Protocols)
// has neither by name nor by category.
func NotCounted(catalog []ProtocolInfo, list []string) map[string]bool {
	listed := map[string]bool{}
	for _, e := range list {
		listed[strings.ToLower(e)] = true
	}
	optional := map[string]bool{}
	for _, c := range optionalCategories {
		c = strings.ToLower(c)
		optional[c] = !listed["category:"+c]
	}
	out := map[string]bool{}
	for _, p := range catalog {
		name := strings.ToLower(p.Name)
		if optional[strings.ToLower(p.Category)] && !listed[name] {
			out[name] = true
		}
	}
	return out
}

const (
	maxProtocols   = 512
	maxProtocolLen = 64
)

// protocolList is what to block given the settings: theirs if set, else
// the appliance's default.
func (s *Server) protocolList(set *settings.Settings) []string {
	if set.Protocols != nil {
		return set.Protocols
	}
	return s.cfg.DefaultProtocols
}

func (s *Server) protocolsBody(set *settings.Settings) Protocols {
	byCat := map[string][]string{}
	for _, p := range s.cfg.Catalog {
		byCat[p.Category] = append(byCat[p.Category], p.Name)
	}
	cats := make([]ProtocolCategory, 0, len(byCat))
	for name, ps := range byCat {
		sort.Slice(ps, func(i, j int) bool { return strings.ToLower(ps[i]) < strings.ToLower(ps[j]) })
		cats = append(cats, ProtocolCategory{Name: name, Protocols: ps})
	}
	sort.Slice(cats, func(i, j int) bool { return strings.ToLower(cats[i].Name) < strings.ToLower(cats[j].Name) })
	return Protocols{
		Protocols:  slices.Clone(s.protocolList(set)),
		Default:    slices.Clone(s.cfg.DefaultProtocols),
		Custom:     set.Protocols != nil,
		Categories: cats,
	}
}

func (s *Server) getProtocols(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	set, err := settings.Load(s.cfg.SettingsPath)
	s.mu.Unlock()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.protocolsBody(set))
}

// putProtocols replaces what FLTR meters and blocks. {"protocols": null}
// goes back to the appliance's default.
func (s *Server) putProtocols(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Protocols *[]string `json:"protocols"`
	}
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var list []string
	if body.Protocols != nil {
		var err error
		if list, err = cleanProtocols(*body.Protocols); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if s.cfg.SetProtocols == nil {
		writeError(w, http.StatusInternalServerError, "this FLTR can't change its protocols")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := settings.Load(s.cfg.SettingsPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	next := cur.Clone()
	next.Protocols = list
	if err := s.cfg.SetProtocols(s.protocolList(next)); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := next.Save(s.cfg.SettingsPath); err != nil {
		if rerr := s.cfg.SetProtocols(s.protocolList(cur)); rerr != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("saving settings: %v; restoring protocols: %v", err, rerr))
			return
		}
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("saving settings: %v", err))
		return
	}
	if d := protocolChange(s.protocolList(cur), s.protocolList(next), list == nil); d != "" {
		s.audit(r, blocklog.ChangeProtocols, "", d)
	}
	writeJSON(w, http.StatusOK, s.protocolsBody(next))
}

// protocolChange says in words how the list went from old to new, or ""
// if it didn't change.
func protocolChange(old, new []string, reset bool) string {
	in := func(list []string, p string) bool {
		return slices.ContainsFunc(list, func(q string) bool { return strings.EqualFold(p, q) })
	}
	var added, removed []string
	for _, p := range new {
		if !in(old, p) {
			added = append(added, p)
		}
	}
	for _, p := range old {
		if !in(new, p) {
			removed = append(removed, p)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return ""
	}
	var parts []string
	if reset {
		parts = append(parts, "back to the appliance's default")
	}
	if len(added) > 0 {
		parts = append(parts, "now manages "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "no longer manages "+strings.Join(removed, ", "))
	}
	return strings.Join(parts, "; ")
}

// cleanProtocols trims the entries and drops blanks and duplicates (names
// are case-insensitive). Whether nDPI knows them is up to SetProtocols.
func cleanProtocols(in []string) ([]string, error) {
	if len(in) > maxProtocols {
		return nil, fmt.Errorf("protocols: %d entries, at most %d allowed", len(in), maxProtocols)
	}
	out := []string{}
	seen := map[string]bool{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > maxProtocolLen || strings.Contains(p, ",") {
			return nil, fmt.Errorf("protocols: invalid entry %q", p)
		}
		if key := strings.ToLower(p); !seen[key] {
			seen[key] = true
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("protocols: choose at least one")
	}
	return out, nil
}
