package api

import (
	"net/http"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// putBedtime is PUT /users/{name}/bedtime, {"from": "22:00", "to": "05:00"}:
// the user's devices get no internet at all from "from" to "to", every day,
// by the appliance's clock and timezone.
func (s *Server) putBedtime(w http.ResponseWriter, r *http.Request) {
	var body settings.Bedtime
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bt, err := policy.ParseBedtime(body.From, body.To)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	body = settings.Bedtime{From: bt.FromString(), To: bt.ToString()}
	s.changeBedtime(w, r, &body)
}

// deleteBedtime is DELETE /users/{name}/bedtime.
func (s *Server) deleteBedtime(w http.ResponseWriter, r *http.Request) {
	s.changeBedtime(w, r, nil)
}

func (s *Server) changeBedtime(w http.ResponseWriter, r *http.Request, bt *settings.Bedtime) {
	name := r.PathValue("name")
	if _, ok, err := s.user(name); err != nil || !ok {
		s.respondUser(w, name)
		return
	}
	var old *settings.Bedtime
	s.mu.Lock()
	code, err := s.changeSettings(func(set *settings.Settings) error {
		u := set.Users[name] // a user from the rules file gets an entry for it
		old = u.Bedtime
		u.Bedtime = bt
		set.Users[name] = u
		return nil
	})
	s.mu.Unlock()
	if err != nil {
		writeError(w, code, err.Error())
		return
	}
	switch {
	case bt != nil && (old == nil || *old != *bt):
		s.audit(r, blocklog.ChangeBedtime, "", "bedtime for "+name+" set to "+bt.From+" to "+bt.To)
	case bt == nil && old != nil:
		s.audit(r, blocklog.ChangeBedtime, "", "bedtime for "+name+" turned off")
	}
	s.respondUser(w, name)
}
