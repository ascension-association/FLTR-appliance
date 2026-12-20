package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/policy"
	"github.com/ascension-association/FLTR-appliance/internal/settings"
)

// putBedtime is PUT /users/{name}/bedtime, {"from": "22:00", "to": "05:00"}:
// the user's devices get no internet at all from "from" to "to", every day,
// by the appliance's clock and timezone. "days" gives nights of the week a
// bedtime of their own, or none: {"fri": {"from": "23:00", "to": "08:00"},
// "sat": {"off": true}}, by the day the night starts.
func (s *Server) putBedtime(w http.ResponseWriter, r *http.Request) {
	var body settings.Bedtime
	if err := decode(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	bt, err := body.Policy()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.changeBedtime(w, r, settings.BedtimeOf(bt))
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
	case bt != nil && !old.Equal(bt):
		s.audit(r, blocklog.ChangeBedtime, "", "bedtime for "+name+" set to "+bedtimeText(bt))
	case bt == nil && old != nil:
		s.audit(r, blocklog.ChangeBedtime, "", "bedtime for "+name+" turned off")
	}
	s.respondUser(w, name)
}

// bedtimeText describes bt for the change log: "21:00 to 06:00, Fri
// 22:30 to 08:00, Sat none".
func bedtimeText(bt *settings.Bedtime) string {
	text := bt.From + " to " + bt.To
	for d := time.Sunday; d <= time.Saturday; d++ {
		day, ok := bt.Days[policy.DayKey(d)]
		if !ok {
			continue
		}
		name := strings.ToUpper(policy.DayKey(d)[:1]) + policy.DayKey(d)[1:]
		if day.Off {
			text += ", " + name + " none"
		} else {
			text += ", " + name + " " + day.From + " to " + day.To
		}
	}
	return text
}
