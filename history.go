package main

import (
	"log"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/blocklog"
	"github.com/ascension-association/FLTR-appliance/internal/history"
	"github.com/ascension-association/FLTR-appliance/internal/quota"
)

// blockSink is where FLTR records what it blocked: the block log, if any,
// and the long-term history (hourly metrics, and every change a parent
// made), if the app API is on.
type blockSink struct {
	log    *blocklog.Writer
	hist   *history.Log
	hourly *history.Hourly
}

func (s *blockSink) enabled() bool { return s != nil && (s.log != nil || s.hist != nil) }

// Write records e. Changes go into the history as they are; blocks are
// summed into its hourly metrics.
func (s *blockSink) Write(e blocklog.Entry) error {
	if s == nil {
		return nil
	}
	if e.ClientV4 == "" {
		e.ClientV4 = clientV4(e.Client, e.MAC)
	}
	var err error
	if s.log != nil {
		err = s.log.Write(e)
	}
	if s.hist != nil {
		if e.Reason == blocklog.ReasonChange {
			if herr := s.hist.Append(history.Entry{
				Type: history.TypeChange, Time: e.Time, Client: e.Client, Change: e.Change, Host: e.Host, Detail: e.Detail,
			}); herr != nil {
				log.Printf("writing history: %v", herr)
			}
		} else {
			s.hourly.Block(e)
		}
	}
	return err
}

// tick records the day's use after a usage tick (all is the time with any
// activity, see quota.Tracker.ActiveAll) and writes the hours that
// ended.
func (s *blockSink) tick(res quota.TickResult, all map[string]time.Duration, now time.Time) {
	if s == nil || s.hourly == nil {
		return
	}
	if res.Reset {
		s.hourly.NewDay()
	}
	for g, used := range res.Charged {
		if user, ok := strings.CutPrefix(g, "user:"); ok {
			s.hourly.Used(user, used, now)
		}
	}
	for g, today := range all {
		if user, ok := strings.CutPrefix(g, "user:"); ok {
			s.hourly.All(user, today, now)
		}
	}
	if err := s.hourly.Flush(now); err != nil {
		log.Printf("writing history: %v", err)
	}
}

// close writes what's left of the current hour.
func (s *blockSink) close() {
	if s == nil || s.hourly == nil {
		return
	}
	if err := s.hourly.Flush(time.Now().Add(time.Hour)); err != nil {
		log.Printf("writing history: %v", err)
	}
}
