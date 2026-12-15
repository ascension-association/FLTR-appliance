package network

import (
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

// BlockEvent is a DNS lookup network protection blocked, as it reports it to
// fltr, which writes it to the block log.
type BlockEvent struct {
	Time     time.Time `json:"time"`
	Client   string    `json:"client"`          // the device's IP address
	Host     string    `json:"host"`            // the name looked up
	Entry    string    `json:"entry,omitempty"` // the listed domain that matched
	List     string    `json:"list"`            // the list's name, for people
	Category string    `json:"category,omitempty"`
	Source   string    `json:"source,omitempty"` // the list's URL or source name
	// Allowed: a parent allowed the name, so it wasn't blocked after all.
	Allowed bool `json:"allowed,omitempty"`
	// Proxy: not a lookup but a connection to an anonymous proxy or VPN
	// server (Host, its address) on filter.AnonymousList, which network
	// protection then blocked (see anonWatch), with its protocol and port.
	Proxy bool   `json:"proxy,omitempty"`
	Proto string `json:"proto,omitempty"`
	Port  uint16 `json:"port,omitempty"`
}

// BlockEvent is also sent, with Allowed, for a lookup a list blocks that a
// parent allowed, so the block log can show the exception was used.

// blockPrefix marks a BlockEvent line in the log stream on the control
// socket. Supervisor takes these lines out instead of logging them.
const blockPrefix = "@block "

// blockRepeat is how long a device's blocks for the same listed domain are
// reported once: devices retry blocked names, and look them up for several
// record types at once.
const blockRepeat = 10 * time.Minute

// maxBlockKeys bounds the repeat-suppression table.
const maxBlockKeys = 4096

// blockReporter turns the resolver's blocks into BlockEvents. Lists that
// block in the background all day (ads, trackers, device telemetry; see
// filter.ListInfo.Quiet) aren't reported.
type blockReporter struct {
	emit func(BlockEvent)
	now  func() time.Time

	mu   sync.Mutex
	last map[string]time.Time // client + entry -> last reported
}

func newBlockReporter(emit func(BlockEvent)) *blockReporter {
	return &blockReporter{emit: emit, now: time.Now, last: map[string]time.Time{}}
}

func (r *blockReporter) report(b filter.Block) {
	li := filter.DescribeList(b.List)
	if li.Quiet || !b.Client.IsValid() || b.Client.IsLoopback() {
		return
	}
	entry := b.Entry
	if entry == "" {
		entry = b.Name
	}
	now := r.now()
	key := b.Client.String() + " " + entry
	if b.Allowed {
		key += " allowed"
	}
	r.mu.Lock()
	if t, ok := r.last[key]; ok && now.Sub(t) < blockRepeat {
		r.mu.Unlock()
		return
	}
	if len(r.last) >= maxBlockKeys {
		for k, t := range r.last {
			if now.Sub(t) >= blockRepeat {
				delete(r.last, k)
			}
		}
		if len(r.last) >= maxBlockKeys {
			r.last = map[string]time.Time{}
		}
	}
	r.last[key] = now
	r.mu.Unlock()
	r.emit(BlockEvent{
		Time: now.UTC(), Client: b.Client.String(), Host: b.Name, Entry: b.Entry,
		List: li.Name, Category: li.Category, Source: b.List, Allowed: b.Allowed,
	})
}

// writeBlockEvent writes e to w as one control-socket line.
func writeBlockEvent(w io.Writer, e BlockEvent) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	w.Write(append(append([]byte(blockPrefix), b...), '\n'))
}

// parseBlockEvent decodes a control-socket line, if it is a BlockEvent.
func parseBlockEvent(line string) (BlockEvent, bool) {
	var e BlockEvent
	if len(line) <= len(blockPrefix) || line[:len(blockPrefix)] != blockPrefix {
		return e, false
	}
	if err := json.Unmarshal([]byte(line[len(blockPrefix):]), &e); err != nil {
		return e, false
	}
	return e, true
}
