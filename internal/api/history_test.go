package api

import (
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/history"
)

func TestHistory(t *testing.T) {
	f := newFixture(t)
	h, err := history.Open(filepath.Join(f.dir, "history"))
	if err != nil {
		t.Fatal(err)
	}
	f.srv.cfg.History = h
	h.Append(history.Entry{Type: history.TypeChange, Time: f.now.Add(-48 * time.Hour), Change: "allowlist_add", Host: "old.example"})
	h.Append(history.Entry{Type: history.TypeHour, Time: f.now.Add(-2 * time.Hour), User: "alice", UsedSeconds: 600})
	h.Append(history.Entry{Type: history.TypeChange, Time: f.now.Add(-time.Hour), Change: "allowlist_remove", Host: "old.example"})

	var got []history.Entry
	if code := f.do("GET", "/api/v1/history", "", &got); code != http.StatusOK || len(got) != 3 || got[0].Host != "old.example" {
		t.Fatalf("all: %d %+v", code, got)
	}
	if f.do("GET", "/api/v1/history?type=change&since="+f.now.Add(-3*time.Hour).Format(time.RFC3339), "", &got); len(got) != 1 || got[0].Change != "allowlist_remove" {
		t.Errorf("recent changes = %+v", got)
	}
	if f.do("GET", "/api/v1/history?limit=1", "", &got); len(got) != 1 || got[0].Change != "allowlist_add" {
		t.Errorf("limit 1 = %+v, want the oldest", got)
	}
	for _, q := range []string{"since=yesterday", "type=blocks", "limit=0", "limit=10001"} {
		if code := f.do("GET", "/api/v1/history?"+q, "", nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}
}
