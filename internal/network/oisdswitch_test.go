package network

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/filter"
)

func TestOISDSwitch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	write := func(body string, mtime time.Time) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	base := []string{filter.OISDBig, filter.NoSafeSearchBlocklist}
	s := &oisdSwitch{path: path, base: base}
	t0 := time.Now().Add(-time.Hour)

	write(`{"users": {}}`, t0)
	if s.read() || !slices.Equal(s.urls(), base) {
		t.Fatalf("default: urls = %v, want %v and no change", s.urls(), base)
	}
	write(`{"users": {}, "oisd_small": true}`, t0.Add(time.Second))
	if !s.read() {
		t.Fatal("small chosen: want a change")
	}
	if want := []string{filter.OISDSmall, filter.NoSafeSearchBlocklist}; !slices.Equal(s.urls(), want) {
		t.Fatalf("small: urls = %v, want %v", s.urls(), want)
	}
	if s.read() {
		t.Fatal("file unchanged: want no change")
	}
	write(`{"users": {}, "oisd_big": true}`, t0.Add(2*time.Second))
	if !s.read() || !slices.Equal(s.urls(), base) {
		t.Fatalf("back to big (an old oisd_big is ignored): urls = %v, want %v and a change", s.urls(), base)
	}

	// Someone's own lists without OISD Big: left alone.
	own := &oisdSwitch{path: path, base: []string{"https://lists.example/mine.txt"}}
	write(`{"users": {}, "oisd_small": true}`, t0.Add(3*time.Second))
	if own.applies() || own.read() || own.urls()[0] != "https://lists.example/mine.txt" {
		t.Fatalf("own lists: urls = %v", own.urls())
	}
}

func TestOISDStartsSmall(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(path, []byte(`{"users": {}, "oisd_small": true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &oisdSwitch{path: path, base: []string{filter.OISDBig}}
	if s.read() {
		t.Error("first read: not a change, it's where we start")
	}
	if got := s.urls(); !slices.Equal(got, []string{filter.OISDSmall}) {
		t.Errorf("urls = %v, want OISD Small from the start", got)
	}
}
