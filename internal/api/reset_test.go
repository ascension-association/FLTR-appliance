package api

import (
	"errors"
	"net/http"
	"testing"
)

func TestReset(t *testing.T) {
	f := newFixture(t)
	if code := f.do("POST", "/api/v1/reset", `{"confirm": "reset"}`, nil); code != http.StatusNotImplemented {
		t.Errorf("without Config.Reset = %d, want 501", code)
	}
	calls := 0
	var fail error
	f.srv.cfg.Reset = func() error { calls++; return fail }
	for _, bad := range []string{``, `{}`, `{"confirm": "yes"}`, `{"confirm": true}`, `nonsense`} {
		if code := f.do("POST", "/api/v1/reset", bad, nil); code != http.StatusBadRequest {
			t.Errorf("POST %q = %d, want 400", bad, code)
		}
	}
	if calls != 0 {
		t.Fatalf("reset %d times without confirming", calls)
	}
	var got map[string]bool
	if code := f.do("POST", "/api/v1/reset", `{"confirm": "reset"}`, &got); code != http.StatusAccepted || !got["resetting"] || calls != 1 {
		t.Errorf("POST = %d %v, %d calls", code, got, calls)
	}
	fail = errors.New("disk full")
	if code := f.do("POST", "/api/v1/reset", `{"confirm": "reset"}`, nil); code != http.StatusInternalServerError {
		t.Errorf("failing reset = %d, want 500", code)
	}
}
