package api

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGzipJSON(t *testing.T) {
	big := strings.Repeat("googlevideo.com ", 10000)
	h := gzipJSON(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			writeJSON(w, http.StatusOK, map[string]string{"x": big})
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Write([]byte("plain text"))
		}
	}))

	get := func(path string, gz bool) *http.Response {
		req := httptest.NewRequest("GET", path, nil)
		if gz {
			req.Header.Set("Accept-Encoding", "gzip")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Result()
	}

	resp := get("/json", true)
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("JSON for a gzip client: Content-Encoding %q", resp.Header.Get("Content-Encoding"))
	}
	raw, _ := io.ReadAll(resp.Body)
	zr, err := gzip.NewReader(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.NewDecoder(zr).Decode(&got); err != nil || got["x"] != big {
		t.Fatalf("decoding the compressed answer: %v", err)
	}
	if len(raw)*10 > len(big) {
		t.Errorf("compressed to %d bytes from %d", len(raw), len(big))
	}

	if resp := get("/json", false); resp.Header.Get("Content-Encoding") != "" {
		t.Error("compressed for a client that didn't ask")
	}
	if resp := get("/empty", true); resp.Header.Get("Content-Encoding") != "" || resp.StatusCode != http.StatusNoContent {
		t.Errorf("204: %d, Content-Encoding %q", resp.StatusCode, resp.Header.Get("Content-Encoding"))
	}
	resp = get("/text", true)
	if b, _ := io.ReadAll(resp.Body); string(b) != "plain text" || resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("plain text: %q, Content-Encoding %q", b, resp.Header.Get("Content-Encoding"))
	}
}
