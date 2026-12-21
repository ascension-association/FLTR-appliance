package mobile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// lists keeps the block lists on disk, one file per URL, so the phone
// filters with its last good copy when a publisher can't be reached.
type lists struct {
	dir    string
	client *http.Client

	// changed counts the lists downloaded anew (not "not modified").
	changed int
}

func newLists(dir string) *lists {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 30 * time.Second, Resolver: upstreamResolver()}).DialContext
	return &lists{dir: dir, client: &http.Client{Timeout: 60 * time.Second, Transport: t}}
}

// upstreamResolver looks names up at the Upstreams. Android has no
// /etc/resolv.conf for Go's own resolver to read, and the system's would
// ask the phone's DNS, which is this filter's own VPN.
func upstreamResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			var err error
			for _, s := range Upstreams {
				var c net.Conn
				if c, err = d.DialContext(ctx, network, s); err == nil {
					return c, nil
				}
			}
			return nil, err
		},
	}
}

func (l *lists) file(url string) string {
	sum := sha256.Sum256([]byte(url))
	return filepath.Join(l.dir, hex.EncodeToString(sum[:8])+".txt")
}

// read passes a list's copy on disk to load, if there is one.
func (l *lists) read(url string, load func(io.Reader) int) {
	f, err := os.Open(l.file(url))
	if err != nil {
		return // not downloaded yet
	}
	defer f.Close()
	load(f)
}

// refresh downloads each list whose copy is older than maxAge, or missing.
// It returns how many failed, and an error if all of those it tried did.
func (l *lists) refresh(urls []string, maxAge time.Duration) (int, error) {
	if err := os.MkdirAll(l.dir, 0o700); err != nil {
		return len(urls), err
	}
	tried, failed := 0, 0
	var last error
	for _, u := range urls {
		fi, err := os.Stat(l.file(u))
		if err == nil && time.Since(fi.ModTime()) < maxAge {
			continue
		}
		tried++
		if err := l.fetch(u, fi); err != nil {
			failed++
			last = err
			log.Printf("protection: %v", err)
		}
	}
	if tried > 0 && failed == tried {
		return failed, fmt.Errorf("no list could be downloaded: %w", last)
	}
	return failed, nil
}

// fetch downloads one list, asking only for a newer copy than the one on
// disk (fi, if any).
func (l *lists) fetch(url string, fi os.FileInfo) error {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	if fi != nil {
		req.Header.Set("If-Modified-Since", fi.ModTime().UTC().Format(http.TimeFormat))
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	path := l.file(url)
	switch resp.StatusCode {
	case http.StatusNotModified:
		now := time.Now()
		return os.Chtimes(path, now, now)
	case http.StatusOK:
	default:
		return fmt.Errorf("fetch %s: status %s", url, resp.Status)
	}
	tmp, err := os.CreateTemp(l.dir, ".list-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	// A list is a few MB; anything far bigger is a mistake upstream.
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, 64<<20))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("fetch %s: %w", url, err)
	}
	if n == 0 {
		return errors.New("fetch " + url + ": empty")
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	l.changed++
	return nil
}

// oldest is when the least recently downloaded of urls was downloaded;
// zero if one is missing.
func (l *lists) oldest(urls []string) time.Time {
	var t time.Time
	for _, u := range urls {
		fi, err := os.Stat(l.file(u))
		if err != nil {
			return time.Time{}
		}
		if t.IsZero() || fi.ModTime().Before(t) {
			t = fi.ModTime()
		}
	}
	return t
}
