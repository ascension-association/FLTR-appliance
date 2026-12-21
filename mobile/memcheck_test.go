// Measures the filter's memory with the real default lists, downloaded to $LISTDIR:
//
//	LISTDIR=/tmp/lists go test -tags memcheck -run TestMemory -v ./mobile

//go:build memcheck

package mobile

import (
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func TestMemory(t *testing.T) {
	dir := os.Getenv("LISTDIR")
	p := NewProtection(dir)
	start := time.Now()
	failed, err := p.RefreshLists()
	t.Logf("refresh: %d failed, %v, in %s", failed, err, time.Since(start))
	runtime.GC()
	debug.FreeOSMemory()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	t.Logf("domains %d; heap in use %.1f MB, sys %.1f MB", p.Domains(), float64(m.HeapInuse)/1e6, float64(m.Sys)/1e6)
	p = nil
	runtime.GC()
	start = time.Now()
	q := NewProtection(dir)
	t.Logf("cold load from disk in %s", time.Since(start))
	runtime.GC()
	runtime.ReadMemStats(&m)
	t.Logf("after a cold load: heap in use %.1f MB", float64(m.HeapInuse)/1e6)
	runtime.KeepAlive(q)
}
