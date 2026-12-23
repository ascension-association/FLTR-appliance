package filter

import (
	"hash/fnv"
	"io"
	"slices"
	"strings"
)

// CompactBlocklist blocks like a Blocklist, in a tenth of the memory, for
// a phone: each domain is kept as a 64-bit hash in a sorted array rather
// than a string in a map, about 9 bytes a domain instead of about 100.
// (The default lists hold over two million domains.) Two names share a
// hash by chance about once in 10^13 lookups. It's built once with a
// CompactBuilder and read-only after, so it needs no lock.
type CompactBlocklist struct {
	blocked, forced hashSet
	allowed, locked hashSet
	src             sources
	cats            map[string]int
}

// hashSet is a sorted set of domain hashes, each with its source's index
// (src, if kept).
type hashSet struct {
	h   []uint64
	src []uint8
}

func hashName(n string) uint64 {
	f := fnv.New64a()
	io.WriteString(f, n)
	return f.Sum64()
}

// find returns name or its nearest listed parent domain, and its source.
func (s *hashSet) find(name string) (key string, src uint8, ok bool) {
	n := name
	for {
		if i, found := slices.BinarySearch(s.h, hashName(n)); found {
			if s.src != nil {
				src = s.src[i]
			}
			return n, src, true
		}
		i := strings.IndexByte(n, '.')
		if i < 0 {
			return "", 0, false
		}
		n = n[i+1:]
	}
}

// Source reports whether qname is blocked, the list that blocks it and the
// listed domain that matched, as Blocklist.Source does: force-blocked
// domains first, then the allowlist, then the lists.
func (c *CompactBlocklist) Source(qname string) (source, entry string, ok bool) {
	n := strings.ToLower(strings.TrimSuffix(qname, "."))
	if n == "" {
		return "", "", false
	}
	if k, i, ok := c.forced.find(n); ok {
		return c.src.name(i), k, true
	}
	if _, _, ok := c.allowed.find(n); ok {
		return "", "", false
	}
	if k, i, ok := c.blocked.find(n); ok {
		return c.src.name(i), k, true
	}
	return "", "", false
}

// Locked reports whether qname is on a locked list (see ListInfo.Locked).
func (c *CompactBlocklist) Locked(qname string) bool {
	n := strings.ToLower(strings.TrimSuffix(qname, "."))
	if n == "" {
		return false
	}
	if _, _, ok := c.locked.find(n); ok {
		return true
	}
	// A force-blocked domain is locked if its own list is.
	_, i, ok := c.forced.find(n)
	return ok && DescribeList(c.src.name(i)).Locked()
}

// Len reports how many domains the lists block.
func (c *CompactBlocklist) Len() int { return len(c.blocked.h) }

// Categories counts the domains by category, as Blocklist.Categories does.
func (c *CompactBlocklist) Categories() map[string]int { return c.cats }

// CompactBuilder collects domains for a CompactBlocklist.
type CompactBuilder struct {
	blocked, forced []hashEntry
	allowed, locked []uint64
	src             sources
}

type hashEntry struct {
	h   uint64
	src uint8
}

// LoadReaderFrom adds the domains of a list read from r (ABP, hosts or
// plain domains, as Blocklist.LoadReader reads), recording source as the
// list they came from. It returns how many lines named a domain.
func (b *CompactBuilder) LoadReaderFrom(source string, r io.Reader) int {
	i := b.src.index(source)
	locked := DescribeList(source).Locked()
	n := 0
	scanDomains(r, func(d string) {
		h := hashName(d)
		b.blocked = append(b.blocked, hashEntry{h, i})
		if locked {
			b.locked = append(b.locked, h)
		}
		n++
	})
	return n
}

// LoadAllowReader adds the domains of an allowlist read from r.
func (b *CompactBuilder) LoadAllowReader(r io.Reader) int {
	n := 0
	scanDomains(r, func(d string) {
		b.allowed = append(b.allowed, hashName(d))
		n++
	})
	return n
}

// AddFrom blocks one domain, from source.
func (b *CompactBuilder) AddFrom(source, domain string) {
	if d := cleanDomain(domain); d != "" {
		b.LoadReaderFrom(source, strings.NewReader(d))
	}
}

// Allow allows one domain, whatever the lists say.
func (b *CompactBuilder) Allow(domain string) {
	if d := cleanDomain(domain); d != "" {
		b.allowed = append(b.allowed, hashName(d))
	}
}

// ForceBlockFrom blocks one domain even when an allowlist covers it.
func (b *CompactBuilder) ForceBlockFrom(source, domain string) {
	if d := cleanDomain(domain); d != "" {
		b.forced = append(b.forced, hashEntry{hashName(d), b.src.index(source)})
	}
}

// Build returns the blocklist. The builder can't be used after.
func (b *CompactBuilder) Build() *CompactBlocklist {
	c := &CompactBlocklist{src: b.src}
	c.blocked = b.entries(b.blocked)
	c.cats = c.src.categories(slices.Values(c.blocked.src))
	c.forced = b.entries(b.forced)
	c.allowed = hashSet{h: uniq(b.allowed)}
	c.locked = hashSet{h: uniq(b.locked)}
	*b = CompactBuilder{}
	return c
}

// entries sorts es into a hashSet. A domain on several lists keeps the
// first list it was added from, unless that list is quiet and a later one
// isn't, as Blocklist does.
func (b *CompactBuilder) entries(es []hashEntry) hashSet {
	slices.SortStableFunc(es, func(x, y hashEntry) int {
		switch {
		case x.h < y.h:
			return -1
		case x.h > y.h:
			return 1
		}
		return 0
	})
	s := hashSet{h: make([]uint64, 0, len(es)), src: make([]uint8, 0, len(es))}
	for _, e := range es {
		if n := len(s.h); n > 0 && s.h[n-1] == e.h {
			if b.src.quiet[s.src[n-1]] && !b.src.quiet[e.src] {
				s.src[n-1] = e.src
			}
			continue
		}
		s.h = append(s.h, e.h)
		s.src = append(s.src, e.src)
	}
	s.h, s.src = slices.Clip(s.h), slices.Clip(s.src)
	return s
}

func uniq(h []uint64) []uint64 {
	slices.Sort(h)
	return slices.Clip(slices.Compact(h))
}
