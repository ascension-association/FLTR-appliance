// Package ja4list builds FLTR's list of JA4 client fingerprints that known
// malware and security testing tools send, from public sources, leaving out
// every fingerprint ordinary software sends too; and names ordinary
// software by fingerprint from ja4db's labels.
//
// Sources (downloaded while running, never built into the image):
//
//   - r3m0s/malicious-ja4-database: dataset.csv and referenceset.csv
//   - FoxIO's ja4plus-mapping.csv: browsers, libraries, devices and a few
//     malware samples
//   - ja4db-export's ja4_fingerprint.csv (a frozen snapshot): labels, and
//     how often each fingerprint was seen
package ja4list

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// fingerprint is the shape of a JA4 client fingerprint.
var fingerprint = regexp.MustCompile(`^[a-z][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// Ordinary lists fingerprints the sources call malware that ordinary
// software sends too, so matching them would alert on every Windows PC or
// Go program; FLTR's own judgment, kept whatever the downloads say.
var Ordinary = map[string]string{
	"t12d190800_d83cc789557e_7af1ed941c26": "Windows WinINET and Go, listed as Cobalt Strike",
	"t13d190900_9dc949149365_97f8aa674fd9": "Go's TLS client, listed as Sliver",
	"t13i190800_9dc949149365_97f8aa674fd9": "Go's TLS client, listed as Sliver",
	"t13d191000_9dc949149365_e7c285222651": "Go's net package and ngrok, listed as Evilginx",
	"t13d880900_fcb5b95cb75a_b0d3b4ac2a14": "the SoftEther VPN client: a VPN, not malware",
	"t13d1311h2_f57a46bbacb6_e7c285222651": "Go's HTTP/2 client (153 sightings in ja4db), listed as AzureHound",
	"t13i131000_f57a46bbacb6_e5728521abd4": "a Go TLS client (13 sightings in ja4db), listed as Sliver",
	"t13d201100_2b729b4bf6f3_36bf25f296df": "Windows' TLS (30 sightings in ja4db), listed as GraphRunner",
	"t13d201100_2b729b4bf6f3_9e7b989ebec8": "Windows' TLS (Edge's SmartScreen, nav.smartscreen.microsoft.com), listed as IcedID",
	"t13i201100_2b729b4bf6f3_e24568c0d440": "Windows' cipher list again, on connections without a host name, listed as Havoc",
	"t12d180700_4b22cbed5bed_2dae41c691ec": "Windows .NET and PowerShell (18 sightings in ja4db), listed as AADInternals and TokenTactics",
	"t12d210700_76e208dd3e22_2dae41c691ec": "Windows' notification service (client.wns.windows.com), listed as Trojan.MSIL",
}

// fallbackKeys name malware for telling malware rows in FoxIO's and ja4db's
// data from ordinary software when r3m0s's names aren't at hand.
var fallbackKeys = []string{"cobalt", "sliver", "icedid"}

// generic words never make a malware key.
var generic = map[string]bool{"linux": true, "golang": true, "trojan": true, "malware": true, "agent": true,
	"beacon": true, "stager": true, "grunt": true, "stealer": true, "windows": true}

// testingKeys name security testing tools sold or shared for red teams,
// besides r3m0s's identity and access category: at home they more likely
// mean someone's IT job than malware.
var testingKeys = []string{"mythic", "nettitude", "poshc2"}

// Entry is a fingerprint on the list.
type Entry struct {
	Names   []string // what the sources call it, e.g. "Covenant Grunt Stager"
	Testing bool     // every name is a security testing tool
}

// Name joins the names for people: "Mythic or Nettitude PoshC2".
func (e Entry) Name() string { return strings.Join(e.Names, " or ") }

// List is the malware list. A nil *List has no entries.
type List struct{ m map[string]Entry }

// Lookup returns the entry for ja4.
func (l *List) Lookup(ja4 string) (Entry, bool) {
	if l == nil || ja4 == "" {
		return Entry{}, false
	}
	e, ok := l.m[strings.ToLower(ja4)]
	return e, ok
}

// Len returns the number of fingerprints.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.m)
}

// Fingerprints returns the fingerprints, sorted.
func (l *List) Fingerprints() []string {
	if l == nil {
		return nil
	}
	out := make([]string, 0, len(l.m))
	for f := range l.m {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// Sources are the downloaded files; any may be nil.
type Sources struct {
	Dataset, Reference, FoxIO io.Reader
	// DB is what ja4db says (see ParseDB), for its ordinary fingerprints.
	DB *DB
}

// table reads a CSV file into rows keyed by lowercased header.
func table(r io.Reader) ([]map[string]string, error) {
	if r == nil {
		return nil, nil
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	head, err := cr.Read()
	if err != nil {
		return nil, fmt.Errorf("reading the header: %w", err)
	}
	for i, h := range head {
		head[i] = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))
	}
	var rows []map[string]string
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			return rows, nil
		}
		if err != nil {
			return nil, err
		}
		row := map[string]string{}
		for i, v := range rec {
			if i < len(head) {
				row[head[i]] = strings.TrimSpace(v)
			}
		}
		rows = append(rows, row)
	}
}

// fingerprints splits a JA4 cell into the valid fingerprints in it.
func fingerprints(cell string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(strings.ToLower(cell), func(r rune) bool { return r == '|' || r == ',' || r == ' ' || r == ';' }) {
		if fingerprint.MatchString(f) {
			out = append(out, f)
		}
	}
	return out
}

// letters lowercases s and keeps letters and digits.
func letters(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// key is the word a malware name is known by: its first word of four
// letters or more that isn't generic, or "" if none.
func key(name string) string {
	for _, w := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		if len(w) >= 4 && !generic[w] {
			return w
		}
	}
	return ""
}

// cleanName tidies a source's name for people.
func cleanName(n string) string {
	if i := strings.IndexByte(n, '('); i > 0 {
		n = n[:i]
	}
	n = strings.TrimSpace(n)
	n = strings.TrimSuffix(n, " Malware")
	switch {
	case strings.EqualFold(n, "cobaltstrikebeacon"):
		n = "Cobalt Strike"
	case strings.EqualFold(n, "trojan.msil"):
		n = "Trojan.MSIL"
	case strings.HasPrefix(n, "GoLang "):
		n = "Go " + strings.TrimPrefix(n, "GoLang ")
	}
	return strings.TrimSpace(n)
}

// keys collects the malware keys from r3m0s's names.
type keys []string

func (k keys) malware(name string) bool {
	if strings.Contains(strings.ToLower(name), "vpn") {
		return false
	}
	for _, w := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') }) {
		for _, kw := range k {
			if strings.HasPrefix(w, kw) {
				return true
			}
		}
	}
	return false
}

// Build makes the malware list from the sources.
func Build(s Sources) (*List, error) {
	dataset, err := table(s.Dataset)
	if err != nil {
		return nil, fmt.Errorf("r3m0s dataset: %w", err)
	}
	reference, err := table(s.Reference)
	if err != nil {
		return nil, fmt.Errorf("r3m0s reference set: %w", err)
	}
	foxio, err := table(s.FoxIO)
	if err != nil {
		return nil, fmt.Errorf("FoxIO mapping: %w", err)
	}
	ks := keys(slices.Clone(fallbackKeys))
	type named struct {
		fp, name string
		testing  bool
	}
	var found []named
	add := func(fp, name string, testing bool) {
		name = cleanName(name)
		if name == "" || strings.Contains(strings.ToLower(name), "vpn") {
			return
		}
		if k := key(name); k != "" && !slices.Contains(ks, k) {
			ks = append(ks, k)
		}
		found = append(found, named{fp, name, testing})
	}
	for _, r := range dataset {
		testing := strings.HasPrefix(strings.ToLower(r["category"]), "identity and access")
		for _, k := range testingKeys {
			testing = testing || strings.Contains(letters(r["name"]), k)
		}
		for _, f := range fingerprints(r["ja4"]) {
			add(f, r["name"], testing)
		}
	}
	for _, r := range reference {
		for _, f := range fingerprints(r["ja4"]) {
			add(f, r["threatlabel"], false)
		}
	}
	ordinary := map[string]bool{}
	for f := range Ordinary {
		ordinary[f] = true
	}
	for _, r := range foxio {
		app, lib, dev := r["application"], r["library"], r["device"]
		for _, f := range fingerprints(r["ja4"]) {
			switch {
			case app != "" && lib == "" && dev == "" && ks.malware(app):
				found = append(found, named{f, cleanName(app), false})
			case app != "" || lib != "" || dev != "" || r["os"] != "":
				ordinary[f] = true
			}
		}
	}
	if s.DB != nil {
		for _, f := range s.DB.Ordinary {
			ordinary[f] = true
		}
	}
	l := &List{m: map[string]Entry{}}
	for _, n := range found {
		if ordinary[n.fp] {
			continue
		}
		e, ok := l.m[n.fp]
		if !ok {
			e.Testing = true
		}
		if !slices.ContainsFunc(e.Names, func(x string) bool { return letters(x) == letters(n.name) }) {
			e.Names = append(e.Names, n.name)
		}
		e.Testing = e.Testing && n.testing
		l.m[n.fp] = e
	}
	return l, nil
}

// DB is what FLTR keeps from ja4db: a label for each fingerprint it names
// ordinary software for, and the fingerprints that are ordinary software.
type DB struct {
	Labels   map[string]string `json:"labels"`
	Ordinary []string          `json:"ordinary"`
}

// Label returns the label for ja4, or "".
func (d *DB) Label(ja4 string) string {
	if d == nil || ja4 == "" {
		return ""
	}
	return d.Labels[strings.ToLower(ja4)]
}

// seenOften is how many sightings without a malware label make a
// fingerprint ordinary.
const seenOften = 10

// ParseDB cleans ja4db's ja4_fingerprint.csv into a DB. Rows naming
// malware (by fallback keys and extra, the keys MalwareNames returns)
// give no label.
func ParseDB(r io.Reader, extra []string) (*DB, error) {
	rows, err := table(r)
	if err != nil {
		return nil, fmt.Errorf("ja4db: %w", err)
	}
	ks := keys(append(slices.Clone(fallbackKeys), extra...))
	type info struct {
		rows    int
		malware bool
		labels  [][3]string // application, os, library or device
	}
	per := map[string]*info{}
	for _, r := range rows {
		f := strings.ToLower(r["ja4_fingerprint"])
		if !fingerprint.MatchString(f) {
			continue
		}
		in := per[f]
		if in == nil {
			in = &info{}
			per[f] = in
		}
		in.rows++
		app, lib, dev, os := r["application"], r["library"], r["device"], r["os"]
		if app == "" && lib == "" && dev == "" {
			continue
		}
		if app != "" && ks.malware(app) {
			in.malware = true
			continue
		}
		other := lib
		if other == "" {
			other = dev
		}
		in.labels = append(in.labels, [3]string{app, os, other})
	}
	db := &DB{Labels: map[string]string{}}
	for f, in := range per {
		if in.malware {
			continue
		}
		if len(in.labels) > 0 {
			db.Labels[f] = dbLabel(in.labels)
		}
		if len(in.labels) > 0 || in.rows >= seenOften {
			db.Ordinary = append(db.Ordinary, f)
		}
	}
	sort.Strings(db.Ordinary)
	return db, nil
}

var versioned = regexp.MustCompile(`(?i)^(.+?)\s+v?(\d+)(?:\.\d+)*(\s+beta)?$`)

// dbLabel makes one label of a fingerprint's ja4db labels: the shared
// browser or app name with a range of major versions, and the OS only when
// they all share it: "Chrome 41–44 (Windows XP)", not one line each.
func dbLabel(ls [][3]string) string {
	var names []string
	lo, hi, beta, allBeta := -1, -1, false, true
	oses := map[string]bool{}
	for _, l := range ls {
		name := l[0]
		if name == "" {
			name = l[2]
		}
		b := false
		if m := versioned.FindStringSubmatch(name); m != nil {
			name = m[1]
			v, _ := strconv.Atoi(m[2])
			if lo < 0 || v < lo {
				lo = v
			}
			if v > hi {
				hi = v
			}
			b = m[3] != ""
		}
		beta = beta || b
		allBeta = allBeta && b
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
		oses[cleanOS(l[1])] = true
	}
	sort.Strings(names)
	label := strings.Join(names, " or ")
	if len(names) == 1 && lo >= 0 {
		if lo == hi {
			label += " " + strconv.Itoa(lo)
		} else {
			label += fmt.Sprintf(" %d–%d", lo, hi)
		}
		if allBeta && beta {
			label += " beta"
		}
	}
	if len(oses) == 1 {
		for os := range oses {
			if os != "" {
				label += " (" + os + ")"
			}
		}
	}
	return strings.NewReplacer("#", "", "\n", " ", "\r", " ").Replace(label)
}

// cleanOS tidies ja4db's OS names: "ios 10 .3" is "iOS 10.3".
func cleanOS(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, " .", ".")), " ")
	for _, p := range [][2]string{{"ios ", "iOS "}, {"android ", "Android "}} {
		if strings.HasPrefix(strings.ToLower(s), p[0]) {
			s = p[1] + s[len(p[0]):]
		}
	}
	return s
}

// FoxIOLabels names the ordinary software in FoxIO's mapping, one label a
// fingerprint, for labels.txt (fltr labels-import). extra are r3m0s's
// malware names, so rows naming malware are left out.
func FoxIOLabels(r io.Reader, extra []string) ([][2]string, error) {
	rows, err := table(r)
	if err != nil {
		return nil, fmt.Errorf("FoxIO mapping: %w", err)
	}
	ks := keys(append(slices.Clone(fallbackKeys), extra...))
	per := map[string][]string{}
	var order []string
	for _, r := range rows {
		app, lib, dev := r["application"], r["library"], r["device"]
		if ks.malware(app) {
			app = "" // never a malware name
		}
		name := app
		if name == "" {
			name = lib
		}
		if name == "" {
			name = dev
		}
		if name == "" {
			continue
		}
		name = foxName(name)
		for _, f := range fingerprints(r["ja4"]) {
			if _, ok := per[f]; !ok {
				order = append(order, f)
			}
			if !slices.Contains(per[f], name) {
				per[f] = append(per[f], name)
			}
		}
	}
	var out [][2]string
	for _, f := range order {
		out = append(out, [2]string{f, strings.Join(per[f], " or ")})
	}
	return out, nil
}

// foxName tidies FoxIO's names: "GoLang net package" is "Go net package".
func foxName(n string) string {
	n = strings.TrimSpace(n)
	if strings.HasPrefix(n, "GoLang") {
		n = "Go" + strings.TrimPrefix(n, "GoLang")
	}
	n = strings.Replace(n, "Phillips", "Philips", 1)
	n = strings.TrimSuffix(n, " Client")
	return n
}

// MalwareNames returns r3m0s's names in its two files, for ParseDB and
// FoxIOLabels.
func MalwareNames(dataset, reference io.Reader) ([]string, error) {
	var out []string
	for _, f := range []struct {
		r   io.Reader
		col string
	}{{dataset, "name"}, {reference, "threatlabel"}} {
		rows, err := table(f.r)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(fingerprints(r["ja4"])) == 0 {
				continue
			}
			if k := key(cleanName(r[f.col])); k != "" && !strings.Contains(strings.ToLower(r[f.col]), "vpn") && !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	return out, nil
}
