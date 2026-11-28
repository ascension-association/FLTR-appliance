//go:build ignore

// gen_oui turns the IEEE MAC address registries (MA-L, MA-M and MA-S:
// oui.csv, mam.csv and oui36.csv from standards-oui.ieee.org) into
// oui.txt.gz: one "<hex prefix><TAB>Company" line per assignment (6, 7 or 9
// hex digits), sorted, with company names shortened (Apple, Inc. ->
// Apple). scripts/update-oui.sh downloads them and runs it.
//
//	go run gen_oui.go oui.csv mam.csv oui36.csv
package main

import (
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"log"
	"os"
	"sort"
	"strings"

	"github.com/ascension-association/FLTR-appliance/internal/devinfo"
)

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: go run gen_oui.go oui.csv [mam.csv oui36.csv]")
	}
	seen := map[string]string{}
	for _, path := range os.Args[1:] {
		read(path, seen)
	}
	write(seen)
}

// hexLen is each registry's prefix length, in hex digits.
var hexLen = map[string]int{"MA-L": 6, "MA-M": 7, "MA-S": 9}

func read(path string, seen map[string]string) {
	f, err := os.Open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Fatal(err)
		}
		if len(rec) < 3 || len(rec[1]) != hexLen[rec[0]] {
			continue
		}
		name := devinfo.ShortCompany(rec[2])
		// Blocks the IEEE split into MA-M and MA-S ones say nothing.
		if name == "" || strings.EqualFold(name, "Private") || strings.EqualFold(name, "IEEE Registration Authority") {
			continue
		}
		seen[strings.ToUpper(rec[1])] = name
	}
}

func write(seen map[string]string) {
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out, err := os.Create("oui.txt.gz")
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(out, gzip.BestCompression)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, seen[k])
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := out.Close(); err != nil {
		log.Fatal(err)
	}
	log.Printf("wrote %d assignments to oui.txt.gz", len(keys))
}
