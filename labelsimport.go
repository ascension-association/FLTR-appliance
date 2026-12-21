package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ascension-association/FLTR-appliance/internal/atomicfile"
	"github.com/ascension-association/FLTR-appliance/internal/ja4list"
)

// The JA4 sources FLTR uses (see internal/ja4list).
const (
	r3m0sDatasetURL   = "https://raw.githubusercontent.com/r3m0s/malicious-ja4-database/main/dataset.csv"
	r3m0sReferenceURL = "https://raw.githubusercontent.com/r3m0s/malicious-ja4-database/main/referenceset.csv"
	foxioMappingURL   = "https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv"
	// ja4db-export is a frozen snapshot of ja4db (whose public API has
	// closed), pinned to a commit and checked against its SHA-256.
	ja4dbURL    = "https://raw.githubusercontent.com/Niicolaa/ja4db-export/6dc138b3da06/csv/ja4_fingerprint.csv"
	ja4dbSHA256 = "d35e13bbae7b0877355bca156b0f0a31c5d6f3fb766fef73b4b441c5dece62df"
	// ja4MaxBytes caps a download.
	ja4MaxBytes = 32 << 20
)

// The generated part of labels.txt lies between these lines.
const (
	labelsBegin = "# --- Begin of the part fltr labels-import writes: don't edit it, run fltr labels-import. ---"
	labelsEnd   = "# --- End of the part fltr labels-import writes. ---"
)

// honeypotLabels are two scanners 0x4D31's honeypot data shows: a home
// device sending either is scanning.
var honeypotLabels = [][2]string{
	{"t12i130500_2d7513195f68_e51b7354d87f", "zgrab scanner"},
	{"t13i190900_9dc949149365_18e8a06d9b2d", "Censys scanner"},
}

// foxioNotice is the license of the JA4 fingerprints from FoxIO's mapping.
const foxioNotice = `Copyright (c) 2026 FoxIO
All rights reserved.
Software: JA4 (TLS client fingerprinting)

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

* Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

* Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

* Neither the name of FoxIO nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.`

// fetchJA4 downloads url, at most ja4MaxBytes.
func fetchJA4(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, ja4MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", url, err)
	}
	if len(b) > ja4MaxBytes {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, ja4MaxBytes)
	}
	return b, nil
}

// labelsImport is "fltr labels-import": it writes FoxIO's labels for
// ordinary software, and two scanners from 0x4D31's honeypot data, into
// labels.txt between labelsBegin and labelsEnd. Entries outside them stay;
// those above win, as the first match applies. Run before each release and
// review the diff.
func labelsImport(args []string) error {
	fs := flag.NewFlagSet("fltr labels-import", flag.ExitOnError)
	file := fs.String("labels", "labels.txt", "labels file to update")
	fs.Parse(args)
	client := &http.Client{Timeout: time.Minute}
	var got [3][]byte
	for i, u := range []string{foxioMappingURL, r3m0sDatasetURL, r3m0sReferenceURL} {
		b, err := fetchJA4(client, u)
		if err != nil {
			return err
		}
		got[i] = b
	}
	keys, err := ja4list.MalwareNames(bytes.NewReader(got[1]), bytes.NewReader(got[2]))
	if err != nil {
		return err
	}
	fox, err := ja4list.FoxIOLabels(bytes.NewReader(got[0]), keys)
	if err != nil {
		return err
	}
	old, err := os.ReadFile(*file)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	out, err := spliceLabels(string(old), fox)
	if err != nil {
		return err
	}
	if err := atomicfile.Write(*file, []byte(out), 0o644); err != nil {
		return err
	}
	fmt.Printf("%s: %d labels from FoxIO, %d from the honeypot data\n", *file, len(fox), len(honeypotLabels))
	return nil
}

// spliceLabels puts the generated part into the labels file old.
func spliceLabels(old string, fox [][2]string) (string, error) {
	var b strings.Builder
	b.WriteString(labelsBegin + "\n")
	b.WriteString("# Ordinary software, from the ja4 column of FoxIO's ja4plus-mapping.csv\n# (https://github.com/FoxIO-LLC/ja4), under this license:\n#\n")
	for _, l := range strings.Split(foxioNotice, "\n") {
		b.WriteString(strings.TrimRight("# "+l, " ") + "\n")
	}
	b.WriteString("\n")
	for _, l := range fox {
		fmt.Fprintf(&b, "%s  %s\n", l[0], l[1])
	}
	b.WriteString("\n# Scanners, from 0x4D31's honeypot data (https://github.com/0x4D31/honeypot-data, CC BY 4.0).\n")
	for _, l := range honeypotLabels {
		fmt.Fprintf(&b, "%s  %s\n", l[0], l[1])
	}
	b.WriteString(labelsEnd + "\n")
	gen := b.String()

	i := strings.Index(old, labelsBegin)
	if i < 0 {
		if old != "" && !strings.HasSuffix(old, "\n") {
			old += "\n"
		}
		if old != "" {
			old += "\n"
		}
		return old + gen, nil
	}
	j := strings.Index(old[i:], labelsEnd)
	if j < 0 {
		return "", fmt.Errorf("labels file has %q but not %q", labelsBegin, labelsEnd)
	}
	rest := old[i+j+len(labelsEnd):]
	rest = strings.TrimPrefix(rest, "\n")
	return old[:i] + gen + rest, nil
}
