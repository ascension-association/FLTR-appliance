package main

import (
	"testing"
	"time"
)

func TestParseUptime(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"9043.30 137826.63\n": 9043*time.Second + 300*time.Millisecond,
		"86400.00 1.00":       24 * time.Hour,
		"":                    0,
		"garbage 1":           0,
		"-5 1":                0,
	} {
		if got := parseUptime(in); got != want {
			t.Errorf("parseUptime(%q) = %v, want %v", in, got, want)
		}
	}
}
