package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// systemUptime is how long the appliance has been on, from /proc/uptime (the
// kernel's, which the container shares), or 0 if it can't be read.
func systemUptime() time.Duration {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	return parseUptime(string(b))
}

// parseUptime reads the first field of /proc/uptime: seconds since boot.
func parseUptime(s string) time.Duration {
	f := strings.Fields(s)
	if len(f) == 0 {
		return 0
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil || sec < 0 {
		return 0
	}
	return time.Duration(sec * float64(time.Second))
}
