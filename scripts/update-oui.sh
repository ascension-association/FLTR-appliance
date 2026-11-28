#!/bin/sh
# Refresh internal/devinfo/oui.txt.gz, the IEEE MAC address registries
# FLTR names device manufacturers from. Run from anywhere; commit the result.
set -eu
cd "$(dirname "$0")/../internal/devinfo"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in oui/oui.csv oui28/mam.csv oui36/oui36.csv; do
	curl -fsSL -A "Mozilla/5.0" -o "$tmp/$(basename "$f")" "https://standards-oui.ieee.org/$f"
done
go run gen_oui.go "$tmp/oui.csv" "$tmp/mam.csv" "$tmp/oui36.csv"
