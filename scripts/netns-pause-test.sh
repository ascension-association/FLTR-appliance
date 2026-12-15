#!/bin/sh
# End-to-end test of pausing the whole home (PUT /api/v1/pause) in
# unprivileged network namespaces; see scripts/netns-lib.sh for the
# topology.
#
# With a pause in the settings file, the client must get no internet, TCP
# or QUIC (TCP is reset), and a stream it had open must be cut off at once; once the client is a
# smart home device it stays online; with the pause over it's back online.
# The settings file is written directly: fltr reads the pause from it every
# 2 seconds.
#
# usage: scripts/netns-pause-test.sh [bin/fltr-amd64] [fltr flags...]
#        e.g. -mode log; NETNS_TOPO=bridge for bridge mode
set -eu
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

settings() { mkdir -p api && printf '%s\n' "$1" > api/settings.json.tmp && mv api/settings.json.tmp api/settings.json; }
# wait_log TEXT: wait up to 5 s for fltr to log TEXT.
wait_log() {
  for i in $(seq 1 25); do grep -q "$1" gk.log && return; sleep 0.2; done
  echo "FAIL fltr didn't log: $1"; fail=1
}

gk_start "$@"
check client www.example.com ok

echo "pausing while a stream is open"
probe stream "$SERVER:444" www.example.com 20s > stream.out 2>&1 & S=$!
sleep 1
settings '{"users":{},"pause":{"from":"2026-01-01T00:00:00Z"}}'
wait_log 'home paused'
wait $S || true
# Cut off (reset) within a few seconds of the pause, not left hanging.
secs=$(sed -n 's/.*ended after \([0-9.]*\)s.*/\1/p' stream.out)
case "$(cat stream.out)" in
  *'connection reset'*)
    if awk "BEGIN{exit !(${secs:-99} <= 6)}"; then echo "PASS open stream cut off after ${secs}s"
    else echo "FAIL open stream cut off only after ${secs}s"; fail=1; fi ;;
  *) echo "FAIL open stream not reset: $(cat stream.out)"; fail=1 ;;
esac
check client www.example.com refused
check quic www.example.com refused
if nft list set inet gk_fltr pause_on 2>/dev/null | grep -q original; then
  echo "PASS pause_on set holds the original direction"
else
  echo "FAIL pause_on set:"; nft list set inet gk_fltr pause_on || true; fail=1
fi

echo "a smart home device stays online"
settings '{"users":{},"smart_home":["02:00:00:00:00:10"],"pause":{"from":"2026-01-01T00:00:00Z"}}'
sleep 3
check client www.example.com ok

echo "restarting fltr: still paused"
settings '{"users":{},"pause":{"from":"2026-01-01T00:00:00Z"}}'
gk_stop TERM
gk_start "$@"
sleep 3
check client www.example.com refused

echo "the pause ends"
settings '{"users":{},"pause":{"from":"2026-01-01T00:00:00Z","until":"2026-01-01T01:00:00Z"}}'
wait_log 'home resumed'
check client www.example.com ok
gk_stop TERM

netns_cleanup
[ $fail = 0 ] && echo PASS
exit $fail
