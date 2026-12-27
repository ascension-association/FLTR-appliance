#!/bin/sh
# End-to-end test of daily allowances in unprivileged network namespaces (no
# root needed); see scripts/netns-lib.sh for the topology.
#
# The client (user "kid", identified by MAC) gets a 4 s allowance, measured
# in 1 s intervals. A YouTube stream must run, be cut off once the allowance
# is used up, and the client must then have no internet at all, also after
# fltr restarts (the use is persisted). Browsing a site that is no app must use
# up the allowance too, but not an app left out of the protocol list.
#
# usage: scripts/netns-allowance-test.sh [bin/fltr-amd64] [fltr flags...]
#        e.g. -mode log
set -eu
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT
# An uplink, so FLTR takes the server for the internet, not the home network.
[ -n "${NETNS_TOPO:-}" ] || ip route add default via 203.0.113.10

cat > rules.txt <<'EOF'
mac 02:00:00:00:00:10 user=kid allow=4s
EOF
flags="-rules rules.txt -state state.json -block-log blocks.jsonl -usage-interval 1s -active-bytes 10000 -v"

# stream KIND WANT_MIN WANT_MAX: stream YouTube for up to 20 s; it must be cut
# off (reset / ICMP error) after between WANT_MIN and WANT_MAX seconds.
stream() {
  out="$(probe "$1" "$SERVER:444" www.youtube.com 20s)"
  secs=$(echo "$out" | sed -n 's/.*ended after \([0-9.]*\)s.*/\1/p')
  case "$out" in
    *'connection reset'*|*'connection refused'*|*'no route to host'*)
      if awk "BEGIN{exit !($secs >= $2 && $secs <= $3)}"; then
        echo "PASS $1 cut off after ${secs}s: ${out#*: }"; return
      fi ;;
  esac
  echo "FAIL $1: want cut off after $2-$3 s, got: $out"; fail=1
}

# used MIN MAX: kid's counted use in state.json is from MIN to MAX seconds.
used() {
  n=$(tr -d ' \n' < state.json | sed -n 's/.*"used_seconds":{[^}]*"user:kid":\([0-9]*\).*/\1/p')
  if [ "${n:-0}" -ge "$1" ] && [ "${n:-0}" -le "$2" ]; then echo "PASS state.json: kid used ${n:-0}s"; else echo "FAIL state.json: kid used ${n:-0}s, want $1 to $2"; fail=1; fi
}

gk_start $flags "$@"
check client www.example.com ok
stream stream 3 8            # TCP: uses up the 4 s allowance
sleep 1
check client www.youtube.com blocked
check quic www.youtube.com blocked
check client www.example.com blocked  # no internet at all

used 4 4
n=$(grep -c '"reason":"allowance_exhausted"' blocks.jsonl || true)
if [ "$n" -ge 1 ]; then echo "PASS block log: $n allowance_exhausted entries"; else echo "FAIL block log: $n allowance_exhausted entries, want >= 1"; fail=1; fi

echo "restarting fltr"
gk_stop TERM
gk_start $flags "$@"
sleep 1
check client www.youtube.com blocked  # still used up after the restart
gk_stop TERM

echo "new day: fresh state, QUIC stream"
rm -f state.json
gk_start $flags "$@"
stream quic-stream 3 8       # QUIC: uses up the allowance again
check quic www.youtube.com blocked
gk_stop TERM

echo "new day: browsing a site that is no app"
rm -f state.json
gk_start $flags "$@"
probe stream "$SERVER:444" www.example.com 8s
used 4 4
check client www.example.com blocked
gk_stop TERM

echo "new day: YouTube left out of the protocol list"
rm -f state.json
gk_start $flags -protocols category:Game "$@"
probe stream "$SERVER:444" www.youtube.com 7s
used 0 0
check client www.example.com ok
gk_stop TERM

netns_cleanup
echo "--- fltr log"; cat gk.log
exit $fail
