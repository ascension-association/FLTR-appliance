#!/bin/sh
# End-to-end test of the anonymous proxy check (-anon-list) in unprivileged
# network namespaces; see scripts/netns-lib.sh for the topology.
#
# The server also answers on 45.0.0.10, an address on the test's anonymous
# proxy list (the list skips documentation ranges such as 203.0.113.0/24,
# so the server's usual address can't be on it). A stream to it carries
# real traffic, so within one check (a minute) network protection must
# block 45.0.0.10, log it as an "Anonymous proxy" block, and refuse new
# connections to it, while the server's other address keeps working.
#
# usage: scripts/netns-anon-test.sh [bin/fltr-amd64]
set -eu
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

PROXY=45.0.0.10
nsenter -t $SV -n ip addr add $PROXY/32 dev vs0
ip route add $PROXY/32 via 203.0.113.10
mkdir -p www && printf '# test list\n%s\n' $PROXY > www/anon.netset
nsenter -t $SV -n python3 -m http.server 8080 --bind 203.0.113.10 --directory "$WORK/www" >/dev/null 2>&1 & HTTP=$!

gk_start -network on -block-log "$WORK/blocks.jsonl" "-network-args=-i vc -gw 192.168.1.1 -steer=false -dns= \
  -redirect-dns=false -blocklists=none -allowlists=none -ip-blocklists=none -block-countries=false \
  -anon-list=http://203.0.113.10:8080/anon.netset -refresh=0"
for i in $(seq 1 50); do grep -q 'anonymous proxies: 1 addresses' gk.log && break; sleep 0.2; done
if grep -q 'anonymous proxies: 1 addresses' gk.log; then echo "PASS list loaded"; else echo "FAIL list not loaded"; fail=1; fi

CHECK_SERVER=$PROXY check client www.example.com ok
probe stream "$PROXY:444" www.example.com 100s > stream.out 2>&1 & S=$!
for i in $(seq 1 90); do grep -q "anonymous proxies: blocked $PROXY" gk.log && break; sleep 1; done
if grep -q "anonymous proxies: blocked $PROXY" gk.log; then
  echo "PASS blocked after ${i}s: $(grep -o "anonymous proxies: blocked $PROXY.*" gk.log | head -1)"
else
  echo "FAIL $PROXY not blocked within 90 s"; fail=1
fi
CHECK_SERVER=$PROXY check client www.example.com refused
check client www.example.com ok
if grep -q '"class":"Anonymous proxy"' blocks.jsonl && grep -q "\"server\":\"$PROXY\"" blocks.jsonl; then
  echo "PASS block log: $(grep '"Anonymous proxy"' blocks.jsonl | head -1)"
else
  echo "FAIL no Anonymous proxy entry in the block log"; fail=1
fi
kill $S 2>/dev/null || true

gk_stop
kill $HTTP 2>/dev/null || true
[ $fail = 0 ] || { echo "--- fltr log"; tail -40 gk.log; }
netns_cleanup
[ $fail = 0 ] && echo PASS
exit $fail
