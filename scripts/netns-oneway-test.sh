#!/bin/sh
# End-to-end test of a router that sends replies straight back to devices,
# around ARP steering (its fast path or ARP protection), in unprivileged
# network namespaces; see netns_onecable with NETNS_RA=1 in netns-lib.sh.
#
# The router keeps the client's real MAC address (a permanent ARP entry),
# so the client's IPv4 goes through fltr but its replies don't, and TCP
# isn't filtered: conntrack never sees a reply. fltr must notice within a
# few minutes (oneway.go), masquerade the client's IPv4 (the nft set
# snat4), and filter it from then on; GET /status lists the device.
#
# usage: scripts/netns-oneway-test.sh [bin/fltr-amd64]
set -eu
export NETNS_TOPO=onecable NETNS_RA=1 TLSPROBE_SERVER_FOR=10m
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT
V4=203.0.113.10

CHECK_SERVER=$V4 check client www.youtube.com ok
# The router ignores ARP steering for the client.
nsenter -t $R -n ip neigh replace 192.168.1.10 lladdr 02:00:00:00:00:10 dev vr nud permanent

gk_start -ip 192.168.1.10 -ip 2001:db8:1::10 -network on "-network-args=-i vb \
  -blocklists=http://203.0.113.10:8081/none.txt -allowlists=none -ip-blocklists=none \
  -block-countries=false -block-vpn=false -refresh=0"
for i in $(seq 1 240); do
  grep -q 'network: steering [0-9]* client' gk.log && break
  sleep 0.5
done
echo "== one-way: replies go around fltr"
out=$(probe client "$V4:443" www.youtube.com)
case $out in
  *'"hello '*) echo "PASS as expected, TLS over IPv4 isn't filtered yet: ${out#*: }" ;;
  *) echo "NOTE TLS over IPv4 was filtered already: ${out#*: }" ;;
esac

# Keep the client busy, as a device in use is.
( while :; do probe client "$V4:443" www.example.com >/dev/null 2>&1; sleep 4; done ) & BUSY=$!
for i in $(seq 1 60); do
  grep -q 'one-way traffic: the router sends 192.168.1.10' gk.log && break
  sleep 5
done
kill $BUSY 2>/dev/null || true
if grep -q 'one-way traffic: the router sends 192.168.1.10' gk.log; then
  echo "PASS fltr noticed: $(grep -o 'one-way traffic:.*' gk.log | head -1)"
else
  echo "FAIL fltr didn't notice the one-way traffic within 5 minutes"; fail=1
fi
if nft list set inet fltr_network snat4 2>/dev/null | grep -q '192.168.1.10'; then
  echo "PASS the client is masqueraded"
else
  echo "FAIL the client isn't in snat4"; fail=1
fi
echo "== masqueraded: replies come back through fltr"
CHECK_SERVER=$V4 check client www.example.com ok
CHECK_SERVER=$V4 check client www.youtube.com reset
st=$(nsenter -t $C -n curl -sk -m 5 -H "Authorization: Bearer $(cat "$WORK/api/token")" https://192.168.1.2:8443/api/v1/status)
case $st in
  *'"one_way":[{"ip":"192.168.1.10"'*) echo "PASS GET /status lists the device" ;;
  *) echo "FAIL GET /status: $(echo "$st" | grep -o '"one_way":[^]]*]' || echo no one_way)"; fail=1 ;;
esac

gk_stop
netns_cleanup
[ "$fail" = 0 ] || { echo "--- fltr log"; grep -v '█' gk.log | tail -30; }
exit $fail
