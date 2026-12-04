#!/bin/sh
# End-to-end test of one-cable IPv6 steering (network -steer6), in
# unprivileged network namespaces (no root needed); see netns_onecable
# with NETNS_RA=1 in scripts/netns-lib.sh.
#
# The router advertises itself as the IPv6 router as usual. fltr's network
# protection steers IPv4 with ARP and, with -steer6, IPv6 with its own
# router advertisements at high preference, plus NAT66 so replies come back
# through it. Checks:
#
# - Before fltr: the client uses the router, and nothing is filtered.
# - With fltr: the client switches to fltr as its IPv6 router, and TLS and
#   QUIC over IPv6 are filtered (and over IPv4, by ARP steering); fltr
#   masquerades what it forwards and drops the ICMPv6 redirects Linux sends.
# - Incoming connections to the client through an opened port (the test
#   router has no firewall, like a router with a port opened) break, TCP
#   and UDP: the client's replies leave through fltr, which rewrites their
#   source.
# - When fltr stops, it withdraws its advertisements, and the client goes
#   back to the router at once instead of waiting out the lifetime.
# - With the client exempted from NAT66 (-steer6-exempt), incoming
#   connections work again, but its outgoing TCP over IPv6 isn't filtered.
#
# usage: scripts/netns-steer6-test.sh [bin/fltr-amd64]
set -eu
export NETNS_TOPO=onecable NETNS_RA=1
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

# routes prints the client's IPv6 default routes.
routes() { nsenter -t $C -n ip -6 route show default; }
# wait_route PATTERN SECONDS waits until the client's default routes match.
wait_route() {
  i=0
  while [ $i -lt $(($2 * 2)) ]; do
    routes | grep -q "$1" && return 0
    sleep 0.5; i=$((i + 1))
  done
  return 1
}

echo "== before fltr"
if wait_route 'via fe80::1' 15; then
  echo "PASS the client took the router's advertisement: $(routes | head -1)"
else
  echo "FAIL the client has no IPv6 default route from the router"; fail=1
fi
check client www.youtube.com ok
# Over IPv4 too, as any device has, so the client and the router know each
# other's addresses: Linux ignores ARP steering's replies for addresses it
# hasn't looked up.
CHECK_SERVER=203.0.113.10 check client www.youtube.com ok

gk_start -ip 2001:db8:1::10 -ip 192.168.1.10 -network on "-network-args=-i vb -steer6 \
  -blocklists=http://203.0.113.10:8081/none.txt -allowlists=none -ip-blocklists=none \
  -block-countries=false -block-vpn=false -refresh=0"
echo "== with fltr"
# Network protection starts steering once its lists have loaded (here: have
# failed to).
for i in $(seq 1 240); do
  grep -q 'network: steering [0-9]* client' gk.log && break
  sleep 0.5
done
grep -E 'network: steering' gk.log | sed 's/^/  /'
if wait_route 'via fe80::f.*pref high' 30; then
  echo "PASS the client prefers fltr as its IPv6 router:"
  routes | sed 's/^/  /'
else
  echo "FAIL the client didn't take fltr's advertisement:"; routes | sed 's/^/  /'
  grep -E 'ra:|ipv6|steer' gk.log | sed 's/^/  /'; fail=1
fi
check client www.example.com ok
check client www.youtube.com reset
check quic www.example.com ok
check quic www.youtube.com refused
CHECK_SERVER=203.0.113.10 check client www.example.com ok
CHECK_SERVER=203.0.113.10 check client www.youtube.com reset
if nft list chain inet fltr_network postrouting 2>/dev/null | grep -q 'masquerade' &&
   nft list chain inet fltr_network postrouting | grep -q 'counter packets [1-9]'; then
  echo "PASS fltr masqueraded the IPv6 it forwarded"
else
  echo "FAIL nothing was masqueraded:"; nft list chain inet fltr_network postrouting 2>&1 | sed 's/^/  /'; fail=1
fi

echo "== incoming connections to the client through an opened port"
nsenter -t $C -n "$PROBE" server :443 >/dev/null 2>&1 & CP=$!
sleep 0.5
in_tcp=$(nsenter -t $SV -n "$PROBE" client '[2001:db8:1::10]:443' www.example.com)
in_udp=$(nsenter -t $SV -n "$PROBE" quic '[2001:db8:1::10]:443' www.example.com)
# Both break: the client's replies leave through fltr, its IPv6 router,
# which masquerades them, so they come from the wrong address (TCP gets a
# reset, UDP goes unanswered). Devices that must take incoming connections
# need to be left out of IPv6 steering.
case $in_tcp in
  *FAIL*) echo "PASS incoming TCP breaks, as expected: ${in_tcp#*: }" ;;
  *) echo "FAIL incoming TCP worked; update the docs: $in_tcp"; fail=1 ;;
esac
case $in_udp in
  *FAIL*) echo "PASS incoming UDP breaks, as expected: ${in_udp#*: }" ;;
  *) echo "FAIL incoming UDP worked; update the docs: $in_udp"; fail=1 ;;
esac
kill $CP 2>/dev/null || true

echo "== fltr stopped"
gk_stop
# Its router route is the only one with high preference.
gone=0
for i in $(seq 1 10); do
  routes | grep -q 'pref high' || { gone=1; break; }
  sleep 0.5
done
if [ $gone = 1 ]; then
  echo "PASS fltr withdrew its advertisement, and the client uses the router again"
  check client www.youtube.com ok
else
  echo "FAIL the client still routes through fltr:"; routes | sed 's/^/  /'; fail=1
fi

echo "== the client exempted from NAT66 (-steer6-exempt)"
# The test server exits after 2 minutes, which this test outlasts.
pkill -P $P 2>/dev/null || true; kill $P 2>/dev/null || true
nsenter -t $SV -n "$PROBE" server :443 >/dev/null 2>&1 & P=$!
: > gk.log
gk_start -ip 2001:db8:1::10 -ip 192.168.1.10 -network on "-network-args=-i vb -steer6 \
  -steer6-exempt=02:00:00:00:00:10 \
  -blocklists=http://203.0.113.10:8081/none.txt -allowlists=none -ip-blocklists=none \
  -block-countries=false -block-vpn=false -refresh=0"
for i in $(seq 1 240); do
  grep -q 'network: steering [0-9]* client' gk.log && break
  sleep 0.5
done
wait_route 'pref high' 30 || { echo "FAIL the client didn't take fltr's advertisement"; fail=1; }
nsenter -t $C -n "$PROBE" server :443 >/dev/null 2>&1 & CP=$!
sleep 0.5
in_tcp=$(nsenter -t $SV -n "$PROBE" client '[2001:db8:1::10]:443' www.example.com)
in_udp=$(nsenter -t $SV -n "$PROBE" quic '[2001:db8:1::10]:443' www.example.com)
kill $CP 2>/dev/null || true
case $in_tcp in
  *'"hello '*) echo "PASS incoming TCP works when exempt" ;;
  *) echo "FAIL incoming TCP: $in_tcp"; fail=1 ;;
esac
case $in_udp in
  *'"hello '*) echo "PASS incoming UDP works when exempt" ;;
  *) echo "FAIL incoming UDP: $in_udp"; fail=1 ;;
esac
# The price: its own TCP over IPv6 isn't filtered, since replies to it go
# straight from the router to it. QUIC (UDP) still is. A server address
# fltr hasn't seen yet, so nothing it learned earlier in the test applies.
nsenter -t $SV -n ip -6 addr add 64:ff9b::cb00:710c/96 dev vs0 nodad preferred_lft 0
CHECK_SERVER='[64:ff9b::cb00:710c]' check client www.youtube.com ok
CHECK_SERVER='[64:ff9b::cb00:710c]' check quic www.youtube.com refused
gk_stop

netns_cleanup
[ "$fail" = 0 ] || { echo "--- fltr log"; grep -v '█' gk.log; }
exit $fail
