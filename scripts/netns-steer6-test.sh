#!/bin/sh
# End-to-end test of one-cable IPv6 steering (network -steer6, on by
# default), in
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
# - The router advertises its own address as the DNS server, which is on
#   the link, so lookups would go to it directly: fltr takes that address
#   over (package dnssteer), and they reach fltr's resolver instead.
# - When fltr stops, it withdraws its advertisements and gives the DNS
#   address back, and the client goes back to the router at once instead
#   of waiting out the lifetime.
# - With the client exempted from NAT66 (-steer6-exempt), incoming
#   connections work again, but its outgoing TCP over IPv6 isn't filtered.
#
# usage: scripts/netns-steer6-test.sh [bin/fltr-amd64]
set -eu
export NETNS_TOPO=onecable NETNS_RA=1
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

# lookup SERVER asks SERVER (the router's DNS address, as the client would
# from the router's advertisement) for the AAAA of a domain fltr blocks.
lookup() { nsenter -t $C -n dig "@$1" +time=1 +tries=1 www.blocked6.test AAAA 2>&1 || true; }
# dns_check SERVER WANT: WANT is fltr (fltr's resolver answered, sinkholing
# the domain) or router (it reached the router, which runs no DNS server).
dns_check() {
  out=$(lookup "$1")
  case "$2:$out" in
    fltr:*'status: NXDOMAIN'*) echo "PASS DNS to $1 reached fltr's resolver" ;;
    router:*'connection refused'*|router:*'timed out'*|router:*'no servers could be reached'*) echo "PASS DNS to $1 reached the router" ;;
    *) echo "FAIL DNS to $1: want $2, got: $(echo "$out" | grep -E 'status|refused|timed out|reached' | head -2)"; fail=1 ;;
  esac
}
# neigh ADDR prints the MAC address the client has for ADDR.
neigh() { nsenter -t $C -n ip -6 neigh show "$1" dev vc | sed -n 's/.*lladdr \([^ ]*\).*/\1/p'; }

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
# The router advertises itself as the DNS server; without fltr, lookups go
# to it (and get nothing: it runs no DNS server).
dns_check 2001:db8:1::1 router
dns_check fe80::1%vc router

# No -steer6: it's on by default.
gk_start -ip 2001:db8:1::10 -ip 192.168.1.10 -network on "-network-args=-i vb \
  -block=blocked6.test -blocklists=http://203.0.113.10:8081/none.txt -allowlists=none -ip-blocklists=none \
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
# set_ipv6 BLOCKED: what the app does (PUT /api/v1/ipv6), from the client.
set_ipv6() {
  nsenter -t $C -n curl -sk -m 5 -X PUT -H "Authorization: Bearer $(cat "$WORK/api/token")" \
    -d "{\"blocked\": $1}" https://192.168.1.2:8443/api/v1/ipv6
}
# wait_log PATTERN [N]: waits until gk.log has PATTERN N times (default 1).
wait_log() {
  for i in $(seq 1 20); do [ "$(grep -c "$1" gk.log)" -ge "${2:-1}" ] && return 0; sleep 0.5; done
  return 1
}
# IPv6 is blocked by default (no allow_ipv6 in the settings yet): fltr
# still steers it, to reject it, until the app allows it.
if wait_log 'ipv6: blocked on the home network'; then
  echo "PASS IPv6 is blocked by default"
else
  echo "FAIL IPv6 isn't blocked by default:"; grep -E 'ipv6' gk.log | sed 's/^/  /'; fail=1
fi
check client www.example.com blocked
CHECK_SERVER=203.0.113.10 check client www.example.com ok
echo "  PUT: $(set_ipv6 false)"
if wait_log 'ipv6: allowed again'; then
  echo "PASS the app's switch lets IPv6 through"
else
  echo "FAIL the app's switch didn't let IPv6 through"; fail=1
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

echo "== IPv6 DNS to the router's own address"
# fltr takes over the router's on-link DNS addresses once it has heard the
# router's advertisement (it solicits one at start) and sent its own
# (within 5 seconds), so lookups to them reach fltr's resolver.
for i in $(seq 1 40); do
  grep -q 'dnssteer: taking over' gk.log && break
  sleep 0.5
done
for i in $(seq 1 20); do
  [ "$(neigh 2001:db8:1::1)" = 02:00:00:00:00:0f ] && [ "$(neigh fe80::1)" = 02:00:00:00:00:0f ] && break
  sleep 0.5
done
dns_check 2001:db8:1::1 fltr
dns_check fe80::1%vc fltr
# A client that forgot the address: fltr seeds it again (a solicitation
# from the address, with fltr's MAC, every 5 seconds), so the client has it
# at fltr before it looks it up, and its first lookup reaches fltr too.
nsenter -t $C -n ip -6 neigh flush to 2001:db8:1::1 dev vc
for i in $(seq 1 14); do [ "$(neigh 2001:db8:1::1)" = 02:00:00:00:00:0f ] && break; sleep 0.5; done
if [ "$(neigh 2001:db8:1::1)" = 02:00:00:00:00:0f ]; then
  echo "PASS fltr seeded the forgotten address before any lookup"
else
  echo "FAIL the client has 2001:db8:1::1 at '$(neigh 2001:db8:1::1)' after 7 seconds"; fail=1
fi
dns_check 2001:db8:1::1 fltr
if [ "$(neigh 2001:db8:1::1)" = 02:00:00:00:00:0f ]; then
  echo "PASS after a fresh lookup, the client has the router's DNS address at fltr"
else
  echo "FAIL after a fresh lookup, the client has 2001:db8:1::1 at $(neigh 2001:db8:1::1)"; fail=1
fi
dns_check 2001:db8:1::1 fltr
# The router takes its DNS address up again with a duplicate address check,
# as after a reboot: fltr must not answer it, or the router loses the
# address.
nsenter -t $R -n sh -c 'ip -6 addr del 2001:db8:1::1/64 dev vr; ip -6 addr add 2001:db8:1::1/64 dev vr'
sleep 3
case $(nsenter -t $R -n ip -6 addr show dev vr to 2001:db8:1::1/128) in
  *dadfailed*|*tentative*|'') echo "FAIL the router lost 2001:db8:1::1 to its duplicate address check:"
     nsenter -t $R -n ip -6 addr show dev vr | sed 's/^/  /'; fail=1 ;;
  *) echo "PASS the router's duplicate address check for 2001:db8:1::1 succeeded" ;;
esac

echo "== the app's Block IPv6 switch"
echo "  PUT: $(set_ipv6 true)"
if wait_log 'ipv6: blocked on the home network' 2; then
  echo "PASS network protection applied the switch"
else
  echo "FAIL network protection didn't apply the switch"; fail=1
fi
check client www.example.com blocked
check quic www.example.com blocked
CHECK_SERVER=203.0.113.10 check client www.example.com ok
out=$(nsenter -t $C -n dig @2001:db8:1::1 +time=1 +tries=1 www.example.com AAAA 2>&1 || true)
case $out in
  *'status: NOERROR'*'ANSWER: 0'*) echo "PASS the resolver answers no IPv6 addresses" ;;
  *) echo "FAIL AAAA lookup while blocked: $(echo "$out" | grep -E 'status|ANSWER' | head -2)"; fail=1 ;;
esac
if nft list set inet fltr_network ipv6_seen 2>/dev/null | grep -q '2001:db8:1::10'; then
  echo "PASS the client's rejected IPv6 was noted (so it counts as steered)"
else
  echo "FAIL the client isn't in ipv6_seen"; fail=1
fi
echo "  PUT: $(set_ipv6 false)"
if wait_log 'ipv6: allowed again' 2; then
  echo "PASS network protection lifted the block"
else
  echo "FAIL network protection didn't lift the block"; fail=1
fi
check client www.example.com ok
check client www.youtube.com reset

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
  # The client's first connection through the router after the switch waits
  # for neighbor discovery, as its first connection of all did (about a
  # second here): give it a few tries.
  for i in 1 2 3; do
    case $(probe client "$SERVER:443" www.youtube.com) in *'"hello '*) break ;; esac
  done
  check client www.youtube.com ok
  if [ "$(neigh 2001:db8:1::1)" = 02:00:00:00:00:01 ]; then
    echo "PASS fltr gave the router's DNS address back"
  else
    echo "FAIL the client still has 2001:db8:1::1 at $(neigh 2001:db8:1::1)"; fail=1
  fi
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
