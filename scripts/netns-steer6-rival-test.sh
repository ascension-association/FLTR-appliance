#!/bin/sh
# End-to-end test of one-cable IPv6 steering when the router advertises
# itself with high preference too, in unprivileged network namespaces; see
# netns_onecable with NETNS_RA=1 in scripts/netns-lib.sh.
#
# Devices then have two IPv6 routers of equal preference, the router and
# fltr, and may pick the router. fltr takes the router's own link-local
# address over (package dnssteer), so either choice reaches fltr:
#
# - The client's neighbor entries for the router's addresses point at fltr.
# - With the route through fltr deleted, so the client can only pick the
#   router, its IPv6 is still filtered.
# - After the router's next advertisement, which carries its real MAC
#   address, the entries point at fltr again at once.
# - When fltr stops, the router gets its addresses back.
#
# usage: scripts/netns-steer6-rival-test.sh [bin/fltr-amd64]
set -eu
export NETNS_TOPO=onecable NETNS_RA=1 NETNS_RA_PREF=high
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

FLTR_MAC=02:00:00:00:00:0f
ROUTER_MAC=02:00:00:00:00:01
routes() { nsenter -t $C -n ip -6 route show default; }
# router_hops prints the router's addresses the client routes through.
router_hops() { routes | grep -v "$(ip -6 addr show dev vb scope link | sed -n 's/.*inet6 \(fe80::[^/]*\).*/\1/p' | head -1) " | sed -n 's/.*via \([^ ]*\).*/\1/p'; }
macs() { for a in $(router_hops); do nsenter -t $C -n ip -6 neigh show "$a" dev vc | sed -n 's/.*lladdr \([^ ]*\).*/\1/p'; done | sort -u | tr '\n' ' '; }

for i in $(seq 1 30); do routes | grep -q 'pref high' && break; sleep 0.5; done
echo "== before fltr: $(routes | head -1)"
check client www.youtube.com ok
CHECK_SERVER=203.0.113.10 check client www.youtube.com ok

allow_ipv6
gk_start -ip 2001:db8:1::10 -ip 192.168.1.10 -network on "-network-args=-i vb \
  -blocklists=http://203.0.113.10:8081/none.txt -allowlists=none -ip-blocklists=none \
  -block-countries=false -block-vpn=false -refresh=0"
for i in $(seq 1 240); do
  grep -q 'network: steering [0-9]* client' gk.log && break
  sleep 0.5
done
for i in $(seq 1 40); do
  grep -q 'taking over the router.s address' gk.log && break
  sleep 0.5
done
if grep -q 'taking over the router.s address' gk.log; then
  echo "PASS fltr takes the router's address over: $(grep -o 'taking over the router.s address.*' gk.log | head -1)"
else
  echo "FAIL fltr didn't take the router's address over"; fail=1
fi
echo "== with fltr"
routes | sed 's/^/  /'
for i in $(seq 1 20); do [ "$(macs)" = "$FLTR_MAC " ] && break; sleep 0.5; done
if [ "$(macs)" = "$FLTR_MAC " ]; then
  echo "PASS the client has the router's addresses at fltr"
else
  echo "FAIL the client has the router's addresses at: $(macs)"; fail=1
fi
# Only the router's route left: the client must still reach fltr.
nsenter -t $C -n sh -c 'for r in $(ip -6 route show default | sed -n "s/.*via \([^ ]*\) dev vc proto ra.*/\1/p"); do
  case $r in fe80::ff:fe00:f) ip -6 route del default via $r dev vc ;; esac; done'
echo "  routes left: $(routes | sed -n 's/.*via \([^ ]*\).*/\1/p' | tr '\n' ' ')"
check client www.example.com ok
check client www.youtube.com reset
check quic www.youtube.com refused
# The router advertises every 10 seconds, with its real MAC address.
sleep 12
if [ "$(macs)" = "$FLTR_MAC " ]; then
  echo "PASS after the router's next advertisement, the client still has its addresses at fltr"
else
  echo "FAIL after the router's advertisement, the client has the router's addresses at: $(macs)"; fail=1
fi
check client www.youtube.com reset

echo "== fltr stopped"
gk_stop
for i in $(seq 1 10); do [ "$(macs)" = "$ROUTER_MAC " ] && break; sleep 0.5; done
if [ "$(macs)" = "$ROUTER_MAC " ]; then
  echo "PASS the router has its addresses back"
else
  echo "FAIL the client has the router's addresses at: $(macs)"; fail=1
fi
for i in 1 2 3; do
  case $(probe client "$SERVER:443" www.youtube.com) in *'"hello '*) break ;; esac
done
check client www.youtube.com ok

netns_cleanup
[ "$fail" = 0 ] || { echo "--- fltr log"; grep -v '█' gk.log | tail -40; }
exit $fail
