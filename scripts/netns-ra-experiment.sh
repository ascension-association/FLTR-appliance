#!/bin/sh
# Experiment for one-cable IPv6 steering, in unprivileged network namespaces
# (no root needed); see netns_onecable in scripts/netns-lib.sh.
#
# It fakes the two halves of steering by hand, as routes and neighbor
# entries, to show what each half is worth to fltr's filter:
#
# - Outbound only (the client's default route points at fltr, as when
#   fltr's router advertisements win): QUIC is filtered, but TLS over TCP
#   is not. conntrack sees the client's SYN but not the server's SYN-ACK,
#   which goes straight from the router to the client, so it takes the
#   client's next packets as invalid and fltr never sees the ClientHello.
#   Linux also sends the client ICMPv6 redirects back to the router, which
#   must be dropped.
# - Both ways (the router's neighbor entry for the client also points at
#   fltr, as spoofed neighbor advertisements would make it): everything is
#   filtered.
# - Outbound with NAT66 (fltr masquerades steered traffic to its own
#   address, the router left alone): replies come back to fltr, so
#   everything is filtered, with no neighbor spoofing toward the router.
#
# So one-cable IPv6 steering must bring replies through fltr too, not only
# the client's own packets; masquerading them is enough.
#
# usage: scripts/netns-ra-experiment.sh [bin/fltr-amd64]
set -eu
export NETNS_TOPO=onecable
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

echo "== not steered: the client goes straight to the router"
check client www.youtube.com ok
gk_start -ip 2001:db8:1::10 -network off

nsenter -t $C -n ip -6 route replace default via fe80::f dev vc
nft add table inet exp
nft add chain inet exp out '{ type filter hook output priority 0; }'
nft add rule inet exp out icmpv6 type nd-redirect counter drop
echo "== steered outbound only"
check client www.example.com ok
check client www.youtube.com ok      # gets through: see above
check quic www.example.com ok
check quic www.youtube.com refused
if nft list chain inet exp out | grep -q "nd-redirect counter packets [1-9]"; then
  echo "PASS fltr tried to redirect the client to the router (dropped)"
else
  echo "FAIL no redirect seen; Linux's behavior changed?"; fail=1
fi

echo "== steered outbound, with NAT66 on fltr (the router untouched)"
nft add table ip6 exp_nat
nft add chain ip6 exp_nat post '{ type nat hook postrouting priority 100; }'
nft add rule ip6 exp_nat post oifname vb ip6 saddr 2001:db8:1::/64 counter masquerade
check client www.example.com ok
check client www.youtube.com reset
check quic www.example.com ok
check quic www.youtube.com refused
if nft list chain ip6 exp_nat post | grep -q "counter packets [1-9]"; then
  echo "PASS steered traffic left fltr from its own address"
else
  echo "FAIL nothing was masqueraded"; fail=1
fi
nft delete table ip6 exp_nat

echo "== steered both ways"
nsenter -t $R -n ip -6 neigh replace 2001:db8:1::10 lladdr 02:00:00:00:00:0f dev vr nud permanent
check client www.example.com ok
check client www.youtube.com reset
check quic www.example.com ok
check quic www.youtube.com refused

gk_stop
netns_cleanup
[ "$fail" = 0 ] || { echo "--- fltr log"; cat gk.log; }
exit $fail
