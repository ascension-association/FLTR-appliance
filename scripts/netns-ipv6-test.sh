#!/bin/sh
# End-to-end test of an IPv6-only home network, in unprivileged network
# namespaces (no root needed); see scripts/netns-lib.sh for the topology.
#
# On IPv6-only and IPv6-mostly networks (CLAT on the device, NAT64 at the
# ISP), everything a device sends past FLTR is IPv6, IPv4-only sites
# included. This checks that FLTR filters such a device as well as an IPv4
# one: TLS over TCP, QUIC, and QUIC whose Initial arrives as IPv6 fragments,
# which FLTR classifies only after the kernel's conntrack has reassembled
# them (CVE-2026-139281 was a bug in that reassembly). Then fltr is killed
# with SIGKILL and new connections must stall (fail closed).
#
# usage: scripts/netns-ipv6-test.sh [bin/fltr-amd64] [fltr flags...]
#        (default flags: -ip 2001:db8:1::10)
# NETNS_TOPO=bridge runs it in bridge mode (sudo modprobe br_netfilter first),
# and then once more with network protection, which must let IPv6 through
# (-ipv6=auto in bridge mode) and block an IPv4 address blocked with
# -block-ips at its NAT64 address too, and block IPv6 while the app's Block
# IPv6 switch is on.
# Set NFT_DUMP=1 to print fltr's nftables table at the end.
set -eu
NETNS_V6ONLY=1
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT
[ $# -eq 0 ] && set -- -ip 2001:db8:1::10

# The client really is IPv6-only: IPv4 doesn't even leave it.
CHECK_SERVER=203.0.113.10 check client www.example.com unreachable

# frags prints how many IPv6 fragments the client has sent.
frags() { nsenter -t $C -n awk '$1 == "Ip6FragCreates" { print $2 }' /proc/net/snmp6; }

gk_start -block-log "$WORK/blocks.jsonl" "$@"
check_health ok

f0=$(frags)
for sni in www.example.com en.wikipedia.org; do
  check client $sni ok
  check quic $sni ok
  check quic-frag $sni ok
done
for sni in www.youtube.com rr1---sn-abc.googlevideo.com; do
  check client $sni reset      # TCP: RST from fltr
  check quic $sni refused      # QUIC: ICMPv6 unreachable from fltr or the reject rule
  check quic-frag $sni refused # the same, when the ClientHello came in fragments
done
f1=$(frags)
# 4 quic-frag connections, each with at least one Initial in 2 fragments.
if [ $((f1 - f0)) -ge 8 ]; then
  echo "PASS quic-frag Initials went out as IPv6 fragments ($((f1 - f0)) fragments)"
else
  echo "FAIL quic-frag sent only $((f1 - f0)) IPv6 fragments, want >= 8"; fail=1
fi
[ -n "${NFT_DUMP:-}" ] && nft list table inet gk_fltr

n=$(grep -c '"rule":{"type":' blocks.jsonl 2>/dev/null || true)
if [ "$n" = 6 ]; then echo "PASS block log has 6 entries"; else echo "FAIL block log has ${n:-0} entries, want 6"; fail=1; fi
if grep -q '2001:db8:1::10' blocks.jsonl 2>/dev/null; then
  echo "PASS block log names the client's IPv6 address"
else
  echo "FAIL block log doesn't name 2001:db8:1::10"; fail=1
fi

gk_stop KILL
echo "fltr killed with SIGKILL; want new connections to stall"
check client www.example.com stall
check quic www.example.com stall

if [ "${NETNS_TOPO:-}" = bridge ]; then
  # A second server address, 203.0.113.11 through NAT64, to block. It's
  # deprecated so the server never answers from it: its QUIC socket isn't
  # bound to one address, so the kernel picks the source of its replies.
  nsenter -t $SV -n ip -6 addr add 64:ff9b::cb00:710b/96 dev vs0 nodad preferred_lft 0
  : > gk.log
  gk_start -ip 2001:db8:1::10 "-network-args=-blocklists=http://203.0.113.10:8081/none.txt -allowlists=none \
    -ip-blocklists=none -block-countries=false -block-vpn=false -refresh=0 -block-ips=203.0.113.11"
  # Wait until network protection has set up everything (the DNS redirect
  # comes last).
  for i in $(seq 1 120); do
    grep -q 'DNS (port 53) redirected' gk.log && break
    sleep 0.5
  done
  if grep -q 'ipv6: allowed' gk.log && ! grep -q 'forwarded IPv6 dropped' gk.log; then
    echo "PASS network protection lets IPv6 through in bridge mode"
  else
    echo "FAIL network protection didn't allow IPv6:"; grep -E 'ipv6|IPv6|network' gk.log | sed 's/^/  /'; fail=1
  fi
  if nft list set inet fltr_network blocked_v6 2>/dev/null | grep -q '64:ff9b::cb00:710b'; then
    echo "PASS -block-ips=203.0.113.11 is blocked at its NAT64 address too"
  else
    echo "FAIL 64:ff9b::cb00:710b isn't in blocked_v6"; fail=1
  fi
  check client www.example.com ok
  check quic www.example.com ok
  CHECK_SERVER='[64:ff9b::cb00:710b]' check client www.example.com blocked
  CHECK_SERVER='[64:ff9b::cb00:710b]' check quic www.example.com blocked

  # The app's Block IPv6 switch (settings block_ipv6), written as the API
  # does: IPv6 is then blocked, and allowed again.
  printf '{"users":{},"block_ipv6":true}\n' > "$WORK/api/settings.json"
  for i in $(seq 1 20); do grep -q 'ipv6: blocked on the home network' gk.log && break; sleep 0.5; done
  check client www.example.com blocked
  printf '{"users":{}}\n' > "$WORK/api/settings.json"
  for i in $(seq 1 20); do grep -q 'ipv6: allowed again' gk.log && break; sleep 0.5; done
  check client www.example.com ok
  gk_stop
fi

netns_cleanup
echo "--- fltr log"; cat gk.log
exit $fail
