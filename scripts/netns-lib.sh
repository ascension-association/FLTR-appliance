# Shared setup for the end-to-end tests in unprivileged network namespaces
# (no root needed). Source it from a test script, then call netns_init "$@".
#
#   client (192.168.1.10, MAC 02:00:00:00:00:10) -- router -- server (203.0.113.10)
#
# The server (test/tlsprobe) answers TLS and QUIC on :443 and streams data
# endlessly on :444. fltr runs in the router namespace, which is the one the
# test script itself runs in.
#
# With NETNS_TOPO=bridge, fltr runs in bridge mode instead, in the wire
# between the router and the client:
#
#   client (192.168.1.10) -- [br0: vc + vr, 192.168.1.2] -- router (192.168.1.1) -- server
#
# Bridged traffic reaches fltr's rules only through br_netfilter, which the
# test can't load itself: run `sudo modprobe br_netfilter` first.
#
# With NETNS_V6ONLY=1 (either topology), the client has no IPv4 at all, like
# a phone or PC on an IPv6-only home network that reaches IPv4-only sites
# through its CLAT and the ISP's NAT64 gateway: everything it sends past
# FLTR is IPv6. The client is 2001:db8:1::10 behind router 2001:db8:1::1,
# and the server is also 64:ff9b::cb00:710a, 203.0.113.10 in the NAT64
# well-known prefix, as if the NAT64 gateway were past the router.
# $SERVER is the server address to dial, bracketed for IPv6.

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

# netns_init re-executes the calling script inside a new user and network
# namespace, then builds the topology. Afterwards $GK is the fltr binary,
# "$@" are the remaining arguments, and $WORK is a temporary directory.
# The caller must pass its arguments through: netns_init "$@"; shift $NETNS_SHIFT
netns_init() {
  if [ "${IN_NETNS:-}" != 1 ]; then
    GK="$(realpath "${1:-$ROOT/bin/fltr-amd64}")"
    [ $# -gt 0 ] && shift
    WORK="$(mktemp -d)"
    trap 'rm -rf "$WORK"' EXIT
    (cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/tlsprobe" ./test/tlsprobe)
    # A mount namespace too, so bridge mode can mount a sysfs showing this
    # network namespace's interfaces.
    IN_NETNS=1 WORK="$WORK" unshare -rnm --kill-child "$0" "$GK" "$@"
    exit $?
  fi
  GK="$1"
  NETNS_SHIFT=1
  PROBE="$WORK/tlsprobe"
  SERVER=203.0.113.10
  cd "$WORK"
  G=
  R=
  fail=0
  if [ "${NETNS_TOPO:-}" = bridge ]; then
    netns_bridge
    return
  fi
  if [ "${NETNS_TOPO:-}" = onecable ]; then
    netns_onecable
    return
  fi

  ip link set lo up
  echo 1 > /proc/sys/net/ipv4/ip_forward
  unshare -n sleep 1000 & C=$!
  unshare -n sleep 1000 & SV=$!
  sleep 0.3
  ip link add vc type veth peer name vc0
  ip link set vc0 netns $C
  ip link add vs type veth peer name vs0
  ip link set vs0 netns $SV
  ip addr add 192.168.1.1/24 dev vc && ip link set vc up
  ip addr add 203.0.113.1/24 dev vs && ip link set vs up
  nsenter -t $C -n sh -c 'ip link set lo up; ip link set vc0 address 02:00:00:00:00:10;
    ip addr add 192.168.1.10/24 dev vc0; ip link set vc0 up; ip route add default via 192.168.1.1'
  nsenter -t $SV -n sh -c 'ip link set lo up; ip addr add 203.0.113.10/24 dev vs0;
    ip link set vs0 up; ip route add default via 203.0.113.1'
  if [ "${NETNS_V6ONLY:-}" = 1 ]; then
    echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
    ip -6 addr add 2001:db8:1::1/64 dev vc nodad
    ip -6 addr add 64:ff9b::cb00:7101/96 dev vs nodad
    netns_v6only
  fi
  nsenter -t $SV -n "$PROBE" server :443 >/dev/null 2>&1 & P=$!
}

# netns_v6only gives the client and server their IPv6 addresses and takes
# the client's IPv4 away; the caller has set up the router's side.
netns_v6only() {
  SERVER='[64:ff9b::cb00:710a]'
  nsenter -t $C -n sh -c 'ip -4 addr flush dev vc0; ip -4 route flush table main;
    ip -6 addr add 2001:db8:1::10/64 dev vc0 nodad; ip -6 route add default via 2001:db8:1::1'
  nsenter -t $SV -n sh -c 'ip -6 addr add 64:ff9b::cb00:710a/96 dev vs0 nodad;
    ip -6 route add default via 64:ff9b::cb00:7101'
}

# netns_onecable builds a one-cable home network for IPv6 steering, with
# an IPv6-only client (NETNS_V6ONLY is implied):
#
#   client (2001:db8:1::10) --+
#   fltr (fe80::f, vb)      --+-- switch -- router (2001:db8:1::1, fe80::1) -- server
#
# fltr, the router and the client share one link, as with an appliance plugged
# into a router's spare port. The client sends to the router directly until
# something steers it; replies from the router always go straight to it.
# $SW is the switch namespace.
#
# With NETNS_RA=1, the network is dual-stack, as a real home is: the router
# (192.168.1.1), fltr (192.168.1.2) and the client (192.168.1.10) have
# IPv4 too, for ARP steering, and the server is 203.0.113.10 as well. The
# router advertises itself as the IPv6 router (medium preference, every 10
# seconds) instead of the client having a fixed default route, with the
# on-link prefix 2001:db8:1::/64 and itself (2001:db8:1::1 and fe80::1) as
# DNS servers, as home routers do. It runs no DNS server. NETNS_RA_PREF=high
# makes it advertise high preference, competing with IPv6 steering.
netns_onecable() {
  SERVER='[64:ff9b::cb00:710a]'
  ip link set lo up
  unshare -n sleep 1000 & C=$!
  unshare -n sleep 1000 & R=$!
  unshare -n sleep 1000 & SV=$!
  unshare -n sleep 1000 & SW=$!
  sleep 0.3
  nsenter -t $SW -n sh -c 'ip link set lo up; ip link add br0 type bridge; ip link set br0 up'
  ip link add vb type veth peer name sb
  ip link set sb netns $SW
  ip link add vc type veth peer name sc
  ip link set vc netns $C
  ip link set sc netns $SW
  ip link add vr type veth peer name sr
  ip link set vr netns $R
  ip link set sr netns $SW
  ip link add vs type veth peer name vs0
  ip link set vs netns $R
  ip link set vs0 netns $SV
  nsenter -t $SW -n sh -c 'for p in sb sc sr; do ip link set $p master br0; ip link set $p up; done'
  ip link set vb address 02:00:00:00:00:0f
  ip -6 addr add fe80::f/64 dev vb nodad
  ip -6 addr add 2001:db8:1::2/64 dev vb nodad
  ip link set vb up
  echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
  ip -6 route add default via fe80::1 dev vb
  nsenter -t $R -n sh -c 'ip link set lo up; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding;
    ip link set vr address 02:00:00:00:00:01;
    ip -6 addr add fe80::1/64 dev vr nodad; ip -6 addr add 2001:db8:1::1/64 dev vr nodad; ip link set vr up;
    ip -6 addr add 64:ff9b::cb00:7101/96 dev vs nodad; ip link set vs up'
  nsenter -t $C -n sh -c 'ip link set lo up; ip link set vc address 02:00:00:00:00:10;
    ip -6 addr add 2001:db8:1::10/64 dev vc nodad; ip link set vc up'
  nsenter -t $SV -n sh -c 'ip link set lo up; ip -6 addr add 64:ff9b::cb00:710a/96 dev vs0 nodad;
    ip link set vs0 up; ip -6 route add default via 64:ff9b::cb00:7101'
  if [ "${NETNS_RA:-}" = 1 ]; then
    ip addr add 192.168.1.2/24 dev vb
    ip route add default via 192.168.1.1
    nsenter -t $R -n sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward;
      ip addr add 192.168.1.1/24 dev vr; ip addr add 203.0.113.1/24 dev vs'
    nsenter -t $C -n sh -c 'ip addr add 192.168.1.10/24 dev vc; ip route add default via 192.168.1.1'
    nsenter -t $SV -n sh -c 'ip addr add 203.0.113.10/24 dev vs0; ip route add default via 203.0.113.1'
    nsenter -t $R -n "$PROBE" ra vr 2001:db8:1::/64 2001:db8:1::1,fe80::1 ${NETNS_RA_PREF:-medium} >/dev/null 2>&1 & RA=$!
  else
    nsenter -t $C -n ip -6 route add default via fe80::1 dev vc
  fi
  nsenter -t $SV -n "$PROBE" server :443 >/dev/null 2>&1 & P=$!
  sleep 1
}

# netns_bridge builds the bridge-mode topology (see the top of this file).
netns_bridge() {
  mount -t sysfs sysfs /sys
  if [ ! -d /proc/sys/net/bridge ]; then
    echo "note: br_netfilter isn't loaded (sudo modprobe br_netfilter), so fltr must refuse to run"
  fi
  ip link set lo up
  unshare -n sleep 1000 & C=$!
  unshare -n sleep 1000 & R=$!
  unshare -n sleep 1000 & SV=$!
  sleep 0.3
  ip link add br0 type bridge
  ip link add vc type veth peer name vc0
  ip link set vc0 netns $C
  ip link add vr type veth peer name vr0
  ip link set vr0 netns $R
  ip link add vs type veth peer name vs0
  ip link set vs netns $R
  ip link set vs0 netns $SV
  ip link set vc master br0 && ip link set vc up
  ip link set vr master br0 && ip link set vr up
  ip link set br0 up
  ip addr add 192.168.1.2/24 dev br0
  ip route add default via 192.168.1.1
  nsenter -t $R -n sh -c 'ip link set lo up; echo 1 > /proc/sys/net/ipv4/ip_forward;
    ip addr add 192.168.1.1/24 dev vr0; ip link set vr0 up;
    ip addr add 203.0.113.1/24 dev vs; ip link set vs up'
  nsenter -t $C -n sh -c 'ip link set lo up; ip link set vc0 address 02:00:00:00:00:10;
    ip addr add 192.168.1.10/24 dev vc0; ip link set vc0 up; ip route add default via 192.168.1.1'
  nsenter -t $SV -n sh -c 'ip link set lo up; ip addr add 203.0.113.10/24 dev vs0;
    ip link set vs0 up; ip route add default via 203.0.113.1'
  if [ "${NETNS_V6ONLY:-}" = 1 ]; then
    ip -6 addr add 2001:db8:1::2/64 dev br0 nodad
    nsenter -t $R -n sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/forwarding;
      ip -6 addr add 2001:db8:1::1/64 dev vr0 nodad; ip -6 addr add 64:ff9b::cb00:7101/96 dev vs nodad'
    netns_v6only
  fi
  nsenter -t $SV -n "$PROBE" server :443 >/dev/null 2>&1 & P=$!
  # Wait for the bridge ports to forward (no STP here, so it's quick).
  sleep 1
}

# gk_start starts fltr with the given flags, logging to gk.log.
gk_start() {
  "$GK" -api-dir "$WORK/api" -ready-file "$WORK/ready" "$@" >> gk.log 2>&1 & G=$!
  sleep 1
  kill -0 $G 2>/dev/null || { echo "fltr failed to start:"; cat gk.log; netns_cleanup; exit 1; }
}

# allow_ipv6 writes a settings file that lets IPv6 through, as the app's
# Block IPv6 switch does when turned off: without it IPv6 is blocked.
allow_ipv6() {
  mkdir -p "$WORK/api"
  printf '{"users":{},"allow_ipv6":true}\n' > "$WORK/api/settings.json"
}

# gk_stop stops fltr with the given signal (default TERM).
gk_stop() {
  kill -"${1:-TERM}" $G 2>/dev/null || echo "fltr exited early"
  wait $G 2>/dev/null || true
}

# check_health WANT runs `fltr health`; WANT is ok or fail.
check_health() {
  if out="$("$GK" health -ready-file "$WORK/ready" 2>&1)"; then got=ok; else got=fail; fi
  if [ "$got" = "$1" ]; then echo "PASS health ($1): $out"; else echo "FAIL health: want $1, got: $out"; fail=1; fi
}

# probe runs tlsprobe in the client namespace.
probe() { nsenter -t $C -n "$PROBE" "$@"; }

# check MODE SNI WANT: MODE is client (TLS over TCP), quic or quic-frag
# (QUIC with fragmented Initials); WANT is ok, reset, refused (ICMP error),
# stall (timeout), unreachable (no route at all, e.g. IPv4 from an
# IPv6-only client) or blocked (any of reset, refused, stall, or permission
# denied, which is how Linux reports an ICMPv6 administratively-prohibited
# error). The server is $SERVER, or $CHECK_SERVER if set.
check() {
  out="$(probe "$1" "${CHECK_SERVER:-$SERVER}:443" "$2")"
  case "$3:$out" in
    ok:*'"hello '*|reset:*'connection reset'*|refused:*'connection refused'*|refused:*'no route to host'*|stall:*timeout*|stall:*deadline*|unreachable:*'network is unreachable'*|blocked:*FAIL*)
      echo "PASS $1 $2 ($3): ${out#*: }" ;;
    *) echo "FAIL $1 $2: want $3, got: $out"; fail=1 ;;
  esac
}

netns_cleanup() {
  pkill -P $P 2>/dev/null || true
  kill $P $C $SV $R ${SW:-} ${RA:-} 2>/dev/null || true
}
