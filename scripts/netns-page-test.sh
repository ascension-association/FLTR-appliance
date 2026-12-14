#!/bin/sh
# End-to-end test of FLTR's page (http://my.fltr.us) in unprivileged network
# namespaces; see scripts/netns-lib.sh for the topology.
#
# The client gets a YouTube connection blocked, then opens the page on the
# address it reaches fltr on: it must see its own block, and the page must
# refuse other Host names (DNS rebinding), forms without a valid token, and
# posts from other sites.
#
# usage: scripts/netns-page-test.sh [bin/fltr-amd64]
#        PAGE_OUT=page.html scripts/netns-page-test.sh  keeps the page
set -eu
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

gk_start -block-log "$WORK/blocks.jsonl" -ip 192.168.1.10
check client www.youtube.com reset

page() { nsenter -t $C -n curl -s -o page.out -w '%{http_code} %{redirect_url}' --max-time 5 "$@"; }
expect() { # NAME WANT GOT
  if [ "$3" = "$2" ]; then echo "PASS $1 ($3)"; else echo "FAIL $1: want $2, got $3"; fail=1; fi
}

for name in fltr.home fltr.internal fltr.local; do
  expect "page for $name" "200 " "$(page -H "Host: $name" http://192.168.1.1/)"
done
got=$(page -H 'Host: my.fltr.us' http://192.168.1.1/)
expect "page for my.fltr.us" "200 " "$got"
for want in 'Network protection' 'This device' 'YouTube' 'Not allowed on this device' 'www.youtube.com'; do
  if grep -q "$want" page.out; then echo "PASS page shows $want"; else echo "FAIL page lacks $want"; fail=1; fi
done
# PAGE_OUT=file keeps the page, to look at.
[ -n "${PAGE_OUT:-}" ] && cp page.out "$PAGE_OUT"
expect "page for the appliance's address" "200 " "$(page http://192.168.1.1/)"
expect "page for another name" "421 " "$(page -H 'Host: evil.example' http://192.168.1.1/)"
expect "form with a bad token" "303 http://192.168.1.1/?n=token" \
  "$(page -d 'token=x&kind=time&minutes=30' http://192.168.1.1/request)"
expect "post from another site" "403 " \
  "$(page -H 'Origin: http://evil.example' -d 'token=x&kind=time&minutes=30' http://192.168.1.1/request)"

gk_stop
netns_cleanup
[ $fail = 0 ] && echo PASS
exit $fail
