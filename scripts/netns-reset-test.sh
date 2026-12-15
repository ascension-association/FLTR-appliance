#!/bin/sh
# End-to-end test of the factory reset an app asks for (POST
# /api/v1/reset), for an appliance sold or given away, in unprivileged
# network namespaces; see scripts/netns-lib.sh for the topology.
#
# The client, a paired phone, changes a setting, then asks for the reset:
# fltr must answer, stop on its own (Ramekin starts it again; here the
# script does), and at its next start forget the pairing and the settings,
# as the RST button does. A later start must not reset again.
#
# usage: scripts/netns-reset-test.sh [bin/fltr-amd64] [fltr flags...]
set -eu
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT

API=https://192.168.1.1:8443/api/v1 # fltr runs on the router
# api METHOD PATH [BODY] [TOKEN]: the client's call; prints the HTTP status
# and the body.
api() {
  nsenter -t $C -n curl -sk -m 5 -X "$1" -H "Authorization: Bearer ${4:-$(cat "$WORK/api/token")}" \
    ${3:+-d "$3"} -w ' %{http_code}' "$API$2" | tr -d '\n' || true
}
# wait_api: wait up to 10 s for the API to answer.
wait_api() {
  for i in $(seq 1 50); do
    [ -s "$WORK/api/token" ] && nsenter -t $C -n curl -sk -m 1 -o /dev/null "$API/pair" && return
    sleep 0.2
  done
  echo "FAIL the API didn't come up"; fail=1
}
expect() { # expect NAME WANT GOT
  case "$3" in *"$2") echo "PASS $1: $3" ;; *) echo "FAIL $1: got '$3', want ...'$2'"; fail=1 ;; esac
}

gk_start "$@"
wait_api
expect "IPv6 allowed (a setting to forget)" '{"blocked":false} 200' "$(api PUT /ipv6 '{"blocked": false}')"
[ -s "$WORK/api/settings.json" ] && echo "PASS settings.json written" || { echo "FAIL no settings.json"; fail=1; }
old=$(cat "$WORK/api/token")

expect "reset without confirming" '400' "$(api POST /reset '{}')"
expect "reset" '{"resetting":true} 202' "$(api POST /reset '{"confirm": "reset"}')"

# fltr stops by itself, within a few seconds.
for i in $(seq 1 25); do kill -0 $G 2>/dev/null || break; sleep 0.2; done
if kill -0 $G 2>/dev/null; then
  echo "FAIL fltr is still running 5 s after the reset"; fail=1
  gk_stop
else
  code=0; wait $G || code=$?
  expect "fltr stopped for the reset, exit status" ' 0' " $code"
fi
grep -q 'shutting down for the factory reset' gk.log && echo "PASS fltr logged why it stopped" || { echo "FAIL no shutdown line"; fail=1; }
[ -f "$WORK/api/reset-requested" ] && echo "PASS the reset is recorded for the next start" || { echo "FAIL no reset-requested file"; fail=1; }

echo "starting again, as Ramekin does"
: > gk.log
gk_start "$@"
wait_api
grep -q 'back to factory settings, as the app asked' gk.log && echo "PASS fltr reset at start" || { echo "FAIL no reset line:"; sed 's/^/  /' gk.log | head -20; fail=1; }
new=$(cat "$WORK/api/token")
[ "$new" != "$old" ] && echo "PASS a new app token: the old phone is unpaired" || { echo "FAIL the token is unchanged"; fail=1; }
expect "the old token" ' 401' "$(api GET /status '' "$old")"
[ ! -e "$WORK/api/reset-requested" ] && echo "PASS the request is gone" || { echo "FAIL reset-requested is still there"; fail=1; }
expect "IPv6 back to its default" '{"blocked":true} 200' "$(api GET /ipv6)"
case "$(api GET /status)" in
  *'"last_reset":'*' 200') echo "PASS status reports the reset" ;;
  *) echo "FAIL status doesn't report last_reset: $(api GET /status)"; fail=1 ;;
esac

echo "starting a third time, with nothing asked"
gk_stop
: > gk.log
gk_start "$@"
wait_api
[ "$(cat "$WORK/api/token")" = "$new" ] && echo "PASS no reset without a request" || { echo "FAIL fltr reset again"; fail=1; }
gk_stop

netns_cleanup
echo "--- fltr log"; cat gk.log
exit $fail
