#!/bin/sh
# End-to-end test of an appliance whose saved state came back empty, in unprivileged
# network namespaces (no root needed); see scripts/netns-lib.sh.
#
# On 2026-12-04 an appliance rebooted some hours after a factory reset came back
# with every file fltr had made since the reset empty: they had never
# reached the disk. fltr then refused to start ("token too short", then
# "failed to find any PEM data"), and the household was left unfiltered.
#
# This starts fltr once so it saves its state, empties every file it saved,
# as that reboot did, and starts it again: it must start, filter, and say
# what it replaced. A third start must keep what the second one made.
#
# usage: scripts/netns-damaged-state-test.sh [bin/fltr-amd64]
set -eu
. "$(dirname "$0")/netns-lib.sh"
netns_init "$@"
shift $NETNS_SHIFT
flags="-ip 192.168.1.10 -state $WORK/state.json -block-log $WORK/blocks.jsonl"

gk_start $flags
check client www.youtube.com reset   # writes the block log and history too
gk_stop

files=$(find "$WORK/api" "$WORK/state.json" "$WORK/blocks.jsonl" -type f -size +0 2>/dev/null)
for f in $files; do : > "$f"; done
# Files this run didn't make, but a household's appliance has.
for f in settings.json requests.json; do : > "$WORK/api/$f"; files="$files $WORK/api/$f"; done
echo "emptied: $(echo $files | sed "s|$WORK/||g")"
case " $(echo $files) " in
  *"/api/token "*) ;;
  *) echo "FAIL the first start saved no token to empty"; fail=1 ;;
esac

: > gk.log
gk_start $flags
check_health ok
check client www.example.com ok
check client www.youtube.com reset
check quic www.youtube.com refused
for what in token certificate; do
  if grep -q "damaged.*making a new $what" gk.log; then
    echo "PASS the log says the $what was replaced"
  else
    echo "FAIL the log doesn't say the $what was replaced"; fail=1
  fi
done
for f in token cert.pem key.pem; do
  if [ -s "$WORK/api/$f" ]; then echo "PASS api/$f was made again"; else echo "FAIL api/$f is still empty"; fail=1; fi
done
gk_stop

: > gk.log
gk_start $flags
check_health ok
if grep -q damaged gk.log; then echo "FAIL the third start replaced something again:"; grep damaged gk.log; fail=1; else echo "PASS the third start kept what the second made"; fi
gk_stop

netns_cleanup
[ "$fail" = 0 ] || { echo "--- fltr log"; cat gk.log; }
exit $fail
