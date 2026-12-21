#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE.
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
test "$(ip -o link show | wc -l)" = 1
ip link set lo up
tracer=${STRACE:-strace}
"$tracer" -ff -qq -e trace=connect -o "$d/offline" sh deploy/multi-smoke.sh
if grep -E 'sa_family=AF_INET' "$d"/offline.*; then exit 1; fi
"$tracer" -ff -qq -e trace=connect -o "$d/net" ./bin/multi.test -test.run '^TestMulti' -test.timeout 90s
grep 'sa_family=AF_INET' "$d"/net.* > "$d/connections"
if grep -v 'inet_addr("127.0.0.1")' "$d/connections"; then exit 1; fi
echo "Provider TLS suite restricted to loopback. Observed $(wc -l < "$d/connections") IPv4 connect calls."
