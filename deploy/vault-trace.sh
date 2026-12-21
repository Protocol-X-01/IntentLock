#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE.
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
"${STRACE:-strace}" -qq -f -e trace=socket,connect,sendto,sendmsg,unlinkat,linkat,fsync -o "$d/syscalls" sh deploy/vault-smoke.sh
if grep -E 'socket\(AF_INET|connect\(.*AF_INET' "$d/syscalls"; then exit 1; fi
grep -q 'linkat(.*AT_EMPTY_PATH' "$d/syscalls"
grep -q 'fsync(' "$d/syscalls"
echo 'Local lifecycle used atomic links and fsync with no IPv4 or IPv6 sockets'
