#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE.
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
mkdir "$d/in" "$d/store"
printf ok > "$d/in/mode"
pin=$(sha256sum bin/sandbox-probe | cut -d' ' -f1)
bin/intentlock snapshot "$d/in" "$d/store" >"$d/snapshot"
id=$(basename "$d"/store/*.ils .ils)
"$STRACE" -ff -qq -s 180 -o "$d/job" -e trace=execve,connect,socket,unshare,mount,prctl,seccomp,openat     bin/intentlock sandbox "$d/store" "$id" "$PWD/bin/sandbox-probe" "$pin" mode >"$d/out" 2>"$d/audit"
grep -q '"text":"isolated"' "$d/out"
grep -q '"stage":"cleaned_release"' "$d/audit"
cat "$d"/job.* > "$d/all"
test "$(grep -c '^execve("/analyzer".* = 0' "$d/all")" -eq 1
grep -Eq '(prctl\(PR_SET_SECCOMP, SECCOMP_MODE_FILTER|seccomp\(SECCOMP_SET_MODE_FILTER).* = 0' "$d/all"
grep -Eq '^openat\(AT_FDCWD, "/workspace/new", O_WRONLY.* = -1 EROFS' "$d/all"
test "$(grep -Ec '^socket\(AF_(INET6?|UNIX|NETLINK|PACKET), SOCK_(STREAM|DGRAM),.* = -1 EPERM' "$d/all")" -ge 10
grep -q '^connect(-1, .* = -1 EPERM' "$d/all"
grep -q '^unshare(CLONE_NEWUSER).* = -1 EPERM' "$d/all"
printf '%s\n' 'PASS sandbox trace, read-only workspace, filter, analyzer entry and kernel denials'
