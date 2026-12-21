#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE.
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
mkdir "$d/input" "$d/store"
printf slow > "$d/input/mode"
bin/intentlock snapshot "$d/input" "$d/store" > "$d/result"
id=$(basename "$d"/store/*.ils .ils)
pin=$(sha256sum bin/sandbox-probe | cut -d' ' -f1)
for sig in TERM KILL; do
    bin/intentlock sandbox "$d/store" "$id" "$PWD/bin/sandbox-probe" "$pin" mode > "$d/out" 2> "$d/log" &
    pid=$!
    ready=no
    for i in $(seq 1 150); do
        if grep -q '"stage":"verified_launch"' "$d/log"; then
            cg=/sys/fs/cgroup$(cut -c4- "/proc/$pid/cgroup")
            for child in $(cat "$cg/cgroup.procs"); do
                if grep -qsx analyzer "/proc/$child/comm"; then ready=yes; break; fi
            done
        fi
        if [ "$ready" = yes ]; then break; fi
        sleep 0.02
    done
    test "$ready" = yes
    test "$(readlink "/proc/$pid/exe")" = "$PWD/bin/intentlock"
    kill -s "$sig" "$pid"
    if wait "$pid" 2>/dev/null; then exit 1; fi
    for i in $(seq 1 100); do
        if ! grep -qsx 'populated 1' "$cg/cgroup.events"; then break; fi
        sleep 0.02
    done
    if [ -d "$cg" ]; then grep -qx 'populated 0' "$cg/cgroup.events"; fi
    test ! -s "$d/out"
    if grep -q cleaned_release "$d/log"; then exit 1; fi
    if [ "$sig" = TERM ]; then grep -q '"stage":"denied"' "$d/log"; fi
    echo "PASS SIG$sig during analysis, scope empty and output withheld"
done
