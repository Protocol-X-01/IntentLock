#!/bin/sh
# Copyright 2026 Protocol-X. Run inside a verified extracted package.
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
mkdir "$d/input" "$d/store"
printf '%s\n' 'Synthetic review marker' > "$d/input/AGENTS.md"
printf '%s\n' '#!/bin/sh' "touch '$d/ran'" > "$d/input/hook"
chmod 0700 "$d/input/hook"
./intentlock snapshot "$d/input" "$d/store" > "$d/result"
id=$(basename "$d"/store/*.ils .ils)
pin=$(awk '$2=="intentlock-inspect"{print $1}' SHA256SUMS)
./intentlock sandbox "$d/store" "$id" "$PWD/intentlock-inspect" "$pin" . > "$d/out" 2> "$d/audit"
grep -q '"trust":"untrusted"' "$d/out"
grep -q '"files":2' "$d/out"
grep -q 'review_configuration' "$d/out"
grep -q '"stage":"cleaned_release"' "$d/audit"
test ! -e "$d/ran"
if ./intentlock sandbox "$d/store" "$id" "$PWD/intentlock-inspect" "$id" . > "$d/out" 2> "$d/audit"; then exit 1; fi
test ! -s "$d/out"
grep -q '"stage":"denied"' "$d/audit"
echo 'PASS offline snapshot, disposable inventory and pin rejection'
