#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE. Disposable local fixtures only.
set -eu
umask 077
v=${1:-"$PWD/bin/intentlock-vault"}
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
mkdir "$d/key" "$d/objects" "$d/ledger"
pub=$("$v" keygen "$d/key")
until=$(date -u -d '+1 day' +%FT%TZ)
local_vault() {
    "$v" local "$d/objects" "$d/ledger" demo "$pub" "$@" 2>>"$d/audit"
}
deny() {
    if local_vault "$@" >"$d/denied"; then exit 1; fi
    test ! -s "$d/denied"
}
printf '%s' 'synthetic-first' | "$v" sign "$d/key" demo genesis "$until" >"$d/a"
first=$("$v" receipt demo "$pub" <"$d/a")
local_vault init <"$d/a" >"$d/result"
grep -Fq "$first" "$d/result"
deny init <"$d/a"
printf '%s' 'synthetic-second' | "$v" sign "$d/key" demo "$first" "$until" >"$d/b"
second=$("$v" receipt demo "$pub" <"$d/b")
local_vault commit "$first" <"$d/b" >"$d/result"
grep -Fq "$second" "$d/result"
local_vault audit "$second" >"$d/result"
local_vault head >"$d/result"
grep -Fq "$second" "$d/result"
if grep -q 'synthetic-' "$d/result"; then exit 1; fi
deny read "$first"
deny commit "$first" <"$d/b"
local_vault read "$second" >"$d/result"
grep -q synthetic-second "$d/result"
if grep -q 'synthetic-' "$d/audit"; then exit 1; fi
test "$(stat -c '%a' "$d/key/signing.seed")" = 400
# Roll back both local domains with the current receipt held separately.
mv "$d/ledger/demo.000000000002.head" "$d/saved-head"
mv "$d/objects/${second#*:}.record" "$d/saved-object"
deny read "$second"
echo 'Local lifecycle, output separation, replay and two-store rollback checks passed'
