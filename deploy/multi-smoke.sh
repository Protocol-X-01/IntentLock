#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE. Uses generated local keys only.
set -eu
umask 077
v=${1:-"$PWD/bin/intentlock-vault"}
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
mkdir "$d/key"
pub=$("$v" keygen "$d/key")
set -- vault-data 111111111111 arn:aws:dynamodb:us-east-1:222222222222:table/control vaultfixture records us-west-004 b2-store
"$v" plan-multi "$@" demo "$pub" > "$d/plan"
approval=$("$v" approve-multi "$d/key" "$@" demo)
check() {
    env -i INTENTLOCK_OBJECT_ACCESS_KEY_ID=fake-object INTENTLOCK_OBJECT_SECRET_ACCESS_KEY=fake INTENTLOCK_OBJECT_SESSION_TOKEN=fake \
        INTENTLOCK_LEDGER_ACCESS_KEY_ID=fake-ledger INTENTLOCK_LEDGER_SECRET_ACCESS_KEY=fake INTENTLOCK_LEDGER_SESSION_TOKEN=fake \
        INTENTLOCK_B2_KEY_ID=fake-b2 INTENTLOCK_B2_APPLICATION_KEY=fake INTENTLOCK_AZURE_STORAGE_TOKEN=fake \
        INTENTLOCK_MULTI_APPROVAL="$approval" "$v" multi "$@" demo "$pub" check-multi > "$d/response" 2>"$d/audit"
}
check "$@"
grep -q '"check":"configuration_only"' "$d/response"
grep -q '"azure_account":"vaultfixture"' "$d/plan"
if check "$1" "$2" "$3" anotheraccount "$5" "$6" "$7"; then exit 1; fi
test ! -s "$d/response"
grep -q 'approval required or mismatched' "$d/audit"
approval=''
if check "$@"; then exit 1; fi
test ! -s "$d/response"
echo 'Offline deployment binding, changed target and missing authorization checks passed'
