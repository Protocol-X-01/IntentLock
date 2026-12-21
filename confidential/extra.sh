#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
sha256sum --status -c confidential/freeze.sha256
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
cp bin/g18/go/{*.go,go.mod,go.sum} confidential/testdata/transport_extra_test.go "$d/"
cd "$d"
go test -run '^TestRejectAlternateTrust$' -count=3 -race -v
go test -run '^$' -fuzz '^FuzzFrame$' -fuzztime=20s -parallel=2
