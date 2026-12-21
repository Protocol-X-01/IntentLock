#!/bin/bash
# Copyright 2026 Protocol-X. Separate study build with the existing vault backends.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
g=bin/g13/go
mkdir -p "$g"
cp go.mod go.sum cmd/intentlock-vault/*.go recovery/testdata/*.go "$g/"
sed -i 's/^func main() {/func legacyMain() {/' "$g/main.go"
grep -q '^func legacyMain()' "$g/main.go"
(cd "$g" && CGO_ENABLED=0 go build -buildvcs=false -trimpath -o ../intentlock-dr .)
CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/g13/intentlock-vault ./cmd/intentlock-vault
