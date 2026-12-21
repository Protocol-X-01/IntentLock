#!/bin/bash
# Copyright 2026 Protocol-X
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
umask 077
bash recovery/build.sh
sha256sum --status -c recovery/freeze.sha256
go test -race -count=1 ./cmd/intentlock-vault
(
 cd bin/g13/go
 go mod verify
 go vet ./...
 go test -race -shuffle=on -count=8 ./...
 go test -run '^$' -fuzz '^FuzzRecovery$' -fuzztime=30s -parallel=3
)
python3 recovery/check.py
