#!/bin/bash
# Copyright 2026 Protocol-X. From repository root after building the candidate.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
python3 history/build.py gateway
python3 history/acceptance.py
python3 history/build.py gateway coverage
coverage=$(mktemp -d)
trap 'rm -rf "$coverage"' EXIT
GOCOVERDIR="$coverage" python3 history/acceptance.py coverage
go tool covdata percent -i="$coverage"
(
cd bin/g5/gateway
go mod verify
go vet ./...
go test -race -shuffle=on -count=5 ./...
go test -fuzz FuzzLinks -fuzztime 15s -parallel 3
)
sha256sum -c history/worker.sha256
