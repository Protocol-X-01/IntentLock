#!/bin/bash
# Copyright 2026 Protocol-X
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
bash workflow/fetch.sh
python3 sequence/build.py
sha256sum --status -c sequence/freeze.sha256
(cd bin/g11/go && go mod verify && go vet ./... && go test -race -count=8 -shuffle=on ./... && go test -run '^$' -fuzz '^FuzzBatch$' -parallel=3 -fuzztime=35s)
python3 sequence/check.py
