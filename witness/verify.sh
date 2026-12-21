#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
mkdir -p bin/g12
(cd bin/g12 && bash ../../fleet/fetch.sh --lab)
bash workflow/fetch.sh
python3 witness/build.py
(cd bin/g16 && go mod verify)
sha256sum --status -c witness/freeze.sha256
(cd bin/g16/go && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./... && go test -run '^$' -fuzz '^FuzzWriteOnce$' -fuzztime=25s -parallel=3)
python3 witness/check.py
