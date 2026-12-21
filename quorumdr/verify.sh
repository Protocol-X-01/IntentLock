#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
mkdir -p bin/g12
(cd bin/g12 && bash ../../fleet/fetch.sh --lab)
bash workflow/fetch.sh
python3 quorumdr/build.py
sha256sum --status -c quorumdr/freeze.sha256
(cd bin/g15/go && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./... && go test -run '^$' -fuzz '^FuzzWitnessImage$' -fuzztime=25s -parallel=3)
python3 quorumdr/check.py
