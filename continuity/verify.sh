#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
mkdir -p bin/g12
(cd bin/g12 && bash ../../fleet/fetch.sh --lab)
bash workflow/fetch.sh
python3 continuity/build.py
sha256sum --status -c continuity/freeze.sha256
(cd bin/g14/go && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./... && go test -run '^$' -fuzz '^FuzzTransfer$' -fuzztime=25s -parallel=3)
python3 continuity/check.py
