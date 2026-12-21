#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
mkdir -p bin/g12
(cd bin/g12 && bash ../../fleet/fetch.sh --lab)
bash workflow/fetch.sh
python3 fleet/build.py
sha256sum --status -c fleet/freeze.sha256
(cd bin/g12/go && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./... && go test -run '^$' -fuzz '^FuzzScopeKeys$' -fuzztime=20s -parallel=3 && go test -c -race -o ../contest)
python3 fleet/check.py
