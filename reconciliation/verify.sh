#!/bin/bash
# Copyright 2026 Protocol-X. Run from repository root.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
python3 reconciliation/build.py
sha256sum --status -c reconciliation/freeze.sha256
(cd bin/g9/go && go mod verify && go vet -buildvcs=false ./... && go test -buildvcs=false -race -shuffle=on -count=8 ./...)
python3 reconciliation/regression.py
python3 reconciliation/check.py
bash reconciliation/study.sh
sha256sum -c reconciliation/predictions.sha256
for file in dev fresh; do cmp "bin/g9/$file.json" "reconciliation/$file.json"; done
python3 reconciliation/audit.py |cmp - reconciliation/audit.json
echo 'PASS pinned rebuild and repeated fresh scores'
