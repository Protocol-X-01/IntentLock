#!/bin/bash
# Copyright 2026 Protocol-X. From project root with frozen G7B inputs.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
sha256sum --status -c scoped/predictions.sha256
python3 policy/build.py
sha256sum --status -c policy/freeze.sha256
(cd bin/g8/go && go mod verify && go vet -buildvcs=false ./... && go test -buildvcs=false -race -count=6 -shuffle=on ./...)
bash policy/study.sh >bin/g8/repeat.log
sha256sum -c policy/predictions.sha256
for name in prior holdout; do cmp "bin/g8/$name.json" "policy/$name.json";done
python3 policy/audit.py |cmp - policy/audit.json
python3 policy/live.py
echo 'PASS build pins, race, repeated scores and recount'
