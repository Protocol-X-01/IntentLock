#!/bin/bash
# Copyright 2026 Protocol-X. Run from repository root with original G5/G6 inputs.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
sha256sum --status -c history/worker.sha256
sha256sum --status -c behaviour/freeze.sha256
python3 binding/build.py
sha256sum --status -c binding/freeze.sha256
python3 scoped/build.py
sha256sum --status -c scoped/freeze.sha256
for d in bin/g7/go bin/g7b/go;do
 (cd "$d" && go mod verify && go vet -buildvcs=false ./... && go test -buildvcs=false -race -shuffle=on -count=5 ./...)
done
python3 binding/check.py
python3 binding/faults.py
python3 scoped/check.py
python3 scoped/faults.py
sha256sum --status -c binding/predictions.sha256
sha256sum --status -c scoped/predictions.sha256
python3 binding/score.py |cmp - binding/results.json
python3 scoped/score.py test |cmp - scoped/results.json
python3 scoped/audit.py |cmp - scoped/audit.json
echo 'PASS build pins, race, process trials, scores and independent recount'
