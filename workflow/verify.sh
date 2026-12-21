#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
bash workflow/fetch.sh
python3 workflow/build.py
sha256sum --status -c workflow/freeze.sha256
(cd bin/g10/go && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./... && go test -run '^$' -fuzz '^FuzzChange$' -fuzztime=30s -parallel=3)
bash workflow/regression.sh
python3 workflow/run.py dev
python3 workflow/run.py
python3 workflow/score.py
(cd bin/g9/go && go build -trimpath -o ../../g10/baseline replay.go plan.go templates.go engine.go common.go policy.go)
python3 workflow/audit.py >bin/g10/audit.json
for name in dev held audit;do cmp bin/g10/$name.json workflow/$name.json; done
echo 'PASS frozen predictions, scores and independent replay'
