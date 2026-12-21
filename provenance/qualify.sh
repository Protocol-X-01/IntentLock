#!/bin/bash
# Copyright 2026 Protocol-X. Run after candidate freeze, never rebuild the two pinned executables.
set -euo pipefail
export GOWORK=off GOTOOLCHAIN=local
sha256sum --status -c provenance/worker.sha256
stage=bin/g4/candidate
cp Makefile "$stage/"
cp -R tests deploy "$stage/"
sed -i 's/intentlock-eval-v2/intentlock-eval-v7/g' "$stage/tests/eval-trace.sh"
(
 cd "$stage"
 for cmd in intentlock-vault intentlock-fw; do
    CGO_ENABLED=0 go build -buildvcs=false -trimpath -o "bin/$cmd" "./cmd/$cmd"
    chmod 0755 "bin/$cmd"
 done
 go mod verify
 go vet -buildvcs=false ./...
 go test -buildvcs=false -count=1 -cover ./...
 go test -buildvcs=false -count=1 -race ./...
 go test -buildvcs=false -v -count=1 -run 'TestReference|TestContextReference|TestTrialScope|TestChallenge|TestIntegrity|TestSemanticBounds' ./internal/semantic ./internal/evaluation ./cmd/intentlock-eval
 make -o build trace firewall-trace vault-trace multi-trace sandbox-test sandbox-trace eval-race eval-trace semantic-arm
 INTENTLOCK_EVAL_TEST=1 go test -buildvcs=false -race -count=3 -run ^TestEvalLive .
 python3 tests/semantic-acceptance.py
 make eval-fuzz
 go test -run "^$" -fuzz FuzzSeams -fuzztime 12s -parallel 3 ./cmd/intentlock-eval
 go test -run "^$" -fuzz FuzzWeakOverlap -fuzztime 12s -parallel 3 ./cmd/intentlock-eval
 go test -run "^$" -bench WeakOverlap -benchmem ./cmd/intentlock-eval
)
sha256sum --status -c provenance/worker.sha256
