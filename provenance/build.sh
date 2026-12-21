#!/bin/sh
# Copyright 2026 Protocol-X. Pins are embedded into the local MCP binary.
set -eu
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
d=bin/g4/candidate/bin
sha256sum --status -c provenance/worker.sha256
a=$(sha256sum "$d/intentlock"|cut -d' ' -f1)
b=$(sha256sum "$d/intentlock-eval"|cut -d' ' -f1)
(cd provenance && go build -mod=readonly -trimpath -buildvcs=false -ldflags "-X main.runnerPin=$a -X main.workerPin=$b" -o "../$d/intentlock-mcp" .)
chmod 755 "$d/intentlock-mcp"
