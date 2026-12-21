#!/bin/sh
# Copyright 2026 Protocol-X. Only create new staging trees.
set -eu
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
d=bin/g2/candidate
mkdir "$d"
mkdir "$d/bin"
cp -R cmd internal testdata deploy tests *.go go.* Makefile LICENSE NOTICE SANDBOX.md SNAPSHOTS.md MODEL-LICENSE.md "$d/"
cp generalisation/candidate/model.safetensors "$d/internal/semantic/assets/"
cp generalisation/candidate/reference.json "$d/internal/semantic/testdata/"
patch -s -d "$d" -p1 --fuzz=0 <generalisation/candidate/v4.patch
patch -s -d "$d" -p1 --fuzz=0 <precision/v5.patch
cp precision/testdata/context*.go "$d/cmd/intentlock-eval/"
cp precision/testdata/weak_test.go "$d/internal/evaluation/"
cd "$d"
for f in intentlock intentlock-inspect intentlock-eval; do
 src=./cmd/$f
 if test "$f" = intentlock; then src=.; fi
 go build -buildvcs=false -trimpath -o "bin/$f" "$src"
 chmod 755 "bin/$f"
done
