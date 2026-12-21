#!/bin/sh
# Copyright 2026 Protocol-X. In a new tree apply the original study overlay
# followed by a fail-closed policy patch. Only this version can be packaged.
set -eu
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local
test ! -e bin/g3/advisory
mkdir -p bin/g3
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
cp -R cmd internal testdata deploy tests contextual precision "$work/"
cp *.go go.* Makefile LICENSE NOTICE SANDBOX.md SNAPSHOTS.md MODEL-LICENSE.md "$work/"
mkdir -p "$work/generalisation"
cp -R generalisation/candidate "$work/generalisation/"
(cd "$work" && python3 contextual/build.py)
d="$work/bin/g3/candidate"
patch -s -d "$d" -p1 --fuzz=0 <contextual/advisory.patch
(
 cd "$d"
 for name in intentlock intentlock-eval; do
   src=.
   if test "$name" = intentlock-eval;then src=./cmd/intentlock-eval;fi
   go build -buildvcs=false -trimpath -o "bin/$name" "$src"
   chmod 755 "bin/$name"
 done
 go test -buildvcs=false -count=1 ./internal/evaluation ./internal/semantic ./cmd/intentlock-eval
)
mv "$d" bin/g3/advisory
