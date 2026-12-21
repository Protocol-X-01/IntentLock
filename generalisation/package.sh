#!/bin/sh
# Copyright 2026 Protocol-X. Build in temporary staging without replacing v2.
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
cp -R cmd internal deploy "$work"
cp ./*.go go.mod go.sum LICENSE NOTICE SANDBOX.md SNAPSHOTS.md MODEL-LICENSE.md "$work"
cp generalisation/candidate/MODEL.md generalisation/GENERALISATION.md "$work"
cp generalisation/candidate/model.safetensors "$work/internal/semantic/assets/"
cp generalisation/candidate/reference.json "$work/internal/semantic/testdata/"
patch -s -d "$work" -p1 --fuzz=0 <generalisation/candidate/v4.patch
sed -e 's/v2/v4/g' -e 's/v1 report/v2 report/' -e '/^On the original 20-example/,$d' EVALUATION.md > "$work/EVALUATION.md"
model=$(awk '$2=="bin/g1/candidate/internal/semantic/assets/model.safetensors" {print $1}' generalisation/freeze.sha256)
test "$model" = "$(sha256sum generalisation/candidate/model.safetensors | cut -d' ' -f1)"
sed -i "s/intentlock-eval-v2/intentlock-eval-v4/g;s/bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb/$model/g" "$work/deploy/eval-smoke.sh"
sed -i 's/eval) version=v2/eval) version=v4-study1/; s/EVALUATION.md MODEL.md/EVALUATION.md GENERALISATION.md MODEL.md/' "$work/deploy/sandbox-package.sh"
(cd "$work" && go test -buildvcs=false ./internal/semantic ./internal/evaluation ./cmd/intentlock-eval && sh deploy/sandbox-package.sh eval)
for f in intentlock intentlock-eval; do
    pin=$(awk -v key="bin/g1/candidate/bin/$f" '$2==key {print $1}' generalisation/freeze.sha256)
    got=$(tar -xzOf "$work/dist/intentlock-eval-v4-study1-linux-amd64.tar.gz" "intentlock-eval-v4-study1-linux-amd64/$f" | sha256sum | cut -d' ' -f1)
    test "$pin" = "$got"
    echo "Verified frozen $f $got"
done
mkdir -p dist
cp "$work"/dist/intentlock-eval-v4-study1-* dist/
(cd dist && sha256sum -c intentlock-eval-v4-study1-*.sha256)
