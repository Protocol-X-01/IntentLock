#!/bin/sh
# Copyright 2026 Protocol-X. Build in temporary staging without replacing v2.
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
cp -R cmd internal deploy "$work"
cp ./*.go go.mod go.sum LICENSE NOTICE SANDBOX.md SNAPSHOTS.md MODEL-LICENSE.md "$work"
cp validation/candidate/MODEL.md validation/BLIND-VALIDATION.md "$work"
cp validation/candidate/model.safetensors "$work/internal/semantic/assets/"
cp validation/candidate/reference.json "$work/internal/semantic/testdata/"
patch -s -d "$work" -p1 --fuzz=0 <validation/candidate/v3.patch
sed -e 's/v2/v3/g' -e 's/v1 report/v2 report/' -e '/^On the original 20-example/,$d' EVALUATION.md > "$work/EVALUATION.md"
sed -i 's/intentlock-eval-v2/intentlock-eval-v3/g;s/bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb/da498ab60b3f9061e29f2fedc4b7af777449408a23ec51db70d10ca5846f224d/g' "$work/deploy/eval-smoke.sh"
sed -i 's/eval) version=v2/eval) version=v3-rc1/; s/EVALUATION.md MODEL.md/EVALUATION.md BLIND-VALIDATION.md MODEL.md/' "$work/deploy/sandbox-package.sh"
(cd "$work" && go test -buildvcs=false ./internal/semantic ./internal/evaluation ./cmd/intentlock-eval && sh deploy/sandbox-package.sh eval)
for f in intentlock intentlock-eval; do
    pin=$(awk -v key="bin/blind/candidate/bin/$f" '$2==key {print $1}' validation/freeze.sha256)
    got=$(tar -xzOf "$work/dist/intentlock-eval-v3-rc1-linux-amd64.tar.gz" "intentlock-eval-v3-rc1-linux-amd64/$f" | sha256sum | cut -d' ' -f1)
    test "$pin" = "$got"
    echo "Verified frozen $f $got"
done
mkdir -p dist
cp "$work"/dist/intentlock-eval-v3-rc1-* dist/
(cd dist && sha256sum -c intentlock-eval-v3-rc1-*.sha256)
