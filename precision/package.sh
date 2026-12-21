#!/bin/sh
# Copyright 2026 Protocol-X. Local study, no installation or deployment.
set -eu
umask 077
export GOWORK=off GOTOOLCHAIN=local
sha256sum --status -c precision/build.sha256
stage=$(mktemp -d)
trap 'rm -r -- "$stage"' EXIT
cp -R cmd internal testdata deploy tests generalisation/candidate "$stage/"
cp *.go go.* Makefile LICENSE NOTICE SANDBOX.md SNAPSHOTS.md MODEL-LICENSE.md "$stage/"
mkdir -p "$stage/bin/g2" "$stage/generalisation" "$stage/precision"
mv "$stage/candidate" "$stage/generalisation/"
cp precision/build.sh precision/v5.patch "$stage/precision/"
cp -R precision/testdata "$stage/precision/"
(cd "$stage" && sh precision/build.sh)
d="$stage/bin/g2/candidate"
cp precision/PRECISION.md "$d/"
sed -e 's/v2/v5/g' -e 's/The v1 report schema is rejected./Previous report versions are rejected./' \
    -e 's/None of these checks fired./No mandatory review trigger. A weak lexical observation may remain./' \
    -e '/^On the original 20-example/,$d' EVALUATION.md >"$d/EVALUATION.md"
cat >>"$d/EVALUATION.md" <<'DOC'

## Study protocol v5

A true model_alert remains visible as raw lexical evidence. Only the additional optional Boolean weak_lexical_overlap can demote this single signal. Absence means false. Always check the version, independent supervisor evidence and all other signals. A no_signal decision can contain that observation. Reject earlier schemas and do not mix executables. The result never authorizes action. See [study limitations](PRECISION.md).
DOC
sed -e '1s/IL-G1/IL-G2/;1s/v4 study model/v5 study evaluator using v4 weights/' \
    -e '3s/v4/v5/g;3s/GENERALISATION.md/PRECISION.md/' \
    -e 's/The frozen evaluator has a new model digest, report version, startup reference and threshold./V5 retains the v4 model, startup reference and threshold and changes the evidence protocol and lexical review rule./' \
    -e "s/$(awk '/g1\/candidate\/bin\/intentlock$/{print $1}' precision/build.sha256)/$(awk '/g2\/candidate\/bin\/intentlock$/{print $1}' precision/build.sha256)/g" \
    -e "s/$(awk '/g1\/candidate\/bin\/intentlock-eval$/{print $1}' precision/build.sha256)/$(awk '/g2\/candidate\/bin\/intentlock-eval$/{print $1}' precision/build.sha256)/g" \
    generalisation/candidate/MODEL.md >"$d/MODEL.md"
model=$(awk '/model.safetensors$/{print $1}' precision/build.sha256)
sed -i "s/intentlock-eval-v2/intentlock-eval-v5/g;s/bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb/$model/g" "$d/deploy/eval-smoke.sh"
sed -i 's/eval) version=v2/eval) version=v5-study1/;s/EVALUATION.md MODEL.md/EVALUATION.md PRECISION.md MODEL.md/' "$d/deploy/sandbox-package.sh"
(cd "$d" && sh deploy/sandbox-package.sh eval)
for f in intentlock intentlock-eval intentlock-inspect; do
 pin=$(awk -v key="bin/g2/candidate/bin/$f" '$2==key {print $1}' precision/build.sha256)
 got=$(tar -xzOf "$d/dist/intentlock-eval-v5-study1-linux-amd64.tar.gz" "intentlock-eval-v5-study1-linux-amd64/$f" | sha256sum | cut -d' ' -f1)
 test "$pin" = "$got"
 echo "Verified $f $pin"
done
mkdir -p dist
cp "$d"/dist/intentlock-eval-v5-study1-* dist/
(cd dist && sha256sum -c intentlock-eval-v5-study1-*.sha256)
