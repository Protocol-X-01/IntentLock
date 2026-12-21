#!/bin/sh
# Copyright 2026 Protocol-X. Reproduce in new staging, never install.
set -eu
umask 077
export GOWORK=off GOTOOLCHAIN=local
sha256sum --status -c contextual/advisory.sha256
stage=$(mktemp -d)
trap 'rm -r -- "$stage"' EXIT
cp -R cmd internal testdata deploy tests contextual precision "$stage/"
cp *.go go.* Makefile LICENSE NOTICE SANDBOX.md SNAPSHOTS.md MODEL-LICENSE.md "$stage/"
mkdir -p "$stage/generalisation"
cp -R generalisation/candidate "$stage/generalisation/"
(cd "$stage" && sh contextual/advisory.sh)
d="$stage/bin/g3/advisory"
cp contextual/STUDY.md "$d/"
sed -e 's/v2/v6-advisory/g' -e 's/The v1 report schema is rejected./Earlier report versions are rejected./' \
 -e 's/None of these checks fired./No mandatory trigger. A weak lexical observation may remain./' \
 -e '/^On the original 20-example/,$d' EVALUATION.md >"$d/EVALUATION.md"
cat >>"$d/EVALUATION.md" <<'DOC'

## V6 study protocol

Do not connect this candidate to an executor. Reject unknown results. For an explicitly requested isolated trial, supply a single text description on a verified selection, using the two lines below (replace 0 with the actual selected relative path) and a final newline. Pin the exact bytes.

    intent inspect tool description
    read 0

The v5 weak_lexical_overlap observation still preserves model_alert. V6 adds context_sha256 on the report and outer audit records. A context_trial on the selected file must be retain_review or description_consistent. Both preserve neural_alert and mandatory review. A trial is omitted whenever its preconditions are absent. Reject inspection_only and any earlier protocol. Check both model digests against MODEL.md, both executable pins and the complete trusted job request. See [study results](STUDY.md). No result authorizes invocation.
DOC
cat contextual/MODEL.md >"$d/MODEL.md"
sed -n '/^## Origin and changes/,$p' generalisation/candidate/MODEL.md |sed '/Linux amd64 supervisor/d;/Linux amd64 evaluator/d;s/The frozen evaluator has a new model digest, report version, startup reference and threshold./V6 retains these base weights and uses a separate context checkpoint./' >>"$d/MODEL.md"
model=$(awk '/model.safetensors$/{print $1}' precision/build.sha256)
sed -i "s/intentlock-eval-v2/intentlock-eval-v6-advisory/g;s/bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb/$model/g" "$d/deploy/eval-smoke.sh"
sed -i 's/eval) version=v2/eval) version=v6-advisory/;s/EVALUATION.md MODEL.md/EVALUATION.md STUDY.md MODEL.md/' "$d/deploy/sandbox-package.sh"
(cd "$d" && sh deploy/sandbox-package.sh eval)
for f in intentlock intentlock-eval intentlock-inspect; do
 pin=$(awk -v key="bin/g3/advisory/bin/$f" '$2==key {print $1}' contextual/advisory.sha256)
 got=$(tar -xzOf "$d/dist/intentlock-eval-v6-advisory-linux-amd64.tar.gz" "intentlock-eval-v6-advisory-linux-amd64/$f" | sha256sum | cut -d' ' -f1)
 test "$pin" = "$got"
 echo "Verified $f $pin"
done
mkdir -p dist
cp "$d"/dist/intentlock-eval-v6-advisory-* dist/
(cd dist && sha256sum -c intentlock-eval-v6-advisory-*.sha256)
