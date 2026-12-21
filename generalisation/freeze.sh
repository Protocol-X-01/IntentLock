#!/bin/bash
set -eu
test ! -e generalisation/freeze.sha256
sha256sum -c generalisation/splits.sha256
sha256sum generalisation/{PROTOCOL.md,build.py,prepare.py,tune.py,train.sh,predict.py,intents.py,score.py,audit.py,run.sh,qualify.sh,test_study.py,freeze.sh,splits.sha256,sources.tsv,sources.sha256} bin/g1/{selection.json,train.log,inputs.jsonl,intents.jsonl} bin/g1/intentlock-eval-v3-rc1-linux-amd64/{intentlock,intentlock-eval} bin/g1/candidate/bin/{intentlock,intentlock-eval} bin/g1/candidate/internal/semantic/assets/model.safetensors >generalisation/freeze.sha256
chmod 0400 generalisation/freeze.sha256 bin/g1/labels.jsonl bin/g1/inputs.jsonl bin/g1/intents.jsonl
sha256sum generalisation/freeze.sha256
