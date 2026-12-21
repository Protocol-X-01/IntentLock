#!/bin/sh
set -eu
test ! -e validation/freeze.sha256
sha256sum -c validation/splits.sha256
sha256sum validation/PROTOCOL.md validation/*.py validation/*.sh validation/splits.sha256 validation/sources.* bin/blind/inputs.jsonl bin/blind/docs.jsonl bin/blind/selection.json bin/blind/train.log bin/blind/intentlock-eval-v2-linux-amd64/intentlock bin/blind/intentlock-eval-v2-linux-amd64/intentlock-eval bin/blind/candidate/bin/intentlock bin/blind/candidate/bin/intentlock-eval bin/blind/candidate/internal/semantic/assets/model.safetensors > validation/freeze.sha256
chmod 0400 validation/freeze.sha256 bin/blind/inputs.jsonl bin/blind/labels.jsonl
sha256sum validation/freeze.sha256
