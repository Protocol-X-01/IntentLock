#!/bin/bash
set -euo pipefail
umask 077
bash policy/fetch.sh
sha256sum -c policy/freeze.sha256
python3 policy/adapter.py prior
python3 policy/adapter.py holdout
sha256sum bin/g8/{prior,holdout}.pred >bin/g8/predictions.sha256
sha256sum -c policy/freeze.sha256
sha256sum -c bin/g8/predictions.sha256
for name in prior holdout;do python3 policy/score.py "$name" >"bin/g8/$name.json"; done
