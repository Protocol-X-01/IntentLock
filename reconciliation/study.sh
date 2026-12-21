#!/bin/bash
set -euo pipefail
umask 077
bash reconciliation/fetch.sh
sha256sum --status -c policy/freeze.sha256
sha256sum --status -c reconciliation/freeze.sha256
python3 reconciliation/review.py dev
python3 reconciliation/review.py
sha256sum bin/g9/{dev,fresh}.pred >bin/g9/predictions.sha256
sha256sum --status -c reconciliation/freeze.sha256
sha256sum -c bin/g9/predictions.sha256
python3 reconciliation/score.py dev >bin/g9/dev.json
python3 reconciliation/score.py >bin/g9/fresh.json
