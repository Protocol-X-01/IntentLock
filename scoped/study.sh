#!/bin/bash
set -euo pipefail
umask 077
bash scoped/fetch.sh
sha256sum -c scoped/freeze.sha256
python3 scoped/predict.py test
sha256sum bin/g7b/*.test.pred >bin/g7b/predictions.sha256
sha256sum -c scoped/freeze.sha256
sha256sum -c bin/g7b/predictions.sha256
python3 scoped/score.py test >bin/g7b/results.json
