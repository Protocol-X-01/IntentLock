#!/bin/bash
set -euo pipefail
umask 077
bash binding/fetch.sh
sha256sum -c binding/freeze.sha256
python3 binding/predict.py
sha256sum bin/g7/*.pred > bin/g7/predictions.sha256
sha256sum -c binding/freeze.sha256
sha256sum -c bin/g7/predictions.sha256
python3 binding/score.py >bin/g7/results.json
