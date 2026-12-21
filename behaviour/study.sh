#!/bin/bash
set -euo pipefail
umask 077
bash behaviour/fetch.sh
python3 behaviour/build.py
python3 behaviour/prepare.py 7b
python3 behaviour/predict.py 7b
python3 behaviour/score.py dev > bin/g6/dev.json
sha256sum -c behaviour/freeze.sha256
python3 behaviour/prepare.py 14b 7b-multistep
python3 behaviour/predict.py 14b 7b-multistep
sha256sum bin/g6/{14b,7b-multistep}.{input,pred} >bin/g6/predictions.sha256
sha256sum -c behaviour/freeze.sha256
sha256sum -c bin/g6/predictions.sha256
python3 behaviour/score.py >bin/g6/results.json
