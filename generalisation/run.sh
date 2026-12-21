#!/bin/bash
# Copyright 2026 Protocol-X. Distinct prediction and scoring stages.
set -euo pipefail
umask 077
case "${1:-}" in
  predictions)
    python3 generalisation/predict.py
    python3 generalisation/intents.py predict
    for manifest in predictions intent-predictions; do
        test ! -e "generalisation/$manifest.sha256"
        cp "bin/g1/$manifest.sha256" generalisation/
        chmod 0400 "generalisation/$manifest.sha256"
    done ;;
  score)
    python3 generalisation/score.py
    python3 generalisation/audit.py ;;
  *) echo "Choose predictions or score" >&2; exit 1 ;;
esac
