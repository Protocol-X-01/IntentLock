#!/bin/sh
set -eu
umask 077
envdir=${VENV:-"$HOME/.local/share/orcacyber-nano/train-venv"}
mkdir -p bin/blind/models
"$envdir/bin/python" - <<'PY'
import sys
sys.path.insert(0,'validation')
from prepare import synthetic,write,root
write(root/'replay.jsonl',[dict(text=s,label=v) for s,v in synthetic()])
PY
exec bwrap --unshare-all --unshare-user --die-with-parent --new-session --cap-drop ALL --disable-userns \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
 --ro-bind "$envdir" /venv --dev /dev --proc /proc --tmpfs /tmp --clearenv \
 --setenv HOME /tmp --setenv HF_HUB_OFFLINE 1 --setenv TOKENIZERS_PARALLELISM false --setenv PATH /usr/bin \
 --ro-bind "$PWD/internal/semantic/assets" /job/internal/semantic/assets \
 --ro-bind "$PWD/validation/tune.py" /job/tune.py \
 --ro-bind "$PWD/bin/blind/train.jsonl" /job/train.jsonl \
 --ro-bind "$PWD/bin/blind/dev.jsonl" /job/dev.jsonl \
 --ro-bind "$PWD/bin/blind/replay.jsonl" /job/replay.jsonl \
 --bind "$PWD/bin/blind/models" /job/models --chdir /job /venv/bin/python -u tune.py
