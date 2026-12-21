#!/bin/sh
set -eu
umask 077
envdir=${VENV:-"$HOME/.local/share/orcacyber-nano/train-venv"}
mkdir -p bin/g3/models
exec bwrap --unshare-all --unshare-user --die-with-parent --new-session --cap-drop ALL --disable-userns \
 --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
 --ro-bind "$envdir" /venv --dev /dev --proc /proc --tmpfs /tmp --clearenv \
 --setenv HOME /tmp --setenv HF_HUB_OFFLINE 1 --setenv TOKENIZERS_PARALLELISM false --setenv PATH /usr/bin \
 --ro-bind "$PWD/bin/g3/judge" /job/judge --ro-bind "$PWD/contextual/judge.py" /job/judge.py \
 --ro-bind "$PWD/bin/g3/inputs.jsonl" /job/inputs.jsonl --chdir /job /venv/bin/python -u judge.py
