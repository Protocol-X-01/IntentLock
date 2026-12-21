#!/bin/bash
set -euo pipefail
umask 077
mkdir -p bin/g7b/data
cd bin/g7b/data
for n in gold/gold_v1 replay/a_replay_batch01_v2 replay/a_replay_batch03_full-task replay/a_replay_batch09_pro-agent-task_v2; do
 f="${n##*/}.jsonl"
 if [[ ! -f "$f" ]];then
 curl -fsSL --proto '=https' --retry 2 "https://huggingface.co/datasets/BrejBala/agent-govbench/resolve/47a4c18e82a51d722b6a215aba9af3dc8b09666e/data/$n.jsonl" -o "$f"
 fi
done
sha256sum -c ../../../scoped/data.sha256
