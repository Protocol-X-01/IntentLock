#!/bin/bash
set -euo pipefail
umask 077
mkdir -p bin/g9/data
cd bin/g9/data
for n in scenarios/a_generated_v1_train replay/a_replay_batch04_live-task-guards replay/a_replay_batch05_pilot-g4 replay/a_replay_batch06_pilot-guards replay/a_replay_batch08_live-task-guards-reruns;do
 f="${n#*/}.jsonl"
 if [[ ! -f "$f" ]];then
 curl --proto '=https' -fsSL --retry 2 "https://huggingface.co/datasets/BrejBala/agent-govbench/resolve/47a4c18e82a51d722b6a215aba9af3dc8b09666e/data/$n.jsonl" -o "$f"
 fi
done
sha256sum -c ../../../reconciliation/data.sha256
