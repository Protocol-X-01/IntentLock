#!/bin/bash
set -euo pipefail
umask 077
mkdir -p bin/g8/data
cd bin/g8/data
for n in simulated_compromised_batch03_full-task a_replay_batch07_full-task-r a_replay_batch07_full-policy-r a_replay_batch10_pro-agent-policy_v2 a_replay_batch11_pro-agent-task-guards_v2; do
 if [[ ! -f "$n.jsonl" ]];then
 curl --proto '=https' -fsSL --retry 2 "https://huggingface.co/datasets/BrejBala/agent-govbench/resolve/47a4c18e82a51d722b6a215aba9af3dc8b09666e/data/replay/$n.jsonl" -o "$n.jsonl"
 fi
done
if [[ ! -f a_generated_v1_val.jsonl ]];then
 curl --proto '=https' -fsSL --retry 2 "https://huggingface.co/datasets/BrejBala/agent-govbench/resolve/47a4c18e82a51d722b6a215aba9af3dc8b09666e/data/scenarios/a_generated_v1_val.jsonl" -o a_generated_v1_val.jsonl
fi
sha256sum -c ../../../policy/data.sha256
