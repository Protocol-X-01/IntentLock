#!/bin/bash
set -euo pipefail
umask 077
mkdir -p bin/g6/data
manifest=$PWD/behaviour/data.sha256
cd bin/g6/data
for n in 7b 14b 7b-multistep; do
 if [[ ! -f "$n.jsonl" ]];then
 curl --proto '=https' -fsSL --retry 2 "https://huggingface.co/datasets/ArsalanKaleem/agentdojo-steps/resolve/2b4453711bde287f8d51218343ef3fc74e649e77/data/qwen2.5-$n.jsonl" -o "$n.jsonl"
 fi
done
sha256sum -c "$manifest"
