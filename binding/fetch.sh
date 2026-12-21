#!/bin/bash
set -euo pipefail
umask 077
mkdir -p bin/g7/data
cd bin/g7/data
for x in train test val ood_30;do
 if [[ ! -f "$x.jsonl" ]];then
 curl --proto '=https' -fsSL --retry 2 "https://huggingface.co/datasets/BrejBala/toolcall-guard-data/resolve/25b8ff74ba78a7767e9bebc1acf89246fef12fde/data/$x.jsonl" -o "$x.jsonl"
 fi
done
sha256sum -c ../../../binding/data.sha256
