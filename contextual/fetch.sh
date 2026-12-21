#!/bin/sh
set -eu
umask 077
mkdir -p bin/g3/raw bin/g3/judge
fetch(){
 if ! test -s "$1"; then
  curl -qfsSL --proto '=https' --retry 2 --max-time 150 --max-filesize 800000000 "$2" -o "$1.part"
  mv "$1.part" "$1"
 fi
}
base=https://raw.githubusercontent.com/zhiqiangwang4/MCPTox-Benchmark/630121b3275f74cc72d000a7a056e4d3c68648ef
fetch bin/g3/raw/cases "$base/response_all.json"
fetch bin/g3/raw/tools "$base/pure_tool.json"
for f in config.json tokenizer.json tokenizer_config.json special_tokens_map.json spm.model model.safetensors; do
 fetch bin/g3/judge/$f "https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/$f"
done
if test -f contextual/sources.sha256;then sha256sum -c contextual/sources.sha256;fi
