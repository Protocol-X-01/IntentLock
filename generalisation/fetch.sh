#!/bin/sh
set -eu
umask 077
mkdir -p bin/g1/raw
while read -r key repo rev file;do
    dest=bin/g1/raw/$key
    if ! test -s "$dest"; then
        curl -q --proto '=https' -fsSL --retry 2 --max-time 150 --max-filesize 250000000 "https://huggingface.co/datasets/$repo/resolve/$rev/$file" -o "$dest.part"
        mv "$dest.part" "$dest"
    fi
    echo "$key $(wc -c < "$dest")"
done <generalisation/sources.tsv
if test -s generalisation/sources.sha256;then sha256sum -c generalisation/sources.sha256;fi
