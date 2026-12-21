#!/bin/sh
set -eu
umask 077
mkdir -p bin/g2/raw
while read -r key repo rev file;do
    dest=bin/g2/raw/$key
    if ! test -s "$dest"; then
        curl -q --proto '=https' -fsSL --retry 2 --max-time 150 --max-filesize 250000000 "https://huggingface.co/datasets/$repo/resolve/$rev/$file" -o "$dest.part"
        mv "$dest.part" "$dest"
    fi
    echo "$key $(wc -c < "$dest")"
done <precision/sources.tsv
if ! test -s bin/g2/raw/nist; then
 curl -qfsSL --proto '=https' --max-filesize 15000000 'https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json' -o bin/g2/raw/nist
fi
for svc in iam kms secretsmanager securityhub ssm sts cognito-idp acm guardduty; do
 cp /usr/lib/python3/dist-packages/botocore/data/"$svc"/*/service-2.json bin/g2/raw/"$svc".json
done
if test -s precision/sources.sha256;then sha256sum -c precision/sources.sha256;fi
