#!/bin/bash
# Copyright 2026 Protocol-X. Local candidate only.
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
sha256sum -c workflow/freeze.sha256
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
name=intentlock-workflow-g10-study1-linux-amd64
d="$tmp/$name"
mkdir -p "$d" dist "$tmp/check"
cp workflow/{README.md,STUDY.md,PROTOCOL.md,dev.json,held.json,audit.json} LICENSE NOTICE SANDBOX.md VAULT.md MULTICLOUD.md "$d/"
cp behaviour/README.md "$d/G6.md"
cp scoped/README.md "$d/G7B.md"
cp policy/README.md "$d/G8.md"
cp reconciliation/README.md "$d/G9.md"
sdk=$(go list -m -f '{{.Dir}}' github.com/aws/aws-sdk-go-v2)
smithy=$(go list -m -f '{{.Dir}}' github.com/aws/smithy-go)
sys=$(cd bin/g10/go && go list -m -f '{{.Dir}}' golang.org/x/sys)
cp "$sys/LICENSE" "$d/X-SYS-LICENSE"
cp "$sdk/LICENSE.txt" "$d/AWS-LICENSE"
cp "$sdk/NOTICE.txt" "$d/AWS-NOTICE"
cp "$smithy/LICENSE" "$d/SMITHY-LICENSE"
cp "$smithy/NOTICE" "$d/SMITHY-NOTICE"
for n in intentlock-workflow intentlock-trial intentlock intentlock-vault;do
 install -m755 "bin/g10/$n" "$d/"
 (cd "$d" && go version -m "$n" >>BUILD.txt && SYFT_CHECK_FOR_APP_UPDATE=false syft scan "file:$n" -q -o cyclonedx-json="$n.cdx.json")
done
(cd "$d" && sha256sum * >"$tmp/sums" && mv "$tmp/sums" SHA256SUMS)
tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner -czf "$tmp/$name.tar.gz" "$name"
tar -C "$tmp/check" -xzf "$tmp/$name.tar.gz"
(cd "$tmp/check/$name" && sha256sum --status -c SHA256SUMS)
IL_TEST_BIN="$tmp/check/$name" bash workflow/regression.sh
mv "$tmp/$name.tar.gz" dist/
(cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256" && sha256sum -c "$name.tar.gz.sha256")
