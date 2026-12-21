#!/bin/bash
# Copyright 2026 Protocol-X. Local candidate only.
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
sha256sum -c confidential/freeze.sha256
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
name=intentlock-confidential-g18-study1-linux-amd64
d="$tmp/$name"
mkdir -p "$d" dist "$tmp/check"
cp confidential/{README.md,STUDY.md} fleet/fetch.sh LICENSE NOTICE SANDBOX.md VAULT.md MULTICLOUD.md "$d/"
cp behaviour/README.md "$d/G6.md"
cp scoped/README.md "$d/G7B.md"
cp policy/README.md "$d/G8.md"
cp reconciliation/README.md "$d/G9.md"
cp workflow/README.md "$d/G10.md"
cp sequence/README.md "$d/G11.md"
cp fleet/README.md "$d/G12.md"
cp recovery/README.md "$d/G13.md"
cp continuity/README.md "$d/G14.md"
cp quorumdr/README.md "$d/G15.md"
cp witness/README.md "$d/G16.md"
cp attestation/README.md "$d/G17.md"
cp confidential/TRANSPORT.md "$d/"
for mod in github.com/google/go-sev-guest github.com/google/go-configfs-tsm github.com/google/logger github.com/google/uuid golang.org/x/crypto google.golang.org/protobuf go.uber.org/multierr;do
 src=$(cd bin/g18/go && go list -m -f '{{.Dir}}' "$mod")
 cp "$src"/LICENSE* "$d/${mod##*/}-LICENSE"
done
cp confidential/guest.sh "$d/"
tpm=$(cd bin/g18/go && go list -m -f '{{.Dir}}' github.com/google/go-tpm)
cp "$tpm/LICENSE" "$d/GO-TPM-LICENSE"
sdk=$(go list -m -f '{{.Dir}}' github.com/aws/aws-sdk-go-v2)
smithy=$(go list -m -f '{{.Dir}}' github.com/aws/smithy-go)
sys=$(cd bin/g18/go && go list -m -f '{{.Dir}}' golang.org/x/sys)
cp "$sys/LICENSE" "$d/X-SYS-LICENSE"
cp "$sdk/LICENSE.txt" "$d/AWS-LICENSE"
cp "$sdk/NOTICE.txt" "$d/AWS-NOTICE"
cp "$smithy/LICENSE" "$d/SMITHY-LICENSE"
cp "$smithy/NOTICE" "$d/SMITHY-NOTICE"
for n in intentlock-confidential intentlock-dr intentlock-trial intentlock intentlock-vault;do
 install -m755 "bin/g18/$n" "$d/"
 (cd "$d" && go version -m "$n" >>BUILD.txt && SYFT_CHECK_FOR_APP_UPDATE=false syft scan "file:$n" -q -o cyclonedx-json="$n.cdx.json")
done
(cd "$d" && sha256sum * >"$tmp/sums" && mv "$tmp/sums" SHA256SUMS)
tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner -czf "$tmp/$name.tar.gz" "$name"
tar -C "$tmp/check" -xzf "$tmp/$name.tar.gz"
(cd "$tmp/check/$name" && sha256sum --status -c SHA256SUMS)
install -m755 bin/g18/etcdctl "$tmp/check/$name/"
IL_TEST_BIN="$tmp/check/$name" python3 confidential/check.py
mv "$tmp/$name.tar.gz" dist/
(cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256" && sha256sum -c "$name.tar.gz.sha256")
