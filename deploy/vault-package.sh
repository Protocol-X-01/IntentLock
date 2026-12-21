#!/bin/sh
# Copyright 2026 Protocol-X. See LICENSE. Local packaging only.
set -eu
umask 077
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
name=intentlock-vault-multicloud-v2-linux-amd64
stage="$tmp/$name"
install -d -m 0755 "$stage"
install -m 0755 bin/intentlock-vault deploy/vault-smoke.sh deploy/multi-smoke.sh "$stage"
install -m 0644 LICENSE NOTICE VAULT.md MULTICLOUD.md "$stage"
sdk=$(go list -m -f '{{.Dir}}' github.com/aws/aws-sdk-go-v2)
smithy=$(go list -m -f '{{.Dir}}' github.com/aws/smithy-go)
install -m 0644 "$sdk/LICENSE.txt" "$stage/AWS-LICENSE"
install -m 0644 "$sdk/NOTICE.txt" "$stage/AWS-NOTICE"
install -m 0644 "$smithy/LICENSE" "$stage/SMITHY-LICENSE"
install -m 0644 "$smithy/NOTICE" "$stage/SMITHY-NOTICE"
go version -m bin/intentlock-vault > "$stage/BUILD.txt"
SYFT_CHECK_FOR_APP_UPDATE=false syft scan file:bin/intentlock-vault -q -o cyclonedx-json="$stage/sbom.cdx.json"
(cd "$stage" && sha256sum AWS-* SMITHY-* BUILD.txt VAULT.md MULTICLOUD.md LICENSE NOTICE intentlock-vault vault-smoke.sh multi-smoke.sh sbom.cdx.json > SHA256SUMS)
chmod 0644 "$stage/BUILD.txt" "$stage/sbom.cdx.json" "$stage/SHA256SUMS"
mkdir -p dist
tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner -czf "$tmp/$name.tar.gz" "$name"
mkdir "$tmp/check"
tar -xzf "$tmp/$name.tar.gz" -C "$tmp/check"
(
 cd "$tmp/check/$name"
 sha256sum -c SHA256SUMS
 ./vault-smoke.sh "$PWD/intentlock-vault"
 ./multi-smoke.sh "$PWD/intentlock-vault"
)
mv "$tmp/$name.tar.gz" dist/
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
