#!/bin/sh
# Copyright 2026 Protocol-X. Local staging only. Does not install services.
set -eu
umask 077
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
name=intentlock-fw-linux-amd64
stage="$tmp/$name"
install -d -m 0755 "$stage"
install -m 0755 bin/intentlock-fw deploy/intentlock-fetch "$stage"
install -m 0644 LICENSE NOTICE FIREWALL.md deploy/egress.policy "$stage"
go version -m bin/intentlock-fw > "$stage/BUILD.txt"
SYFT_CHECK_FOR_APP_UPDATE=false syft scan file:bin/intentlock-fw -q -o cyclonedx-json="$stage/sbom.cdx.json"
(cd "$stage" && sha256sum BUILD.txt FIREWALL.md LICENSE NOTICE egress.policy intentlock-fetch intentlock-fw sbom.cdx.json > SHA256SUMS)
chmod 0644 "$stage/BUILD.txt" "$stage/sbom.cdx.json" "$stage/SHA256SUMS"
mkdir -p dist
tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner -czf "$tmp/$name.tar.gz" "$name"
mkdir "$tmp/check"
tar -xzf "$tmp/$name.tar.gz" -C "$tmp/check"
(
    cd "$tmp/check/$name"
    sha256sum -c SHA256SUMS
    ./intentlock-fw check "$PWD/egress.policy" | grep -q '"rules":0'
    if ./intentlock-fw fetch "$PWD/egress.policy" missing > "$tmp/out"; then exit 1; fi
    test ! -s "$tmp/out"
    ./intentlock-fetch --plan docs 93.184.216.34 | grep -q 'IPAddressDeny=any'
    if ./intentlock-fetch --plan docs '0.0.0.0/0' 2>/dev/null; then exit 1; fi
)
mv "$tmp/$name.tar.gz" dist/
(cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
