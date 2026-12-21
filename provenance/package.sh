#!/bin/bash
# Copyright 2026 Protocol-X. Local packaging, no service registration.
set -euo pipefail
umask 077
export CGO_ENABLED=0 GOWORK=off GOTOOLCHAIN=local GOOS=linux
for m in worker gateway; do sha256sum --status -c provenance/$m.sha256; done
tmp=$(mktemp -d)
trap 'rm -r -- "$tmp"' EXIT
mkdir -p dist
(cd provenance && go list -buildvcs=false -deps -f '{{if .Module}}{{.Module.Path}} {{.Module.Dir}}{{end}}' .) |sort -u |while read -r name path;do
 if [[ "$name" != intentlock/provenance ]];then printf '\n%s\n' "$name"; cat "$path/LICENSE";fi
done >"$tmp/MCP-LICENSES"
for arch in amd64 arm64; do
 export GOARCH=$arch
 name=intentlock-mcp-v7-study1-linux-$arch
 d="$tmp/$name"
 mkdir -m700 "$d"
 for exe in intentlock intentlock-eval intentlock-inspect; do
  src=./cmd/$exe
  if [[ "$exe" == intentlock ]];then src=.;fi
  (cd bin/g4/candidate && go build -trimpath -buildvcs=false -o "$d/$exe" "$src")
 done
 runner=$(sha256sum "$d/intentlock"|cut -d' ' -f1)
 worker=$(sha256sum "$d/intentlock-eval"|cut -d' ' -f1)
 (cd provenance && go build -mod=readonly -trimpath -buildvcs=false -ldflags "-X main.runnerPin=$runner -X main.workerPin=$worker" -o "$d/intentlock-mcp" .)
 cp LICENSE NOTICE MODEL-LICENSE.md SANDBOX.md SNAPSHOTS.md "$tmp/MCP-LICENSES" provenance/{README.md,CONTRACT.md,STUDY.md} "$d"
 cp deploy/sandbox-smoke.sh "$d/"
 sed -e 's/intentlock-eval-v2/intentlock-eval-v7/g;s/bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb/3969fbf38e6d824bcf1bf6678d3c193babc9961961d0f43b4f7ed977e84d07d6/g' deploy/eval-smoke.sh >"$d/eval-smoke.sh"
 chmod 755 "$d"/{intentlock,intentlock-eval,intentlock-mcp,intentlock-inspect,*-smoke.sh}
 for exe in intentlock intentlock-eval intentlock-mcp intentlock-inspect; do
  if [[ "$arch" == amd64 ]];then cmp "$d/$exe" "bin/g4/candidate/bin/$exe"; fi
  (cd "$d" && go version -m "$exe" >>BUILD.txt && SYFT_CHECK_FOR_APP_UPDATE=false syft scan "file:$exe" -q -o cyclonedx-json="$exe.cdx.json")
 done
 (cd "$d" && sha256sum * >"$tmp/sums" && mv "$tmp/sums" SHA256SUMS && sha256sum --status -c SHA256SUMS)
 if [[ "$arch" == amd64 ]];then
  (cd "$d" && ./sandbox-smoke.sh && ./eval-smoke.sh)
  IL_TEST_BIN="$d" python3 provenance/package_probe.py
 else
  (cd provenance && go test -buildvcs=false -count=1 -exec qemu-aarch64 .)
 fi
 tar -C "$tmp" --sort=name --owner=0 --group=0 --numeric-owner -czf "$tmp/$name.tar.gz" "$name"
 mkdir "$tmp/check-$arch"
 tar -C "$tmp/check-$arch" -xzf "$tmp/$name.tar.gz"
 (cd "$tmp/check-$arch/$name" && sha256sum --status -c SHA256SUMS)
 mv "$tmp/$name.tar.gz" dist/
 (cd dist && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256" && sha256sum -c "$name.tar.gz.sha256")
done
