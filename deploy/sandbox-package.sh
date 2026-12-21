#!/bin/sh
# Copyright 2026 Protocol-X. Local packaging, no installation.
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -r -- "$d"' EXIT
mkdir -p dist "$d/check"
host=$(go env GOHOSTARCH)
flavor=${1:-sandbox}
case "$flavor" in
    sandbox) version=v1; programs="intentlock intentlock-inspect" ;;
    eval) version=v2; programs="intentlock intentlock-inspect intentlock-eval" ;;
    *) exit 2 ;;
esac
for arch in amd64 arm64; do
    name="intentlock-$flavor-$version-linux-$arch"
    stage="$d/$name"
    install -d -m 0755 "$stage"
    export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
    go build -buildvcs=false -trimpath -o "$stage/intentlock" .
    go build -buildvcs=false -trimpath -o "$stage/intentlock-inspect" ./cmd/intentlock-inspect
    if [ "$flavor" = eval ]; then
        go build -buildvcs=false -trimpath -o "$stage/intentlock-eval" ./cmd/intentlock-eval
        install -m 0644 EVALUATION.md MODEL.md MODEL-LICENSE.md "$stage"
        install -m 0755 deploy/eval-smoke.sh "$stage"
    fi
    install -m 0644 LICENSE NOTICE SANDBOX.md SNAPSHOTS.md "$stage"
    install -m 0755 deploy/sandbox-smoke.sh "$stage"
    (
        cd "$stage"
        for f in $programs; do
            chmod 0755 "$f"
            go version -m "$f" >> BUILD.txt
            file "$f" | grep 'statically linked'
            SYFT_CHECK_FOR_APP_UPDATE=false syft scan "file:$f" -q -o cyclonedx-json="$f.cdx.json"
        done
        sha256sum BUILD.txt LICENSE NOTICE *.md *-smoke.sh $programs *.cdx.json >SHA256SUMS
        chmod 0644 BUILD.txt SHA256SUMS *.cdx.json
    )
    tar -C "$d" --sort=name --owner=0 --group=0 --numeric-owner -czf "$d/$name.tar.gz" "$name"
    tar -C "$d/check" -xzf "$d/$name.tar.gz"
    (
        cd "$d/check/$name"
        sha256sum -c SHA256SUMS
        if [ "$arch" = "$host" ]; then
            ./sandbox-smoke.sh
            if [ "$flavor" = eval ]; then ./eval-smoke.sh; fi
        else
            echo "$arch requires native acceptance"
        fi
    )
    mv "$d/$name.tar.gz" dist/
    (cd dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
done
