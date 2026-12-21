#!/bin/bash
set -euo pipefail
umask 077
export GOWORK=off GOTOOLCHAIN=local
if [[ $# != 3 ]]; then
  printf '%s\n' 'usage: verify.sh kernel kernel-sha256 public-policy' >&2
  exit 64
fi
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
for build in one two; do
  python3 appliance/build.py --kernel "$1" --kernel-sha256 "$2" --policy "$3" --output "$dir/$build"
done
for artifact in manifest.json kernel guest.initrd intentlock-appliance; do
  cmp "$dir/one/$artifact" "$dir/two/$artifact"
done
(cd "$dir/one/go" && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./...)
python3 appliance/qemu-smoke.py "$dir/one"
printf '%s\n' 'PASS byte-identical rebuild and QEMU fail-closed boot'
