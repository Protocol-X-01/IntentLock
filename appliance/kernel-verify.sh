#!/bin/bash
# Verify independent kernel outputs and run appliance tests with the driver-complete image.
set -euo pipefail
umask 077
if [[ $# != 5 ]]; then
  printf '%s\n' 'usage: kernel-verify.sh kernel-a kernel-b extract-ikconfig extractor-sha256 public-policy' >&2
  exit 64
fi
kernel_a=$(realpath "$1")
kernel_b=$(realpath "$2")
extractor=$(realpath "$3")
boot_policy=$(realpath "$5")
cmp "$kernel_a" "$kernel_b"
digest=$(sha256sum "$kernel_a" | cut -d' ' -f1)
extractor_digest=$4
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
python3 appliance/build.py --hardware --ikconfig-tool "$extractor" --ikconfig-tool-sha256 "$extractor_digest" \
  --kernel "$kernel_a" --kernel-sha256 "$digest" --policy "$boot_policy" --output "$tmp/one"
python3 appliance/build.py --hardware --ikconfig-tool "$extractor" --ikconfig-tool-sha256 "$extractor_digest" \
  --kernel "$kernel_b" --kernel-sha256 "$digest" --policy "$boot_policy" --output "$tmp/two"
cmp "$tmp/one/manifest.json" "$tmp/two/manifest.json"
cmp "$tmp/one/broker-dependencies.json" "$tmp/two/broker-dependencies.json"
cmp "$tmp/one/guest.initrd" "$tmp/two/guest.initrd"
(cd "$tmp/one/go" && go mod verify && go vet ./... && go test -race -shuffle=on -count=8 ./...)
python3 appliance/qemu-smoke.py "$tmp/one" --check-devices
if [[ -n "${IL19_SWTPM:-}" ]]; then
  python3 appliance/qemu-smoke.py "$tmp/one" --check-devices --swtpm "$IL19_SWTPM"
fi
printf 'PASS reproducible kernel, embedded driver checks and QEMU refusal, kernel SHA-256 %s\n' "$digest"
