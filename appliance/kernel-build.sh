#!/bin/bash
# Build a module-free kernel from independently pinned Linux source.
set -euo pipefail
umask 022
if [[ $# -lt 3 || $# -gt 4 ]]; then
  printf '%s\n' 'usage: kernel-build.sh linux.tar.xz expected-sha256 new-output-directory [qemu|azure]' >&2
  exit 64
fi
archive=$(realpath "$1")
expected=$2
profile=${4:-qemu}
[[ "$profile" == qemu || "$profile" == azure ]]
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]
[[ "$(sha256sum "$archive" | cut -d' ' -f1)" == "$expected" ]]
mkdir -- "$3"
work=$(realpath "$3")
appliance=$(realpath "$(dirname "$0")")
fragment="$appliance/kernel.config"
mkdir "$work/source" "$work/output"
tar --extract --xz --file "$archive" --directory "$work/source" --strip-components=1 --no-same-owner --no-same-permissions
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=0
export KBUILD_BUILD_USER=intentlock KBUILD_BUILD_HOST=appliance KBUILD_BUILD_VERSION=1
export KBUILD_BUILD_TIMESTAMP='Thu Jan 1 00:00:00 UTC 1970'
if [[ "$profile" == azure ]]; then
  # Azure uses IPv4 over netvsc while the QEMU profile uses virtio connectors.
  sed '/^# CONFIG_NET is not set$/d' "$fragment" > "$work/azure-allconfig"
  cat "$appliance/kernel-azure.config" >> "$work/azure-allconfig"
  fragment="$work/azure-allconfig"
fi
export KCONFIG_ALLCONFIG="$fragment"
make -C "$work/source" O="$work/output" ARCH=x86_64 allnoconfig
python3 "$appliance/kernel-check.py" --profile "$profile" "$work/output/.config"
make -j"${IL19_BUILD_JOBS:-6}" -C "$work/source" O="$work/output" ARCH=x86_64 bzImage
cp "$work/output/arch/x86/boot/bzImage" "$work/kernel"
cp "$work/output/.config" "$work/kernel.config"
(cd "$work" && sha256sum kernel kernel.config >SHA256SUMS)
