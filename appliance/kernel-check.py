"""Reject kernels without drivers and protections needed by the appliance."""
import argparse
from pathlib import Path
import re
import sys

REQUIRED = (
    "X86_64 EFI EFI_STUB ACPI HYPERVISOR_GUEST AMD_MEM_ENCRYPT SEV_GUEST "
    "BLK_DEV_INITRD RD_GZIP IKCONFIG BINFMT_ELF BLOCK PCI VIRTIO_PCI VIRTIO_CONSOLE "
    "VIRTIO_BLK DEVTMPFS EXT4_FS PROC_FS SYSFS TMPFS TMPFS_XATTR TCG_TPM TCG_CRB "
    "SECURITYFS IMA IMA_NG_TEMPLATE IMA_DEFAULT_HASH_SHA256 IMA_APPRAISE LOCK_DOWN_KERNEL_FORCE_INTEGRITY"
).split()
DISABLED = "MODULES SWAP DEVMEM KEXEC KEXEC_FILE HIBERNATION DEBUG_FS".split()
AZURE = "X86_X2APIC CPU_MITIGATIONS HYPERV HYPERV_VMBUS HYPERV_STORAGE BLK_DEV_SD SCSI NET INET PACKET NETDEVICES HYPERV_NET".split()

def problems(config, profile="qemu"):
    values = dict(re.findall(r"^CONFIG_(\w+)=(.*)$", config, re.M))
    required = REQUIRED + (AZURE if profile == "azure" else [])
    return ([f"CONFIG_{name}=y required" for name in required if values.get(name) != "y"]
            + [f"CONFIG_{name} must be disabled" for name in DISABLED if values.get(name, "n") != "n"])

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("qemu", "azure"), default="qemu")
    parser.add_argument("config")
    args = parser.parse_args()
    failures = problems(sys.stdin.read() if args.config == "-" else Path(args.config).read_text(),
                        args.profile)
    if failures:
        raise SystemExit("\n".join(failures))
