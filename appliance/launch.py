"""Launch the measured witness on an authorized AMD SEV-SNP QEMU host."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from cryptography.exceptions import InvalidSignature
from identity import SNP_POLICY, check_identity
from measure import sha

BOOT_ARGS = "console=ttyS0 rdinit=/init panic=-1"

def checked_hash(path, expected):
    if not isinstance(expected, str) or not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("invalid SHA-256 reference")
    if sha(path) != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")

def option_path(path, *, exists=True):
    value = str(path.resolve(strict=exists))
    if any(ch in value for ch in ",\r\n"):
        raise ValueError("QEMU option path contains a delimiter")
    return value

def boot_inputs(image, reference, firmware):
    raw = (image / "manifest.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != reference.get("Manifest"):
        raise ValueError("image manifest differs from measured reference")
    manifest = json.loads(raw)
    if set(manifest) != {"kernel", "guest.initrd", "intentlock-appliance"}:
        raise ValueError("invalid appliance artifact set")
    for name, digest in manifest.items():
        checked_hash(image / name, digest)
    if reference.get("FirmwareMode") != "single-rom" or "Vars" in reference:
        raise ValueError("single-ROM SNP measurement required")
    checked_hash(firmware, reference.get("Firmware"))
    if not re.fullmatch("[0-9a-f]{96}", reference.get("Launch", "")):
        raise ValueError("missing valid SNP launch measurement")
    if not re.fullmatch("EPYC-(Milan|Genoa|Turin)(-v[1-9])?", reference.get("CPU", "")):
        raise ValueError("unsupported measured CPU model")
    cpus = reference.get("VCPUs")
    if type(cpus) is not int or not 1 <= cpus <= 16:
        raise ValueError("invalid measured vCPU count")
    if reference.get("GuestFeatures") != "0x1" or reference.get("CommandLine") != BOOT_ARGS:
        raise ValueError("measurement differs from appliance launch profile")

def launch_args(args, reference):
    boot_inputs(args.image, reference, args.firmware)
    checked_hash(args.qemu, args.qemu_sha256)
    block = args.id_block.read_bytes()
    auth = args.id_auth.read_bytes()
    check_identity(block,auth,reference["Launch"],args.id_key_sha384,args.author_key_sha384)
    cpus = reference["VCPUs"]
    machine = f"{args.machine},accel=kvm,confidential-guest-support=snp,memory-backend=ram,vmport=off,dump-guest-core=off,mem-merge=off"
    if not re.fullmatch("pc-q35-[0-9]+\\.[0-9]+", args.machine):
        raise ValueError("select an explicit versioned Q35 machine")
    if args.provision.resolve() == args.operations.resolve():
        raise ValueError("witness and provisioning sockets must differ")
    for path in (args.provision, args.operations):
        if path.exists() or path.is_symlink():
            raise ValueError("launch socket path already exists")
    if not stat.S_ISREG(args.ledger.stat().st_mode) or args.ledger.stat().st_size < 16 << 20:
        raise ValueError("provide a dedicated raw ledger disk of at least 16 MiB")
    snp = {"qom-type":"sev-snp-guest","id":"snp","policy":SNP_POLICY,
           "kernel-hashes":True,"vcek-disabled":False,"author-key-enabled":True,
           "id-block":base64.b64encode(block).decode(),"id-auth":base64.b64encode(auth).decode()}
    argv = [str(args.qemu.resolve()), "-machine", machine, "-cpu", reference["CPU"],
            "-smp", f"{cpus},maxcpus={cpus},sockets=1,cores={cpus},threads=1",
            "-m", "1024", "-object", json.dumps(snp,separators=(",",":")),
            "-object", "memory-backend-memfd,id=ram,size=1024M,share=true,prealloc=false,dump=off,merge=off",
            "-bios", str(args.firmware.resolve()), "-kernel", str((args.image/"kernel").resolve()),
            "-initrd", str((args.image/"guest.initrd").resolve()), "-append", BOOT_ARGS,
            "-nodefaults", "-no-reboot", "-display", "none", "-monitor", "none", "-serial", "stdio",
            "-drive", f"file={option_path(args.ledger)},format=raw,if=none,id=ledger",
            "-device", "virtio-blk-pci,drive=ledger,disable-legacy=on,iommu_platform=on,romfile=",
            "-device", "virtio-serial-pci,id=witness,disable-legacy=on,iommu_platform=on,romfile=",
            "-chardev", f"socket,id=trusted-tpm,path={option_path(args.tpm_socket, exists=False)}",
            "-tpmdev", "emulator,id=tpm,chardev=trusted-tpm", "-device", "tpm-crb,tpmdev=tpm"]
    for index, (role, path) in enumerate((("provision",args.provision),("witness",args.operations)),1):
        argv += ["-chardev",f"socket,id=stream{index},path={option_path(path, exists=False)},server=on,wait=off",
                 "-device",f"virtserialport,bus=witness.0,nr={index},name=intentlock.{role},chardev=stream{index}"]
    return argv

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("image","reference","firmware","qemu","id-block","id-auth","ledger","tpm-socket","provision","operations"):
        p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--machine",required=True)
    p.add_argument("--qemu-sha256",required=True)
    p.add_argument("--id-key-sha384",required=True)
    p.add_argument("--author-key-sha384",required=True)
    p.add_argument("--print-command",action="store_true")
    a=p.parse_args()
    try:
        argv=launch_args(a,json.loads(a.reference.read_bytes()))
        if a.print_command:
            print(json.dumps(argv,indent=2))
            return
        for name in ("/dev/sev","/dev/kvm"):
            if not stat.S_ISCHR(Path(name).stat().st_mode) or not os.access(name,os.R_OK|os.W_OK):
                raise ValueError(f"host cannot access {name}")
        if not stat.S_ISSOCK(a.tpm_socket.stat().st_mode):
            raise ValueError("protected TPM backend must expose a socket")
        os.umask(0o077)
        os.execv(argv[0],argv)
    except (ValueError, OSError, InvalidSignature) as error:
        p.exit(1,f"launch refused: {error}\n")

if __name__=="__main__":
    main()
