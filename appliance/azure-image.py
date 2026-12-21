"""Build and independently measure the Azure Gen2 witness boot image."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid

import pefile

SECTOR = 512
MIB = 1 << 20
DISK_SIZE = 96 * MIB
ESP_START, ESP_SIZE = MIB, 64 * MIB
ESP_TYPE = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
LEDGER_SIZE = 1024 * MIB
LEDGER_START, LEDGER_PART_SIZE = MIB, LEDGER_SIZE - 2 * MIB
COMMAND_LINE = "console=ttyS0 rdinit=/init ro panic=-1"
OS_RELEASE = b'ID=intentlock\nNAME=IntentLock\nPRETTY_NAME="IntentLock Witness"\n'
MEASURED = (".linux", ".osrel", ".cmdline", ".initrd", ".sbat", ".uname")
PE_LIMIT = 48 * MIB


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def strict_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate manifest member")
    return result


def read_json(path, expected_digest=None):
    with path.open("rb") as stream:
        data = stream.read(32769)
    if len(data) > 32768:
        raise ValueError("build metadata exceeds the size limit")
    if expected_digest is not None and hashlib.sha256(data).hexdigest() != expected_digest:
        raise ValueError("boot reference does not match its independently retained digest")
    return json.loads(data, object_pairs_hook=strict_object)


def pinned(toolchain, names):
    result = {}
    for name in names:
        record = toolchain[name]
        path = Path(record["path"])
        if not path.is_absolute() or not path.is_file() or sha(path) != record["sha256"]:
            raise ValueError(f"{name} failed the toolchain digest check")
        result[name] = str(path)
    return result


def command(args, *, env=None, input_data=None):
    environment = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"}
    environment.update(env or {})
    return subprocess.run(args, input=input_data, env=environment, check=True,
                          stdout=subprocess.PIPE, timeout=120).stdout


def appliance_inputs(args):
    artifact = args.image.resolve()
    manifest_path = artifact / "manifest.json"
    manifest = read_json(manifest_path)
    if set(manifest) != {"kernel", "guest.initrd", "intentlock-appliance"}:
        raise ValueError("unexpected appliance build manifest")
    if sha(manifest_path) != args.manifest_sha256 or any(
        sha(artifact / name) != digest for name, digest in manifest.items()
    ):
        raise ValueError("appliance input digest mismatch")
    return artifact, manifest


def check_payload(sections, manifest):
    if any(hashlib.sha256(sections[section]).hexdigest() != manifest[name]
           for section, name in ((".linux", "kernel"), (".initrd", "guest.initrd"))):
        raise ValueError("UKI payload does not match the pinned appliance")


def ukify(args, tools):
    artifact, manifest = appliance_inputs(args)
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="inputs-", dir=output) as tmp:
        osrelease = Path(tmp) / "os-release"
        osrelease.write_bytes(OS_RELEASE)
        command([tools["python"], tools["ukify"], "build", "--config=/dev/null",
                 f'--stub={tools["stub"]}', f'--linux={artifact / "kernel"}',
                 f'--initrd={artifact / "guest.initrd"}',
                 f"--os-release=@{osrelease}", f"--cmdline={COMMAND_LINE}",
                 f"--output={output / 'witness.unsigned.efi'}"],
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SOURCE_DATE_EPOCH": "0"})
    check_payload(uki_sections(output / "witness.unsigned.efi"), manifest)
    print(sha(output / "witness.unsigned.efi"))


def uki_sections(path):
    if path.stat().st_size > PE_LIMIT:
        raise ValueError("UKI exceeds boot profile size limit")
    pe = pefile.PE(str(path), fast_load=True)
    if pe.FILE_HEADER.Machine != 0x8664 or pe.OPTIONAL_HEADER.Subsystem != 10:
        raise ValueError("expected an amd64 EFI application")
    sections = {}
    for section in pe.sections:
        name = section.Name.rstrip(b"\0").decode("ascii")
        if name in sections:
            raise ValueError("duplicate UKI PE section")
        data = section.get_data()
        size = section.Misc_VirtualSize
        if name in MEASURED and (not size or size > len(data)):
            raise ValueError(f"invalid measured section size for {name}")
        sections[name] = data[:size]
    if any(name not in sections for name in MEASURED[:4]):
        raise ValueError("required UKI section missing")
    if sections[".cmdline"].rstrip(b"\0") != COMMAND_LINE.encode():
        raise ValueError("UKI lacks the expected immutable boot command line")
    if sections[".osrel"].rstrip(b"\0") != OS_RELEASE:
        raise ValueError("UKI OS identity does not match the boot profile")
    if any(name not in MEASURED for name in sections if name not in
           {".text", ".data", ".rodata", ".reloc", ".eh_fram", ".sdmagic"}):
        raise ValueError("unreviewed PE section in the witness UKI")
    return {name: sections[name] for name in MEASURED if name in sections}


def pcr11(sections, tools, work):
    options = []
    for name, data in sections.items():
        path = work / name[1:]
        path.write_bytes(data)
        options.append(f"--{name[1:]}={path}")
    output = command([tools["measure"], "calculate", "--bank=sha256",
                      "--phase=:", "--json=short", *options])
    result = json.loads(output)
    values = result["sha256"]
    if len(values) != 1 or values[0]["pcr"] != 11:
        raise ValueError("expected exactly one SHA-256 PCR 11 reference")
    digest = values[0]["hash"]
    if len(digest) != 64 or len(bytes.fromhex(digest)) != 32:
        raise ValueError("invalid PCR 11 digest")
    return digest


def stable_id(digest, purpose):
    return uuid.UUID(bytes=hashlib.sha256(digest.encode() + purpose).digest()[:16], version=4)


def make_disk(uki, digest, output, tools, work):
    raw, esp = work / "disk.raw", work / "esp.fat"
    with raw.open("xb") as stream:
        stream.truncate(DISK_SIZE)
    gpt = (f"label: gpt\nlabel-id: {stable_id(digest, b'disk')}\nunit: sectors\n\n"
           f"start={ESP_START // SECTOR}, size={ESP_SIZE // SECTOR}, "
           f"type={ESP_TYPE}, "
           f"uuid={stable_id(digest, b'esp')}, name=\"EFI System\"\n")
    command([tools["sfdisk"], "--no-reread", "--no-tell-kernel", str(raw)],
            input_data=gpt.encode())
    command([tools["mkfat"], "--invariant", "-F", "32", "-n", "INTENTLOCK",
             "-i", "494C3139", "-C", str(esp), str(ESP_SIZE // 1024)])
    env = {"PATH": "/usr/bin:/bin", "HOME": str(work), "LC_ALL": "C", "TZ": "UTC",
           "MTOOLSRC": "/dev/null", "LD_PRELOAD": tools["faketime"],
           "FAKETIME": "2000-01-01 00:00:00", "FAKETIME_DONT_FAKE_MONOTONIC": "1"}
    for subdir in ("::/EFI", "::/EFI/BOOT"):
        command([tools["mmd"], "-i", str(esp), subdir], env=env)
    command([tools["mcopy"], "-i", str(esp), str(uki), "::/EFI/BOOT/BOOTX64.EFI"], env=env)
    with raw.open("r+b") as stream, esp.open("rb") as source:
        stream.seek(ESP_START)
        shutil.copyfileobj(source, stream)
    command([tools["sfdisk"], "--verify", str(raw)])
    fixed_vhd(raw, output, DISK_SIZE, digest, tools)


def fixed_vhd(raw, output, size, digest, tools):
    command([tools["qemu-img"], "convert", "-f", "raw", "-O", "vpc",
             "-o", "subformat=fixed,force_size=on", str(raw), str(output)])
    # The VHD timestamp and UUID are container metadata generated by qemu-img.
    # Canonicalize them and recompute the standard one's-complement checksum.
    with output.open("r+b") as stream:
        stream.seek(size)
        footer = bytearray(stream.read())
        if (len(footer) != SECTOR or footer[:8] != b"conectix" or
                struct.unpack_from(">QQ", footer, 40) != (size, size) or
                struct.unpack_from(">I", footer, 60)[0] != 2):
            raise ValueError("qemu-img did not create the expected fixed VHD")
        footer[24:28] = bytes(4)
        footer[68:84] = stable_id(digest, b"vhd").bytes
        footer[64:68] = bytes(4)
        struct.pack_into(">I", footer, 64, ~sum(footer) & 0xffffffff)
        stream.seek(size)
        stream.write(footer)
    info = json.loads(command([tools["qemu-img"], "info", "--output=json", "-f", "vpc", str(output)]))
    if info["virtual-size"] != size:
        raise ValueError("fixed VHD virtual size differs from the pinned geometry")
    command([tools["qemu-img"], "compare", "-f", "raw", "-F", "vpc", str(raw), str(output)])


def ledger(args, tools):
    partition_id = uuid.UUID(args.partition_uuid)
    if str(partition_id) != args.partition_uuid or partition_id.int == 0:
        raise ValueError("ledger requires a nonzero canonical GPT partition UUID")
    identity = args.partition_uuid
    disk_id = stable_id(identity, b"ledger-disk")
    fs_id = stable_id(identity, b"ledger-filesystem")
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="ledger-", dir=output) as tmp:
        work = Path(tmp)
        raw, fs = work / "disk.raw", work / "ledger.ext4"
        for path, size in ((raw, LEDGER_SIZE), (fs, LEDGER_PART_SIZE)):
            with path.open("xb") as stream:
                stream.truncate(size)
        command([tools["sfdisk"], "--no-reread", "--no-tell-kernel", str(raw)], input_data=(
            f"label: gpt\nlabel-id: {disk_id}\nunit: sectors\n\n"
            f"start={LEDGER_START // SECTOR}, size={LEDGER_PART_SIZE // SECTOR}, "
            f'type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, uuid={partition_id}, name="IntentLock ledger"\n'
        ).encode())
        seed = stable_id(identity, b"ledger-directory-hash")
        command([tools["mkext4"], "-t", "ext4", "-F", "-q", "-U", str(fs_id), "-L", "INTENTLOCK",
                 "-b", "4096", "-E", f"root_owner=0:0,root_perms=0700,hash_seed={seed},"
                 "lazy_itable_init=0,lazy_journal_init=0", str(fs)],
                env={"MKE2FS_CONFIG": tools["mkext4_config"], "E2FSPROGS_FAKE_TIME": "946684800"})
        command([tools["e2fsck"], "-fn", str(fs)])
        # Preserve sparse regions of the empty filesystem when composing the disk.
        with raw.open("r+b") as target, fs.open("rb") as source:
            target.seek(LEDGER_START)
            for block in iter(lambda: source.read(MIB), b""):
                if block.count(0) == len(block):
                    target.seek(len(block), os.SEEK_CUR)
                else:
                    target.write(block)
        command([tools["sfdisk"], "--verify", str(raw)])
        table = json.loads(command([tools["sfdisk"], "--json", str(raw)]))["partitiontable"]
        partitions = table["partitions"]
        if (table["label"] != "gpt" or table["sectorsize"] != SECTOR or len(partitions) != 1 or
                partitions[0]["uuid"].lower() != identity or partitions[0]["start"] != LEDGER_START // SECTOR or
                partitions[0]["size"] != LEDGER_PART_SIZE // SECTOR):
            raise ValueError("ledger GPT does not match the requested layout")
        payload = command([tools["blkid"], "-p", "-o", "export", "-O", str(LEDGER_START),
                           "-S", str(LEDGER_PART_SIZE), str(raw)]).decode().splitlines()
        if f"UUID={fs_id}" not in payload or "TYPE=ext4" not in payload:
            raise ValueError("ledger partition does not contain the intended ext4 filesystem")
        disk = work / "ledger.vhd"
        fixed_vhd(raw, disk, LEDGER_SIZE, identity, tools)
        reference = {"PartitionUUID": identity, "FilesystemUUID": str(fs_id),
                     "VirtualBytes": LEDGER_SIZE, "VHDSHA256": sha(disk)}
        disk.rename(output / disk.name)
    (output / "ledger-reference.json").write_text(json.dumps(reference, indent=2) + "\n")


def pack(args, tools):
    _, appliance_manifest = appliance_inputs(args)
    uki, certificate = args.uki.resolve(), args.certificate.resolve()
    if sha(uki) != args.uki_sha256 or sha(certificate) != args.certificate_sha256:
        raise ValueError("signed UKI or enrolled UEFI certificate digest mismatch")
    command([tools["sbverify"], "--cert", str(certificate), str(uki)])
    sections = uki_sections(uki)
    check_payload(sections, appliance_manifest)
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(prefix="azure-build-", dir=output) as tmp:
        work = Path(tmp)
        expected = pcr11(sections, tools, work)
        disk = work / "witness.vhd"
        make_disk(uki, args.uki_sha256, disk, tools, work)
        image_digest = sha(disk)
        disk.rename(output / disk.name)
    manifest = {"Profile": "Azure Gen2 signed initramfs", "UKISHA256": args.uki_sha256,
                "ApplianceManifestSHA256": args.manifest_sha256,
                "SigningCertificateSHA256": args.certificate_sha256,
                "VHDSHA256": image_digest, "PCR11SHA256": expected,
                "MeasuredSections": {name: hashlib.sha256(data).hexdigest()
                                     for name, data in sections.items()}}
    (output / "reference.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(expected)


def verify(args, tools):
    reference = read_json(args.reference, args.reference_sha256)
    disk, certificate = args.disk.resolve(), args.certificate.resolve()
    if (disk.stat().st_size != DISK_SIZE + SECTOR or sha(disk) != reference["VHDSHA256"] or
            sha(certificate) != reference["SigningCertificateSHA256"]):
        raise ValueError("boot disk or enrolled UEFI certificate differs from the approved reference")
    with tempfile.TemporaryDirectory(prefix="azure-image-verify-") as tmp:
        work = Path(tmp)
        raw, uki = work / "boot.raw", work / "witness.efi"
        command([tools["qemu-img"], "convert", "-f", "vpc", "-O", "raw", str(disk), str(raw)])
        table = json.loads(command([tools["sfdisk"], "--json", str(raw)]))["partitiontable"]
        if (raw.stat().st_size != DISK_SIZE or table["label"] != "gpt" or table["sectorsize"] != SECTOR or
                len(table["partitions"]) != 1):
            raise ValueError("unexpected boot disk layout")
        partition, = table["partitions"]
        if (partition["start"], partition["size"], partition["type"].upper()) != (
                ESP_START // SECTOR, ESP_SIZE // SECTOR, ESP_TYPE):
            raise ValueError("unexpected EFI system partition")
        command([tools["mcopy"], "-i", f"{raw}@@{ESP_START}", "::/EFI/BOOT/BOOTX64.EFI", str(uki)],
                env={"MTOOLSRC": "/dev/null", "HOME": str(work)})
        if sha(uki) != reference["UKISHA256"]:
            raise ValueError("boot disk UKI differs from the approved reference")
        command([tools["sbverify"], "--cert", str(certificate), str(uki)])
        sections = uki_sections(uki)
        measured = {name: hashlib.sha256(data).hexdigest() for name, data in sections.items()}
        if measured != reference["MeasuredSections"] or pcr11(sections, tools, work) != reference["PCR11SHA256"]:
            raise ValueError("boot disk measurements differ from the approved reference")
    print(reference["PCR11SHA256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--toolchain", required=True, type=Path)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    compose = subparsers.add_parser("compose")
    package = subparsers.add_parser("pack")
    verification = subparsers.add_parser("verify")
    for name in ("disk", "reference", "certificate"):
        verification.add_argument("--" + name, required=True, type=Path)
    verification.add_argument("--reference-sha256", required=True)
    data_disk = subparsers.add_parser("ledger")
    data_disk.add_argument("--partition-uuid", required=True)
    data_disk.add_argument("--output", required=True, type=Path)
    for name in ("uki", "certificate"):
        package.add_argument("--" + name, required=True, type=Path)
        package.add_argument("--" + name + "-sha256", required=True)
    for mode in (compose, package):
        mode.add_argument("--image", required=True, type=Path)
        mode.add_argument("--manifest-sha256", required=True)
        mode.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    toolchain = read_json(args.toolchain)
    if args.mode == "compose":
        ukify(args, pinned(toolchain, ("python", "ukify", "stub")))
    elif args.mode == "pack":
        pack(args, pinned(toolchain, ("measure", "sbverify", "sfdisk", "mkfat",
                                     "mmd", "mcopy", "faketime", "qemu-img")))
    elif args.mode == "verify":
        verify(args, pinned(toolchain, ("measure", "sbverify", "sfdisk", "mcopy", "qemu-img")))
    else:
        ledger(args, pinned(toolchain, ("sfdisk", "mkext4", "mkext4_config", "e2fsck", "blkid", "qemu-img")))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, pefile.PEFormatError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            sys.stderr.buffer.write(error.stdout or b"")
        sys.exit(f"Azure image build refused: {error}")
