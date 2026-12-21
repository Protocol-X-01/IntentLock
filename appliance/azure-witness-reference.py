"""Assemble an Azure witness reference from independently reviewed measurements."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

from initramfs import read_entry


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate measurement field")
    return result


def read(path):
    with path.open("rb") as stream:
        raw = stream.read(32769)
    if len(raw) > 32768:
        raise ValueError("reference input exceeds the size limit")
    return raw


def sha(raw):
    return hashlib.sha256(raw).digest()


def digest(value, name, *, allow_zero=False):
    if (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value) or
            not allow_zero and value == "0" * 64):
        raise ValueError(f"invalid SHA-256 value for {name}")
    return bytes.fromhex(value)


def extend(start, tail, name):
    if not isinstance(tail, list) or len(tail) > 32:
        raise ValueError(f"invalid measurement tail for {name}")
    for item in tail:
        start = sha(start + digest(item, name))
    return start


def secure_boot_event():
    name = "SecureBoot".encode("utf-16-le")
    guid = bytes.fromhex("61dfe48bca93d211aa0d00e098032b8c")
    return sha(guid + struct.pack("<QQ", len(name) // 2, 1) + name + b"\x01")


def signer_event(executable):
    fields = (b"sha256:\0" + executable, b"/signer\0")
    return sha(b"".join(struct.pack("<I", len(item)) + item for item in fields))


def assemble(boot_raw, boot_pin, manifest_raw, initramfs, reviewed_raw, reviewed_pin):
    if sha(boot_raw) != digest(boot_pin, "boot reference"):
        raise ValueError("boot reference does not match its independently retained digest")
    boot = json.loads(boot_raw, object_pairs_hook=unique_fields)
    if sha(manifest_raw) != digest(boot["ApplianceManifestSHA256"], "appliance manifest"):
        raise ValueError("appliance manifest does not match the approved boot reference")
    manifest = json.loads(manifest_raw, object_pairs_hook=unique_fields)
    if (set(manifest) != {"kernel", "guest.initrd", "intentlock-appliance"} or any(
            boot["MeasuredSections"][section] != manifest[name]
            for section, name in ((".linux", "kernel"), (".initrd", "guest.initrd")))):
        raise ValueError("appliance manifest does not agree with the measured boot sections")
    if sha(reviewed_raw) != digest(reviewed_pin, "reviewed measurements"):
        raise ValueError("reviewed measurements do not match their independently retained digest")
    reviewed = json.loads(reviewed_raw, object_pairs_hook=unique_fields)
    fields = ("PCR0", "PCR2", "PCR4", "SecurePrefix", "SecureTail", "IMAPrefix", "IMATail")
    if not isinstance(reviewed, dict) or set(reviewed) != {*fields, "PCR7", "PCR10"}:
        raise ValueError("expected separately reviewed firmware and IMA measurements")
    early = [digest(reviewed[name], name) for name in ("PCR0", "PCR2", "PCR4")]
    prefix = digest(reviewed["SecurePrefix"], "SecurePrefix", allow_zero=True)
    ima_prefix = digest(reviewed["IMAPrefix"], "IMAPrefix")
    executable = digest(manifest["intentlock-appliance"], "signer executable")
    signer = read_entry(initramfs, manifest["guest.initrd"], "signer", 32 << 20)
    if sha(signer) != executable:
        raise ValueError("signer in the measured initramfs does not match the manifest")
    pcr7 = extend(sha(prefix + secure_boot_event()), reviewed["SecureTail"], "SecureTail")
    pcr10 = extend(sha(ima_prefix + signer_event(executable)), reviewed["IMATail"], "IMATail")
    for name, actual in (("PCR7", pcr7), ("PCR10", pcr10)):
        if actual != digest(reviewed[name], name):
            raise ValueError(f"reconstructed {name} does not match its independently reviewed reference")
    pcr11 = digest(boot["PCR11SHA256"], "PCR11")
    platform = {name: reviewed[name] for name in fields}
    platform.update(PCR11=pcr11.hex(), Executable=executable.hex())
    return {
        "BootReferenceSHA256": boot_pin,
        "ApplianceManifestSHA256": boot["ApplianceManifestSHA256"],
        "ReviewedMeasurementsSHA256": reviewed_pin,
        "PCRComposite": sha(b"".join([*early, pcr7, pcr10, pcr11])).hex(),
        "BootQuotePins": {"PCR7": pcr7.hex(), "PCR10": pcr10.hex(), "PCR11": pcr11.hex()},
        "PlatformMeasurements": platform,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--boot-reference", required=True, type=Path)
    parser.add_argument("--boot-reference-sha256", required=True)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--initramfs", required=True, type=Path)
    parser.add_argument("--reviewed-measurements", required=True, type=Path)
    parser.add_argument("--reviewed-measurements-sha256", required=True)
    args = parser.parse_args()
    try:
        result = assemble(read(args.boot_reference), args.boot_reference_sha256,
                          read(args.manifest), args.initramfs, read(args.reviewed_measurements),
                          args.reviewed_measurements_sha256)
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"Azure witness reference refused: {error}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
