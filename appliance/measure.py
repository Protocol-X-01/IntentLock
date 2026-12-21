"""Recompute launch measurements from an independently rebuilt appliance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("image","rebuilt","firmware","tool"):
        p.add_argument("--"+name, type=Path, required=True)
    p.add_argument("--firmware-sha256", required=True)
    p.add_argument("--tool-sha256", required=True)
    p.add_argument("--vcpus", type=int, required=True)
    p.add_argument("--cpu", required=True)
    p.add_argument("--append", required=True)
    p.add_argument("--guest-features", required=True)
    a=p.parse_args()
    if any(sha(f)!=expected for f,expected in [(a.firmware,a.firmware_sha256),(a.tool,a.tool_sha256)]):
        p.error("firmware or tool digest mismatch")
    m = (a.image/"manifest.json").read_bytes()
    if m != (a.rebuilt/"manifest.json").read_bytes():
        p.error("independent manifest differs")
    manifest=json.loads(m)
    expected={"kernel","guest.initrd","intentlock-appliance"}
    if set(manifest)!=expected or any(
        sha(d/name)!=manifest[name] for d in (a.image,a.rebuilt) for name in expected):
        p.error("artifact digest mismatch")
    if a.vcpus<1 or a.vcpus>64:
        p.error("invalid vCPU count")
    def calculate(image):
        return subprocess.check_output([
            str(a.tool.resolve()),"--mode","snp","--vmm-type","QEMU","--vcpus",str(a.vcpus),
            "--vcpu-type",a.cpu,"--ovmf",str(a.firmware),
            "--kernel",str(image/"kernel"),"--initrd",str(image/"guest.initrd"),
            "--append",a.append,"--guest-features",a.guest_features,"--output-format","hex"],
            text=True,timeout=60).strip()
    launch=calculate(a.image)
    if not re.fullmatch(r"[a-f0-9]{96}",launch) or launch!=calculate(a.rebuilt):
        p.error("invalid or inconsistent launch measurement")
    print(json.dumps({"Manifest":hashlib.sha256(m).hexdigest(),"Launch":launch,
                      "Firmware":a.firmware_sha256,"FirmwareMode":"single-rom",
                      "Tool":a.tool_sha256,"CPU":a.cpu,"VCPUs":a.vcpus,
                      "GuestFeatures":a.guest_features,"CommandLine":a.append},indent=2))

if __name__=="__main__":
    main()
