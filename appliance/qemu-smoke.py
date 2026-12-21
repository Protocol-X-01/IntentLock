"""Check immutable boot and refusal without SNP using QEMU software emulation."""
import argparse
import contextlib
import os
from pathlib import Path
import selectors
import subprocess
import sys
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("--check-devices", action="store_true")
parser.add_argument("--swtpm", type=Path)
args = parser.parse_args()
directory = args.directory
deadline = time.monotonic() + float(os.environ.get("IL19_QEMU_TIMEOUT", "60"))
ready = b"intentlock: immutable initramfs ready"
refused = b"intentlock: confidential devices unavailable"
cmd = ["qemu-system-x86_64", "-machine", "q35,accel=tcg", "-m", "512",
       "-smp", "2", "-nodefaults", "-nographic", "-serial", "stdio",
       "-no-reboot", "-kernel", str(directory / "kernel"),
       "-initrd", str(directory / "guest.initrd"),
       "-append", "console=ttyS0 rdinit=/init panic=-1"]

if args.check_devices or args.swtpm:
    devices = tempfile.TemporaryDirectory(prefix="intentlock-qemu-")
    if args.check_devices:
        disk = Path(devices.name) / "ledger"
        with disk.open("wb") as stream:
            stream.truncate(16 << 20)
        subprocess.run(["mkfs.ext4", "-q", "-F", str(disk)], check=True)
        cmd += ["-drive", f"file={disk},format=raw,if=none,id=ledger",
                "-device", "virtio-blk-pci,drive=ledger",
                "-device", "virtio-serial-pci,id=witness"]
        for index, name in enumerate(("intentlock.provision", "intentlock.witness"), 1):
            cmd += ["-chardev", f"socket,id=port{index},path={devices.name}/p{index},server=on,wait=off",
                    "-device", f"virtserialport,bus=witness.0,nr={index},name={name},chardev=port{index}"]
else:
    devices = contextlib.nullcontext()

@contextlib.contextmanager
def software_tpm():
    if args.swtpm is None:
        yield
        return
    socket = Path(devices.name) / "tpm.sock"
    state = Path(devices.name) / "tpm"
    state.mkdir(mode=0o700)
    with subprocess.Popen([str(args.swtpm.resolve()), "socket", "--tpm2",
                           "--tpmstate", f"dir={state}", "--ctrl", f"type=unixio,path={socket}"]) as process:
        try:
            while not socket.exists():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise SystemExit("software TPM did not start")
                time.sleep(0.05)
            cmd.extend(["-chardev", f"socket,id=vtpm,path={socket}", "-tpmdev",
                        "emulator,id=tpm,chardev=vtpm", "-device", "tpm-crb,tpmdev=tpm"])
            yield
        finally:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()

with devices, software_tpm(), subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      stdin=subprocess.DEVNULL) as qemu, selectors.DefaultSelector() as poll:
    poll.register(qemu.stdout, selectors.EVENT_READ)
    output = b""
    marker = -1
    try:
        while remaining := max(0, deadline - time.monotonic()):
            if not poll.select(remaining):
                break
            data = os.read(qemu.stdout.fileno(), 65536)
            if not data:
                break
            output = (output + data)[-(1 << 20):]
            marker = output.find(ready)
            if marker >= 0 and output.find(refused, marker + len(ready)) >= 0:
                print(ready.decode())
                print(refused.decode())
                break
        else:
            marker = -1
        if marker < 0 or output.find(refused, marker + len(ready)) < 0:
            sys.stderr.buffer.write(output)
            raise SystemExit("QEMU did not reach the expected refusal")
        if args.check_devices:
            marker = b"intentlock: witness ports and ledger disk present"
            if marker not in output:
                sys.stderr.buffer.write(output)
                raise SystemExit("QEMU witness devices were not detected")
            print(marker.decode())
        if args.swtpm:
            marker = b"intentlock: signer SHA-256 IMA event and PCR extension verified"
            if marker not in output:
                sys.stderr.buffer.write(output)
                raise SystemExit("QEMU did not verify the signer IMA event")
            print(marker.decode())
    finally:
        qemu.terminate()
        try:
            qemu.wait(timeout=3)
        except subprocess.TimeoutExpired:
            qemu.kill()
