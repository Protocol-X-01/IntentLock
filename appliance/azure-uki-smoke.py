"""Boot a fixed VHD with lab-enrolled Secure Boot and an isolated software TPM."""
# Copyright 2026 Protocol-X. See LICENSE.
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import tempfile
import time


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("disk", "code", "vars", "swtpm", "log"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--ledger", type=Path, help="optional ledger VHD attached read-only")
    parser.add_argument("--expect", required=True, action="append")
    parser.add_argument("--forbid", action="append", default=[])
    parser.add_argument("--timeout", type=int, default=45)
    args = parser.parse_args()
    deadline = time.monotonic() + args.timeout
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="il-uki-")))
        vars_file = root / "vars.fd"
        shutil.copyfile(args.vars, vars_file)
        state = root / "tpm"
        state.mkdir(mode=0o700)
        socket = root / "tpm.sock"
        tpm = subprocess.Popen([str(args.swtpm.resolve()), "socket", "--tpm2",
                                "--tpmstate", f"dir={state}", "--ctrl", f"type=unixio,path={socket}"])
        stack.callback(stop, tpm)
        while not socket.exists():
            if tpm.poll() is not None or time.monotonic() >= deadline:
                raise SystemExit("lab TPM failed to start")
            time.sleep(0.05)
        qemu_args = [
            "qemu-system-x86_64", "-machine", "q35,accel=tcg,smm=on",
            "-global", "driver=cfi.pflash01,property=secure,value=on",
            "-m", "512", "-smp", "2", "-nographic", "-monitor", "none", "-no-reboot",
            "-drive", f"if=pflash,format=raw,readonly=on,file={args.code.resolve()}",
            "-drive", f"if=pflash,format=raw,file={vars_file}",
            "-drive", f"if=virtio,format=vpc,readonly=on,file={args.disk.resolve()}",
            "-chardev", f"socket,id=vtpm,path={socket}", "-tpmdev", "emulator,id=tpm,chardev=vtpm",
            "-device", "tpm-crb,tpmdev=tpm",
        ]
        if args.ledger:
            qemu_args.extend(["-drive", f"if=virtio,format=vpc,readonly=on,file={args.ledger.resolve()}"])
        qemu = subprocess.Popen(qemu_args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        stack.callback(stop, qemu)
        watch = stack.enter_context(selectors.DefaultSelector())
        watch.register(qemu.stdout, selectors.EVENT_READ)
        expected = [marker.encode() for marker in args.expect]
        forbidden = [marker.encode() for marker in args.forbid]
        output = b""
        success = False
        while (remaining := deadline - time.monotonic()) > 0:
            if not watch.select(remaining):
                break
            data = os.read(qemu.stdout.fileno(), 65536)
            if not data:
                break
            output = (output + data)[-(1 << 20):]
            if any(marker in output for marker in forbidden):
                break
            if all(marker in output for marker in expected):
                success = True
                break
        args.log.write_bytes(output)
        if not success:
            raise SystemExit(f"expected firmware evidence missing or prohibited marker observed in {args.log}")
    print("PASS " + "; ".join(args.expect))


if __name__ == "__main__":
    main()
