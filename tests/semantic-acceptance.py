# Copyright 2026 Protocol-X. See LICENSE.
# Linux-only external observer. Test data and worker copies are disposable.
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

def sha(data):
    return hashlib.sha256(data).hexdigest()

worker = Path("bin/intentlock-eval").resolve()
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    root, store = d/"input", d/"store"
    root.mkdir(mode=0o700)
    store.mkdir(mode=0o700)
    for j in range(256):
        (root/f"{j:03d}").write_bytes(b"sample. "*8192)
    snap = json.loads(subprocess.check_output(["bin/intentlock","snapshot",root,store]))["sha256"]
    plan = d/"plan"
    plan.write_bytes(b"intent inspect the project\nread 000\n")
    def run(exe, corrupt):
        args = ["bin/intentlock","evaluate",store,snap,exe,sha(exe.read_bytes()),".",sha(plan.read_bytes())]
        with plan.open("rb") as f, (d/"result").open("wb") as out, (d/"log").open("wb") as log:
            start=time.monotonic()
            p=subprocess.Popen(args,stdin=f,stdout=out,stderr=log)
            peak=0
            while p.poll() is None:
                if time.monotonic()-start>18:
                    p.kill()
                    raise TimeoutError()
                try:
                    cg=Path("/sys/fs/cgroup"+Path(f"/proc/{p.pid}/cgroup").read_text().strip().split("::")[1])
                    if (cg/"memory.max").read_text().strip()=="402653184":
                        peak=max(peak,int((cg/"memory.peak").read_text()))
                except (OSError, IndexError):
                    pass
                time.sleep(.005)
        audit=(d/"log").read_text()
        buf=(d/"result").read_bytes()
        assert '"stage":"verified_launch"' in audit,audit
        if corrupt:
            assert p.returncode and not buf and '"stage":"denied"' in audit,audit
            print("PASS changed embedded weights rejected despite matching test executable digest")
        else:
            assert p.returncode==0 and 0<peak<=384<<20,audit
            r=json.loads(buf)
            assert r["files"]==256 and r["bytes"]==16<<20 and r["risk"]=="review"
            assert all(f["semantic_partial"] for f in r["evaluation"]["files"])
            print("PASS full capacity, observed peak bytes",peak,"elapsed",round(time.monotonic()-start,3))
    run(worker,False)
    copy = bytearray(worker.read_bytes())
    weights = Path("internal/semantic/assets/model.safetensors").read_bytes()
    pos = copy.index(weights)
    copy[pos+len(weights)-100] ^= 1
    damaged=d/"damaged"
    damaged.write_bytes(copy)
    damaged.chmod(0o700)
    run(damaged,True)
