"""Run a two-session virtio transport fixture on the module-free QEMU guest."""
import os
from pathlib import Path
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from build import archive

release=Path(sys.argv[1]).resolve()
kernel=release/"kernel"
with tempfile.TemporaryDirectory(prefix="intentlock-relay-") as tmp:
    d=Path(tmp)
    for file in (release/"go").iterdir():
        if file.name in {"go.mod","go.sum"} or file.suffix==".go" and not file.name.endswith("_test.go"):
            shutil.copyfile(file,d/file.name)
    shutil.copyfile(release/"go/fixture_test.go",d/"labonly.go")
    shutil.copyfile("appliance/testdata/relay_lab.txt",d/"relay_lab.go")
    main=d/"journal.go"
    source=main.read_text()
    first=source.index("func main() {")
    main.write_text(source[:first]+"""func main() {
        if err:=relayFixture();err!=nil{
            fmt.Fprintln(os.Stderr,"relay-lab: fixture failed",err)
            if os.Getpid()!=1{os.Exit(1)}
        }
        if os.Getpid()==1{for{time.Sleep(time.Hour)}}
    }
    """)
    env=dict(os.environ,GOWORK="off",GOTOOLCHAIN="local",CGO_ENABLED="0")
    subprocess.run(["go","build","-mod=readonly","-trimpath","-buildvcs=false","-o","relay-fixture","."],cwd=d,env=env,check=True)
    binary=d/"relay-fixture"
    initrd=d/"relay.initrd"
    initrd.write_bytes(archive([
        ("dev",stat.S_IFDIR|0o755,b""),("sys",stat.S_IFDIR|0o755,b""),("keys",stat.S_IFDIR|0o700,b""),
        ("init",stat.S_IFREG|0o555,binary.read_bytes())
    ]))
    socket=d/"q.sock"
    args=["qemu-system-x86_64","-machine","q35,accel=tcg","-m","512","-smp","2",
          "-nodefaults","-nographic","-serial","stdio","-no-reboot","-kernel",str(kernel),
          "-initrd",str(initrd),"-append","console=ttyS0 rdinit=/init panic=-1",
          "-device","virtio-serial-pci,id=witness",
          "-chardev",f"socket,id=testport,path={socket},server=on,wait=off",
          "-device","virtserialport,bus=witness.0,nr=1,name=intentlock.provision,chardev=testport"]
    with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as qemu:
        with selectors.DefaultSelector() as selector:
            selector.register(qemu.stdout,selectors.EVENT_READ)
            output=bytearray()
            def until(marker):
                deadline=time.monotonic()+45
                while marker not in output:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not selector.select(remaining):
                        raise RuntimeError(output[-4096:].decode(errors="replace"))
                    chunk=os.read(qemu.stdout.fileno(),32768)
                    if not chunk:
                        raise RuntimeError(output[-4096:].decode(errors="replace"))
                    output.extend(chunk)
            def connect(mode):
                with subprocess.Popen(["appliance/connect.sh",socket],stdin=subprocess.PIPE,stdout=subprocess.PIPE) as relay:
                    try:
                        subprocess.run([binary,mode],stdin=relay.stdout,stdout=relay.stdin,check=True,timeout=15)
                    finally:
                        relay.stdin.close()
                        relay.stdout.close()
                        try:
                            relay.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            relay.kill()
            try:
                until(b"relay-lab: ready")
                connect("inventory-test")
                until(b"relay-lab: inventory closed before credential frame")
                connect("provision-test")
                until(b"relay-lab: fresh TLS provisioning staged exclusive read-only credentials")
                print("PASS QEMU virtio inventory disconnected before credentials")
                print("PASS actual provisioning handler staged owner-only credentials and made tmpfs read-only")
            finally:
                qemu.terminate()
                try:
                    qemu.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    qemu.kill()
