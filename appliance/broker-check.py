"""Replay the existing IL-G18 integration drill with appliance launch-key pins."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

release = Path(sys.argv[1]).resolve()
root = Path(__file__).resolve().parent.parent
os.chdir(root)
sys.path.insert(0, str(root/"confidential"))
with tempfile.TemporaryDirectory(prefix="intentlock-author-lab-") as temp:
    work = Path(temp)
    for file in (release/"go").iterdir():
        if file.name in {"go.mod","go.sum"} or file.suffix == ".go" and not file.name.endswith("_test.go"):
            shutil.copyfile(file, work/file.name)
    path = work/"channel.go"
    text=path.read_text()
    for old,new in [
        ('guestMode = "hardware"', 'guestMode = "sim"'),
        (", verifyHardware)", ", labVerify)"),
        ("d.pub, hardwareReport,", """d.pub, func(data [64]byte)([]byte,error){
            ref,e:=s.guest(d.pub);if e!=nil{return nil,e};return laboratoryReport(ref,data,nil)
        },"""),
    ]:
        if text.count(old)!=1:
            raise ValueError(old)
        text=text.replace(old,new)
    path.write_text(text)
    shutil.copyfile(release/"go/fixture_test.go",work/"labonly.go")
    for name in ("intentlock","intentlock-trial","intentlock-vault","etcdctl"):
        shutil.copyfile(release/name,work/name)
        (work/name).chmod(0o755)
    shutil.copyfile(root/"bin/g18/intentlock-dr",work/"intentlock-dr")
    (work/"intentlock-dr").chmod(0o755)
    import hashlib
    flags=" ".join(f"-X main.{role}Pin={hashlib.sha256((work/name).read_bytes()).hexdigest()}"
                   for role,name in {"runner":"intentlock","worker":"intentlock-trial","vault":"intentlock-vault"}.items())
    env=dict(os.environ,GOWORK="off",GOTOOLCHAIN="local",CGO_ENABLED="0")
    subprocess.run(["go","build","-mod=readonly","-trimpath","-buildvcs=false","-ldflags",flags,
                    "-o","intentlock-confidential","."],cwd=work,env=env,check=True)
    real_release=work/"release"
    real_release.mkdir()
    shutil.copyfile(release/"intentlock-appliance",real_release/"intentlock-confidential")
    (real_release/"intentlock-confidential").chmod(0o755)
    source=(root/"confidential/check.py").read_text()
    for before,after in [
        ("Path('bin/g18/lab')",f"Path({str(work)!r})"),
        ("MinVersion=256)", "MinVersion=256,AuthorKey='04'*48)"),
    ]:
        if source.count(before)!=1:
            raise ValueError(before)
        source=source.replace(before,after)
    env["IL_TEST_BIN"]=str(real_release)
    subprocess.run([sys.executable,"-c",source],env=dict(env,PYTHONPATH=str(root/"confidential")),check=True)
