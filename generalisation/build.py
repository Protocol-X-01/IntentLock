# Copyright 2026 Protocol-X. Only public development scores enter selection.
from pathlib import Path
import hashlib,json,os,shutil,subprocess,sys
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    os.umask(0o077)
    root=Path("bin/g1")
    rows=[line.split() for line in (root/"train.log").read_text().splitlines()]
    if len(rows)!=20:
        raise ValueError("training unfinished")
    _,fn,_,epoch,threshold=min((int(fp)/int(neg)+int(fn)/int(pos),int(fn),abs(float(t)-.5),int(ep),float(t)) for ep,t,fp,fn,neg,pos in rows if ep!="0")
    print("selected",epoch,threshold,flush=True)
    source=root/"models"/str(epoch)
    code=root/"candidate"
    code.mkdir()
    for name in ["cmd","internal","testdata"]:
        shutil.copytree(name,code/name)
    for path in [*Path(".").glob("*.go"),Path("go.mod"),Path("go.sum")]:
        shutil.copy2(path,code/path)
    for name in ["model.safetensors","config.json","vocab.txt"]:
        shutil.copy2(source/name,code/"internal/semantic/assets"/name)
    digest=sha(source/"model.safetensors")
    test=Path("tests/bert-reference.py").read_text().replace('"bin/semantic"',repr(str(source)))
    out=subprocess.check_output([sys.executable,'-c',test],env=dict(os.environ,HF_HUB_OFFLINE="1"))
    cases=json.loads(out)
    (code/"internal/semantic/testdata/reference.json").write_bytes(out)
    def change(file,a,b):
        p=code/file
        s=p.read_text()
        if s.count(a)!=1:
            raise RuntimeError(file)
        p.write_text(s.replace(a,b))
    change("internal/semantic/bert.go","0.0064528021030128",str(cases[0]["probability"]))
    change("internal/evaluation/evaluation.go","bcad86eb9991e39737c1ffee9490f3c19bb9ee19abc3a61e03d05ab6c5eeb7bb",digest)
    change("internal/evaluation/evaluation.go","intentlock-eval-v2","intentlock-eval-v4")
    import re
    scan="internal/semantic/scan.go"
    change(scan,re.search(r'Threshold\s+= 0.50',(code/scan).read_text())[0],"Threshold = "+str(threshold))
    subprocess.run(["gofmt","-w",scan],cwd=code,check=True)
    for exe,src in [("intentlock","."),("intentlock-eval","./cmd/intentlock-eval"),("intentlock-inspect","./cmd/intentlock-inspect")]:
        subprocess.run(["go","build","-buildvcs=false","-trimpath","-o","bin/"+exe,src],cwd=code,check=True,env=dict(os.environ,CGO_ENABLED="0",GOWORK="off",GOTOOLCHAIN="local"))
        (code/"bin"/exe).chmod(0o755)
    (root/"selection.json").write_text(json.dumps(dict(epoch=epoch,threshold=threshold,model=digest),indent=2)+"\n")
if __name__=="__main__":
    main()
